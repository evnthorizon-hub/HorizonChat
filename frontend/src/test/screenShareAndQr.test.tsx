import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  createInitialCallState,
  getSdpVideoDirection,
  HorizonWebRtcCallController,
  tuneSdpForVoicePriority,
} from '../callManager';
import { CallOverlay } from '../components/CallOverlay';
import {
  extractRoomInviteCodeFromQr,
  QrScannerModal,
} from '../components/QrScannerModal';

class FakeTrack {
  public kind: 'audio' | 'video';
  public id: string;
  public enabled = true;
  public readyState: 'live' | 'ended' = 'live';
  public contentHint = '';
  public stop = vi.fn(() => {
    this.readyState = 'ended';
  });
  private listeners = new Map<string, Set<EventListener>>();

  constructor(kind: 'audio' | 'video', id?: string) {
    this.kind = kind;
    this.id = id || `${kind}-${Math.random().toString(36).slice(2, 8)}`;
  }

  addEventListener(type: string, cb: EventListener) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(cb);
  }

  removeEventListener(type: string, cb: EventListener) {
    this.listeners.get(type)?.delete(cb);
  }

  emit(type: string) {
    for (const cb of Array.from(this.listeners.get(type) || [])) {
      cb(new Event(type));
    }
  }
}

class FakeStream {
  private tracks: FakeTrack[];
  constructor(tracks: FakeTrack[] = []) {
    this.tracks = [...tracks];
  }
  getTracks() {
    return [...this.tracks];
  }
  getAudioTracks() {
    return this.tracks.filter((t) => t.kind === 'audio');
  }
  getVideoTracks() {
    return this.tracks.filter((t) => t.kind === 'video');
  }
  removeTrack(track: FakeTrack) {
    this.tracks = this.tracks.filter((t) => t !== track);
  }
}

describe('HorizonChat Screen Share Audio, Orientation & QR Scanner', () => {
  const originalMediaDevices = navigator.mediaDevices;
  const originalAudioContext = window.AudioContext;
  const originalRTCPeerConnection = globalThis.RTCPeerConnection;
  const originalMediaStream = globalThis.MediaStream;

  beforeEach(() => {
    vi.restoreAllMocks();
    (globalThis as unknown as { MediaStream: unknown }).MediaStream = FakeStream;
  });

  afterEach(() => {
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: originalMediaDevices,
    });
    (window as unknown as { AudioContext: unknown }).AudioContext =
      originalAudioContext;
    (globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection =
      originalRTCPeerConnection;
    (globalThis as unknown as { MediaStream: unknown }).MediaStream =
      originalMediaStream;
    delete (window as unknown as { BarcodeDetector?: unknown }).BarcodeDetector;
  });

  it('mixes desktop screen/system audio with mic without local loopback, supports independent mute, and cleans up on stop', async () => {
    const micTrack = new FakeTrack('audio', 'mic-1');
    const screenVideoTrack = new FakeTrack('video', 'screen-vid-1');
    const screenAudioTrack = new FakeTrack('audio', 'screen-aud-1');
    const mixedAudioTrack = new FakeTrack('audio', 'mixed-aud-1');

    const audioReplaceTrack = vi.fn(async (nextTrack: FakeTrack | null) => {
      audioSender.track = nextTrack;
    });
    const audioSender = {
      track: micTrack as FakeTrack | null,
      replaceTrack: audioReplaceTrack,
      getParameters: () => ({ encodings: [{}] }),
      setParameters: vi.fn(async () => {}),
    };
    const videoSender = {
      track: null as FakeTrack | null,
      replaceTrack: vi.fn(async () => {}),
      getParameters: () => ({ encodings: [{}] }),
      setParameters: vi.fn(async () => {}),
    };

    const mockPc = {
      signalingState: 'stable',
      iceConnectionState: 'connected',
      connectionState: 'connected',
      localDescription: null as RTCSessionDescriptionInit | null,
      remoteDescription: null as RTCSessionDescriptionInit | null,
      addTrack: vi.fn((track: FakeTrack) => {
        if (track.kind === 'audio') {
          audioSender.track = track;
          return audioSender;
        }
        videoSender.track = track;
        return videoSender;
      }),
      removeTrack: vi.fn(),
      getTransceivers: vi.fn(() => []),
      getReceivers: vi.fn(() => []),
      createOffer: vi.fn(async () => ({
        type: 'offer' as const,
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=fingerprint:sha-256 AA\r\n',
      })),
      setLocalDescription: vi.fn(async (desc: RTCSessionDescriptionInit) => {
        mockPc.localDescription = desc;
      }),
      setRemoteDescription: vi.fn(async (desc: RTCSessionDescriptionInit) => {
        mockPc.remoteDescription = desc;
      }),
      close: vi.fn(),
    };
    (globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection =
      vi.fn(() => mockPc);

    // Track Web Audio graph connections to prove destination (local speaker) is NEVER connected
    const createdGains: Array<{ gain: { value: number }; connect: ReturnType<typeof vi.fn> }> = [];
    const mockDestNode = { stream: new FakeStream([mixedAudioTrack]) };
    const mockSpeakerDestination = { __isLocalSpeaker: true };
    const mockAudioCtxClose = vi.fn(async () => {});
    const MockAudioContext = vi.fn(() => ({
      state: 'running',
      destination: mockSpeakerDestination,
      resume: vi.fn(async () => {}),
      close: mockAudioCtxClose,
      createMediaStreamDestination: vi.fn(() => mockDestNode),
      createMediaStreamSource: vi.fn(() => ({
        connect: vi.fn(),
      })),
      createGain: vi.fn(() => {
        const g = { gain: { value: 1 }, connect: vi.fn() };
        createdGains.push(g);
        return g;
      }),
      createOscillator: vi.fn(() => ({
        type: 'sine',
        frequency: { setValueAtTime: vi.fn() },
        connect: vi.fn(),
        start: vi.fn(),
        stop: vi.fn(),
      })),
    }));
    (window as unknown as { AudioContext: unknown }).AudioContext = MockAudioContext;

    const getDisplayMedia = vi.fn(
      async (_constraints?: DisplayMediaStreamOptions) =>
        new FakeStream([screenVideoTrack, screenAudioTrack])
    );
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: vi.fn(async () => new FakeStream([micTrack])),
        getDisplayMedia,
      },
    });

    let latestState = createInitialCallState();
    const sentSignals: Array<Record<string, unknown>> = [];
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-alice',
      sendSignal: (payload) => {
        sentSignals.push(payload);
        return true;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onRemoteAudioStream: () => {},
      onRemoteScreenStream: () => {},
    });

    // Establish active call
    await controller.startOutgoingCall('room-1', {
      id: 'user-bob',
      display_name: 'Bob',
      avatar: 'nebula',
    });
    await controller.handleSignalingEvent({
      type: 'call_ringing',
      call: {
        call_id: 'call-audio-1',
        room_id: 'room-1',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'nebula' },
      },
    });
    await controller.handleSignalingEvent({
      type: 'call_accepted',
      call_id: 'call-audio-1',
      room_id: 'room-1',
    });
    (mockPc as unknown as { oniceconnectionstatechange?: () => void }).oniceconnectionstatechange?.();
    expect(latestState.status).toBe('active');

    // Start desktop screen share with system audio
    await controller.startScreenShare();
    expect(getDisplayMedia).toHaveBeenCalledTimes(1);
    const displayArgs = (
      getDisplayMedia.mock.calls[0]?.[0] as unknown as
        | { audio?: Record<string, unknown>; selfBrowserSurface?: string }
        | undefined
    );
    expect(displayArgs?.audio).toBeTruthy();
    expect(displayArgs?.audio?.echoCancellation).toBe(false);
    expect(displayArgs?.audio?.restrictOwnAudio).toBe(true);
    expect(displayArgs?.selfBrowserSurface).toBe('exclude');

    // Mixed track replaced onto existing single audio sender
    expect(audioReplaceTrack).toHaveBeenCalledWith(mixedAudioTrack);
    expect(latestState.localScreenSharing).toBe(true);
    expect(latestState.localScreenAudioAvailable).toBe(true);
    expect(latestState.localScreenAudioMuted).toBe(false);

    // Zero loopback to local speaker destination
    for (const g of createdGains) {
      expect(g.connect).not.toHaveBeenCalledWith(mockSpeakerDestination);
    }

    // SDP bitrate raised to 128 kbps stereo fullband when screen audio is active
    const screenAudioSdp = tuneSdpForVoicePriority(
      'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n',
      { includeScreenAudio: true }
    );
    expect(screenAudioSdp).toContain('maxaveragebitrate=128000');
    expect(screenAudioSdp).toContain('sprop-maxcapturerate=48000');
    expect(screenAudioSdp).toContain('usedtx=0');

    // Independent mic mute leaves screen audio active
    const micGain = createdGains[createdGains.length - 2];
    const sysGain = createdGains[createdGains.length - 1];
    controller.toggleMute();
    expect(latestState.muted).toBe(true);
    expect(micGain.gain.value).toBe(0);
    expect(sysGain.gain.value).toBeGreaterThan(0);

    // Independent screen audio mute silences screen audio while preserving mic mute state
    controller.toggleScreenAudioMute();
    expect(latestState.localScreenAudioMuted).toBe(true);
    expect(sysGain.gain.value).toBe(0);
    expect(screenAudioTrack.enabled).toBe(false);

    // Stop screen share restores raw mic track and closes AudioContext cleanly
    await controller.stopScreenShare();
    expect(latestState.localScreenSharing).toBe(false);
    expect(latestState.localScreenAudioAvailable).toBe(false);
    expect(audioReplaceTrack).toHaveBeenLastCalledWith(micTrack);
    expect(micTrack.enabled).toBe(false); // Preserves user's muted mic state!
    expect(mixedAudioTrack.stop).toHaveBeenCalled();
    expect(mockAudioCtxClose).toHaveBeenCalled();

    await controller.cleanupCall();
  });

  it('tracks remote video portrait/landscape transitions dynamically and supports viewer rotation in CallOverlay', () => {
    const remoteScreenStream = new FakeStream([new FakeTrack('video', 'r-vid')]) as unknown as MediaStream;
    const baseState = {
      ...createInitialCallState(),
      status: 'active' as const,
      callId: 'call-orient-1',
      roomId: 'room-1',
      direction: 'incoming' as const,
      peer: { id: 'user-bob', display_name: 'Bob', avatar: 'nebula' },
      remoteScreenSharing: true,
      screenShareOwnerId: 'user-bob',
    };

    // Start in portrait phone viewport (390x844)
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 });
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 844 });

    render(
      <CallOverlay
        callState={baseState}
        remoteAudioStream={null}
        remoteScreenStream={remoteScreenStream}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleMinimize={() => {}}
      />
    );

    const stage = screen.getByTestId('remote-screen-share-stage');
    const video = screen.getByTestId('remote-screen-video') as HTMLVideoElement;

    // Incoming portrait phone screen (540x960)
    Object.defineProperty(video, 'videoWidth', { configurable: true, value: 540 });
    Object.defineProperty(video, 'videoHeight', { configurable: true, value: 960 });
    fireEvent(video, new Event('loadedmetadata'));
    expect(stage.getAttribute('data-video-orientation')).toBe('portrait');

    // Sharer rotates phone to landscape (960x540) dynamically -> video fires resize
    Object.defineProperty(video, 'videoWidth', { configurable: true, value: 960 });
    Object.defineProperty(video, 'videoHeight', { configurable: true, value: 540 });
    fireEvent(video, new Event('resize'));
    expect(stage.getAttribute('data-video-orientation')).toBe('landscape');

    // Viewer taps Rotate button while holding phone upright
    const rotateBtn = screen.getByTestId('remote-screen-rotate-btn');
    fireEvent.click(rotateBtn);
    expect(stage.getAttribute('data-viewer-rotated')).toBe('true');

    // Viewer tilts phone physically into landscape (844x390) -> auto-resets manual rotation
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 844 });
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 390 });
    fireEvent(window, new Event('resize'));
    expect(screen.getByTestId('active-call-overlay').getAttribute('data-orientation')).toBe(
      'landscape'
    );
    expect(stage.getAttribute('data-viewer-rotated')).toBe('false');
  });

  it('validates HorizonChat room QR payloads strictly and rejects invalid/unsafe QR codes', () => {
    expect(
      extractRoomInviteCodeFromQr('https://chat.example.test/?join=ABCD-EFGH-JK')
    ).toBe('ABCD-EFGH-JK');
    expect(
      extractRoomInviteCodeFromQr('https://localhost/?join=abcd-efgh-23')
    ).toBe('ABCD-EFGH-23');
    expect(extractRoomInviteCodeFromQr('ABCDEFGH23')).toBe('ABCD-EFGH-23');
    expect(extractRoomInviteCodeFromQr('  ab23-cd45-ef  ')).toBe('AB23-CD45-EF');

    // Invalid & unsafe payloads
    expect(extractRoomInviteCodeFromQr('')).toBeNull();
    expect(extractRoomInviteCodeFromQr('https://example.com/no-join-param')).toBeNull();
    expect(extractRoomInviteCodeFromQr('https://example.com/?join=TOO-SHORT')).toBeNull();
    expect(extractRoomInviteCodeFromQr('javascript:alert(1)?join=ABCD-EFGH-23')).toBeNull();
    expect(extractRoomInviteCodeFromQr('data:text/html,ABCD-EFGH-23')).toBeNull();
    expect(extractRoomInviteCodeFromQr('ABCD-EFGH-23\nDROP TABLE')).toBeNull();
    expect(extractRoomInviteCodeFromQr('not a code at all!!')).toBeNull();
  });

  it('scans valid room QR via BarcodeDetector, rejects invalid QR gracefully, and handles camera permission denial with manual fallback', async () => {
    const camTrack = new FakeTrack('video', 'cam-1');
    const getUserMedia = vi.fn(async () => new FakeStream([camTrack]));
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: { getUserMedia },
    });

    let scannedResults = [{ rawValue: 'https://evil.example/not-horizonchat' }];
    class MockBarcodeDetector {
      static async getSupportedFormats() {
        return ['qr_code'];
      }
      async detect() {
        return scannedResults;
      }
    }
    (window as unknown as { BarcodeDetector: unknown }).BarcodeDetector =
      MockBarcodeDetector;

    const onCodeScanned = vi.fn();
    const onClose = vi.fn();
    const onManualFallback = vi.fn();

    const { rerender } = render(
      <QrScannerModal
        open={true}
        onClose={onClose}
        onManualFallback={onManualFallback}
        onCodeScanned={onCodeScanned}
      />
    );

    const videoEl = screen.getByTestId('qr-scanner-video') as HTMLVideoElement;
    Object.defineProperty(videoEl, 'readyState', { configurable: true, value: 4 });
    Object.defineProperty(videoEl, 'videoWidth', { configurable: true, value: 640 });
    Object.defineProperty(videoEl, 'videoHeight', { configurable: true, value: 480 });
    videoEl.play = vi.fn(async () => {});

    // 1. Invalid QR shows warning notice and does NOT trigger join
    await waitFor(
      () => {
        expect(screen.getByTestId('qr-scanner-invalid-notice')).toBeTruthy();
      },
      { timeout: 1500 }
    );
    expect(onCodeScanned).not.toHaveBeenCalled();

    // 2. Next frame has valid HorizonChat room QR -> calls onCodeScanned and stops camera track!
    scannedResults = [{ rawValue: 'https://chat.example.test/?join=QWER-TYUI-23' }];
    await waitFor(
      () => {
        expect(onCodeScanned).toHaveBeenCalledWith('QWER-TYUI-23');
      },
      { timeout: 1500 }
    );
    expect(camTrack.stop).toHaveBeenCalled();

    // 3. Camera permission denial shows clear error and manual fallback button
    const deniedErr = new Error('Permission denied');
    deniedErr.name = 'NotAllowedError';
    getUserMedia.mockRejectedValueOnce(deniedErr);

    rerender(
      <QrScannerModal
        open={false}
        onClose={onClose}
        onManualFallback={onManualFallback}
        onCodeScanned={onCodeScanned}
      />
    );
    rerender(
      <QrScannerModal
        open={true}
        onClose={onClose}
        onManualFallback={onManualFallback}
        onCodeScanned={onCodeScanned}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('qr-scanner-error')).toBeTruthy();
    });
    expect(screen.getByTestId('qr-scanner-error').textContent).toMatch(
      /Camera permission was denied/i
    );
    fireEvent.click(screen.getByTestId('qr-scanner-manual-fallback-btn'));
    expect(onManualFallback).toHaveBeenCalledTimes(1);
  });

  it('applies safe-area overlay classes on Android portrait/landscape/minimized call views and reports blocked app audio honestly', () => {
    const baseState = {
      ...createInitialCallState(),
      status: 'active' as const,
      callId: 'call-safe-1',
      roomId: 'room-1',
      direction: 'outgoing' as const,
      peer: { id: 'user-bob', display_name: 'Bob', avatar: 'nebula' },
      speakerOn: true,
      audioRoute: 'speaker' as const,
      localScreenSharing: true,
      localScreenAudioAvailable: true,
      localScreenAudioMuted: false,
      localScreenAudioStatus: 'blocked_by_app' as const,
    };

    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 });
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 844 });

    const { rerender } = render(
      <CallOverlay
        callState={baseState}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleScreenAudioMute={() => {}}
        onToggleMinimize={() => {}}
      />
    );

    const overlay = screen.getByTestId('active-call-overlay');
    expect(overlay.className).toContain('safe-call-overlay');
    expect(overlay.className).not.toContain('env(safe-area-inset-top');

    // Blocked-app audio must NOT pretend audio is live or show a misleading Audio On button
    const banner = screen.getByTestId('local-screen-share-banner');
    expect(banner.textContent).toContain('App blocks audio capture · Mic live');
    expect(screen.queryByTestId('toggle-screen-audio-btn')).toBeNull();

    // Minimized bar clears Android status bar, privacy indicators, and chat top header
    rerender(
      <CallOverlay
        callState={{ ...baseState, minimized: true }}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleScreenAudioMute={() => {}}
        onToggleMinimize={() => {}}
      />
    );
    const minimizedBar = screen.getByTestId('minimized-call-bar');
    expect(minimizedBar.className).toContain('safe-minimized-call-bar');
    expect(minimizedBar.className).not.toContain('env(safe-area-inset-top');

    // Compact landscape applies to BOTH localScreenSharing and remoteScreenSharing
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 844 });
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 390 });
    act(() => {
      window.dispatchEvent(new Event('resize'));
    });

    rerender(
      <CallOverlay
        callState={{
          ...baseState,
          minimized: false,
          localScreenSharing: true,
          remoteScreenSharing: false,
        }}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleMinimize={() => {}}
      />
    );
    expect(screen.getByTestId('active-call-overlay').className).toContain(
      'safe-call-overlay-compact'
    );

    rerender(
      <CallOverlay
        callState={{
          ...baseState,
          minimized: false,
          localScreenSharing: false,
          remoteScreenSharing: true,
        }}
        remoteAudioStream={null}
        remoteScreenStream={new FakeStream([new FakeTrack('video')]) as unknown as MediaStream}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleMinimize={() => {}}
      />
    );
    expect(screen.getByTestId('active-call-overlay').className).toContain(
      'safe-call-overlay-compact'
    );
    const videoEl = screen.getByTestId('remote-screen-video');
    expect(videoEl.className).toContain('max-h-full');
    expect(videoEl.className).not.toContain('max-h-[74dvh]');
  });

  it('defaults Android calls to loudspeaker, respects headsets via audioRouteChanged, syncs on connect/resume, and avoids double DSP on Android mic', async () => {
    const callOrder: string[] = [];
    const listeners = new Map<string, (ev: Record<string, unknown>) => void>();
    const startCallAudioSpy = vi.fn(async (opts: { speaker: boolean }) => {
      callOrder.push(`startCallAudio:${opts.speaker}`);
      return { active: true, speaker: opts.speaker, route: opts.speaker ? 'speaker' : 'earpiece' };
    });
    const setAudioRouteSpy = vi.fn(async (opts: { speaker: boolean }) => ({
      speaker: opts.speaker,
      route: opts.speaker ? 'speaker' : 'earpiece',
    }));
    let syncRouteResponse: { speaker: boolean; route: 'earpiece' | 'speaker' | 'headset' } = {
      speaker: true,
      route: 'speaker',
    };
    const syncAudioRouteSpy = vi.fn(async () => {
      callOrder.push('syncAudioRoute');
      return syncRouteResponse;
    });
    const stopCallAudioSpy = vi.fn(async () => ({ stopped: true }));

    vi.resetModules();
    vi.doMock('@capacitor/core', () => ({
      Capacitor: {
        isNativePlatform: () => true,
        getPlatform: () => 'android',
      },
      registerPlugin: () => ({
        startCallAudio: startCallAudioSpy,
        setAudioRoute: setAudioRouteSpy,
        syncAudioRoute: syncAudioRouteSpy,
        stopCallAudio: stopCallAudioSpy,
        addListener: vi.fn(async (name: string, cb: (ev: Record<string, unknown>) => void) => {
          listeners.set(name, cb);
          return { remove: vi.fn(async () => {}) };
        }),
      }),
    }));

    const micTrack = new FakeTrack('audio');
    const getUserMediaSpy = vi.fn(async (_constraints?: MediaStreamConstraints) => {
      callOrder.push('getUserMedia');
      return new FakeStream([micTrack]);
    });
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: { getUserMedia: getUserMediaSpy },
    });

    const mockPc = {
      signalingState: 'stable',
      iceConnectionState: 'connected',
      connectionState: 'connected',
      localDescription: null as RTCSessionDescriptionInit | null,
      remoteDescription: null as RTCSessionDescriptionInit | null,
      addTrack: vi.fn(() => ({
        track: micTrack,
        getParameters: () => ({ encodings: [{}] }),
        setParameters: vi.fn(async () => {}),
      })),
      getTransceivers: vi.fn(() => []),
      createOffer: vi.fn(async () => ({
        type: 'offer' as const,
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n',
      })),
      setLocalDescription: vi.fn(async () => {}),
      close: vi.fn(),
    };
    (globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection =
      vi.fn(() => mockPc);

    const { HorizonWebRtcCallController: AndroidCallController, createInitialCallState: makeState } =
      await import('../callManager');

    let latest = makeState();
    const controller = new AndroidCallController({
      getSelfUserId: () => 'user-alice',
      sendSignal: () => true,
      onStateChange: (s) => {
        latest = s;
      },
      onRemoteAudioStream: () => {},
      onRemoteScreenStream: () => {},
    });

    await controller.startOutgoingCall('room-android', {
      id: 'user-bob',
      display_name: 'Bob',
      avatar: 'nebula',
    });

    // 1. Android configures MODE_IN_COMMUNICATION + default loudspeaker BEFORE getUserMedia,
    //    then re-syncs after getUserMedia so first-time RECORD_AUDIO grant starts voice FGS.
    expect(callOrder).toEqual(['startCallAudio:true', 'getUserMedia', 'syncAudioRoute']);
    expect(latest.speakerOn).toBe(true);
    expect(latest.audioRoute).toBe('speaker');

    // 2. Android getUserMedia keeps echoCancellation: true and disables redundant software NS/AGC
    const gumConstraints = (
      getUserMediaSpy.mock.calls[0]?.[0] as unknown as { audio?: MediaTrackConstraints }
    )?.audio;
    expect(gumConstraints?.echoCancellation).toBe(true);
    expect(gumConstraints?.noiseSuppression).toBe(false);
    expect(gumConstraints?.autoGainControl).toBe(false);
    expect(gumConstraints?.sampleRate).toBe(48000);

    // 3. Bluetooth/wired headset connection updates route to 'headset' without forcing speakerphone
    syncRouteResponse = { speaker: false, route: 'headset' };
    listeners.get('audioRouteChanged')?.({ speaker: false, route: 'headset' });
    expect(latest.speakerOn).toBe(false);
    expect(latest.audioRoute).toBe('headset');

    // 4. App resume / reconnect resyncs native audio route
    await controller.resyncNativeAudioRoute();
    expect(syncAudioRouteSpy).toHaveBeenCalledTimes(2);
    expect(latest.audioRoute).toBe('headset');

    // 5. Explicit speaker toggle switches to speaker and back to earpiece cleanly
    await controller.toggleSpeaker();
    expect(setAudioRouteSpy).toHaveBeenCalledWith({ speaker: true });
    expect(latest.speakerOn).toBe(true);
    expect(latest.audioRoute).toBe('speaker');

    await controller.toggleSpeaker();
    expect(setAudioRouteSpy).toHaveBeenCalledWith({ speaker: false });
    expect(latest.speakerOn).toBe(false);
    expect(latest.audioRoute).toBe('earpiece');

    await controller.cleanupCall();
    expect(stopCallAudioSpy).toHaveBeenCalled();

    vi.doUnmock('@capacitor/core');
    vi.resetModules();
  });

  it('streams Android AudioPlaybackCapture PCM into a Web Audio track without local loopback and reports blocked-by-app status', async () => {
    const listeners = new Map<string, (ev: Record<string, unknown>) => void>();
    const startScreenShareSpy = vi.fn(async () => ({
      started: true,
      denied: false,
      width: 1080,
      height: 2400,
      fps: 24,
      transport: 'binary' as const,
      streamPath: '/_horizon_screen_frame?token=tok-audio-1',
      audioCaptureSupported: true,
      audioStreamPath: '/_horizon_screen_audio?token=tok-audio-1',
      audioSampleRate: 48000,
      audioChannels: 2,
      audioState: 'silent' as const,
    }));
    const stopScreenShareSpy = vi.fn(async () => ({ stopped: true }));

    vi.resetModules();
    vi.doMock('@capacitor/core', () => ({
      Capacitor: {
        isNativePlatform: () => true,
        getPlatform: () => 'android',
      },
      registerPlugin: () => ({
        startScreenShare: startScreenShareSpy,
        stopScreenShare: stopScreenShareSpy,
        addListener: vi.fn(async (name: string, cb: (ev: Record<string, unknown>) => void) => {
          listeners.set(name, cb);
          return { remove: vi.fn(async () => {}) };
        }),
      }),
    }));

    const screenVideoTrack = Object.assign(new FakeTrack('video'), {
      requestFrame: vi.fn(),
    });
    const playbackTrack = new FakeTrack('audio');
    const mockDest = { stream: new FakeStream([playbackTrack]) };
    const mockSpeakerDest = { __localSpeaker: true };
    const createdSrcNodes: Array<{
      connect: ReturnType<typeof vi.fn>;
      disconnect: ReturnType<typeof vi.fn>;
      start: ReturnType<typeof vi.fn>;
      stop: ReturnType<typeof vi.fn>;
      onended: (() => void) | null;
    }> = [];
    const closeAudioCtxSpy = vi.fn(async () => {});

    (window as unknown as { AudioContext: unknown }).AudioContext = vi.fn(() => ({
      state: 'running',
      currentTime: 0,
      destination: mockSpeakerDest,
      resume: vi.fn(async () => {}),
      close: closeAudioCtxSpy,
      createMediaStreamDestination: vi.fn(() => mockDest),
      createBuffer: vi.fn((ch: number, len: number, sr: number) => ({
        duration: len / sr,
        getChannelData: vi.fn(() => new Float32Array(len)),
      })),
      createBufferSource: vi.fn(() => {
        const node = {
          buffer: null,
          connect: vi.fn(),
          disconnect: vi.fn(),
          start: vi.fn(),
          stop: vi.fn(),
          onended: null as (() => void) | null,
        };
        createdSrcNodes.push(node);
        return node;
      }),
    }));

    // Serve 2 consecutive 80ms PCM-16LE stereo chunks (3840 frames each) then 404 to verify
    // gapless non-overlapping scheduling (chunk 2 starts strictly after chunk 1 ends).
    let audioFetches = 0;
    const pcmChunk = new Int16Array(3840 * 2);
    pcmChunk[0] = 4000;
    pcmChunk[1] = 4000;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/_horizon_screen_audio')) {
          audioFetches += 1;
          if (audioFetches <= 2) {
            return new Response(pcmChunk.buffer, {
              status: 200,
              headers: {
                'X-Audio-Sample-Rate': '48000',
                'X-Audio-Channels': '2',
                'X-Audio-State': 'capturing',
              },
            });
          }
          return new Response(null, { status: 404 });
        }
        return new Response(null, { status: 404 });
      })
    );

    const origCreateElement = document.createElement.bind(document);
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = origCreateElement(tagName);
      if (tagName.toLowerCase() === 'canvas') {
        Object.defineProperty(el, 'getContext', {
          value: () => ({ fillStyle: '', fillRect: vi.fn(), drawImage: vi.fn() }),
        });
        Object.defineProperty(el, 'captureStream', {
          value: () => new FakeStream([screenVideoTrack]),
        });
      }
      return el;
    }) as typeof document.createElement);

    const statusUpdates: Array<{ status: string; reason?: string }> = [];
    const { startScreenCaptureSession } = await import('../nativeCallBridge');
    const res = await startScreenCaptureSession({
      onScreenAudioStatus: (ev) => statusUpdates.push(ev),
    });

    expect(res.session).not.toBeNull();
    expect(res.session!.audioTrack).toBe(playbackTrack);
    expect(res.session!.hasSystemAudio).toBe(true);

    await waitFor(() => {
      expect(createdSrcNodes.length).toBeGreaterThanOrEqual(2);
    });
    // Zero local speaker loopback: buffer sources connect ONLY to MediaStreamDestination
    expect(createdSrcNodes[0].connect).toHaveBeenCalledWith(mockDest);
    expect(createdSrcNodes[0].connect).not.toHaveBeenCalledWith(mockSpeakerDest);
    // Gapless non-overlapping scheduling: chunk 2 starts strictly at or after chunk 1 + 80ms
    const start0 = createdSrcNodes[0].start.mock.calls[0]?.[0] as number;
    const start1 = createdSrcNodes[1].start.mock.calls[0]?.[0] as number;
    expect(start1).toBeGreaterThanOrEqual(start0 + 0.08 - 1e-6);

    // Native blocked-by-app event (e.g. YouTube Shorts ALLOW_CAPTURE_BY_NONE) propagates honestly
    listeners.get('screenAudioStatus')?.({
      status: 'blocked_by_app',
      reason: 'The currently playing app blocks Android internal audio capture.',
    });
    expect(statusUpdates.some((s) => s.status === 'blocked_by_app')).toBe(true);

    // Clean teardown stops active source nodes, audio track, closes AudioContext, and notifies native stop
    await res.session!.stop();
    expect(createdSrcNodes[0].stop).toHaveBeenCalled();
    expect(createdSrcNodes[0].disconnect).toHaveBeenCalled();
    expect(playbackTrack.stop).toHaveBeenCalled();
    expect(closeAudioCtxSpy).toHaveBeenCalled();
    expect(stopScreenShareSpy).toHaveBeenCalledTimes(1);

    vi.doUnmock('@capacitor/core');
    vi.resetModules();
  });

  it('flips a reused inactive Unified Plan video transceiver back to recvonly before createAnswer on reverse-direction screen share and resumes video on unmute/visibility', async () => {
    // 1. Verify SDP video direction parser
    expect(
      getSdpVideoDirection(
        'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=sendrecv\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=sendonly\r\n'
      )
    ).toBe('sendonly');
    expect(
      getSdpVideoDirection(
        'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=sendrecv\r\nm=video 0 UDP/TLS/RTP/SAVPF 96\r\na=sendonly\r\n'
      )
    ).toBe('inactive');
    expect(
      getSdpVideoDirection('v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=sendrecv\r\n')
    ).toBeNull();

    // 2. Simulate Phone shared -> stopped (video transceiver now 'inactive') -> Laptop sends m=video a=sendonly
    const micTrack = new FakeTrack('audio');
    const receiverVideoTrack = new FakeTrack('video');
    const videoTransceiver = {
      direction: 'inactive' as RTCRtpTransceiverDirection,
      sender: { track: null as MediaStreamTrack | null },
      receiver: { track: receiverVideoTrack },
    };
    let directionAtCreateAnswer: RTCRtpTransceiverDirection | null = null;
    const mockPc = {
      signalingState: 'stable',
      iceConnectionState: 'connected',
      connectionState: 'connected',
      localDescription: null as RTCSessionDescriptionInit | null,
      remoteDescription: null as RTCSessionDescriptionInit | null,
      addTrack: vi.fn(() => ({
        track: micTrack,
        getParameters: () => ({ encodings: [{}] }),
        setParameters: vi.fn(async () => {}),
      })),
      getTransceivers: vi.fn(() => [videoTransceiver]),
      getReceivers: vi.fn(() => [videoTransceiver.receiver]),
      setRemoteDescription: vi.fn(async (desc: RTCSessionDescriptionInit) => {
        mockPc.remoteDescription = desc;
      }),
      createAnswer: vi.fn(async () => {
        // Record direction at the exact moment createAnswer() executes
        directionAtCreateAnswer = videoTransceiver.direction;
        return {
          type: 'answer' as const,
          sdp: `v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=${videoTransceiver.direction}\r\n`,
        };
      }),
      setLocalDescription: vi.fn(async (desc: RTCSessionDescriptionInit) => {
        mockPc.localDescription = desc;
      }),
      close: vi.fn(),
    };
    (globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection =
      vi.fn(() => mockPc);
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: { getUserMedia: vi.fn(async () => new FakeStream([micTrack])) },
    });

    let latestState = createInitialCallState();
    let attachedRemoteScreen: MediaStream | null = null;
    const sentSignals: Array<Record<string, unknown>> = [];
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-phone',
      sendSignal: (p) => {
        sentSignals.push(p);
        return true;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onRemoteAudioStream: () => {},
      onRemoteScreenStream: (s) => {
        attachedRemoteScreen = s;
      },
    });

    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-rev-1',
        room_id: 'room-rev',
        state: 'ringing',
        caller: { id: 'user-laptop', display_name: 'Laptop', avatar: 'nebula' },
        callee: { id: 'user-phone', display_name: 'Phone', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();

    // Laptop sends m=video a=sendonly on the reused transceiver that was 'inactive'
    await controller.handleSignalingEvent({
      type: 'call_offer',
      call_id: 'call-rev-1',
      room_id: 'room-rev',
      from_user_id: 'user-laptop',
      screen_share: true,
      renegotiate: true,
      sdp: {
        type: 'offer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 AA:BB\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=sendonly\r\n',
      },
    });

    // Transceiver MUST be flipped to 'recvonly' BEFORE createAnswer() so answer SDP has a=recvonly
    expect(directionAtCreateAnswer).toBe('recvonly');
    expect(videoTransceiver.direction).toBe('recvonly');
    const answerSig = sentSignals.find((s) => s.type === 'call_answer') as
      | { sdp?: { sdp?: string } }
      | undefined;
    expect(answerSig?.sdp?.sdp).toContain('a=recvonly');
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(attachedRemoteScreen).not.toBeNull();

    // 3. Verify CallOverlay resumes video playback on track unmute & visibility return,
    //    and ignores spurious browser pause while document is hidden
    const onPauseToggle = vi.fn();
    const playSpy = vi.fn(async () => {});
    const { unmount } = render(
      <CallOverlay
        callState={{ ...latestState, status: 'active', remoteScreenSharing: true }}
        remoteAudioStream={null}
        remoteScreenStream={attachedRemoteScreen}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleRemoteScreenPause={onPauseToggle}
        onToggleMinimize={() => {}}
      />
    );
    const videoEl = screen.getByTestId('remote-screen-video') as HTMLVideoElement;
    videoEl.play = playSpy;

    // Firing track 'unmute' triggers videoEl.play()
    act(() => {
      receiverVideoTrack.emit('unmute');
    });
    expect(playSpy).toHaveBeenCalledTimes(1);

    // Pause while document.hidden === true MUST NOT accidentally toggle remoteScreenPaused
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    fireEvent.pause(videoEl);
    expect(onPauseToggle).not.toHaveBeenCalled();

    // Returning to foreground (hidden = false) resumes video playback
    Object.defineProperty(document, 'hidden', { configurable: true, value: false });
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(playSpy).toHaveBeenCalledTimes(2);

    unmount();
    await controller.cleanupCall();
  });

  it('captures frozen frame synchronously before pausing, hides and resets video element completely while paused, and resumes cleanly', () => {
    const events: string[] = [];
    const drawImageSpy = vi.fn(() => {
      events.push('drawImage');
    });
    const fillRectSpy = vi.fn();
    const origGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = vi.fn(() => ({
      fillStyle: '',
      fillRect: fillRectSpy,
      drawImage: drawImageSpy,
    })) as unknown as typeof HTMLCanvasElement.prototype.getContext;

    const remoteTrack = new FakeTrack('video');
    const remoteStream = new FakeStream([remoteTrack]) as unknown as MediaStream;

    let paused = false;
    const togglePause = vi.fn(() => {
      events.push('onToggleRemoteScreenPause');
      paused = !paused;
    });

    const baseState = {
      ...createInitialCallState(),
      status: 'active' as const,
      callId: 'call-pause-fix-1',
      roomId: 'room-1',
      direction: 'incoming' as const,
      peer: { id: 'user-laptop', display_name: 'Laptop', avatar: 'nebula' },
      remoteScreenSharing: true,
      remoteScreenPaused: false,
    };

    const { rerender, unmount } = render(
      <CallOverlay
        callState={baseState}
        remoteAudioStream={null}
        remoteScreenStream={remoteStream}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleRemoteScreenPause={togglePause}
        onToggleMinimize={() => {}}
      />
    );

    const videoEl = screen.getByTestId('remote-screen-video') as HTMLVideoElement;
    const pauseSpy = vi.fn();
    const loadSpy = vi.fn();
    const playSpy = vi.fn(async () => {});
    videoEl.pause = pauseSpy;
    videoEl.load = loadSpy;
    videoEl.play = playSpy;
    Object.defineProperty(videoEl, 'videoWidth', { configurable: true, value: 1920 });
    Object.defineProperty(videoEl, 'videoHeight', { configurable: true, value: 1080 });

    // 1. Click Pause: drawImage MUST happen synchronously BEFORE onToggleRemoteScreenPause disables the track
    fireEvent.click(screen.getByTestId('remote-screen-pause-btn'));
    expect(events).toEqual(['drawImage', 'onToggleRemoteScreenPause']);
    expect(fillRectSpy).toHaveBeenCalledWith(0, 0, 1920, 1080);

    // 2. Render paused state: <video> is completely hidden (display:none), paused, detached, and reset;
    //    freezeCanvas renders in normal flex flow with opaque bg-black (no split-screen video bleed)
    rerender(
      <CallOverlay
        callState={{ ...baseState, remoteScreenPaused: true }}
        remoteAudioStream={null}
        remoteScreenStream={remoteStream}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleRemoteScreenPause={togglePause}
        onToggleMinimize={() => {}}
      />
    );
    expect(pauseSpy).toHaveBeenCalled();
    expect(loadSpy).toHaveBeenCalled();
    expect(videoEl.srcObject).toBeNull();
    expect(videoEl.className).toContain('hidden');
    const freezeCanvas = screen.getByTestId('remote-screen-freeze-canvas');
    expect(freezeCanvas.className).toContain('block');
    expect(freezeCanvas.className).toContain('bg-black');
    expect(freezeCanvas.className).not.toContain('absolute');

    // 3. Resume: <video> becomes visible again, re-attaches live stream, and plays
    fireEvent.click(screen.getByTestId('remote-screen-pause-btn'));
    rerender(
      <CallOverlay
        callState={{ ...baseState, remoteScreenPaused: false }}
        remoteAudioStream={null}
        remoteScreenStream={remoteStream}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => {}}
        onToggleMute={() => {}}
        onToggleSpeaker={() => {}}
        onToggleScreenShare={() => {}}
        onToggleRemoteScreenPause={togglePause}
        onToggleMinimize={() => {}}
      />
    );
    expect(videoEl.className).toContain('block');
    expect(videoEl.srcObject).toBe(remoteStream);
    expect(playSpy).toHaveBeenCalled();

    unmount();
    HTMLCanvasElement.prototype.getContext = origGetContext;
  });
});
