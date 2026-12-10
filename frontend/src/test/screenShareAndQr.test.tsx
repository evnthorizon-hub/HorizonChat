import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  createInitialCallState,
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
        | { audio?: Record<string, unknown> }
        | undefined
    );
    expect(displayArgs?.audio).toBeTruthy();
    expect(displayArgs?.audio?.echoCancellation).toBe(false);

    // Mixed track replaced onto existing single audio sender
    expect(audioReplaceTrack).toHaveBeenCalledWith(mixedAudioTrack);
    expect(latestState.localScreenSharing).toBe(true);
    expect(latestState.localScreenAudioAvailable).toBe(true);
    expect(latestState.localScreenAudioMuted).toBe(false);

    // Zero loopback to local speaker destination
    for (const g of createdGains) {
      expect(g.connect).not.toHaveBeenCalledWith(mockSpeakerDestination);
    }

    // SDP bitrate raised to 96 kbps when screen audio is active
    const screenAudioSdp = tuneSdpForVoicePriority(
      'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n',
      { includeScreenAudio: true }
    );
    expect(screenAudioSdp).toContain('maxaveragebitrate=96000');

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
});
