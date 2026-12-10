import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  describeCallHistoryForUser,
  mergeMessagesChronologically,
  parseCallHistoryPayload,
} from '../App';
import {
  createInitialCallState,
  HorizonWebRtcCallController,
  tuneSdpForVoicePriority,
} from '../callManager';
import { CallOverlay } from '../components/CallOverlay';
import { ActiveCallUiState, ChatMessage } from '../types';

class MockMediaTrack {
  kind: 'audio' | 'video';
  enabled = true;
  readyState: 'live' | 'ended' = 'live';
  contentHint = '';
  private listeners = new Map<string, Set<() => void>>();

  constructor(kind: 'audio' | 'video') {
    this.kind = kind;
  }

  stop() {
    this.readyState = 'ended';
  }

  addEventListener(type: string, cb: () => void) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(cb);
  }

  removeEventListener(type: string, cb: () => void) {
    this.listeners.get(type)?.delete(cb);
  }

  triggerEnded() {
    this.readyState = 'ended';
    for (const cb of this.listeners.get('ended') || []) {
      cb();
    }
  }
}

class MockMediaStream {
  private tracks: MockMediaTrack[];

  constructor(tracks: MockMediaTrack[] = []) {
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

  removeTrack(track: MockMediaTrack) {
    this.tracks = this.tracks.filter((t) => t !== track);
  }
}

class MockRTCPeerConnection {
  static instances: MockRTCPeerConnection[] = [];

  iceConnectionState: RTCIceConnectionState = 'new';
  connectionState: RTCPeerConnectionState = 'new';
  signalingState: RTCSignalingState = 'stable';
  localDescription: RTCSessionDescriptionInit | null = null;
  remoteDescription: RTCSessionDescriptionInit | null = null;
  senders: Array<{
    track: MockMediaTrack | null;
    replaceTrack: (t: MockMediaTrack | null) => Promise<void>;
    parameters: RTCRtpSendParameters & { degradationPreference?: string };
    setParametersCalls: Array<RTCRtpSendParameters & { degradationPreference?: string }>;
    getParameters: () => RTCRtpSendParameters & { degradationPreference?: string };
    setParameters: (
      p: RTCRtpSendParameters & { degradationPreference?: string }
    ) => Promise<void>;
  }> = [];
  receivers: Array<{
    track: MockMediaTrack | null;
    jitterBufferTarget?: number | null;
  }> = [];
  transceivers: Array<{
    sender: {
      track: MockMediaTrack | null;
      replaceTrack: (t: MockMediaTrack | null) => Promise<void>;
      parameters: RTCRtpSendParameters & { degradationPreference?: string };
      setParametersCalls: Array<RTCRtpSendParameters & { degradationPreference?: string }>;
      getParameters: () => RTCRtpSendParameters & { degradationPreference?: string };
      setParameters: (
        p: RTCRtpSendParameters & { degradationPreference?: string }
      ) => Promise<void>;
    };
    receiver: { track: MockMediaTrack | null };
    direction: RTCRtpTransceiverDirection;
  }> = [];
  addedIceCandidates: RTCIceCandidateInit[] = [];
  iceRestartCalls = 0;
  setConfigCalls = 0;
  rollbackCalls = 0;
  replaceTrackCalls = 0;
  closed = false;

  onicecandidate: ((ev: { candidate: RTCIceCandidate | null }) => void) | null = null;
  ontrack:
    | ((ev: {
        track: MockMediaTrack;
        streams: MockMediaStream[];
        receiver?: { track: MockMediaTrack | null; jitterBufferTarget?: number | null };
      }) => void)
    | null = null;
  oniceconnectionstatechange: (() => void) | null = null;
  onconnectionstatechange: (() => void) | null = null;

  constructor(_config?: RTCConfiguration) {
    MockRTCPeerConnection.instances.push(this);
  }

  getTransceivers() {
    return this.transceivers as unknown as RTCRtpTransceiver[];
  }

  getReceivers() {
    return this.receivers as unknown as RTCRtpReceiver[];
  }

  addTrack(track: MockMediaTrack, _stream?: MockMediaStream) {
    const initialParams: RTCRtpSendParameters & { degradationPreference?: string } = {
      transactionId: 'tx-1',
      codecs: [],
      headerExtensions: [],
      rtcp: {},
      encodings: [{}],
    };
    const setParametersCalls: Array<
      RTCRtpSendParameters & { degradationPreference?: string }
    > = [];
    const sender = {
      track: track as MockMediaTrack | null,
      parameters: initialParams,
      setParametersCalls,
      getParameters: () => ({
        ...sender.parameters,
        encodings: (sender.parameters.encodings || [{}]).map((e) => ({ ...e })),
      }),
      setParameters: async (
        next: RTCRtpSendParameters & { degradationPreference?: string }
      ) => {
        sender.parameters = {
          ...next,
          encodings: (next.encodings || [{}]).map((e) => ({ ...e })),
        };
        setParametersCalls.push(sender.parameters);
      },
      replaceTrack: async (next: MockMediaTrack | null) => {
        this.replaceTrackCalls += 1;
        sender.track = next;
      },
    };
    this.senders.push(sender);
    this.transceivers.push({
      sender,
      receiver: { track: new MockMediaTrack(track.kind) },
      direction: 'sendrecv',
    });
    return sender as unknown as RTCRtpSender;
  }

  removeTrack(sender: RTCRtpSender) {
    const target = sender as unknown as { track: MockMediaTrack | null };
    target.track = null;
    this.senders = this.senders.filter((s) => s !== target);
  }

  async createOffer(_opts?: RTCOfferOptions): Promise<RTCSessionDescriptionInit> {
    const hasVideo = this.senders.some((s) => s.track?.kind === 'video');
    return {
      type: 'offer',
      sdp:
        'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 AA:BB\r\n' +
        (hasVideo ? 'm=video 9 UDP/TLS/RTP/SAVPF 96\r\n' : ''),
    };
  }

  async createAnswer(): Promise<RTCSessionDescriptionInit> {
    return {
      type: 'answer',
      sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
    };
  }

  async setLocalDescription(desc: RTCSessionDescriptionInit) {
    if (desc.type === 'rollback') {
      this.rollbackCalls += 1;
      this.localDescription = null;
      this.signalingState = 'stable';
      return;
    }
    this.localDescription = desc;
    this.signalingState = desc.type === 'offer' ? 'have-local-offer' : 'stable';
  }

  setConfiguration(_config: RTCConfiguration) {
    this.setConfigCalls += 1;
  }

  async setRemoteDescription(desc: RTCSessionDescriptionInit) {
    this.remoteDescription = desc;
    this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable';
  }

  async addIceCandidate(cand: RTCIceCandidateInit) {
    this.addedIceCandidates.push(cand);
  }

  restartIce() {
    this.iceRestartCalls += 1;
  }

  close() {
    this.closed = true;
    this.iceConnectionState = 'closed';
  }

  simulateConnected() {
    this.iceConnectionState = 'connected';
    this.connectionState = 'connected';
    this.oniceconnectionstatechange?.();
  }

  simulateDisconnected() {
    this.iceConnectionState = 'disconnected';
    this.oniceconnectionstatechange?.();
  }

  simulateRemoteTrack(kind: 'audio' | 'video') {
    const track = new MockMediaTrack(kind);
    const stream = new MockMediaStream([track]);
    const receiver: { track: MockMediaTrack | null; jitterBufferTarget?: number | null } = {
      track,
      jitterBufferTarget: null,
    };
    this.receivers.push(receiver);
    this.ontrack?.({ track, streams: [stream], receiver });
    return { track, stream, receiver };
  }
}

describe('HorizonChat 1-to-1 Voice Calling & In-Call Screen Sharing', () => {
  const sentSignals: Array<Record<string, unknown>> = [];
  let getUserMediaMock: ReturnType<typeof vi.fn>;
  let getDisplayMediaMock: ReturnType<typeof vi.fn>;
  let lastMicTrack: MockMediaTrack | null = null;
  let lastScreenTrack: MockMediaTrack | null = null;

  beforeEach(() => {
    sentSignals.length = 0;
    MockRTCPeerConnection.instances = [];
    lastMicTrack = null;
    lastScreenTrack = null;

    vi.stubGlobal('RTCPeerConnection', MockRTCPeerConnection);
    vi.stubGlobal('MediaStream', MockMediaStream);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).includes('/api/calls/ice-servers')) {
          return new Response(
            JSON.stringify({
              ice_servers: [{ urls: ['stun:stun.l.google.com:19302'] }],
              turn_configured: true,
              ttl_seconds: 3600,
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );

    getUserMediaMock = vi.fn(async (constraints: MediaStreamConstraints) => {
      expect(constraints.video).toBe(false);
      lastMicTrack = new MockMediaTrack('audio');
      return new MockMediaStream([lastMicTrack]);
    });

    getDisplayMediaMock = vi.fn(async (constraints?: DisplayMediaStreamOptions) => {
      expect(constraints?.video).toBeTruthy();
      expect(constraints?.audio).toBeTruthy();
      lastScreenTrack = new MockMediaTrack('video');
      return new MockMediaStream([lastScreenTrack]);
    });

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: getUserMediaMock,
        getDisplayMedia: getDisplayMediaMock,
      },
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('handles outgoing voice call, mute/speaker, mid-call screen share start/stop keeping audio live, ICE reconnect, and clean teardown without ever activating camera', async () => {
    let latestState: ActiveCallUiState = createInitialCallState();
    let remoteAudio: MediaStream | null = null;
    let remoteScreen: MediaStream | null = null;

    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-alice',
      sendSignal: (payload) => {
        sentSignals.push(payload);
        return true;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onRemoteAudioStream: (s) => {
        remoteAudio = s;
      },
      onRemoteScreenStream: (s) => {
        remoteScreen = s;
      },
    });

    // 1. Start outgoing voice call (strictly audio-only)
    await controller.startOutgoingCall('room-1', {
      id: 'user-bob',
      display_name: 'Bob',
      avatar: 'pulsar',
    });
    expect(getUserMediaMock).toHaveBeenCalledTimes(1);
    expect(latestState.status).toBe('outgoing_ringing');
    expect(sentSignals).toContainEqual({
      type: 'call_invite',
      room_id: 'room-1',
    });

    // 2. Server confirms ringing & peer accepts -> DTLS-SRTP audio-only offer sent
    await controller.handleSignalingEvent({
      type: 'call_ringing',
      call: {
        call_id: 'call-123',
        room_id: 'room-1',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.handleSignalingEvent({
      type: 'call_accepted',
      call_id: 'call-123',
      room_id: 'room-1',
    });

    const pc = MockRTCPeerConnection.instances[0];
    expect(pc).toBeDefined();
    expect(sentSignals.some((s) => s.type === 'call_offer' && s.screen_share === false)).toBe(true);

    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-123',
      room_id: 'room-1',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });

    pc.simulateRemoteTrack('audio');
    pc.simulateConnected();
    expect(latestState.status).toBe('active');
    expect(remoteAudio).not.toBeNull();

    // 3. Mute / unmute & Speaker / Earpiece toggles
    controller.toggleMute();
    expect(latestState.muted).toBe(true);
    expect(lastMicTrack?.enabled).toBe(false);
    controller.toggleMute();
    expect(latestState.muted).toBe(false);
    expect(lastMicTrack?.enabled).toBe(true);

    await controller.toggleSpeaker();
    expect(latestState.speakerOn).toBe(true);
    expect(latestState.audioRoute).toBe('speaker');

    // 4. Start Screen Sharing mid-call -> adds screen video track, keeps audio track active
    await controller.startScreenShare();
    expect(getDisplayMediaMock).toHaveBeenCalledTimes(1);
    expect(latestState.localScreenSharing).toBe(true);
    expect(latestState.status).toBe('active');
    expect(pc.senders.some((s) => s.track?.kind === 'audio')).toBe(true);
    expect(pc.senders.some((s) => s.track?.kind === 'video')).toBe(true);
    expect(sentSignals).toContainEqual({
      type: 'call_screen_state',
      call_id: 'call-123',
      sharing: true,
    });
    expect(
      sentSignals.some(
        (s) => s.type === 'call_offer' && s.screen_share === true && s.renegotiate === true
      )
    ).toBe(true);

    // 5. Stop Screen Sharing -> removes video track, stops capture, voice call stays active!
    await controller.stopScreenShare();
    expect(latestState.localScreenSharing).toBe(false);
    expect(latestState.status).toBe('active');
    expect(lastScreenTrack?.readyState).toBe('ended');
    expect(lastMicTrack?.readyState).toBe('live');
    expect(pc.senders.some((s) => s.track?.kind === 'audio')).toBe(true);
    expect(pc.senders.some((s) => s.track?.kind === 'video')).toBe(false);
    expect(sentSignals).toContainEqual({
      type: 'call_screen_state',
      call_id: 'call-123',
      sharing: false,
    });

    // 6. Receive remote screen share -> remoteScreen stream set; peer stops -> cleared cleanly
    pc.simulateRemoteTrack('video');
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(remoteScreen).not.toBeNull();
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-123',
      room_id: 'room-1',
      from_user_id: 'user-bob',
      sharing: false,
    });
    expect(latestState.remoteScreenSharing).toBe(false);
    expect(remoteScreen).toBeNull();

    // 7. Network interruption & ICE restart recovery (refreshes TURN credentials via setConfiguration)
    pc.simulateDisconnected();
    expect(latestState.status).toBe('reconnecting');
    controller.handleNetworkOnline();
    await waitFor(() => {
      expect(pc.setConfigCalls).toBe(1);
      expect(pc.iceRestartCalls).toBe(1);
    });
    pc.simulateConnected();
    expect(latestState.status).toBe('active');

    // 8. End call -> stops mic, closes RTCPeerConnection, resets state cleanly
    await controller.endCall('hangup');
    expect(pc.closed).toBe(true);
    expect(lastMicTrack?.readyState).toBe('ended');
    expect(latestState.status).toBe('idle');
    expect(sentSignals).toContainEqual({
      type: 'call_end',
      call_id: 'call-123',
      reason: 'hangup',
    });
  });

  it('handles screen-share permission denial without dropping voice audio and renders incoming/active CallOverlay controls with zero camera options', async () => {
    getDisplayMediaMock.mockRejectedValueOnce(
      Object.assign(new Error('Permission denied'), { name: 'NotAllowedError' })
    );

    let latestState: ActiveCallUiState = createInitialCallState();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-bob',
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

    // Incoming call rings
    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-inc-99',
        room_id: 'room-2',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    expect(latestState.status).toBe('incoming_ringing');

    const onAccept = vi.fn(() => void controller.acceptIncomingCall());
    const onReject = vi.fn(() => void controller.rejectIncomingCall());

    const { rerender } = render(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={onAccept}
        onReject={onReject}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );

    expect(screen.getByTestId('incoming-call-dialog')).toBeInTheDocument();
    expect(screen.getByTestId('accept-call-btn')).toBeInTheDocument();
    expect(screen.getByTestId('reject-call-btn')).toBeInTheDocument();

    // Accept call and connect
    await act(async () => {
      await controller.acceptIncomingCall();
      MockRTCPeerConnection.instances[0].simulateConnected();
    });

    // Deny screen sharing permission -> voice stays active and notice is shown
    await act(async () => {
      await controller.startScreenShare();
    });
    expect(latestState.status).toBe('active');
    expect(latestState.localScreenSharing).toBe(false);
    expect(latestState.notice).toMatch(/permission was denied/i);

    rerender(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={onAccept}
        onReject={onReject}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );

    expect(screen.getByTestId('active-call-overlay')).toBeInTheDocument();
    expect(screen.getByTestId('call-mute-btn')).toBeInTheDocument();
    expect(screen.getByTestId('call-speaker-btn')).toBeInTheDocument();
    expect(screen.getByTestId('call-screen-share-btn')).toBeInTheDocument();
    expect(screen.getByTestId('call-end-btn')).toBeInTheDocument();
    expect(screen.getByTestId('call-notice-banner')).toHaveTextContent(
      /permission was denied/i
    );
    // Verify ZERO camera/video-call controls exist
    expect(screen.queryByLabelText(/camera/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/video call/i)).not.toBeInTheDocument();

    // End cleanly
    fireEvent.click(screen.getByTestId('call-end-btn'));
    await waitFor(() => {
      expect(latestState.status).toBe('idle');
    });
  });

  it('prevents mic leak when cancelled during getUserMedia and performs polite-peer glare rollback cleanly', async () => {
    let resolveMic!: (stream: MediaStream) => void;
    const deferredMicTrack = new MockMediaTrack('audio');
    getUserMediaMock.mockImplementationOnce(
      () =>
        new Promise<MediaStream>((resolve) => {
          resolveMic = resolve;
        })
    );

    let latestState: ActiveCallUiState = createInitialCallState();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-bob',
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

    // 1. Start outgoing call, cancel BEFORE getUserMedia resolves -> late mic track is stopped & no call_invite is sent
    const startPromise = controller.startOutgoingCall('room-race', {
      id: 'user-alice',
      display_name: 'Alice',
      avatar: 'nebula',
    });
    await controller.cancelOutgoingCall();
    resolveMic(new MockMediaStream([deferredMicTrack]) as unknown as MediaStream);
    await startPromise;

    expect(deferredMicTrack.readyState).toBe('ended');
    expect(sentSignals.some((s) => s.type === 'call_invite')).toBe(false);
    expect(latestState.status).toBe('idle');

    // 2. Polite-peer glare rollback when incoming call peer has local offer pending
    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-glare-1',
        room_id: 'room-race',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();
    const pc = MockRTCPeerConnection.instances[0];
    pc.simulateConnected();
    // Simulate Bob having a local offer in-flight while Alice sends a colliding offer
    pc.signalingState = 'have-local-offer';
    await controller.handleSignalingEvent({
      type: 'call_offer',
      call_id: 'call-glare-1',
      room_id: 'room-race',
      from_user_id: 'user-alice',
      sdp: {
        type: 'offer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 AA:BB\r\n',
      },
      renegotiate: true,
    });
    expect(pc.rollbackCalls).toBe(1);
    expect(sentSignals.some((s) => s.type === 'call_answer' && s.call_id === 'call-glare-1')).toBe(true);
    await controller.cleanupCall();
  });

  it('rolls back local offer when sendSignal fails and flushes queued offer on signaling reconnect; reconciles server-ended calls', async () => {
    let socketOpen = true;
    let latestState: ActiveCallUiState = createInitialCallState();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-alice',
      sendSignal: (payload) => {
        if (!socketOpen) return false;
        sentSignals.push(payload);
        return true;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onRemoteAudioStream: () => {},
      onRemoteScreenStream: () => {},
    });

    await controller.startOutgoingCall('room-net', {
      id: 'user-bob',
      display_name: 'Bob',
      avatar: 'pulsar',
    });
    await controller.handleSignalingEvent({
      type: 'call_ringing',
      call: {
        call_id: 'call-net-1',
        room_id: 'room-net',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.handleSignalingEvent({
      type: 'call_accepted',
      call_id: 'call-net-1',
      room_id: 'room-net',
    });
    const pc = MockRTCPeerConnection.instances[0];
    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-net-1',
      room_id: 'room-net',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });
    pc.simulateConnected();
    expect(latestState.status).toBe('active');

    // Socket drops right as ICE disconnects -> handleNetworkOnline fires before /ws/user reopens!
    socketOpen = false;
    pc.simulateDisconnected();
    expect(latestState.status).toBe('reconnecting');
    const offerCountBefore = sentSignals.filter((s) => s.type === 'call_offer').length;

    controller.handleNetworkOnline();
    await waitFor(() => {
      expect(pc.rollbackCalls).toBe(1);
    });
    // Must NOT be stranded in have-local-offer!
    expect(pc.signalingState).toBe('stable');
    expect(sentSignals.filter((s) => s.type === 'call_offer').length).toBe(offerCountBefore);

    // /ws/user reopens -> handleSignalingConnected immediately flushes queued ICE-restart offer!
    socketOpen = true;
    controller.handleSignalingConnected();
    await waitFor(() => {
      expect(sentSignals.filter((s) => s.type === 'call_offer').length).toBe(
        offerCountBefore + 1
      );
    });

    // If server already ended the call while offline, reconcileServerActiveCall(null) cleans up immediately
    controller.reconcileServerActiveCall(null);
    await waitFor(() => {
      expect(latestState.status).toBe('idle');
      expect(pc.closed).toBe(true);
    });
  });

  it('supports repeated Share -> Stop -> Share transceiver reuse, receiver re-attach, concurrent startScreenShare guard, and latest-state renegotiation coalescing', async () => {
    let latestState: ActiveCallUiState = createInitialCallState();
    let remoteScreen: MediaStream | null = null;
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
      onRemoteScreenStream: (s) => {
        remoteScreen = s;
      },
    });

    await controller.startOutgoingCall('room-scr', {
      id: 'user-bob',
      display_name: 'Bob',
      avatar: 'pulsar',
    });
    await controller.handleSignalingEvent({
      type: 'call_ringing',
      call: {
        call_id: 'call-scr-1',
        room_id: 'room-scr',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.handleSignalingEvent({
      type: 'call_accepted',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
    });
    const pc = MockRTCPeerConnection.instances[0];
    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });
    pc.simulateConnected();

    // 1. Concurrent double-tap startScreenShare only opens consent once
    let resolveDisplay!: (stream: MediaStream) => void;
    getDisplayMediaMock.mockImplementationOnce(
      () =>
        new Promise<MediaStream>((resolve) => {
          resolveDisplay = resolve;
        })
    );
    const p1 = controller.startScreenShare();
    const p2 = controller.startScreenShare();
    resolveDisplay(new MockMediaStream([new MockMediaTrack('video')]) as unknown as MediaStream);
    await Promise.all([p1, p2]);
    expect(getDisplayMediaMock).toHaveBeenCalledTimes(1);
    const videoTransceiver = pc.transceivers.find((t) => t.receiver.track?.kind === 'video');
    expect(videoTransceiver?.direction).toBe('sendonly');

    // Complete Share #1 answer so signaling returns to stable
    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });

    // 2. Stop Share #1 -> transceiver flips to 'inactive', then Share #2 reuses transceiver via replaceTrack!
    await controller.stopScreenShare();
    expect(videoTransceiver?.direction).toBe('inactive');
    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });

    await controller.startScreenShare();
    expect(pc.replaceTrackCalls).toBe(1);
    expect(videoTransceiver?.direction).toBe('sendonly');
    expect(pc.transceivers.filter((t) => t.receiver.track?.kind === 'video').length).toBe(1);

    // 3. Coalescing: while signaling is in 'have-local-offer' from Share #2,
    //    stopScreenShare queues screenShare: false; when answer arrives, flushed offer MUST have screen_share: false!
    expect(pc.signalingState).toBe('have-local-offer');
    await controller.stopScreenShare();
    const offersBeforeAnswer = sentSignals.filter((s) => s.type === 'call_offer').length;
    await controller.handleSignalingEvent({
      type: 'call_answer',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sdp: {
        type: 'answer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 CC:DD\r\n',
      },
    });
    await waitFor(() => {
      const offers = sentSignals.filter((s) => s.type === 'call_offer');
      expect(offers.length).toBe(offersBeforeAnswer + 1);
      expect(offers[offers.length - 1].screen_share).toBe(false);
    });

    // 4. Receiver Share #1 -> Stop #1 -> Share #2 WITHOUT pc.ontrack re-firing:
    //    call_screen_state(true) re-attaches the live remote video receiver stream!
    pc.simulateRemoteTrack('video');
    expect(remoteScreen).not.toBeNull();
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sharing: false,
    });
    expect(remoteScreen).toBeNull();
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-scr-1',
      room_id: 'room-scr',
      from_user_id: 'user-bob',
      sharing: true,
    });
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(remoteScreen).not.toBeNull();

    await controller.cleanupCall();
  });

  it('deduplicates concurrent ensurePeerConnection, cancels before call_ringing, isolates callGeneration, and resolves mutual-invite glare', async () => {
    // 1. Concurrent acceptIncomingCall + call_offer while ICE fetch is pending creates strictly ONE RTCPeerConnection
    let resolveIce!: (res: Response) => void;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            resolveIce = resolve;
          })
      )
    );

    let latestState: ActiveCallUiState = createInitialCallState();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-bob',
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

    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-dedup-1',
        room_id: 'room-dedup',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    const accPromise = controller.acceptIncomingCall();
    const offerPromise = controller.handleSignalingEvent({
      type: 'call_offer',
      call_id: 'call-dedup-1',
      room_id: 'room-dedup',
      from_user_id: 'user-alice',
      sdp: {
        type: 'offer',
        sdp: 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 AA:BB\r\n',
      },
    });
    await waitFor(() => {
      expect(resolveIce).toBeDefined();
    });
    resolveIce(
      new Response(
        JSON.stringify({
          ice_servers: [{ urls: ['stun:stun.l.google.com:19302'] }],
          turn_configured: false,
          ttl_seconds: 3600,
        }),
        { status: 200 }
      )
    );
    await Promise.all([accPromise, offerPromise]);
    expect(MockRTCPeerConnection.instances.length).toBe(1);
    await controller.cleanupCall();

    // Restore fast ICE fetch for remaining checks
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            ice_servers: [{ urls: ['stun:stun.l.google.com:19302'] }],
            turn_configured: true,
            ttl_seconds: 3600,
          }),
          { status: 200 }
        )
      )
    );

    // 2. Cancel BEFORE call_ringing arrives -> delayed call_ringing immediately sends call_cancel
    await controller.startOutgoingCall('room-early-cancel', {
      id: 'user-alice',
      display_name: 'Alice',
      avatar: 'nebula',
    });
    expect(latestState.status).toBe('outgoing_ringing');
    expect(latestState.callId).toBeNull();
    await controller.cancelOutgoingCall();
    expect(latestState.status).toBe('idle');
    await controller.handleSignalingEvent({
      type: 'call_ringing',
      call: {
        call_id: 'call-late-ring-99',
        room_id: 'room-early-cancel',
        state: 'ringing',
        caller: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
        callee: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
      },
    });
    expect(sentSignals).toContainEqual({
      type: 'call_cancel',
      call_id: 'call-late-ring-99',
    });

    // 3. Mutual-invite glare on frontend: Bob outgoing in room-glare receives call_incoming for SAME room
    //    -> must NOT auto-reject with busy; call_accepted promotes Bob cleanly as polite callee!
    sentSignals.length = 0;
    await controller.startOutgoingCall('room-glare', {
      id: 'user-alice',
      display_name: 'Alice',
      avatar: 'nebula',
    });
    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-mutual-1',
        room_id: 'room-glare',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    expect(sentSignals.some((s) => s.type === 'call_reject')).toBe(false);

    // Third-party incoming call in a DIFFERENT room STILL rejects with busy
    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-other-room',
        room_id: 'room-charlie',
        state: 'ringing',
        caller: { id: 'user-charlie', display_name: 'Charlie', avatar: 'cosmos' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    expect(sentSignals).toContainEqual({
      type: 'call_reject',
      call_id: 'call-other-room',
      reason: 'busy',
    });

    // Server sends glare call_accepted -> Bob transitions to incoming/connecting and creates PC
    await controller.handleSignalingEvent({
      type: 'call_accepted',
      call_id: 'call-mutual-1',
      room_id: 'room-glare',
      call: {
        call_id: 'call-mutual-1',
        room_id: 'room-glare',
        state: 'active',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    expect(latestState.callId).toBe('call-mutual-1');
    expect(latestState.direction).toBe('incoming');
    expect(latestState.status).toBe('connecting');
    await controller.cleanupCall();

    // 4. callGeneration isolation: ending call #1 while startScreenShare consent is pending
    //    stops the late screen track and NEVER attaches it to call #2!
    let resolveLateScreen!: (stream: MediaStream) => void;
    const lateScreenTrack = new MockMediaTrack('video');
    getDisplayMediaMock.mockImplementationOnce(
      () =>
        new Promise<MediaStream>((resolve) => {
          resolveLateScreen = resolve;
        })
    );

    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-gen-1',
        room_id: 'room-gen',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();
    MockRTCPeerConnection.instances[MockRTCPeerConnection.instances.length - 1].simulateConnected();

    const sharePromise = controller.startScreenShare();
    await controller.endCall('hangup');

    // Start call #2 before call #1's screen consent resolves
    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-gen-2',
        room_id: 'room-gen',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();
    const pc2 = MockRTCPeerConnection.instances[MockRTCPeerConnection.instances.length - 1];
    pc2.simulateConnected();

    resolveLateScreen(new MockMediaStream([lateScreenTrack]) as unknown as MediaStream);
    await sharePromise;

    expect(lateScreenTrack.readyState).toBe('ended');
    expect(latestState.localScreenSharing).toBe(false);
    expect(pc2.senders.some((s) => s.track?.kind === 'video')).toBe(false);
    await controller.cleanupCall();
  });

  it('aborts Android screen capture cleanly when screenShareStopped arrives before startScreenShare resolves', async () => {
    const listeners: Record<string, (ev: Record<string, unknown>) => void> = {};
    let resolveNativeStart!: (res: Record<string, unknown>) => void;
    const removeSpy = vi.fn(async () => {});

    vi.resetModules();
    vi.doMock('@capacitor/core', () => ({
      Capacitor: {
        isNativePlatform: () => true,
        getPlatform: () => 'android',
      },
      registerPlugin: () => ({
        addListener: vi.fn(async (eventName: string, cb: (ev: Record<string, unknown>) => void) => {
          listeners[eventName] = cb;
          return { remove: removeSpy };
        }),
        startScreenShare: vi.fn(
          () =>
            new Promise((resolve) => {
              resolveNativeStart = resolve;
            })
        ),
        stopScreenShare: vi.fn(async () => ({ stopped: true })),
      }),
    }));

    const captureStreamSpy = vi.fn();
    const origCreateElement = document.createElement.bind(document);
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = origCreateElement(tagName);
      if (tagName.toLowerCase() === 'canvas') {
        Object.defineProperty(el, 'getContext', {
          value: () => ({ fillStyle: '', fillRect: vi.fn(), drawImage: vi.fn() }),
        });
        Object.defineProperty(el, 'captureStream', {
          value: captureStreamSpy,
        });
      }
      return el;
    }) as typeof document.createElement);

    const { startScreenCaptureSession } = await import('../nativeCallBridge');
    const onStoppedExternally = vi.fn();
    const sessionPromise = startScreenCaptureSession({ onStoppedExternally });

    await waitFor(() => {
      expect(typeof listeners.screenShareStopped).toBe('function');
      expect(typeof resolveNativeStart).toBe('function');
    });

    // Native system stop arrives BEFORE startScreenShare resolves
    listeners.screenShareStopped({ reason: 'system_stopped' });
    resolveNativeStart({ started: true, denied: false, width: 720, height: 1280, fps: 10 });

    const result = await sessionPromise;
    expect(result.session).toBeNull();
    expect(captureStreamSpy).not.toHaveBeenCalled();
    expect(onStoppedExternally).toHaveBeenCalledWith('system_stopped');
    expect(removeSpy).toHaveBeenCalled();
    expect(document.querySelectorAll('canvas[aria-hidden="true"]').length).toBe(0);

    vi.doUnmock('@capacitor/core');
    vi.resetModules();
  });

  it('enforces single active screen share & ownership in controller and CallOverlay while prioritizing voice audio QoS under screen-share load', async () => {
    // 1. Verify Opus SDP voice-priority tuning keeps DTLS fingerprint intact
    const rawSdp =
      'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 AA:BB\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10\r\n';
    const tuned = tuneSdpForVoicePriority(rawSdp);
    expect(tuned).toContain('a=fingerprint:sha-256 AA:BB');
    expect(tuned).toContain('useinbandfec=1');
    expect(tuned).toContain('usedtx=0');
    expect(tuned).toContain('stereo=0');
    expect(tuned).toContain('maxaveragebitrate=64000');
    expect(tuned).toContain('maxplaybackrate=48000');
    expect(tuned).toContain('sprop-maxcapturerate=48000');
    expect(tuned).toContain('a=ptime:20');

    let latestState: ActiveCallUiState = createInitialCallState();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-bob',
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

    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-qos-1',
        room_id: 'room-qos',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();
    const pc = MockRTCPeerConnection.instances[0];
    const { receiver: audioReceiver } = pc.simulateRemoteTrack('audio');
    pc.simulateConnected();

    // Verify audio-first QoS: high priority audio sender + tight receiver jitter buffer
    const audioSender = pc.senders.find((s) => s.track?.kind === 'audio');
    expect(audioSender).toBeDefined();
    await waitFor(() => {
      expect(audioSender!.setParametersCalls.length).toBeGreaterThanOrEqual(1);
    });
    const audioEnc = audioSender!.parameters.encodings[0] as RTCRtpEncodingParameters & {
      networkPriority?: string;
    };
    expect(audioEnc.priority).toBe('high');
    expect(audioEnc.networkPriority).toBe('high');
    expect(audioEnc.maxBitrate).toBe(64_000);
    // Adaptive NetEQ jitter buffer must not be forcibly clamped to 40ms (prevents robotic mobile playout)
    expect(audioReceiver.jitterBufferTarget).toBeNull();

    // 2. Peer Alice starts sharing -> Bob's CallOverlay disables Share, keeps End Call enabled,
    //    and Bob CANNOT start a second share or stop Alice's share!
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-qos-1',
      room_id: 'room-qos',
      from_user_id: 'user-alice',
      owner_user_id: 'user-alice',
      sharing: true,
    });
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(latestState.screenShareOwnerId).toBe('user-alice');

    const { rerender, unmount } = render(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );
    expect(screen.getByTestId('call-screen-share-btn')).toBeDisabled();
    expect(screen.getByTestId('call-end-btn')).not.toBeDisabled();
    expect(screen.queryByTestId('stop-screen-share-banner-btn')).not.toBeInTheDocument();

    // Non-owner Bob trying to start or stop emits zero unauthorized signals
    sentSignals.length = 0;
    await controller.startScreenShare();
    expect(getDisplayMediaMock).not.toHaveBeenCalled();
    await controller.stopScreenShare();
    expect(sentSignals.some((s) => s.type === 'call_screen_state')).toBe(false);
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(latestState.screenShareOwnerId).toBe('user-alice');

    // Server rejecting an unauthorized stop preserves remote share ownership
    await controller.handleSignalingEvent({
      type: 'call_screen_state_rejected',
      call_id: 'call-qos-1',
      room_id: 'room-qos',
      action: 'stop',
      reason: 'not_owner',
      owner_user_id: 'user-alice',
      message: 'Only the participant who started screen sharing can stop it.',
    });
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(latestState.screenShareOwnerId).toBe('user-alice');

    // Alice stops -> Bob can now start sharing, and video sender gets low priority + 1.2Mbps / 30fps cap
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-qos-1',
      room_id: 'room-qos',
      from_user_id: 'user-alice',
      owner_user_id: null,
      sharing: false,
    });
    expect(latestState.remoteScreenSharing).toBe(false);
    expect(latestState.screenShareOwnerId).toBeNull();

    rerender(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={null}
        remoteScreenStream={null}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );
    expect(screen.getByTestId('call-screen-share-btn')).not.toBeDisabled();

    await controller.startScreenShare();
    const videoSender = pc.senders.find((s) => s.track?.kind === 'video');
    expect(videoSender).toBeDefined();
    expect(videoSender!.track?.contentHint).toBe('motion');
    const videoEnc = videoSender!.parameters.encodings[0] as RTCRtpEncodingParameters & {
      networkPriority?: string;
    };
    expect(videoEnc.priority).toBe('medium');
    expect(videoEnc.networkPriority).toBe('medium');
    expect(videoEnc.maxBitrate).toBe(3_000_000);
    expect(videoEnc.maxFramerate).toBe(30);
    expect(videoSender!.parameters.degradationPreference).toBe('balanced');

    // 3. Simulate backend rejecting simultaneous share race: Bob tears down local share WITHOUT sending stop signal
    sentSignals.length = 0;
    await controller.handleSignalingEvent({
      type: 'call_screen_state_rejected',
      call_id: 'call-qos-1',
      room_id: 'room-qos',
      action: 'start',
      reason: 'already_active',
      owner_user_id: 'user-alice',
      message: 'Another participant is already sharing their screen.',
    });
    expect(latestState.localScreenSharing).toBe(false);
    expect(latestState.remoteScreenSharing).toBe(true);
    expect(latestState.screenShareOwnerId).toBe('user-alice');
    expect(sentSignals.some((s) => s.type === 'call_screen_state')).toBe(false);

    unmount();
    await controller.cleanupCall();
  });

  it('streams Android MediaProjection frames via binary pull loop at 30fps target without queue buildup or base64 bridge overhead', async () => {
    const addListenerSpy = vi.fn(async () => ({ remove: vi.fn(async () => {}) }));
    const startNativeSpy = vi.fn(async () => ({
      started: true,
      denied: false,
      width: 540,
      height: 960,
      fps: 30,
      transport: 'binary' as const,
      streamPath: '/_horizon_screen_frame?token=test-tok-123',
    }));
    const stopNativeSpy = vi.fn(async () => ({ stopped: true }));

    vi.resetModules();
    vi.doMock('@capacitor/core', () => ({
      Capacitor: {
        isNativePlatform: () => true,
        getPlatform: () => 'android',
      },
      registerPlugin: () => ({
        addListener: addListenerSpy,
        startScreenShare: startNativeSpy,
        stopScreenShare: stopNativeSpy,
      }),
    }));

    const requestFrameSpy = vi.fn();
    const drawImageSpy = vi.fn();
    const bitmapCloseSpy = vi.fn();
    const mockTrack = Object.assign(new MockMediaTrack('video'), {
      requestFrame: requestFrameSpy,
    });

    vi.stubGlobal(
      'createImageBitmap',
      vi.fn(async () => ({
        width: 540,
        height: 960,
        close: bitmapCloseSpy,
      }))
    );

    // Simulate frame 1 -> static 204 -> frame 5 (frames 2,3,4 conflated/dropped on native side -> zero backlog!)
    let fetchCount = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        expect(url).toContain('/_horizon_screen_frame?token=test-tok-123');
        fetchCount += 1;
        if (fetchCount === 1) {
          return new Response(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), {
            status: 200,
            headers: {
              'Content-Type': 'image/jpeg',
              'X-Frame-Seq': '1',
              'X-Frame-Width': '540',
              'X-Frame-Height': '960',
            },
          });
        }
        if (fetchCount === 2) {
          return new Response(null, { status: 204 });
        }
        if (fetchCount === 3) {
          return new Response(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), {
            status: 200,
            headers: {
              'Content-Type': 'image/jpeg',
              'X-Frame-Seq': '5',
              'X-Frame-Width': '540',
              'X-Frame-Height': '960',
            },
          });
        }
        return new Response(null, { status: 404 });
      })
    );

    const origCreateElement = document.createElement.bind(document);
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = origCreateElement(tagName);
      if (tagName.toLowerCase() === 'canvas') {
        Object.defineProperty(el, 'getContext', {
          value: () => ({ fillStyle: '', fillRect: vi.fn(), drawImage: drawImageSpy }),
        });
        Object.defineProperty(el, 'captureStream', {
          value: () => new MockMediaStream([mockTrack]),
        });
      }
      return el;
    }) as typeof document.createElement);

    const { startScreenCaptureSession } = await import('../nativeCallBridge');
    const res = await startScreenCaptureSession({});
    expect(res.session).not.toBeNull();
    expect(startNativeSpy).toHaveBeenCalledWith({
      maxWidth: 1080,
      maxHeight: 2400,
      fps: 24,
      quality: 84,
    });
    // Binary transport MUST NOT register legacy base64 screenFrame event listener
    expect(addListenerSpy).not.toHaveBeenCalledWith('screenFrame', expect.any(Function));
    expect((res.session!.videoTrack as MediaStreamTrack & { contentHint?: string }).contentHint).toBe(
      'detail'
    );

    await waitFor(() => {
      const stats = res.session!.getStats?.();
      expect(stats?.transport).toBe('binary');
      expect(stats?.drawnFrames).toBe(2);
      expect(stats?.skippedStatic).toBe(1);
      expect(stats?.droppedFrames).toBe(3); // seq jumped 1 -> 5 without queuing stale frames
    });

    expect(drawImageSpy).toHaveBeenCalledTimes(2);
    expect(bitmapCloseSpy).toHaveBeenCalledTimes(2);
    expect(requestFrameSpy.mock.calls.length).toBeGreaterThanOrEqual(3); // 1 initial + 2 drawn frames

    await res.session!.stop();
    expect(stopNativeSpy).toHaveBeenCalledTimes(1);
    expect(document.querySelectorAll('canvas[aria-hidden="true"]').length).toBe(0);

    vi.doUnmock('@capacitor/core');
    vi.resetModules();
  });

  it('pauses and resumes remote screen share with zero-backlog detach while keeping voice audio live and syncing owner state', async () => {
    let latestState: ActiveCallUiState = createInitialCallState();
    let remoteAudio: MediaStream | null = null;
    let remoteScreen: MediaStream | null = null;

    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-bob',
      sendSignal: (payload) => {
        sentSignals.push(payload);
        return true;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onRemoteAudioStream: (s) => {
        remoteAudio = s;
      },
      onRemoteScreenStream: (s) => {
        remoteScreen = s;
      },
    });

    await controller.handleSignalingEvent({
      type: 'call_incoming',
      call: {
        call_id: 'call-pause-1',
        room_id: 'room-pause',
        state: 'ringing',
        caller: { id: 'user-alice', display_name: 'Alice', avatar: 'nebula' },
        callee: { id: 'user-bob', display_name: 'Bob', avatar: 'pulsar' },
      },
    });
    await controller.acceptIncomingCall();
    const pc = MockRTCPeerConnection.instances[0];
    const { track: remoteAudioTrack } = pc.simulateRemoteTrack('audio');
    pc.simulateConnected();

    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-pause-1',
      room_id: 'room-pause',
      from_user_id: 'user-alice',
      owner_user_id: 'user-alice',
      sharing: true,
    });
    const { track: remoteVideoTrack } = pc.simulateRemoteTrack('video');

    const { rerender, unmount } = render(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={remoteAudio}
        remoteScreenStream={remoteScreen}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleRemoteScreenPause={() => controller.toggleRemoteScreenPause()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );

    const videoEl = screen.getByTestId('remote-screen-video') as HTMLVideoElement;
    const audioEl = screen.getByTestId('call-remote-audio') as HTMLAudioElement;
    expect(videoEl.srcObject).toBe(remoteScreen);
    expect(audioEl.srcObject).toBe(remoteAudio);

    // 1. Repeated Pause -> Resume -> Pause: video track disabled & srcObject detached (zero backlog!),
    //    while voice audio track + audio element remain 100% live and owner stays Alice!
    sentSignals.length = 0;
    fireEvent.click(screen.getByTestId('remote-screen-pause-btn'));
    expect(latestState.remoteScreenPaused).toBe(true);
    expect(latestState.screenShareOwnerId).toBe('user-alice');
    expect(remoteVideoTrack.enabled).toBe(false);
    expect(remoteAudioTrack.enabled).toBe(true);
    expect(sentSignals).toContainEqual({
      type: 'call_screen_pause_state',
      call_id: 'call-pause-1',
      paused: true,
    });

    rerender(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={remoteAudio}
        remoteScreenStream={remoteScreen}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleRemoteScreenPause={() => controller.toggleRemoteScreenPause()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );
    expect(videoEl.srcObject).toBeNull();
    expect(audioEl.srcObject).toBe(remoteAudio);
    expect(screen.getByTestId('remote-screen-paused-badge')).toBeInTheDocument();

    // 2. Resume -> immediately re-enables video track and re-attaches live stream
    fireEvent.click(screen.getByTestId('remote-screen-pause-btn'));
    expect(latestState.remoteScreenPaused).toBe(false);
    expect(remoteVideoTrack.enabled).toBe(true);
    expect(sentSignals).toContainEqual({
      type: 'call_screen_pause_state',
      call_id: 'call-pause-1',
      paused: false,
    });

    rerender(
      <CallOverlay
        callState={latestState}
        remoteAudioStream={remoteAudio}
        remoteScreenStream={remoteScreen}
        onAccept={() => {}}
        onReject={() => {}}
        onCancel={() => {}}
        onEnd={() => void controller.endCall('hangup')}
        onToggleMute={() => controller.toggleMute()}
        onToggleSpeaker={() => void controller.toggleSpeaker()}
        onToggleScreenShare={() => void controller.startScreenShare()}
        onToggleRemoteScreenPause={() => controller.toggleRemoteScreenPause()}
        onToggleMinimize={(m) => controller.setMinimized(m)}
      />
    );
    expect(videoEl.srcObject).toBe(remoteScreen);
    expect(screen.queryByTestId('remote-screen-paused-badge')).not.toBeInTheDocument();

    // 3. Pause again, then owner stops sharing -> resets remoteScreenPaused cleanly
    fireEvent.click(screen.getByTestId('remote-screen-pause-btn'));
    expect(latestState.remoteScreenPaused).toBe(true);
    await controller.handleSignalingEvent({
      type: 'call_screen_state',
      call_id: 'call-pause-1',
      room_id: 'room-pause',
      from_user_id: 'user-alice',
      owner_user_id: null,
      sharing: false,
    });
    expect(latestState.remoteScreenSharing).toBe(false);
    expect(latestState.remoteScreenPaused).toBe(false);
    expect(remoteVideoTrack.enabled).toBe(true);

    unmount();
    await controller.cleanupCall();
  });

  it('formats all call-history outcomes, deduplicates repeated WS events, and forwards history_message on call_ended', async () => {
    const completedRaw = JSON.stringify({
      version: 1,
      call_id: 'call-h1',
      caller_id: 'user-alice',
      callee_id: 'user-bob',
      outcome: 'completed',
      duration_seconds: 125,
    });
    const parsedCompleted = parseCallHistoryPayload(completedRaw)!;
    expect(describeCallHistoryForUser(parsedCompleted, 'user-alice')).toMatchObject({
      label: 'Outgoing voice call',
      durationLabel: '02:05',
      isMissed: false,
    });
    expect(describeCallHistoryForUser(parsedCompleted, 'user-bob')).toMatchObject({
      label: 'Incoming voice call',
      durationLabel: '02:05',
      isMissed: false,
    });

    const missedData = parseCallHistoryPayload(
      JSON.stringify({
        call_id: 'call-h2',
        caller_id: 'user-alice',
        callee_id: 'user-bob',
        outcome: 'missed',
        duration_seconds: 0,
      })
    )!;
    expect(describeCallHistoryForUser(missedData, 'user-bob')).toMatchObject({
      label: 'Missed voice call',
      isMissed: true,
      durationLabel: null,
    });
    expect(describeCallHistoryForUser(missedData, 'user-alice')).toMatchObject({
      label: 'No answer',
      isMissed: false,
    });

    const cancelledData = parseCallHistoryPayload(
      JSON.stringify({
        call_id: 'call-h3',
        caller_id: 'user-alice',
        callee_id: 'user-bob',
        outcome: 'cancelled',
        duration_seconds: 0,
      })
    )!;
    expect(describeCallHistoryForUser(cancelledData, 'user-alice').label).toBe(
      'Cancelled voice call'
    );
    expect(describeCallHistoryForUser(cancelledData, 'user-bob')).toMatchObject({
      label: 'Missed voice call',
      isMissed: true,
    });

    const rejectedData = parseCallHistoryPayload(
      JSON.stringify({
        call_id: 'call-h4',
        caller_id: 'user-alice',
        callee_id: 'user-bob',
        outcome: 'rejected',
        reason: 'declined',
        duration_seconds: 0,
      })
    )!;
    expect(describeCallHistoryForUser(rejectedData, 'user-alice').label).toBe('Call declined');
    expect(describeCallHistoryForUser(rejectedData, 'user-bob').label).toBe('Declined voice call');

    // Deduplication across WS reconnect / duplicate delivery (by id AND by client_msg_id)
    const msgA: ChatMessage = {
      id: 'msg-call-1',
      seq_id: 10,
      room_id: 'room-h',
      sender_id: 'user-alice',
      sender_name: 'Alice',
      sender_avatar: 'nebula',
      content: completedRaw,
      message_type: 'call_event',
      client_msg_id: 'call:call-h1',
      created_at: '2026-12-08T10:00:00Z',
    };
    const msgDupSameKey: ChatMessage = { ...msgA, id: 'msg-call-1-retry' };
    const merged = mergeMessagesChronologically([msgA], [msgA, msgDupSameKey]);
    expect(merged).toHaveLength(1);
    expect(merged[0].id).toBe('msg-call-1');

    // Controller delivers history_message from call_ended to chat timeline hook
    const onCallHistoryMessage = vi.fn();
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => 'user-alice',
      sendSignal: () => true,
      onStateChange: () => {},
      onRemoteAudioStream: () => {},
      onRemoteScreenStream: () => {},
      onCallHistoryMessage,
    });
    await controller.handleSignalingEvent({
      type: 'call_ended',
      call_id: 'call-h1',
      room_id: 'room-h',
      reason: 'hangup',
      history_message: msgA,
    });
    expect(onCallHistoryMessage).toHaveBeenCalledWith('room-h', msgA);
  });
});
