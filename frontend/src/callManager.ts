import { fetchCallIceServers } from './api';
import {
  addNativeAudioFocusListener,
  addNativeAudioRouteListener,
  isNativeAndroidCallPlatform,
  ScreenCaptureSession,
  setNativeAudioRoute,
  startNativeCallAudio,
  startScreenCaptureSession,
  stopNativeCallAudio,
  syncNativeAudioRoute,
} from './nativeCallBridge';
import {
  ActiveCallUiState,
  CallParticipantInfo,
  CallSessionInfo,
  CallSignalingEvent,
  ChatMessage,
} from './types';
import type { PluginListenerHandle } from '@capacitor/core';

const DEFAULT_FALLBACK_ICE_SERVERS: RTCIceServer[] = [
  {
    urls: [
      'stun:stun.l.google.com:19302',
      'stun:stun1.l.google.com:19302',
    ],
  },
];

const RECONNECT_GRACE_MS = 18_000;
const RING_TIMEOUT_MS = 46_000;
const AUDIO_MAX_BITRATE_BPS = 64_000;
const AUDIO_WITH_SCREEN_MAX_BITRATE_BPS = 128_000;
const SCREEN_VIDEO_MAX_BITRATE_BPS = 3_000_000;
const SCREEN_VIDEO_MAX_FRAMERATE = 30;

/**
 * Optimize Opus SDP parameters for low-latency, loss-resilient audio under
 * simultaneous screen-share load without altering DTLS fingerprints or m-lines.
 */
export function tuneSdpForVoicePriority(
  sdp: string,
  options?: { includeScreenAudio?: boolean }
): string {
  if (!sdp) return sdp;
  const lineSep = sdp.includes('\r\n') ? '\r\n' : '\n';
  const lines = sdp.split(/\r?\n/);

  let opusPayloadType: string | null = null;
  let audioStart = -1;
  let audioEnd = lines.length;
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i];
    if (ln.startsWith('m=audio ')) {
      audioStart = i;
    } else if (audioStart !== -1 && ln.startsWith('m=')) {
      audioEnd = i;
      break;
    } else if (audioStart !== -1 && !opusPayloadType) {
      const m = ln.match(/^a=rtpmap:(\d+)\s+opus\/48000/i);
      if (m) {
        opusPayloadType = m[1];
      }
    }
  }
  if (audioStart === -1 || !opusPayloadType) {
    return sdp;
  }

  const includeScreenAudio = Boolean(options?.includeScreenAudio);
  const desiredParams: Record<string, string> = {
    minptime: '10',
    useinbandfec: '1',
    usedtx: '0',
    stereo: includeScreenAudio ? '1' : '0',
    'sprop-stereo': includeScreenAudio ? '1' : '0',
    maxaveragebitrate: includeScreenAudio ? '128000' : '64000',
    maxplaybackrate: '48000',
    'sprop-maxcapturerate': '48000',
  };

  let fmtpIndex = -1;
  let hasPtime = false;
  let rtpmapIndex = -1;
  for (let i = audioStart + 1; i < audioEnd; i += 1) {
    if (lines[i].startsWith(`a=fmtp:${opusPayloadType} `)) {
      fmtpIndex = i;
    } else if (lines[i].startsWith(`a=rtpmap:${opusPayloadType} `)) {
      rtpmapIndex = i;
    } else if (lines[i].startsWith('a=ptime:')) {
      hasPtime = true;
    }
  }

  if (fmtpIndex !== -1) {
    const prefix = `a=fmtp:${opusPayloadType} `;
    const rawParams = lines[fmtpIndex].slice(prefix.length).trim();
    const map = new Map<string, string>();
    for (const token of rawParams.split(';')) {
      const trimmed = token.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf('=');
      if (eq > 0) {
        map.set(trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1).trim());
      }
    }
    for (const [k, v] of Object.entries(desiredParams)) {
      map.set(k, v);
    }
    const merged = Array.from(map.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join(';');
    lines[fmtpIndex] = `${prefix}${merged}`;
  } else if (rtpmapIndex !== -1) {
    const merged = Object.entries(desiredParams)
      .map(([k, v]) => `${k}=${v}`)
      .join(';');
    lines.splice(rtpmapIndex + 1, 0, `a=fmtp:${opusPayloadType} ${merged}`);
    audioEnd += 1;
  }

  if (!hasPtime) {
    lines.splice(audioEnd, 0, 'a=ptime:20');
  }

  return lines.join(lineSep);
}

/**
 * Parse the effective direction attribute of the `m=video` media section in an SDP
 * (per RFC 4566 §6, omitted direction defaults to `sendrecv`, port 0 means `inactive`).
 */
export function getSdpVideoDirection(
  sdp: string | undefined
): 'sendrecv' | 'sendonly' | 'recvonly' | 'inactive' | null {
  if (!sdp) return null;
  const lines = sdp.split(/\r?\n/).map((l) => l.trim());
  let sessionDir: 'sendrecv' | 'sendonly' | 'recvonly' | 'inactive' | null = null;
  let inMedia = false;
  let inVideo = false;
  let videoPort = -1;
  let videoDir: 'sendrecv' | 'sendonly' | 'recvonly' | 'inactive' | null = null;

  for (const ln of lines) {
    if (ln.startsWith('m=')) {
      inMedia = true;
      if (ln.startsWith('m=video ')) {
        inVideo = true;
        const parts = ln.split(/\s+/);
        videoPort = Number(parts[1] ?? -1);
      } else {
        if (inVideo) break;
        inVideo = false;
      }
      continue;
    }
    if (
      ln === 'a=sendrecv' ||
      ln === 'a=sendonly' ||
      ln === 'a=recvonly' ||
      ln === 'a=inactive'
    ) {
      const dir = ln.slice(2) as 'sendrecv' | 'sendonly' | 'recvonly' | 'inactive';
      if (!inMedia) {
        sessionDir = dir;
      } else if (inVideo) {
        videoDir = dir;
      }
    }
  }
  if (!inVideo) return null;
  if (videoPort === 0) return 'inactive';
  return videoDir || sessionDir || 'sendrecv';
}

export function createInitialCallState(): ActiveCallUiState {
  const defaultSpeaker = isNativeAndroidCallPlatform();
  return {
    status: 'idle',
    callId: null,
    roomId: null,
    direction: null,
    peer: null,
    muted: false,
    speakerOn: defaultSpeaker,
    audioRoute: defaultSpeaker ? 'speaker' : 'earpiece',
    localScreenSharing: false,
    localScreenAudioAvailable: false,
    localScreenAudioMuted: false,
    localScreenAudioStatus: 'unavailable',
    remoteScreenSharing: false,
    screenShareOwnerId: null,
    remoteScreenPaused: false,
    peerViewingPaused: false,
    durationSeconds: 0,
    minimized: false,
    error: null,
    notice: null,
    turnConfigured: false,
  };
}

class SubtleCallTonePlayer {
  private ctx: AudioContext | null = null;
  private timer: number | null = null;

  start(mode: 'incoming' | 'outgoing') {
    this.stop();
    if (typeof window === 'undefined') return;
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!AudioCtx) return;

    const playPulse = () => {
      try {
        if (!this.ctx) {
          this.ctx = new AudioCtx();
        }
        if (this.ctx.state === 'suspended') {
          this.ctx.resume().catch(() => {});
        }
        const now = this.ctx.currentTime;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(mode === 'incoming' ? 523.25 : 440, now);
        if (mode === 'incoming') {
          osc.frequency.setValueAtTime(659.25, now + 0.16);
        }
        gain.gain.setValueAtTime(0.0001, now);
        gain.gain.exponentialRampToValueAtTime(0.045, now + 0.03);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.38);
        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start(now);
        osc.stop(now + 0.4);
      } catch {
        // Ignore autoplay or AudioContext restrictions
      }
    };

    playPulse();
    this.timer = window.setInterval(playPulse, mode === 'incoming' ? 2200 : 2800);
  }

  stop() {
    if (this.timer !== null) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
    if (this.ctx) {
      const toClose = this.ctx;
      this.ctx = null;
      toClose.close().catch(() => {});
    }
  }
}

export interface CallControllerHooks {
  getSelfUserId: () => string | null;
  sendSignal: (payload: Record<string, unknown>) => boolean;
  onStateChange: (state: ActiveCallUiState) => void;
  onRemoteAudioStream: (stream: MediaStream | null) => void;
  onRemoteScreenStream: (stream: MediaStream | null) => void;
  onCallHistoryMessage?: (roomId: string, message: ChatMessage) => void;
  onFeedback?: (message: string) => void;
}

export class HorizonWebRtcCallController {
  private hooks: CallControllerHooks;
  private state: ActiveCallUiState = createInitialCallState();
  private pc: RTCPeerConnection | null = null;
  private localAudioStream: MediaStream | null = null;
  private localAudioTrack: MediaStreamTrack | null = null;
  private localAudioSender: RTCRtpSender | null = null;
  private screenAudioCtx: AudioContext | null = null;
  private screenAudioMicGain: GainNode | null = null;
  private screenAudioSysGain: GainNode | null = null;
  private screenAudioMixedTrack: MediaStreamTrack | null = null;
  private screenAudioSourceTrack: MediaStreamTrack | null = null;
  private screenAudioEndedHandler: (() => void) | null = null;
  private postAnswerFrameTimer: number | null = null;
  private remoteAudioStream: MediaStream | null = null;
  private remoteScreenStream: MediaStream | null = null;
  private remoteVideoTrack: MediaStreamTrack | null = null;
  private remoteVideoStreamCache: MediaStream | null = null;
  private screenSession: ScreenCaptureSession | null = null;
  private screenVideoSender: RTCRtpSender | null = null;
  private pendingRemoteCandidates: RTCIceCandidateInit[] = [];
  private durationTimer: number | null = null;
  private reconnectTimer: number | null = null;
  private ringTimer: number | null = null;
  private pcInitPromise: Promise<RTCPeerConnection> | null = null;
  private makingOffer = false;
  private iceRestartInFlight = false;
  private inFlightScreenShare = false;
  private pendingCancelRoomId: string | null = null;
  private callGeneration = 0;
  private pendingRenegotiation: {
    screenShare?: boolean;
    renegotiate?: boolean;
    iceRestart?: boolean;
  } | null = null;
  private audioFocusHandle: PluginListenerHandle | null = null;
  private audioRouteHandle: PluginListenerHandle | null = null;
  private tonePlayer = new SubtleCallTonePlayer();

  constructor(hooks: CallControllerHooks) {
    this.hooks = hooks;
  }

  public getState(): ActiveCallUiState {
    return this.state;
  }

  private emitState(patch: Partial<ActiveCallUiState>) {
    this.state = { ...this.state, ...patch };
    this.hooks.onStateChange(this.state);
  }

  private isPolitePeer(): boolean {
    // Callee is polite during mid-call renegotiation glare; caller is impolite.
    return this.state.direction === 'incoming';
  }

  private async acquireMicrophoneOnly(): Promise<MediaStream> {
    const mediaDevices = navigator.mediaDevices;
    if (!mediaDevices || typeof mediaDevices.getUserMedia !== 'function') {
      throw new Error(
        'Microphone access is unavailable in this browser or WebView.'
      );
    }
    // Strictly audio-only: NEVER request video / camera!
    // On native Android WebView (MODE_IN_COMMUNICATION), the Android VOICE_COMMUNICATION HAL
    // already performs hardware echo cancellation, noise suppression, and mic gain control.
    // Running redundant software NS/AGC on top causes muffled, clipped telephone-like audio.
    // Keep echoCancellation: true on all platforms to prevent loudspeaker feedback.
    const isAndroidNative = isNativeAndroidCallPlatform();
    const preferredAudioConstraints: MediaTrackConstraints = isAndroidNative
      ? {
          echoCancellation: true,
          noiseSuppression: false,
          autoGainControl: false,
          channelCount: 1,
          sampleRate: 48000,
        }
      : {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1,
          sampleRate: 48000,
        };
    let stream: MediaStream;
    try {
      stream = await mediaDevices.getUserMedia({
        audio: preferredAudioConstraints,
        video: false,
      });
    } catch {
      stream = await mediaDevices.getUserMedia({
        audio: {
          echoCancellation: true,
          noiseSuppression: !isAndroidNative,
          autoGainControl: !isAndroidNative,
        },
        video: false,
      });
    }
    // Defensive check: ensure zero video tracks exist on microphone stream
    for (const vTrack of stream.getVideoTracks()) {
      vTrack.stop();
      stream.removeTrack(vTrack);
    }
    const audioTrack = stream.getAudioTracks()[0];
    if (!audioTrack) {
      stream.getTracks().forEach((t) => t.stop());
      throw new Error('No microphone audio track could be acquired.');
    }
    return stream;
  }

  private async applyAudioSenderPriority(
    sender: RTCRtpSender,
    includeScreenAudio = false
  ): Promise<void> {
    if (
      !sender ||
      typeof sender.getParameters !== 'function' ||
      typeof sender.setParameters !== 'function'
    ) {
      return;
    }
    try {
      const params = sender.getParameters();
      if (!params.encodings || params.encodings.length === 0) {
        params.encodings = [{}];
      }
      const enc = params.encodings[0] as RTCRtpEncodingParameters & {
        networkPriority?: string;
      };
      enc.priority = 'high';
      enc.networkPriority = 'high';
      enc.maxBitrate = includeScreenAudio
        ? AUDIO_WITH_SCREEN_MAX_BITRATE_BPS
        : AUDIO_MAX_BITRATE_BPS;
      await sender.setParameters(params);
    } catch {
      // Some WebViews restrict networkPriority/maxBitrate on audio senders
    }
  }

  private async attachScreenShareAudio(
    screenAudioTrack: MediaStreamTrack
  ): Promise<boolean> {
    if (
      !this.pc ||
      !this.localAudioSender ||
      typeof this.localAudioSender.replaceTrack !== 'function' ||
      !this.localAudioTrack ||
      screenAudioTrack.readyState !== 'live'
    ) {
      return false;
    }
    const AudioCtx =
      typeof window !== 'undefined'
        ? window.AudioContext ||
          (window as unknown as { webkitAudioContext?: typeof AudioContext })
            .webkitAudioContext
        : undefined;
    if (!AudioCtx) {
      return false;
    }

    await this.detachScreenShareAudio();

    let audioCtx: AudioContext | null = null;
    try {
      audioCtx = new AudioCtx();
      if (typeof audioCtx.createMediaStreamDestination !== 'function') {
        await audioCtx.close().catch(() => {});
        return false;
      }
      if (audioCtx.state === 'suspended') {
        await audioCtx.resume().catch(() => {});
      }

      // Keep raw mic track live while mixed so muting mic via micGain never stalls
      // the AudioContext graph or silences the shared video's audio.
      this.localAudioTrack.enabled = true;

      const dest = audioCtx.createMediaStreamDestination();
      let mixOutput: AudioNode = dest;
      if (typeof audioCtx.createDynamicsCompressor === 'function') {
        try {
          // Soft limiter prevents digital clipping when microphone and shared video audio peak together
          const limiter = audioCtx.createDynamicsCompressor();
          limiter.threshold.value = -3;
          limiter.knee.value = 6;
          limiter.ratio.value = 8;
          limiter.attack.value = 0.003;
          limiter.release.value = 0.15;
          limiter.connect(dest);
          mixOutput = limiter;
        } catch {
          mixOutput = dest;
        }
      }

      const micSource = audioCtx.createMediaStreamSource(
        new MediaStream([this.localAudioTrack])
      );
      const micGain = audioCtx.createGain();
      micGain.gain.value = this.state.muted ? 0 : 1;
      micSource.connect(micGain);
      micGain.connect(mixOutput);

      const sysSource = audioCtx.createMediaStreamSource(
        new MediaStream([screenAudioTrack])
      );
      const sysGain = audioCtx.createGain();
      sysGain.gain.value = 0.85;
      sysSource.connect(sysGain);
      sysGain.connect(mixOutput);

      // Never connect dest or sysSource to audioCtx.destination — prevents local echo/duplicate audio.
      const mixedTrack = dest.stream.getAudioTracks()[0] ?? null;
      if (!mixedTrack) {
        await audioCtx.close().catch(() => {});
        return false;
      }

      await this.localAudioSender.replaceTrack(mixedTrack);
      this.screenAudioCtx = audioCtx;
      this.screenAudioMicGain = micGain;
      this.screenAudioSysGain = sysGain;
      this.screenAudioMixedTrack = mixedTrack;
      this.screenAudioSourceTrack = screenAudioTrack;

      const onEnded = () => {
        if (this.screenAudioSourceTrack === screenAudioTrack) {
          void this.detachScreenShareAudio().then(() => {
            if (this.state.localScreenSharing) {
              this.emitState({
                localScreenAudioAvailable: false,
                localScreenAudioMuted: false,
              });
            }
          });
        }
      };
      this.screenAudioEndedHandler = onEnded;
      screenAudioTrack.addEventListener('ended', onEnded, { once: true });
      await this.applyAudioSenderPriority(this.localAudioSender, true);
      return true;
    } catch {
      if (audioCtx) {
        await audioCtx.close().catch(() => {});
      }
      if (this.localAudioTrack) {
        this.localAudioTrack.enabled = !this.state.muted;
      }
      return false;
    }
  }

  private async detachScreenShareAudio(): Promise<void> {
    const srcTrack = this.screenAudioSourceTrack;
    const endedHandler = this.screenAudioEndedHandler;
    const mixedTrack = this.screenAudioMixedTrack;
    const ctx = this.screenAudioCtx;
    const hadMixedAudio = Boolean(mixedTrack || ctx || srcTrack);

    this.screenAudioSourceTrack = null;
    this.screenAudioEndedHandler = null;
    this.screenAudioMicGain = null;
    this.screenAudioSysGain = null;
    this.screenAudioMixedTrack = null;
    this.screenAudioCtx = null;

    if (srcTrack && endedHandler) {
      try {
        srcTrack.removeEventListener('ended', endedHandler);
      } catch {
        // ignore
      }
    }

    if (!hadMixedAudio) {
      return;
    }

    if (this.localAudioTrack) {
      this.localAudioTrack.enabled = !this.state.muted;
    }

    if (
      this.pc &&
      this.localAudioSender &&
      typeof this.localAudioSender.replaceTrack === 'function' &&
      this.localAudioTrack &&
      this.localAudioTrack.readyState === 'live'
    ) {
      try {
        await this.localAudioSender.replaceTrack(this.localAudioTrack);
      } catch {
        // ignore if peer connection already closed
      }
      await this.applyAudioSenderPriority(this.localAudioSender, false);
    }

    if (mixedTrack) {
      try {
        mixedTrack.stop();
      } catch {
        // ignore
      }
    }
    if (ctx) {
      try {
        await ctx.close();
      } catch {
        // ignore
      }
    }
  }

  private async applyScreenVideoSenderConstraints(
    sender: RTCRtpSender
  ): Promise<void> {
    if (
      !sender ||
      typeof sender.getParameters !== 'function' ||
      typeof sender.setParameters !== 'function'
    ) {
      return;
    }
    try {
      const params = sender.getParameters() as RTCRtpSendParameters & {
        degradationPreference?: string;
      };
      if (!params.encodings || params.encodings.length === 0) {
        params.encodings = [{}];
      }
      const enc = params.encodings[0] as RTCRtpEncodingParameters & {
        networkPriority?: string;
      };
      // Keep voice audio at 'high' priority while giving screen video 'medium' priority
      // and 'balanced' degradation so WebRTC does not crush resolution down to ~240p.
      enc.priority = 'medium';
      enc.networkPriority = 'medium';
      enc.maxBitrate = SCREEN_VIDEO_MAX_BITRATE_BPS;
      enc.maxFramerate = SCREEN_VIDEO_MAX_FRAMERATE;
      params.degradationPreference = 'balanced';
      await sender.setParameters(params);
    } catch {
      // Fallback safely if browser rejects optional encoding keys
      try {
        const params = sender.getParameters();
        if (!params.encodings || params.encodings.length === 0) {
          params.encodings = [{}];
        }
        params.encodings[0].maxBitrate = SCREEN_VIDEO_MAX_BITRATE_BPS;
        params.encodings[0].maxFramerate = SCREEN_VIDEO_MAX_FRAMERATE;
        await sender.setParameters(params);
      } catch {
        // ignore
      }
    }
  }

  private async loadIceConfig(): Promise<{
    iceServers: RTCIceServer[];
    turnConfigured: boolean;
  }> {
    try {
      const res = await fetchCallIceServers();
      if (Array.isArray(res.ice_servers) && res.ice_servers.length > 0) {
        return {
          iceServers: res.ice_servers,
          turnConfigured: Boolean(res.turn_configured),
        };
      }
    } catch {
      // Fall back to default STUN servers if ICE endpoint fails transiently
    }
    return {
      iceServers: DEFAULT_FALLBACK_ICE_SERVERS,
      turnConfigured: false,
    };
  }

  private async ensurePeerConnection(
    expectedGen = this.callGeneration
  ): Promise<RTCPeerConnection> {
    if (expectedGen !== this.callGeneration) {
      throw new Error('Call session was superseded.');
    }
    if (this.pc) return this.pc;

    if (this.pcInitPromise) {
      const existingPc = await this.pcInitPromise;
      if (expectedGen !== this.callGeneration || this.pc !== existingPc) {
        throw new Error('Call session ended before peer connection initialized.');
      }
      return existingPc;
    }

    if (typeof RTCPeerConnection === 'undefined') {
      throw new Error('WebRTC is not supported in this runtime.');
    }

    const initPromise = (async () => {
      const { iceServers, turnConfigured } = await this.loadIceConfig();
      if (expectedGen !== this.callGeneration) {
        throw new Error('Call session ended before peer connection initialized.');
      }
      this.emitState({ turnConfigured });

      const pc = new RTCPeerConnection({
        iceServers,
        iceCandidatePoolSize: 2,
      });

      if (expectedGen !== this.callGeneration) {
        try {
          pc.close();
        } catch {
          // ignore
        }
        throw new Error('Call session ended before peer connection initialized.');
      }

      this.pc = pc;
      this.pendingRemoteCandidates = [];

      if (this.localAudioStream && this.localAudioTrack) {
        this.localAudioTrack.enabled = !this.state.muted;
        const audioSender = pc.addTrack(
          this.localAudioTrack,
          this.localAudioStream
        );
        this.localAudioSender = audioSender;
        void this.applyAudioSenderPriority(audioSender);
      }

      pc.onicecandidate = (ev) => {
        if (this.pc !== pc || !ev.candidate || !this.state.callId) return;
        const candJson =
          typeof ev.candidate.toJSON === 'function'
            ? ev.candidate.toJSON()
            : {
                candidate: ev.candidate.candidate,
                sdpMid: ev.candidate.sdpMid,
                sdpMLineIndex: ev.candidate.sdpMLineIndex,
              };
        this.hooks.sendSignal({
          type: 'call_ice',
          call_id: this.state.callId,
          candidate: candJson,
        });
      };

      pc.ontrack = (ev) => {
        if (this.pc !== pc) return;
        const track = ev.track;
        if (!track) return;
        if (track.kind === 'audio') {
          const stream =
            ev.streams && ev.streams[0]
              ? ev.streams[0]
              : new MediaStream([track]);
          // Let WebRTC's adaptive NetEQ manage playout jitter instead of clamping to 40 ms,
          // preventing robotic time-stretching artifacts on mobile Wi-Fi/LTE networks.
          this.remoteAudioStream = stream;
          this.hooks.onRemoteAudioStream(stream);
          void this.resyncNativeAudioRoute();
        } else if (track.kind === 'video') {
          const stream =
            ev.streams && ev.streams[0]
              ? ev.streams[0]
              : new MediaStream([track]);
          if (this.state.remoteScreenPaused) {
            track.enabled = false;
          }
          this.remoteVideoTrack = track;
          this.remoteVideoStreamCache = stream;
          this.remoteScreenStream = stream;
          this.emitState({ remoteScreenSharing: true });
          this.hooks.onRemoteScreenStream(stream);
          const clearRemoteVideo = () => {
            if (this.remoteVideoTrack === track) {
              this.remoteVideoTrack = null;
              this.remoteVideoStreamCache = null;
            }
            if (this.remoteScreenStream === stream) {
              this.remoteScreenStream = null;
              this.hooks.onRemoteScreenStream(null);
              this.emitState({ remoteScreenSharing: false });
            }
          };
          const restoreRemoteVideo = () => {
            if (this.pc === pc && track.readyState === 'live') {
              if (this.state.remoteScreenPaused) {
                track.enabled = false;
                return;
              }
              this.remoteVideoTrack = track;
              this.remoteVideoStreamCache = stream;
              this.remoteScreenStream = stream;
              this.emitState({ remoteScreenSharing: true });
              this.hooks.onRemoteScreenStream(stream);
            }
          };
          track.addEventListener('ended', clearRemoteVideo, { once: true });
          track.addEventListener('unmute', restoreRemoteVideo);
        }
      };

      pc.oniceconnectionstatechange = () => {
        if (this.pc !== pc) return;
        const iceState = pc.iceConnectionState;
        if (iceState === 'connected' || iceState === 'completed') {
          this.clearReconnectTimer();
          this.iceRestartInFlight = false;
          this.tonePlayer.stop();
          const wasActive = this.state.status === 'active';
          this.emitState({
            status: 'active',
            notice: null,
            error: null,
          });
          if (!wasActive) {
            this.startDurationTimer();
          }
          void this.resyncNativeAudioRoute();
        } else if (iceState === 'disconnected' || iceState === 'failed') {
          if (
            this.state.status === 'active' ||
            this.state.status === 'connecting' ||
            this.state.status === 'reconnecting'
          ) {
            this.emitState({
              status: 'reconnecting',
              notice: 'Network interrupted. Reconnecting encrypted audio…',
            });
            this.scheduleReconnectFailureTimeout();
            if (iceState === 'failed') {
              void this.attemptIceRestart();
            }
          }
        } else if (iceState === 'closed') {
          this.clearReconnectTimer();
        }
      };

      pc.onconnectionstatechange = () => {
        if (this.pc !== pc) return;
        const connState = pc.connectionState;
        if (connState === 'connected') {
          this.clearReconnectTimer();
          this.tonePlayer.stop();
          if (this.state.status !== 'active') {
            this.emitState({
              status: 'active',
              notice: null,
              error: null,
            });
            this.startDurationTimer();
          }
          void this.resyncNativeAudioRoute();
        } else if (connState === 'failed') {
          this.emitState({
            status: 'reconnecting',
            notice: 'Connection lost. Trying to recover…',
          });
          this.scheduleReconnectFailureTimeout();
          void this.attemptIceRestart();
        }
      };

      return pc;
    })();

    this.pcInitPromise = initPromise;
    try {
      return await initPromise;
    } finally {
      if (this.pcInitPromise === initPromise) {
        this.pcInitPromise = null;
      }
    }
  }

  private findLiveRemoteVideoStream(): MediaStream | null {
    if (
      this.remoteVideoStreamCache &&
      this.remoteVideoTrack &&
      this.remoteVideoTrack.readyState === 'live'
    ) {
      return this.remoteVideoStreamCache;
    }
    if (this.pc && typeof this.pc.getReceivers === 'function') {
      const videoReceiver = this.pc
        .getReceivers()
        .find((r) => r.track && r.track.kind === 'video' && r.track.readyState === 'live');
      if (videoReceiver?.track) {
        this.remoteVideoTrack = videoReceiver.track;
        this.remoteVideoStreamCache = new MediaStream([videoReceiver.track]);
        return this.remoteVideoStreamCache;
      }
    }
    return null;
  }

  private async flushPendingCandidates() {
    if (!this.pc || !this.pc.remoteDescription) return;
    const queued = this.pendingRemoteCandidates.splice(0);
    for (const cand of queued) {
      try {
        await this.pc.addIceCandidate(cand);
      } catch {
        // Ignore stale candidate
      }
    }
  }

  private queuePendingRenegotiation(options?: {
    screenShare?: boolean;
    renegotiate?: boolean;
    iceRestart?: boolean;
  }) {
    const prev = this.pendingRenegotiation;
    this.pendingRenegotiation = {
      // Preserve the latest desired screenShare boolean rather than sticky OR, so
      // stopScreenShare (false) queued behind startScreenShare (true) is never overwritten.
      screenShare:
        options?.screenShare !== undefined
          ? options.screenShare
          : prev?.screenShare,
      renegotiate: Boolean(options?.renegotiate || prev?.renegotiate),
      iceRestart: Boolean(options?.iceRestart || prev?.iceRestart),
    };
  }

  private async createAndSendOffer(options?: {
    screenShare?: boolean;
    renegotiate?: boolean;
    iceRestart?: boolean;
  }) {
    if (!this.pc || !this.state.callId) return;
    if (this.makingOffer || this.pc.signalingState !== 'stable') {
      // Queue renegotiation so mid-call screen-share start/stop or ICE restart is never silently dropped
      this.queuePendingRenegotiation(options);
      return;
    }
    const gen = this.callGeneration;
    this.makingOffer = true;
    try {
      const offer = await this.pc.createOffer(
        options?.iceRestart ? { iceRestart: true } : undefined
      );
      if (!this.pc || !this.state.callId || gen !== this.callGeneration) return;
      const tunedOffer: RTCSessionDescriptionInit = {
        type: offer.type,
        sdp: offer.sdp
          ? tuneSdpForVoicePriority(offer.sdp, {
              includeScreenAudio: Boolean(
                this.screenAudioMixedTrack || this.state.localScreenAudioAvailable
              ),
            })
          : offer.sdp,
      };
      try {
        await this.pc.setLocalDescription(tunedOffer);
      } catch {
        await this.pc.setLocalDescription(offer);
      }
      if (!this.pc || !this.state.callId || gen !== this.callGeneration) return;
      const localDesc = this.pc.localDescription || tunedOffer;
      const sent = this.hooks.sendSignal({
        type: 'call_offer',
        call_id: this.state.callId,
        sdp: {
          type: 'offer',
          sdp: localDesc.sdp || '',
        },
        screen_share: Boolean(options?.screenShare),
        renegotiate: Boolean(options?.renegotiate),
      });
      if (!sent) {
        // Signaling socket is not open yet — roll back local offer so RTCPeerConnection
        // is never stranded in 'have-local-offer', and queue retry for handleSignalingConnected().
        if (
          this.pc &&
          (this.pc.signalingState as RTCSignalingState) === 'have-local-offer'
        ) {
          try {
            await this.pc.setLocalDescription({ type: 'rollback' });
          } catch {
            // Ignore if browser/WebView does not support explicit rollback
          }
        }
        if (gen !== this.callGeneration || !this.pc || !this.state.callId) return;
        const queuedLater = this.pendingRenegotiation;
        this.pendingRenegotiation = {
          screenShare:
            queuedLater?.screenShare !== undefined
              ? queuedLater.screenShare
              : options?.screenShare,
          renegotiate: Boolean(options?.renegotiate || queuedLater?.renegotiate),
          iceRestart: Boolean(options?.iceRestart || queuedLater?.iceRestart),
        };
        if (this.state.status === 'active') {
          this.emitState({
            status: 'reconnecting',
            notice: 'Signaling interrupted. Reconnecting encrypted call…',
          });
          this.scheduleReconnectFailureTimeout();
        }
      }
    } finally {
      this.makingOffer = false;
    }
  }

  private flushPendingRenegotiation() {
    if (
      !this.pendingRenegotiation ||
      !this.pc ||
      !this.state.callId ||
      this.makingOffer ||
      this.pc.signalingState !== 'stable'
    ) {
      return;
    }
    const next = this.pendingRenegotiation;
    this.pendingRenegotiation = null;
    void this.createAndSendOffer(next);
  }

  private async attemptIceRestart() {
    if (!this.pc || !this.state.callId || this.iceRestartInFlight) return;
    const gen = this.callGeneration;
    this.iceRestartInFlight = true;
    try {
      // Refresh ephemeral TURN credentials before ICE restart so long calls (> TURN TTL) recover cleanly
      const { iceServers, turnConfigured } = await this.loadIceConfig();
      if (!this.pc || !this.state.callId || gen !== this.callGeneration) return;
      this.emitState({ turnConfigured });
      if (typeof this.pc.setConfiguration === 'function') {
        try {
          this.pc.setConfiguration({ iceServers, iceCandidatePoolSize: 2 });
        } catch {
          // Some WebViews disallow setConfiguration after connect; restartIce still runs
        }
      }
      if (typeof this.pc.restartIce === 'function') {
        this.pc.restartIce();
      }
      await this.createAndSendOffer({
        screenShare: this.state.localScreenSharing,
        renegotiate: true,
        iceRestart: true,
      });
    } catch {
      // Grace timeout will clean up if recovery fails
    } finally {
      this.iceRestartInFlight = false;
    }
  }

  private startDurationTimer() {
    if (this.durationTimer !== null) return;
    this.durationTimer = window.setInterval(() => {
      if (this.state.status === 'active' || this.state.status === 'reconnecting') {
        this.emitState({ durationSeconds: this.state.durationSeconds + 1 });
      }
    }, 1000);
  }

  private clearDurationTimer() {
    if (this.durationTimer !== null) {
      window.clearInterval(this.durationTimer);
      this.durationTimer = null;
    }
  }

  private startRingTimeout() {
    this.clearRingTimeout();
    this.ringTimer = window.setTimeout(() => {
      if (
        this.state.status === 'outgoing_ringing' ||
        this.state.status === 'incoming_ringing'
      ) {
        const cid = this.state.callId;
        if (cid && this.state.status === 'outgoing_ringing') {
          this.hooks.sendSignal({ type: 'call_cancel', call_id: cid });
        }
        void this.cleanupCall('No answer.');
      }
    }, RING_TIMEOUT_MS);
  }

  private clearRingTimeout() {
    if (this.ringTimer !== null) {
      window.clearTimeout(this.ringTimer);
      this.ringTimer = null;
    }
  }

  private scheduleReconnectFailureTimeout() {
    if (this.reconnectTimer !== null) return;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      if (this.state.status === 'reconnecting') {
        const cid = this.state.callId;
        if (cid) {
          this.hooks.sendSignal({
            type: 'call_end',
            call_id: cid,
            reason: 'failed',
          });
        }
        void this.cleanupCall('Call ended due to network interruption.');
      }
    }, RECONNECT_GRACE_MS);
  }

  private clearReconnectTimer() {
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private async registerNativeAudioFocus() {
    if (!this.audioFocusHandle) {
      this.audioFocusHandle = await addNativeAudioFocusListener((ev) => {
        if (this.state.status !== 'active' && this.state.status !== 'reconnecting') {
          return;
        }
        if (ev.interrupted) {
          this.emitState({
            notice: 'Audio focus interrupted by another app.',
          });
        } else if (this.state.notice === 'Audio focus interrupted by another app.') {
          this.emitState({ notice: null });
          void this.resyncNativeAudioRoute();
        }
      });
    }
    if (!this.audioRouteHandle) {
      this.audioRouteHandle = await addNativeAudioRouteListener((ev) => {
        if (this.state.status === 'idle') return;
        this.emitState({
          speakerOn: ev.speaker,
          audioRoute: ev.route,
        });
      });
    }
  }

  public async resyncNativeAudioRoute(): Promise<void> {
    if (this.state.status === 'idle') return;
    const gen = this.callGeneration;
    const res = await syncNativeAudioRoute();
    if (res && gen === this.callGeneration) {
      this.emitState({
        speakerOn: res.speaker,
        audioRoute: res.route,
      });
    }
  }

  public async startOutgoingCall(
    roomId: string,
    peer: CallParticipantInfo
  ): Promise<void> {
    if (this.state.status !== 'idle') {
      this.emitState({ error: 'A call is already in progress.' });
      return;
    }

    this.pendingCancelRoomId = null;
    this.callGeneration += 1;
    const gen = this.callGeneration;
    const defaultSpeaker = isNativeAndroidCallPlatform();
    this.emitState({
      status: 'outgoing_ringing',
      callId: null,
      roomId,
      direction: 'outgoing',
      peer,
      muted: false,
      speakerOn: defaultSpeaker,
      audioRoute: defaultSpeaker ? 'speaker' : 'earpiece',
      localScreenSharing: false,
      localScreenAudioAvailable: false,
      localScreenAudioMuted: false,
      localScreenAudioStatus: 'unavailable',
      remoteScreenSharing: false,
      screenShareOwnerId: null,
      durationSeconds: 0,
      minimized: false,
      error: null,
      notice: null,
    });

    try {
      if (defaultSpeaker) {
        // Configure Android MODE_IN_COMMUNICATION & loudspeaker/headset routing BEFORE
        // opening WebView getUserMedia so AudioFlinger aligns hardware AEC and 48 kHz routing cleanly.
        const routeRes = await startNativeCallAudio(true);
        if (gen !== this.callGeneration) {
          await stopNativeCallAudio();
          return;
        }
        this.emitState({
          speakerOn: routeRes.speaker,
          audioRoute: routeRes.route,
        });
      }
      const micStream = await this.acquireMicrophoneOnly();
      if (gen !== this.callGeneration) {
        micStream.getTracks().forEach((t) => t.stop());
        return;
      }
      this.localAudioStream = micStream;
      this.localAudioTrack = micStream.getAudioTracks()[0] || null;
      await this.registerNativeAudioFocus();
      if (gen !== this.callGeneration) return;
      if (defaultSpeaker) {
        // Re-sync after getUserMedia so first-time RECORD_AUDIO grant immediately starts
        // the microphone foreground service and confirms WebView did not reset the route.
        await this.resyncNativeAudioRoute();
        if (gen !== this.callGeneration) return;
      }
    } catch (err) {
      if (gen !== this.callGeneration) return;
      const msg =
        err instanceof Error
          ? err.message
          : 'Microphone permission is required for voice calls.';
      await this.cleanupCall(undefined, msg);
      return;
    }

    if (gen !== this.callGeneration) return;
    const sent = this.hooks.sendSignal({
      type: 'call_invite',
      room_id: roomId,
    });
    if (!sent) {
      await this.cleanupCall(
        undefined,
        'Unable to reach signaling server. Check your connection and try again.'
      );
      return;
    }

    this.tonePlayer.start('outgoing');
    this.startRingTimeout();
  }

  public async acceptIncomingCall(): Promise<void> {
    if (this.state.status !== 'incoming_ringing' || !this.state.callId) {
      return;
    }
    const callId = this.state.callId;
    const gen = this.callGeneration;
    this.tonePlayer.stop();
    this.clearRingTimeout();
    this.emitState({ status: 'connecting', error: null, notice: null });

    try {
      const defaultSpeaker = isNativeAndroidCallPlatform();
      if (defaultSpeaker) {
        const routeRes = await startNativeCallAudio(true);
        if (gen !== this.callGeneration) {
          await stopNativeCallAudio();
          return;
        }
        this.emitState({
          speakerOn: routeRes.speaker,
          audioRoute: routeRes.route,
        });
      }
      const micStream = await this.acquireMicrophoneOnly();
      if (gen !== this.callGeneration) {
        micStream.getTracks().forEach((t) => t.stop());
        return;
      }
      this.localAudioStream = micStream;
      this.localAudioTrack = micStream.getAudioTracks()[0] || null;
      await this.registerNativeAudioFocus();
      if (gen !== this.callGeneration) return;
      if (defaultSpeaker) {
        await this.resyncNativeAudioRoute();
        if (gen !== this.callGeneration) return;
      }
      await this.ensurePeerConnection(gen);
      if (gen !== this.callGeneration) return;
    } catch (err) {
      if (gen !== this.callGeneration) return;
      const msg =
        err instanceof Error
          ? err.message
          : 'Microphone permission is required to accept this call.';
      this.hooks.sendSignal({
        type: 'call_reject',
        call_id: callId,
        reason: 'declined',
      });
      await this.cleanupCall(undefined, msg);
      return;
    }

    if (gen !== this.callGeneration) return;
    const sent = this.hooks.sendSignal({
      type: 'call_accept',
      call_id: callId,
    });
    if (!sent) {
      await this.cleanupCall(
        undefined,
        'Connection lost while accepting the call.'
      );
    }
  }

  public async rejectIncomingCall(): Promise<void> {
    if (this.state.status !== 'incoming_ringing' || !this.state.callId) {
      await this.cleanupCall();
      return;
    }
    const callId = this.state.callId;
    this.hooks.sendSignal({
      type: 'call_reject',
      call_id: callId,
      reason: 'declined',
    });
    await this.cleanupCall('Call declined.');
  }

  public async cancelOutgoingCall(): Promise<void> {
    const callId = this.state.callId;
    if (callId && this.state.status === 'outgoing_ringing') {
      this.hooks.sendSignal({ type: 'call_cancel', call_id: callId });
    } else if (!callId && this.state.status === 'outgoing_ringing' && this.state.roomId) {
      // Cancel arrived before server's call_ringing returned call_id — remember to cancel it on arrival
      this.pendingCancelRoomId = this.state.roomId;
    } else if (callId) {
      this.hooks.sendSignal({
        type: 'call_end',
        call_id: callId,
        reason: 'cancelled',
      });
    }
    await this.cleanupCall('Call cancelled.');
  }

  public async endCall(reason: 'hangup' | 'failed' = 'hangup'): Promise<void> {
    const callId = this.state.callId;
    if (callId) {
      if (this.state.status === 'outgoing_ringing') {
        this.hooks.sendSignal({ type: 'call_cancel', call_id: callId });
      } else if (this.state.status === 'incoming_ringing') {
        this.hooks.sendSignal({
          type: 'call_reject',
          call_id: callId,
          reason: 'declined',
        });
      } else {
        this.hooks.sendSignal({
          type: 'call_end',
          call_id: callId,
          reason,
        });
      }
    } else if (this.state.status === 'outgoing_ringing' && this.state.roomId) {
      this.pendingCancelRoomId = this.state.roomId;
    }
    await this.cleanupCall('Call ended.');
  }

  public toggleMute(): void {
    if (this.state.status === 'idle') return;
    const nextMuted = !this.state.muted;
    if (this.screenAudioMicGain) {
      this.screenAudioMicGain.gain.value = nextMuted ? 0 : 1;
    } else if (this.localAudioTrack) {
      this.localAudioTrack.enabled = !nextMuted;
    }
    this.emitState({ muted: nextMuted });
  }

  public toggleScreenAudioMute(): void {
    if (!this.state.localScreenSharing || !this.state.localScreenAudioAvailable) {
      return;
    }
    const nextMuted = !this.state.localScreenAudioMuted;
    if (this.screenAudioSysGain) {
      this.screenAudioSysGain.gain.value = nextMuted ? 0 : 0.85;
    }
    if (this.screenAudioSourceTrack) {
      this.screenAudioSourceTrack.enabled = !nextMuted;
    }
    this.emitState({ localScreenAudioMuted: nextMuted });
  }

  public async toggleSpeaker(): Promise<void> {
    if (this.state.status === 'idle') return;
    const nextSpeaker = !this.state.speakerOn;
    const res = await setNativeAudioRoute(nextSpeaker);
    this.emitState({
      speakerOn: res.speaker,
      audioRoute: res.route,
    });
  }

  public setMinimized(minimized: boolean): void {
    if (this.state.status === 'idle') return;
    this.emitState({ minimized });
  }

  /**
   * Pause or resume only the local viewer's screen-share rendering without altering
   * screen-share ownership or interrupting voice audio.
   */
  public setRemoteScreenPaused(paused: boolean): void {
    if (
      !this.state.callId ||
      !this.state.remoteScreenSharing ||
      this.state.localScreenSharing
    ) {
      return;
    }
    const nextPaused = Boolean(paused);
    if (this.state.remoteScreenPaused === nextPaused) return;

    // Disable/re-enable ONLY the remote video track — voice audio track stays untouched
    if (this.remoteVideoTrack && this.remoteVideoTrack.readyState === 'live') {
      this.remoteVideoTrack.enabled = !nextPaused;
    }
    if (this.remoteScreenStream) {
      for (const track of this.remoteScreenStream.getVideoTracks()) {
        if (track.readyState === 'live') {
          track.enabled = !nextPaused;
        }
      }
    }

    this.emitState({ remoteScreenPaused: nextPaused });
    this.hooks.sendSignal({
      type: 'call_screen_pause_state',
      call_id: this.state.callId,
      paused: nextPaused,
    });
  }

  public toggleRemoteScreenPause(): void {
    this.setRemoteScreenPaused(!this.state.remoteScreenPaused);
  }

  public async startScreenShare(): Promise<void> {
    if (
      (this.state.status !== 'active' && this.state.status !== 'reconnecting') ||
      !this.pc ||
      !this.state.callId
    ) {
      return;
    }
    if (this.state.localScreenSharing || this.inFlightScreenShare) return;

    const selfId = this.hooks.getSelfUserId();
    // Enforce single active screen share on client (authoritatively re-checked on backend)
    if (
      this.state.remoteScreenSharing ||
      (this.state.screenShareOwnerId && this.state.screenShareOwnerId !== selfId)
    ) {
      const ownerLabel = this.state.peer?.display_name || 'Another participant';
      this.emitState({
        notice: `${ownerLabel} is already sharing their screen.`,
      });
      return;
    }

    const gen = this.callGeneration;
    this.inFlightScreenShare = true;
    this.emitState({ error: null, notice: null });

    const earlyAudioStatus: {
      value:
        | {
            status: 'capturing' | 'blocked_by_app' | 'silent' | 'unavailable';
            reason?: string;
          }
        | null;
    } = { value: null };
    try {
      const captureRes = await startScreenCaptureSession({
        onStoppedExternally: () => {
          void this.stopScreenShare('Screen sharing stopped.');
        },
        onScreenAudioStatus: (ev) => {
          if (gen !== this.callGeneration) {
            return;
          }
          if (!this.state.localScreenSharing) {
            earlyAudioStatus.value = ev;
            return;
          }
          if (ev.status === 'blocked_by_app') {
            this.emitState({
              localScreenAudioStatus: 'blocked_by_app',
              notice:
                ev.reason ||
                'The playing app blocks Android internal audio capture. Microphone remains live.',
            });
          } else if (ev.status === 'capturing') {
            const clearingBlocked =
              this.state.localScreenAudioStatus === 'blocked_by_app';
            this.emitState({
              localScreenAudioStatus: 'capturing',
              ...(clearingBlocked ? { notice: null } : {}),
            });
          } else if (ev.status === 'silent') {
            const clearingBlocked =
              this.state.localScreenAudioStatus === 'blocked_by_app';
            this.emitState({
              localScreenAudioStatus: 'silent',
              ...(clearingBlocked ? { notice: null } : {}),
            });
          } else if (ev.status === 'unavailable') {
            this.emitState({
              localScreenAudioAvailable: false,
              localScreenAudioStatus: 'unavailable',
            });
          }
        },
      });

      if (!captureRes.session) {
        if (gen === this.callGeneration) {
          this.emitState({
            notice: captureRes.error || 'Screen sharing was not started.',
          });
        }
        return;
      }

      // Call might have ended, been replaced, or peer might have claimed share while consent was open
      if (
        gen !== this.callGeneration ||
        !this.pc ||
        !this.state.callId ||
        (this.state.status !== 'active' && this.state.status !== 'reconnecting')
      ) {
        await captureRes.session.stop();
        return;
      }
      if (
        this.state.remoteScreenSharing ||
        (this.state.screenShareOwnerId && this.state.screenShareOwnerId !== selfId)
      ) {
        await captureRes.session.stop();
        const ownerLabel = this.state.peer?.display_name || 'Another participant';
        this.emitState({
          notice: `${ownerLabel} is already sharing their screen.`,
        });
        return;
      }

      this.screenSession = captureRes.session;
      let sentStartSignal = false;
      try {
        // Single active screen share invariant: local sharer is always sendonly
        const desiredDirection: RTCRtpTransceiverDirection = 'sendonly';
        let attachedSender: RTCRtpSender | null = null;

        // Reuse an existing Unified Plan video transceiver when available so repeated
        // Share -> Stop -> Share cycles never create additional m=video sections.
        if (typeof this.pc.getTransceivers === 'function') {
          const existingVideoTransceiver = this.pc
            .getTransceivers()
            .find(
              (t) =>
                t.receiver?.track?.kind === 'video' ||
                t.sender?.track?.kind === 'video'
            );
          if (
            existingVideoTransceiver &&
            existingVideoTransceiver.sender &&
            typeof existingVideoTransceiver.sender.replaceTrack === 'function'
          ) {
            await existingVideoTransceiver.sender.replaceTrack(
              captureRes.session.videoTrack
            );
            if (gen !== this.callGeneration || !this.pc || !this.state.callId) {
              await captureRes.session.stop();
              return;
            }
            try {
              existingVideoTransceiver.direction = desiredDirection;
            } catch {
              // ignore if runtime disallows mutating transceiver direction
            }
            attachedSender = existingVideoTransceiver.sender;
          }
        }

        if (!attachedSender) {
          attachedSender = this.pc.addTrack(
            captureRes.session.videoTrack,
            captureRes.session.stream
          );
          if (typeof this.pc.getTransceivers === 'function') {
            const matched = this.pc
              .getTransceivers()
              .find((t) => t.sender === attachedSender);
            if (matched) {
              try {
                matched.direction = desiredDirection;
              } catch {
                // ignore
              }
            }
          }
        }

        this.screenVideoSender = attachedSender;
        await this.applyScreenVideoSenderConstraints(attachedSender);
        if (gen !== this.callGeneration || !this.pc || !this.state.callId) {
          await this.stopScreenShare(undefined, { emitSignal: false, renegotiate: false });
          return;
        }

        // Mix shared tab/system audio into the single encrypted WebRTC audio track when provided
        let screenAudioAttached = false;
        if (captureRes.session.audioTrack) {
          screenAudioAttached = await this.attachScreenShareAudio(
            captureRes.session.audioTrack
          );
        }

        const startSent = this.hooks.sendSignal({
          type: 'call_screen_state',
          call_id: this.state.callId,
          sharing: true,
        });
        if (!startSent) {
          await this.stopScreenShare(
            'Unable to start screen sharing while disconnected from signaling.',
            { emitSignal: false, renegotiate: false }
          );
          return;
        }
        sentStartSignal = true;

        const earlyEv = earlyAudioStatus.value;
        const resolvedInitialStatus = !screenAudioAttached
          ? 'unavailable'
          : earlyEv?.status ||
            captureRes.session.initialAudioState ||
            'capturing';
        this.emitState({
          localScreenSharing: true,
          localScreenAudioAvailable:
            screenAudioAttached && resolvedInitialStatus !== 'unavailable',
          localScreenAudioMuted: false,
          localScreenAudioStatus: resolvedInitialStatus,
          screenShareOwnerId: selfId,
          notice:
            resolvedInitialStatus === 'blocked_by_app'
              ? earlyEv?.reason ||
                'The playing app blocks Android internal audio capture. Microphone remains live.'
              : null,
        });
        await this.createAndSendOffer({
          screenShare: true,
          renegotiate: true,
        });
      } catch (err) {
        await this.stopScreenShare(
          err instanceof Error
            ? err.message
            : 'Unable to stream screen during this call.',
          { emitSignal: sentStartSignal, renegotiate: sentStartSignal }
        );
      }
    } finally {
      this.inFlightScreenShare = false;
    }
  }

  public async stopScreenShare(
    noticeMessage?: string,
    options?: { emitSignal?: boolean; renegotiate?: boolean }
  ): Promise<void> {
    const selfId = this.hooks.getSelfUserId();
    const wasLocalOwner = Boolean(
      this.screenSession ||
        this.screenVideoSender ||
        this.state.localScreenSharing ||
        (selfId && this.state.screenShareOwnerId === selfId)
    );
    if (!wasLocalOwner) {
      // Only the participant who started screen sharing may stop it
      if (this.state.remoteScreenSharing) {
        this.emitState({
          notice: 'Only the participant who started screen sharing can stop it.',
        });
      }
      return;
    }

    const sessionToStop = this.screenSession;
    const senderToRemove = this.screenVideoSender;
    this.screenSession = null;
    this.screenVideoSender = null;

    if (this.postAnswerFrameTimer !== null) {
      window.clearTimeout(this.postAnswerFrameTimer);
      this.postAnswerFrameTimer = null;
    }

    await this.detachScreenShareAudio();

    if (senderToRemove && this.pc) {
      try {
        this.pc.removeTrack(senderToRemove);
      } catch {
        // ignore if peer connection already closed
      }
      if (typeof this.pc.getTransceivers === 'function') {
        const matched = this.pc
          .getTransceivers()
          .find((t) => t.sender === senderToRemove);
        if (matched) {
          try {
            matched.direction = this.state.remoteScreenSharing
              ? 'recvonly'
              : 'inactive';
          } catch {
            // ignore
          }
        }
      }
    }

    if (sessionToStop) {
      await sessionToStop.stop();
    }

    const stillInCall =
      Boolean(this.pc && this.state.callId) &&
      (this.state.status === 'active' || this.state.status === 'reconnecting');

    this.emitState({
      localScreenSharing: false,
      localScreenAudioAvailable: false,
      localScreenAudioMuted: false,
      localScreenAudioStatus: 'unavailable',
      peerViewingPaused: false,
      ...(this.state.screenShareOwnerId === selfId
        ? { screenShareOwnerId: null }
        : {}),
      ...(noticeMessage ? { notice: noticeMessage } : {}),
    });

    const shouldEmitSignal = options?.emitSignal !== false;
    const shouldRenegotiate = options?.renegotiate !== false;
    if (stillInCall && this.state.callId && shouldEmitSignal) {
      this.hooks.sendSignal({
        type: 'call_screen_state',
        call_id: this.state.callId,
        sharing: false,
      });
      if (shouldRenegotiate) {
        try {
          await this.createAndSendOffer({
            screenShare: false,
            renegotiate: true,
          });
        } catch {
          // Voice audio track remains active regardless
        }
      }
    }
  }

  public handleNetworkOffline(): void {
    if (this.state.status === 'active') {
      this.emitState({
        status: 'reconnecting',
        notice: 'Network offline. Waiting to reconnect encrypted call…',
      });
      this.scheduleReconnectFailureTimeout();
    }
  }

  public handleNetworkOnline(): void {
    if (this.state.status === 'reconnecting' && this.pc) {
      void this.attemptIceRestart();
    }
  }

  public handleSignalingConnected(): void {
    if (!this.pc || !this.state.callId) return;
    if (this.pendingRenegotiation) {
      this.flushPendingRenegotiation();
      return;
    }
    if (this.state.status === 'reconnecting') {
      void this.attemptIceRestart();
    }
  }

  public reconcileServerActiveCall(serverCall: CallSessionInfo | null): void {
    if (this.state.status === 'idle') {
      if (serverCall) {
        this.hydrateIncomingSession(serverCall);
      }
      return;
    }
    if (
      this.state.callId &&
      (!serverCall || serverCall.call_id !== this.state.callId)
    ) {
      void this.cleanupCall('Call ended.');
      return;
    }
    if (serverCall && serverCall.call_id === this.state.callId) {
      const selfId = this.hooks.getSelfUserId();
      const serverOwner = serverCall.screen_sharing_user_id ?? null;
      const remoteOwns = Boolean(serverOwner && serverOwner !== selfId);
      const localOwns = Boolean(serverOwner && serverOwner === selfId);
      const serverViewerPaused = Boolean(
        serverOwner && serverCall.screen_share_viewer_paused
      );
      if (
        serverOwner !== this.state.screenShareOwnerId ||
        remoteOwns !== this.state.remoteScreenSharing ||
        (localOwns && serverViewerPaused !== this.state.peerViewingPaused) ||
        (!remoteOwns && this.state.remoteScreenPaused)
      ) {
        if (!remoteOwns && this.remoteScreenStream) {
          this.remoteScreenStream = null;
          this.hooks.onRemoteScreenStream(null);
        }
        this.emitState({
          screenShareOwnerId: serverOwner,
          remoteScreenSharing: remoteOwns,
          peerViewingPaused: localOwns ? serverViewerPaused : false,
          remoteScreenPaused: remoteOwns ? this.state.remoteScreenPaused : false,
        });
      }
    }
  }

  public hydrateIncomingSession(session: CallSessionInfo): void {
    const selfId = this.hooks.getSelfUserId();
    if (!selfId || this.state.status !== 'idle') return;
    if (session.state !== 'ringing' || session.callee.id !== selfId) return;

    this.pendingCancelRoomId = null;
    this.callGeneration += 1;
    const defaultSpeaker = isNativeAndroidCallPlatform();
    this.emitState({
      status: 'incoming_ringing',
      callId: session.call_id,
      roomId: session.room_id,
      direction: 'incoming',
      peer: session.caller,
      muted: false,
      speakerOn: defaultSpeaker,
      audioRoute: defaultSpeaker ? 'speaker' : 'earpiece',
      localScreenSharing: false,
      localScreenAudioAvailable: false,
      localScreenAudioMuted: false,
      localScreenAudioStatus: 'unavailable',
      remoteScreenSharing: false,
      screenShareOwnerId: null,
      durationSeconds: 0,
      minimized: false,
      error: null,
      notice: null,
    });
    this.tonePlayer.start('incoming');
    this.startRingTimeout();
  }

  public async handleSignalingEvent(ev: CallSignalingEvent): Promise<void> {
    const selfId = this.hooks.getSelfUserId();

    if (ev.type === 'call_ringing') {
      if (this.state.status === 'outgoing_ringing') {
        this.emitState({
          callId: ev.call.call_id,
          roomId: ev.call.room_id,
          peer: ev.call.callee,
        });
      } else if (
        selfId &&
        ev.call.caller.id === selfId &&
        (this.pendingCancelRoomId === ev.call.room_id ||
          this.state.callId !== ev.call.call_id)
      ) {
        // Caller cancelled before call_ringing arrived: immediately cancel the orphaned ring
        if (this.pendingCancelRoomId === ev.call.room_id) {
          this.pendingCancelRoomId = null;
        }
        this.hooks.sendSignal({
          type: 'call_cancel',
          call_id: ev.call.call_id,
        });
      }
      return;
    }

    if (ev.type === 'call_incoming') {
      if (!selfId || ev.call.callee.id !== selfId) return;
      if (this.state.status !== 'idle') {
        // Mutual-invite glare in the same room while our outgoing invite hasn't been assigned a callId yet:
        // do NOT reject with busy — let the server promote the mutual invite via call_accepted!
        if (
          this.state.status === 'outgoing_ringing' &&
          this.state.roomId === ev.call.room_id &&
          this.state.callId === null
        ) {
          return;
        }
        if (this.state.callId !== ev.call.call_id) {
          this.hooks.sendSignal({
            type: 'call_reject',
            call_id: ev.call.call_id,
            reason: 'busy',
          });
        }
        return;
      }
      this.hydrateIncomingSession(ev.call);
      return;
    }

    if (ev.type === 'call_busy') {
      if (this.state.status === 'outgoing_ringing') {
        const msg =
          ev.reason === 'callee_busy'
            ? 'Peer is currently on another call.'
            : 'You already have an active call.';
        await this.cleanupCall(undefined, msg);
      }
      return;
    }

    if (ev.type === 'call_answered_elsewhere') {
      if (this.state.callId === ev.call_id) {
        await this.cleanupCall('Call answered on another device.');
      }
      return;
    }

    if (ev.type === 'call_accepted') {
      const isGlareAcceptance =
        this.state.status === 'outgoing_ringing' &&
        this.state.callId === null &&
        this.state.roomId === ev.room_id;
      if (this.state.callId !== ev.call_id && !isGlareAcceptance) return;

      const gen = this.callGeneration;
      this.tonePlayer.stop();
      this.clearRingTimeout();

      const isCaller = ev.call
        ? ev.call.caller.id === selfId
        : this.state.direction === 'outgoing';

      if (isGlareAcceptance && !isCaller) {
        // Promoted as polite callee in deterministic mutual-invite glare resolution
        this.emitState({
          callId: ev.call_id,
          direction: 'incoming',
          status: 'connecting',
          peer: ev.call?.caller ?? this.state.peer,
          error: null,
          notice: null,
        });
        try {
          await this.ensurePeerConnection(gen);
        } catch (err) {
          if (gen !== this.callGeneration) return;
          const msg =
            err instanceof Error
              ? err.message
              : 'Failed to establish encrypted WebRTC voice connection.';
          this.hooks.sendSignal({
            type: 'call_end',
            call_id: ev.call_id,
            reason: 'failed',
          });
          await this.cleanupCall(undefined, msg);
        }
        return;
      }

      if (isCaller) {
        this.emitState({
          callId: ev.call_id,
          direction: 'outgoing',
          status: 'connecting',
          error: null,
          notice: null,
        });
        try {
          await this.ensurePeerConnection(gen);
          if (gen !== this.callGeneration || !this.pc) return;
          await this.createAndSendOffer({ screenShare: false, renegotiate: false });
        } catch (err) {
          if (gen !== this.callGeneration) return;
          const msg =
            err instanceof Error
              ? err.message
              : 'Failed to establish encrypted WebRTC voice connection.';
          this.hooks.sendSignal({
            type: 'call_end',
            call_id: ev.call_id,
            reason: 'failed',
          });
          await this.cleanupCall(undefined, msg);
        }
      }
      return;
    }

    if (ev.type === 'call_offer') {
      if (this.state.callId !== ev.call_id) return;
      const gen = this.callGeneration;
      try {
        const pc = await this.ensurePeerConnection(gen);
        if (gen !== this.callGeneration || this.pc !== pc) return;
        const offerCollision =
          this.makingOffer || pc.signalingState !== 'stable';
        if (offerCollision && !this.isPolitePeer()) {
          // Impolite peer ignores colliding offer during glare
          return;
        }
        if (offerCollision && pc.signalingState !== 'stable') {
          try {
            await pc.setLocalDescription({ type: 'rollback' });
          } catch {
            // Fall through if browser handles implicit rollback in setRemoteDescription
          }
        }
        await pc.setRemoteDescription(ev.sdp);
        await this.flushPendingCandidates();

        // RFC 8829 / Unified Plan fix: if this peer previously shared its screen and stopped,
        // its reused video transceiver still has local direction = 'inactive'. Setting a remote
        // offer with m=video a=sendonly does NOT flip an existing 'inactive' transceiver back to
        // 'recvonly', causing createAnswer() to reply a=inactive (0 video packets sent!).
        // Explicitly align the existing video transceiver direction before createAnswer().
        const offerVideoDir = getSdpVideoDirection(ev.sdp?.sdp);
        const remoteSendingVideo =
          offerVideoDir === 'sendonly' || offerVideoDir === 'sendrecv';
        if (typeof pc.getTransceivers === 'function' && offerVideoDir) {
          for (const transceiver of pc.getTransceivers()) {
            const isVideoTransceiver =
              transceiver.receiver?.track?.kind === 'video' ||
              transceiver.sender?.track?.kind === 'video';
            if (!isVideoTransceiver) continue;
            try {
              if (remoteSendingVideo && !this.state.localScreenSharing) {
                if (transceiver.direction !== 'recvonly') {
                  transceiver.direction = 'recvonly';
                }
              } else if (
                offerVideoDir === 'inactive' &&
                !this.state.localScreenSharing
              ) {
                if (transceiver.direction !== 'inactive') {
                  transceiver.direction = 'inactive';
                }
              }
            } catch {
              // ignore if runtime disallows mutating transceiver direction
            }
          }
        }

        const answer = await pc.createAnswer();
        if (gen !== this.callGeneration || this.pc !== pc) return;
        const tunedAnswer: RTCSessionDescriptionInit = {
          type: answer.type,
          sdp: answer.sdp
            ? tuneSdpForVoicePriority(answer.sdp, {
                includeScreenAudio: Boolean(ev.screen_share || remoteSendingVideo),
              })
            : answer.sdp,
        };
        try {
          await pc.setLocalDescription(tunedAnswer);
        } catch {
          await pc.setLocalDescription(answer);
        }
        const localDesc = pc.localDescription || tunedAnswer;
        this.hooks.sendSignal({
          type: 'call_answer',
          call_id: ev.call_id,
          sdp: {
            type: 'answer',
            sdp: localDesc.sdp || '',
          },
          screen_share: Boolean(ev.screen_share),
          renegotiate: Boolean(ev.renegotiate),
        });

        // When reusing a Unified Plan video transceiver (e.g. Phone shared -> stopped -> Laptop shares),
        // Chromium may reuse the existing receiver track without firing a new pc.ontrack event.
        // Ensure a fresh MediaStream wrapping the live receiver track is attached to the UI.
        if (remoteSendingVideo && !this.state.localScreenSharing) {
          const liveStream = this.findLiveRemoteVideoStream();
          if (liveStream) {
            const track = liveStream.getVideoTracks()[0] ?? null;
            if (track && this.state.remoteScreenPaused) {
              track.enabled = false;
            }
            const freshStream = track ? new MediaStream([track]) : liveStream;
            this.remoteVideoTrack = track;
            this.remoteVideoStreamCache = freshStream;
            this.remoteScreenStream = freshStream;
            this.emitState({ remoteScreenSharing: true });
            this.hooks.onRemoteScreenStream(freshStream);
          }
        }

        this.flushPendingRenegotiation();
      } catch (err) {
        this.emitState({
          notice:
            err instanceof Error
              ? err.message
              : 'Call renegotiation failed.',
        });
      }
      return;
    }

    if (ev.type === 'call_answer') {
      if (this.state.callId !== ev.call_id || !this.pc) return;
      try {
        if (this.pc.signalingState === 'have-local-offer') {
          await this.pc.setRemoteDescription(ev.sdp);
          await this.flushPendingCandidates();
          this.flushPendingRenegotiation();
          // Immediately push a live frame once renegotiation finishes so Android -> Desktop
          // screen sharing renders right away even if the phone screen is static.
          if (this.state.localScreenSharing && this.screenSession?.requestImmediateFrame) {
            this.screenSession.requestImmediateFrame();
            if (this.postAnswerFrameTimer !== null) {
              window.clearTimeout(this.postAnswerFrameTimer);
            }
            const gen = this.callGeneration;
            this.postAnswerFrameTimer = window.setTimeout(() => {
              this.postAnswerFrameTimer = null;
              if (gen === this.callGeneration && this.state.localScreenSharing) {
                this.screenSession?.requestImmediateFrame?.();
              }
            }, 250);
          }
        }
      } catch {
        // Ignore stale answer
      }
      return;
    }

    if (ev.type === 'call_ice') {
      if (this.state.callId !== ev.call_id) return;
      if (!this.pc || !this.pc.remoteDescription) {
        this.pendingRemoteCandidates.push(ev.candidate);
        return;
      }
      try {
        await this.pc.addIceCandidate(ev.candidate);
      } catch {
        // Ignore stale ICE candidate
      }
      return;
    }

    if (ev.type === 'call_screen_state') {
      if (this.state.callId !== ev.call_id) return;
      const sharing = Boolean(ev.sharing);
      if (!sharing) {
        // Ignore any stale/non-owner stop event that does not match the active owner
        if (
          this.state.screenShareOwnerId &&
          this.state.screenShareOwnerId !== ev.from_user_id
        ) {
          return;
        }
        if (this.remoteVideoTrack && this.remoteVideoTrack.readyState === 'live') {
          this.remoteVideoTrack.enabled = true;
        }
        this.remoteScreenStream = null;
        this.hooks.onRemoteScreenStream(null);
        this.emitState({
          remoteScreenSharing: false,
          remoteScreenPaused: false,
          peerViewingPaused: false,
          screenShareOwnerId: null,
        });
        return;
      }

      const ownerId = ev.owner_user_id || ev.from_user_id;
      // If peer authoritatively won the single share slot during a simultaneous tap race,
      // tear down local capture silently without emitting an unauthorized stop signal.
      if (
        ownerId !== selfId &&
        (this.screenSession || this.screenVideoSender || this.state.localScreenSharing)
      ) {
        await this.stopScreenShare(undefined, {
          emitSignal: false,
          renegotiate: false,
        });
      }

      if (this.remoteVideoTrack && this.remoteVideoTrack.readyState === 'live') {
        this.remoteVideoTrack.enabled = true;
      }
      if (!this.remoteScreenStream) {
        // Re-attach reused Unified Plan remote video receiver track on Share #2+
        const restored = this.findLiveRemoteVideoStream();
        if (restored) {
          this.remoteScreenStream = restored;
          this.hooks.onRemoteScreenStream(restored);
        }
      }
      this.emitState({
        remoteScreenSharing: true,
        remoteScreenPaused: false,
        peerViewingPaused: false,
        localScreenSharing: ownerId === selfId ? this.state.localScreenSharing : false,
        screenShareOwnerId: ownerId,
      });
      return;
    }

    if (ev.type === 'call_screen_pause_state') {
      if (this.state.callId !== ev.call_id) return;
      if (!this.state.localScreenSharing) return;
      const paused = Boolean(ev.paused);
      this.emitState({ peerViewingPaused: paused });
      // On Resume, immediately push a fresh live frame so even a static screen updates instantly
      if (!paused) {
        this.screenSession?.requestImmediateFrame?.();
      }
      return;
    }

    if (ev.type === 'call_screen_state_rejected') {
      if (this.state.callId !== ev.call_id) return;
      const ownerId = ev.owner_user_id ?? null;
      if (ev.action === 'start') {
        // Backend atomically rejected our start because peer already owns the single screen share.
        // Tear down our local capture cleanly without emitting call_screen_state(false).
        if (this.screenSession || this.screenVideoSender || this.state.localScreenSharing) {
          await this.stopScreenShare(undefined, {
            emitSignal: false,
            renegotiate: false,
          });
        }
        this.emitState({
          localScreenSharing: false,
          remoteScreenSharing: Boolean(ownerId && ownerId !== selfId),
          screenShareOwnerId: ownerId,
          notice:
            ev.message || 'Another participant is already sharing their screen.',
        });
      } else {
        // Backend rejected an unauthorized stop request — preserve active owner state
        this.emitState({
          screenShareOwnerId: ownerId ?? this.state.screenShareOwnerId,
          notice:
            ev.message ||
            'Only the participant who started screen sharing can stop it.',
        });
      }
      return;
    }

    if (ev.type === 'call_ended') {
      if (ev.history_message && (ev.room_id || ev.history_message.room_id)) {
        this.hooks.onCallHistoryMessage?.(
          ev.room_id || ev.history_message.room_id,
          ev.history_message
        );
      }
      if (this.state.callId && this.state.callId !== ev.call_id) return;
      const reasonMessages: Record<string, string> = {
        declined: 'Call declined.',
        busy: 'Peer is busy.',
        cancelled: 'Call cancelled.',
        no_answer: 'No answer.',
        peer_disconnected: 'Peer disconnected.',
        failed: 'Call connection failed.',
        hangup: 'Call ended.',
      };
      await this.cleanupCall(reasonMessages[ev.reason] || 'Call ended.');
    }
  }

  public async cleanupCall(
    feedbackMessage?: string,
    errorMessage?: string
  ): Promise<void> {
    this.callGeneration += 1;
    this.pcInitPromise = null;
    this.pendingRenegotiation = null;
    this.inFlightScreenShare = false;
    this.tonePlayer.stop();
    this.clearDurationTimer();
    this.clearReconnectTimer();
    this.clearRingTimeout();

    const sessionToStop = this.screenSession;
    this.screenSession = null;
    this.screenVideoSender = null;
    if (this.postAnswerFrameTimer !== null) {
      window.clearTimeout(this.postAnswerFrameTimer);
      this.postAnswerFrameTimer = null;
    }
    await this.detachScreenShareAudio();
    this.localAudioSender = null;
    if (sessionToStop) {
      await sessionToStop.stop().catch(() => {});
    }

    if (this.pc) {
      const pc = this.pc;
      this.pc = null;
      pc.onicecandidate = null;
      pc.ontrack = null;
      pc.oniceconnectionstatechange = null;
      pc.onconnectionstatechange = null;
      try {
        pc.close();
      } catch {
        // ignore
      }
    }

    if (this.localAudioStream) {
      this.localAudioStream.getTracks().forEach((t) => {
        try {
          t.stop();
        } catch {
          // ignore
        }
      });
      this.localAudioStream = null;
      this.localAudioTrack = null;
    }

    this.remoteAudioStream = null;
    this.remoteScreenStream = null;
    this.remoteVideoTrack = null;
    this.remoteVideoStreamCache = null;
    this.pendingRemoteCandidates = [];
    this.makingOffer = false;
    this.iceRestartInFlight = false;

    this.hooks.onRemoteAudioStream(null);
    this.hooks.onRemoteScreenStream(null);

    if (this.audioFocusHandle) {
      try {
        await this.audioFocusHandle.remove();
      } catch {
        // ignore
      }
      this.audioFocusHandle = null;
    }
    if (this.audioRouteHandle) {
      try {
        await this.audioRouteHandle.remove();
      } catch {
        // ignore
      }
      this.audioRouteHandle = null;
    }

    await stopNativeCallAudio();

    this.state = {
      ...createInitialCallState(),
      ...(errorMessage ? { error: errorMessage } : {}),
    };
    this.hooks.onStateChange(this.state);

    if (feedbackMessage) {
      this.hooks.onFeedback?.(feedbackMessage);
    }
  }
}
