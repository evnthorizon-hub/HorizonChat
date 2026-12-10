import React, { useEffect, useRef, useState } from 'react';
import {
  Lock,
  Maximize2,
  Mic,
  MicOff,
  Minimize2,
  MonitorOff,
  MonitorUp,
  Pause,
  Phone,
  PhoneIncoming,
  PhoneOff,
  Play,
  RotateCw,
  Volume2,
  Volume1,
  VolumeX,
  WifiOff,
} from 'lucide-react';
import { AvatarBadge } from '../avatars';
import { ActiveCallUiState } from '../types';

interface CallOverlayProps {
  callState: ActiveCallUiState;
  remoteAudioStream: MediaStream | null;
  remoteScreenStream: MediaStream | null;
  onAccept: () => void;
  onReject: () => void;
  onCancel: () => void;
  onEnd: () => void;
  onToggleMute: () => void;
  onToggleSpeaker: () => void;
  onToggleScreenShare: () => void;
  onToggleScreenAudioMute?: () => void;
  onToggleRemoteScreenPause?: () => void;
  onToggleMinimize: (minimized: boolean) => void;
}

function formatDuration(totalSeconds: number): string {
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export const CallOverlay: React.FC<CallOverlayProps> = ({
  callState,
  remoteAudioStream,
  remoteScreenStream,
  onAccept,
  onReject,
  onCancel,
  onEnd,
  onToggleMute,
  onToggleSpeaker,
  onToggleScreenShare,
  onToggleScreenAudioMute,
  onToggleRemoteScreenPause,
  onToggleMinimize,
}) => {
  const incomingDialogRef = useRef<HTMLDialogElement | null>(null);
  const remoteAudioRef = useRef<HTMLAudioElement | null>(null);
  const remoteScreenStageRef = useRef<HTMLDivElement | null>(null);
  const remoteScreenViewportRef = useRef<HTMLDivElement | null>(null);
  const remoteScreenVideoRef = useRef<HTMLVideoElement | null>(null);
  const freezeCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const programmaticDetachRef = useRef(false);
  const wasPausedRef = useRef(false);
  const capturedForPauseRef = useRef(false);
  const [hasFrozenSnapshot, setHasFrozenSnapshot] = useState(false);
  const [awaitingLiveResumeFrame, setAwaitingLiveResumeFrame] = useState(false);
  const [remoteVideoSize, setRemoteVideoSize] = useState<{
    width: number;
    height: number;
  }>({ width: 0, height: 0 });
  const [viewportInfo, setViewportInfo] = useState<{
    width: number;
    height: number;
  }>(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1024,
    height: typeof window !== 'undefined' ? window.innerHeight : 768,
  }));
  const [viewerRotated, setViewerRotated] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [stageBoxSize, setStageBoxSize] = useState<{
    width: number;
    height: number;
  }>({ width: 0, height: 0 });

  // Track viewport orientation & size changes dynamically (phone tilt portrait <-> landscape)
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const syncViewport = () => {
      setViewportInfo({
        width: window.innerWidth,
        height: window.innerHeight,
      });
    };
    window.addEventListener('resize', syncViewport);
    window.addEventListener('orientationchange', syncViewport);
    return () => {
      window.removeEventListener('resize', syncViewport);
      window.removeEventListener('orientationchange', syncViewport);
    };
  }, []);

  // Track fullscreen state and release orientation lock on exit
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onFsChange = () => {
      const fsActive = Boolean(document.fullscreenElement);
      setIsFullscreen(fsActive);
      if (!fsActive) {
        try {
          const orient = screen.orientation as ScreenOrientation & {
            unlock?: () => void;
          };
          orient?.unlock?.();
        } catch {
          // ignore unsupported orientation unlock
        }
      }
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
    };
  }, []);

  // Auto-reset manual rotation when screen share stops or device physically rotates to landscape
  const isViewportLandscape = viewportInfo.width > viewportInfo.height;
  const isCompactLandscape =
    isViewportLandscape && viewportInfo.height <= 560;

  useEffect(() => {
    if (!callState.remoteScreenSharing) {
      setViewerRotated(false);
      setRemoteVideoSize({ width: 0, height: 0 });
    }
  }, [callState.remoteScreenSharing]);

  useEffect(() => {
    if (isViewportLandscape && viewerRotated) {
      setViewerRotated(false);
    }
  }, [isViewportLandscape, viewerRotated]);

  // Measure the video stage container when manually rotated 90deg so swapped dimensions fill cleanly
  useEffect(() => {
    const el = remoteScreenViewportRef.current;
    if (!el || !callState.remoteScreenSharing) return;
    const measure = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setStageBoxSize({ width: rect.width, height: rect.height });
      }
    };
    measure();
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(measure);
      ro.observe(el);
      return () => ro.disconnect();
    }
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [callState.remoteScreenSharing, viewerRotated, viewportInfo.width, viewportInfo.height]);

  // Attach remote audio stream whenever present (strictly independent of screen-share pause/resume)
  useEffect(() => {
    const audioEl = remoteAudioRef.current;
    if (!audioEl) return;
    if (audioEl.srcObject !== remoteAudioStream) {
      audioEl.srcObject = remoteAudioStream;
    }
    if (remoteAudioStream && typeof audioEl.play === 'function') {
      Promise.resolve(audioEl.play()).catch(() => {});
    }
  }, [remoteAudioStream]);

  // Snapshot the exact live video frame onto freezeCanvas BEFORE disabling the WebRTC track,
  // preventing black/partial/torn frames when pausing on Android hardware decoders.
  const captureFrozenFrame = (): boolean => {
    const videoEl = remoteScreenVideoRef.current;
    const freezeCanvas = freezeCanvasRef.current;
    if (
      !videoEl ||
      !freezeCanvas ||
      videoEl.videoWidth <= 0 ||
      videoEl.videoHeight <= 0
    ) {
      return false;
    }
    try {
      const w = videoEl.videoWidth;
      const h = videoEl.videoHeight;
      freezeCanvas.width = w;
      freezeCanvas.height = h;
      const ctx = freezeCanvas.getContext('2d', { alpha: false }) || freezeCanvas.getContext('2d');
      if (!ctx) return false;
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(videoEl, 0, 0, w, h);
      capturedForPauseRef.current = true;
      setHasFrozenSnapshot(true);
      return true;
    } catch {
      return false;
    }
  };

  const handlePauseResumeClick = () => {
    if (!callState.remoteScreenPaused) {
      // Capture exact live frame synchronously BEFORE remoteVideoTrack.enabled = false runs
      captureFrozenFrame();
    }
    onToggleRemoteScreenPause?.();
  };

  // Manage zero-backlog screen-share Pause/Resume:
  // - On Pause: snapshot the current live frame onto freezeCanvas, explicitly pause + detach +
  //   reset videoEl (and hide it via display:none) so Android Chromium WebView destroys the
  //   hardware video overlay surface completely (zero split-frame / partial-playback bleeding).
  // - On Resume: re-attach remoteScreenStream cleanly to get a fresh live media clock & immediately
  //   paint the latest live frame, keeping the opaque snapshot visible until the first live frame arrives.
  useEffect(() => {
    const videoEl = remoteScreenVideoRef.current;
    const isPaused = Boolean(callState.remoteScreenPaused);
    const prevPaused = wasPausedRef.current;
    wasPausedRef.current = isPaused;

    if (!callState.remoteScreenSharing || !remoteScreenStream) {
      if (videoEl) {
        programmaticDetachRef.current = true;
        try {
          if (typeof videoEl.pause === 'function') {
            videoEl.pause();
          }
        } catch {
          // ignore
        }
        if (videoEl.srcObject !== null) {
          videoEl.srcObject = null;
        }
        programmaticDetachRef.current = false;
      }
      capturedForPauseRef.current = false;
      setHasFrozenSnapshot(false);
      setAwaitingLiveResumeFrame(false);
      return;
    }

    if (!videoEl) return;

    if (isPaused) {
      if (!capturedForPauseRef.current && !prevPaused) {
        captureFrozenFrame();
      }
      // Pause, detach srcObject, and reset the media element so Android hardware video
      // overlays are destroyed completely while voice audio continues live.
      programmaticDetachRef.current = true;
      try {
        if (typeof videoEl.pause === 'function') {
          videoEl.pause();
        }
      } catch {
        // ignore
      }
      if (videoEl.srcObject !== null) {
        videoEl.srcObject = null;
      }
      try {
        if (typeof videoEl.load === 'function') {
          videoEl.load();
        }
      } catch {
        // ignore
      }
      programmaticDetachRef.current = false;
      setAwaitingLiveResumeFrame(false);
      return;
    }

    // Active / Resumed viewing: bind live stream cleanly (fresh sink = instant latest live frame, no catch-up lag)
    capturedForPauseRef.current = false;
    if (prevPaused) {
      setAwaitingLiveResumeFrame(true);
    }
    if (videoEl.srcObject !== remoteScreenStream) {
      videoEl.srcObject = remoteScreenStream;
    }
    if (videoEl.videoWidth > 0 && videoEl.videoHeight > 0) {
      const w = videoEl.videoWidth;
      const h = videoEl.videoHeight;
      setRemoteVideoSize((prev) =>
        prev.width === w && prev.height === h ? prev : { width: w, height: h }
      );
    }
    if (typeof videoEl.play === 'function') {
      Promise.resolve(videoEl.play()).catch(() => {});
    }

    let cancelled = false;
    const clearFreezeOverlay = () => {
      if (cancelled) return;
      setAwaitingLiveResumeFrame(false);
      setHasFrozenSnapshot(false);
    };

    const resumeLiveVideoPlayback = () => {
      if (cancelled || !videoEl || callState.remoteScreenPaused) return;
      if (videoEl.srcObject !== remoteScreenStream) {
        videoEl.srcObject = remoteScreenStream;
      }
      if (videoEl.videoWidth > 0 && videoEl.videoHeight > 0) {
        const w = videoEl.videoWidth;
        const h = videoEl.videoHeight;
        setRemoteVideoSize((prev) =>
          prev.width === w && prev.height === h ? prev : { width: w, height: h }
        );
      }
      if (typeof videoEl.play === 'function') {
        Promise.resolve(videoEl.play()).catch(() => {});
      }
    };

    const onVisibilityChange = () => {
      if (typeof document !== 'undefined' && !document.hidden) {
        resumeLiveVideoPlayback();
      }
    };
    const videoTracks =
      typeof remoteScreenStream.getVideoTracks === 'function'
        ? remoteScreenStream.getVideoTracks()
        : [];
    for (const vt of videoTracks) {
      if (typeof vt.addEventListener === 'function') {
        vt.addEventListener('unmute', resumeLiveVideoPlayback);
      }
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }

    const rVfc = (
      videoEl as HTMLVideoElement & {
        requestVideoFrameCallback?: (cb: () => void) => number;
        cancelVideoFrameCallback?: (id: number) => void;
      }
    ).requestVideoFrameCallback;
    let vfcId: number | null = null;
    if (prevPaused && typeof rVfc === 'function') {
      try {
        vfcId = rVfc.call(videoEl, clearFreezeOverlay);
      } catch {
        // fall back to DOM events
      }
    }
    videoEl.addEventListener('playing', clearFreezeOverlay, { once: true });
    videoEl.addEventListener('loadeddata', clearFreezeOverlay, { once: true });
    // Safety fallback so freeze overlay never lingers if stream frame arrives before listener registration
    const safetyTimer = prevPaused
      ? window.setTimeout(clearFreezeOverlay, 300)
      : null;

    return () => {
      cancelled = true;
      for (const vt of videoTracks) {
        if (typeof vt.removeEventListener === 'function') {
          vt.removeEventListener('unmute', resumeLiveVideoPlayback);
        }
      }
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      videoEl.removeEventListener('playing', clearFreezeOverlay);
      videoEl.removeEventListener('loadeddata', clearFreezeOverlay);
      if (safetyTimer !== null) {
        window.clearTimeout(safetyTimer);
      }
      if (vfcId !== null) {
        const cVfc = (
          videoEl as HTMLVideoElement & {
            cancelVideoFrameCallback?: (id: number) => void;
          }
        ).cancelVideoFrameCallback;
        if (typeof cVfc === 'function') {
          try {
            cVfc.call(videoEl, vfcId);
          } catch {
            // ignore
          }
        }
      }
    };
  }, [
    remoteScreenStream,
    callState.remoteScreenSharing,
    callState.remoteScreenPaused,
    callState.minimized,
  ]);

  // Manage native modal <dialog> for incoming call ring per modern-web-guidance dialog rules
  useEffect(() => {
    const dialog = incomingDialogRef.current;
    if (!dialog) return;
    const isIncoming = callState.status === 'incoming_ringing';
    if (isIncoming && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!isIncoming && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [callState.status]);

  const peerName = callState.peer?.display_name || 'Peer';
  const peerAvatar = callState.peer?.avatar || 'nebula';
  const isCallVisible =
    callState.status !== 'idle' && callState.status !== 'incoming_ringing';
  const canShareScreen =
    callState.status === 'active' || callState.status === 'reconnecting';
  const peerOwnsScreenShare =
    callState.remoteScreenSharing && !callState.localScreenSharing;
  const shareBtnDisabled = !canShareScreen || peerOwnsScreenShare;

  const statusLabel =
    callState.status === 'outgoing_ringing'
      ? 'Calling…'
      : callState.status === 'connecting'
        ? 'Connecting encrypted voice…'
        : callState.status === 'reconnecting'
          ? 'Reconnecting…'
          : formatDuration(callState.durationSeconds);

  const remoteIsLandscape =
    remoteVideoSize.width > 0 &&
    remoteVideoSize.height > 0 &&
    remoteVideoSize.width > remoteVideoSize.height;
  const remoteOrientationLabel =
    remoteVideoSize.width > 0 && remoteVideoSize.height > 0
      ? remoteIsLandscape
        ? 'Landscape'
        : 'Portrait'
      : null;

  const handleSyncVideoDimensions = () => {
    const videoEl = remoteScreenVideoRef.current;
    if (!videoEl) return;
    const w = videoEl.videoWidth || 0;
    const h = videoEl.videoHeight || 0;
    if (w > 0 && h > 0) {
      setRemoteVideoSize((prev) =>
        prev.width === w && prev.height === h ? prev : { width: w, height: h }
      );
    }
  };

  const handleFullscreenScreen = () => {
    const target = remoteScreenStageRef.current || remoteScreenVideoRef.current;
    if (typeof document !== 'undefined' && document.fullscreenElement) {
      document.exitFullscreen?.().catch(() => {});
      return;
    }
    if (target && typeof target.requestFullscreen === 'function') {
      target
        .requestFullscreen()
        .then(() => {
          if (remoteIsLandscape) {
            try {
              const orient = screen.orientation as ScreenOrientation & {
                lock?: (orientation: string) => Promise<void>;
              };
              orient?.lock?.('landscape').catch(() => {});
            } catch {
              // ignore unsupported orientation lock
            }
          }
        })
        .catch(() => {});
    }
  };

  // When manually rotated 90deg in portrait viewport, swap inner box width/height to container's height/width
  const rotatedMediaStyle: React.CSSProperties | undefined =
    viewerRotated && stageBoxSize.width > 0 && stageBoxSize.height > 0
      ? {
          width: `${stageBoxSize.height}px`,
          height: `${stageBoxSize.width}px`,
          maxWidth: 'none',
          maxHeight: 'none',
          transform: 'rotate(90deg)',
        }
      : viewerRotated
        ? {
            transform: 'rotate(90deg)',
          }
        : undefined;

  return (
    <>
      {/* Hidden audio sink for remote WebRTC voice stream */}
      <audio
        ref={remoteAudioRef}
        autoPlay
        playsInline
        data-testid="call-remote-audio"
        className="hidden"
      />

      {/* Incoming Call Modal (<dialog> with closedby="none" + cancel guard so accidental Esc does not silently drop) */}
      <dialog
        ref={incomingDialogRef}
        {...({ closedby: 'none' } as Record<string, unknown>)}
        aria-labelledby="incoming-call-title"
        data-testid="incoming-call-dialog"
        onCancel={(e) => {
          e.preventDefault();
        }}
        className="m-auto w-[calc(100%-1.5rem)] max-w-sm rounded-3xl border border-violet-400/20 bg-[#0d0d18] p-0 text-zinc-100 shadow-2xl shadow-black/70"
      >
        {callState.status === 'incoming_ringing' && (
          <div className="flex flex-col items-center p-6 text-center">
            <div className="mb-3 inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300">
              <PhoneIncoming className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Encrypted Voice Call</span>
            </div>

            <div className="relative my-2">
              <div className="rounded-full p-1 ring-2 ring-violet-400/50">
                <AvatarBadge
                  avatar={peerAvatar}
                  name={peerName}
                  size="lg"
                  showStatus={false}
                />
              </div>
            </div>

            <h1
              id="incoming-call-title"
              className="mt-3 text-lg font-semibold tracking-tight text-white"
            >
              {peerName}
            </h1>
            <p className="mt-1 text-xs text-zinc-400">
              Incoming voice call · DTLS-SRTP encrypted
            </p>

            <div className="mt-6 flex w-full items-center justify-center gap-4">
              <button
                type="button"
                onClick={onReject}
                data-testid="reject-call-btn"
                className="flex flex-1 items-center justify-center gap-2 rounded-2xl border border-rose-500/30 bg-rose-600/20 px-4 py-3 text-sm font-semibold text-rose-200 transition hover:bg-rose-600/35"
              >
                <PhoneOff className="h-4 w-4" aria-hidden="true" />
                <span>Decline</span>
              </button>
              <button
                type="button"
                autoFocus
                onClick={onAccept}
                data-testid="accept-call-btn"
                className="flex flex-1 items-center justify-center gap-2 rounded-2xl bg-emerald-600 px-4 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-950/50 transition hover:bg-emerald-500"
              >
                <Phone className="h-4 w-4" aria-hidden="true" />
                <span>Accept</span>
              </button>
            </div>
          </div>
        )}
      </dialog>

      {/* Minimized Floating Active-Call Bar — positioned below status bar, privacy indicators, and chat header */}
      {isCallVisible && callState.minimized && (
        <div
          data-testid="minimized-call-bar"
          className="safe-minimized-call-bar fixed z-50 mx-auto flex max-w-xl items-center justify-between gap-2 rounded-2xl border border-violet-400/25 bg-[#121222]/95 px-3 py-2 text-zinc-100 shadow-2xl backdrop-blur-md"
        >
          <button
            type="button"
            onClick={() => onToggleMinimize(false)}
            data-testid="expand-call-btn"
            className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
          >
            <AvatarBadge
              avatar={peerAvatar}
              name={peerName}
              size="sm"
              showStatus={false}
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5">
                <span className="truncate text-xs font-semibold text-white">
                  {peerName}
                </span>
                {callState.localScreenSharing && (
                  <span
                    data-testid="screen-share-active-pill"
                    className="rounded-full bg-violet-500/25 px-1.5 py-0.5 text-[10px] font-semibold text-violet-200"
                  >
                    Sharing
                  </span>
                )}
              </div>
              <p className="text-[11px] text-emerald-300">{statusLabel}</p>
            </div>
          </button>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={onToggleMute}
              aria-label={callState.muted ? 'Unmute microphone' : 'Mute microphone'}
              className={`rounded-xl p-2 transition ${
                callState.muted
                  ? 'bg-amber-500/20 text-amber-300'
                  : 'bg-white/[0.08] text-zinc-200'
              }`}
            >
              {callState.muted ? (
                <MicOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Mic className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              onClick={
                callState.status === 'outgoing_ringing' ? onCancel : onEnd
              }
              aria-label="End call"
              className="rounded-xl bg-rose-600 p-2 text-white transition hover:bg-rose-500"
            >
              <PhoneOff className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Full Active / Outgoing Call Overlay */}
      {isCallVisible && !callState.minimized && (
        <section
          aria-label={`Voice call with ${peerName}`}
          data-testid="active-call-overlay"
          data-orientation={isViewportLandscape ? 'landscape' : 'portrait'}
          className={`fixed inset-0 z-50 flex h-[100dvh] w-[100dvw] flex-col justify-between gap-2 bg-[#07070f]/98 text-zinc-100 backdrop-blur-xl ${
            isCompactLandscape
              ? 'safe-call-overlay-compact'
              : 'safe-call-overlay'
          }`}
        >
          {/* Top Bar */}
          <div
            className={`mx-auto flex w-full items-center justify-between gap-3 ${
              callState.remoteScreenSharing ? 'max-w-6xl' : 'max-w-2xl'
            }`}
          >
            <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
              <Lock className="h-3 w-3" aria-hidden="true" />
              <span>DTLS-SRTP Voice</span>
            </div>

            <button
              type="button"
              onClick={() => onToggleMinimize(true)}
              data-testid="minimize-call-btn"
              aria-label="Minimize call view"
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.05] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.1]"
            >
              <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Chat</span>
            </button>
          </div>

          {/* Center Stage: Remote Screen Share OR Voice Call Identity */}
          <div
            className={`mx-auto flex min-h-0 w-full flex-1 flex-col items-center justify-center ${
              callState.remoteScreenSharing
                ? isCompactLandscape
                  ? 'max-w-none gap-1 py-1'
                  : 'max-w-6xl gap-2.5 py-2'
                : isCompactLandscape
                  ? 'max-w-3xl gap-2 overflow-y-auto py-1'
                  : 'max-w-3xl gap-4 overflow-y-auto py-4'
            }`}
          >
            {/* Local Screen-Share Active Banner */}
            {callState.localScreenSharing && (
              <div
                data-testid="local-screen-share-banner"
                className="flex w-full max-w-lg flex-wrap items-center justify-between gap-2 rounded-2xl border border-violet-400/35 bg-violet-500/15 px-3.5 py-2.5 text-xs text-violet-100"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <MonitorUp
                    className="h-4 w-4 shrink-0 text-violet-300"
                    aria-hidden="true"
                  />
                  <span className="truncate font-medium">
                    You are sharing your screen ·{' '}
                    {callState.peerViewingPaused
                      ? `${peerName} paused viewing`
                      : callState.localScreenAudioStatus === 'blocked_by_app'
                        ? 'App blocks audio capture · Mic live'
                        : callState.localScreenAudioAvailable
                          ? callState.localScreenAudioMuted
                            ? 'Screen audio muted'
                            : callState.localScreenAudioStatus === 'silent'
                              ? 'Screen audio ready'
                              : 'Screen audio live'
                          : 'Voice active'}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {callState.localScreenAudioAvailable &&
                    callState.localScreenAudioStatus !== 'blocked_by_app' &&
                    onToggleScreenAudioMute && (
                    <button
                      type="button"
                      onClick={onToggleScreenAudioMute}
                      data-testid="toggle-screen-audio-btn"
                      aria-pressed={callState.localScreenAudioMuted}
                      aria-label={
                        callState.localScreenAudioMuted
                          ? 'Unmute shared screen audio'
                          : 'Mute shared screen audio'
                      }
                      className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium transition ${
                        callState.localScreenAudioMuted
                          ? 'bg-amber-500/25 text-amber-200 hover:bg-amber-500/35'
                          : 'bg-white/[0.12] text-violet-100 hover:bg-white/[0.2]'
                      }`}
                    >
                      {callState.localScreenAudioMuted ? (
                        <VolumeX className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <Volume2 className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      <span>
                        {callState.localScreenAudioMuted ? 'Audio Off' : 'Audio On'}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={onToggleScreenShare}
                    data-testid="stop-screen-share-banner-btn"
                    className="shrink-0 rounded-lg bg-violet-600 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-violet-500"
                  >
                    Stop
                  </button>
                </div>
              </div>
            )}

            {/* Reconnecting / Notice Banner */}
            {callState.notice && (
              <div
                data-testid="call-notice-banner"
                className="flex w-full max-w-md items-center gap-2 rounded-xl border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
              >
                {callState.status === 'reconnecting' && (
                  <WifiOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                )}
                <span>{callState.notice}</span>
              </div>
            )}

            {/* Remote Screen Share Video Stage */}
            {callState.remoteScreenSharing ? (
              <div
                ref={remoteScreenStageRef}
                data-testid="remote-screen-share-stage"
                data-video-orientation={
                  remoteOrientationLabel ? remoteOrientationLabel.toLowerCase() : 'unknown'
                }
                data-viewer-rotated={viewerRotated ? 'true' : 'false'}
                className={`relative flex min-h-0 w-full flex-1 flex-col overflow-hidden rounded-2xl border border-white/10 bg-black ${
                  isFullscreen ? 'safe-fullscreen-stage rounded-none border-0' : ''
                }`}
              >
                <div
                  className={`flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0e0e1a]/90 text-xs ${
                    isCompactLandscape ? 'px-2.5 py-1' : 'px-3 py-2'
                  }`}
                >
                  <span className="inline-flex min-w-0 items-center gap-1.5 font-medium text-violet-200">
                    <MonitorUp className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate">
                      {peerName} is sharing their screen
                    </span>
                    {remoteOrientationLabel && (
                      <span
                        data-testid="remote-screen-orientation-pill"
                        className="hidden rounded-full bg-white/[0.07] px-1.5 py-0.5 text-[10px] font-medium text-zinc-300 sm:inline"
                      >
                        {remoteOrientationLabel}
                      </span>
                    )}
                  </span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <span
                      data-testid="call-status-label"
                      className="font-mono text-[11px] text-emerald-300"
                    >
                      {statusLabel}
                    </span>
                    <button
                      type="button"
                      onClick={handlePauseResumeClick}
                      data-testid="remote-screen-pause-btn"
                      aria-pressed={Boolean(callState.remoteScreenPaused)}
                      aria-label={
                        callState.remoteScreenPaused
                          ? 'Resume live shared screen'
                          : 'Pause shared screen view'
                      }
                      className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium transition ${
                        callState.remoteScreenPaused
                          ? 'bg-amber-500/25 text-amber-200 hover:bg-amber-500/35'
                          : 'bg-white/[0.07] text-zinc-200 hover:bg-white/[0.15]'
                      }`}
                    >
                      {callState.remoteScreenPaused ? (
                        <>
                          <Play className="h-3 w-3" aria-hidden="true" />
                          <span>Resume</span>
                        </>
                      ) : (
                        <>
                          <Pause className="h-3 w-3" aria-hidden="true" />
                          <span>Pause</span>
                        </>
                      )}
                    </button>
                    {!isViewportLandscape && (
                      <button
                        type="button"
                        onClick={() => setViewerRotated((r) => !r)}
                        data-testid="remote-screen-rotate-btn"
                        aria-pressed={viewerRotated}
                        aria-label={
                          viewerRotated
                            ? 'Reset shared screen orientation'
                            : 'Rotate shared screen to landscape'
                        }
                        title={
                          viewerRotated
                            ? 'Reset orientation'
                            : 'Rotate to landscape view'
                        }
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium transition ${
                          viewerRotated
                            ? 'bg-violet-500/30 text-violet-100 hover:bg-violet-500/40'
                            : 'bg-white/[0.07] text-zinc-200 hover:bg-white/[0.15]'
                        }`}
                      >
                        <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleFullscreenScreen}
                      data-testid="remote-screen-fullscreen-btn"
                      aria-label={
                        isFullscreen
                          ? 'Exit fullscreen shared screen'
                          : 'Fullscreen shared screen'
                      }
                      className="rounded-lg bg-white/[0.07] p-1 text-zinc-200 hover:bg-white/[0.15]"
                    >
                      <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <div
                  ref={remoteScreenViewportRef}
                  className="relative flex min-h-0 w-full flex-1 items-center justify-center overflow-hidden bg-black"
                >
                  <video
                    ref={remoteScreenVideoRef}
                    autoPlay
                    playsInline
                    muted
                    data-testid="remote-screen-video"
                    onLoadedMetadata={handleSyncVideoDimensions}
                    onResize={handleSyncVideoDimensions}
                    onPause={() => {
                      // Intercept explicit user pause (e.g. native fullscreen controls) so Chromium
                      // never queues stale frames, while ignoring background/hidden WebView auto-pause
                      // or pre-metadata pauses before live frames have started rendering.
                      const el = remoteScreenVideoRef.current;
                      const isDocHidden =
                        typeof document !== 'undefined' && document.hidden;
                      if (
                        !programmaticDetachRef.current &&
                        !isDocHidden &&
                        !callState.remoteScreenPaused &&
                        remoteScreenStream &&
                        el &&
                        el.readyState >= 2
                      ) {
                        onToggleRemoteScreenPause?.();
                      }
                    }}
                    style={rotatedMediaStyle}
                    className={`h-full w-full max-h-full max-w-full object-contain transition-transform duration-200 ${
                      callState.remoteScreenPaused ? 'hidden' : 'block'
                    }`}
                  />
                  <canvas
                    ref={freezeCanvasRef}
                    data-testid="remote-screen-freeze-canvas"
                    aria-hidden="true"
                    style={rotatedMediaStyle}
                    className={`pointer-events-none h-full w-full max-h-full max-w-full bg-black object-contain ${
                      callState.remoteScreenPaused && hasFrozenSnapshot
                        ? 'block'
                        : awaitingLiveResumeFrame && hasFrozenSnapshot
                          ? 'absolute inset-0 z-10 m-auto block'
                          : 'hidden'
                    }`}
                  />
                  {callState.remoteScreenPaused && (
                    <div
                      data-testid="remote-screen-paused-badge"
                      className="absolute bottom-3 left-1/2 flex -translate-x-1/2 items-center gap-2 rounded-full border border-amber-400/30 bg-[#0c0c16]/90 px-3 py-1.5 text-xs font-medium text-amber-200 shadow-lg backdrop-blur-md"
                    >
                      <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Screen paused · Voice call live</span>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center text-center">
                <div
                  className={`rounded-full p-1.5 ring-2 transition ${
                    callState.status === 'active'
                      ? 'ring-emerald-400/50'
                      : 'ring-violet-400/40'
                  }`}
                >
                  <AvatarBadge
                    avatar={peerAvatar}
                    name={peerName}
                    size="lg"
                    showStatus={false}
                  />
                </div>
                <h1 className="mt-4 text-xl font-semibold tracking-tight text-white">
                  {peerName}
                </h1>
                <p
                  data-testid="call-status-label"
                  className="mt-1.5 font-mono text-sm text-violet-200/90"
                >
                  {statusLabel}
                </p>
                {callState.muted && (
                  <span className="mt-2 inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
                    <MicOff className="h-3 w-3" aria-hidden="true" />
                    <span>Microphone muted</span>
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Bottom Controls (Mute, Speaker/Earpiece, Share Screen, End Call — NO Camera Button) */}
          <div
            className={`mx-auto flex w-full max-w-md items-center justify-around gap-2 rounded-3xl border border-white/[0.08] bg-[#111120]/90 shadow-xl ${
              isCompactLandscape ? 'px-2.5 py-1.5' : 'px-3 py-3'
            }`}
          >
            <button
              type="button"
              onClick={onToggleMute}
              data-testid="call-mute-btn"
              aria-pressed={callState.muted}
              aria-label={callState.muted ? 'Unmute microphone' : 'Mute microphone'}
              className={`flex min-w-[68px] flex-col items-center gap-1 rounded-2xl px-2.5 py-2 text-[11px] font-medium transition ${
                callState.muted
                  ? 'bg-amber-500/20 text-amber-200'
                  : 'bg-white/[0.06] text-zinc-200 hover:bg-white/[0.12]'
              }`}
            >
              {callState.muted ? (
                <MicOff className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Mic className="h-5 w-5" aria-hidden="true" />
              )}
              <span>{callState.muted ? 'Unmute' : 'Mute'}</span>
            </button>

            <button
              type="button"
              onClick={onToggleSpeaker}
              data-testid="call-speaker-btn"
              aria-pressed={callState.speakerOn}
              aria-label={
                callState.speakerOn ? 'Switch to earpiece' : 'Switch to speaker'
              }
              className={`flex min-w-[68px] flex-col items-center gap-1 rounded-2xl px-2.5 py-2 text-[11px] font-medium transition ${
                callState.speakerOn
                  ? 'bg-violet-500/25 text-violet-200'
                  : 'bg-white/[0.06] text-zinc-200 hover:bg-white/[0.12]'
              }`}
            >
              {callState.speakerOn ? (
                <Volume2 className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Volume1 className="h-5 w-5" aria-hidden="true" />
              )}
              <span>
                {callState.audioRoute === 'headset'
                  ? 'Headset'
                  : callState.speakerOn
                    ? 'Speaker'
                    : 'Earpiece'}
              </span>
            </button>

            <button
              type="button"
              disabled={shareBtnDisabled}
              onClick={onToggleScreenShare}
              data-testid="call-screen-share-btn"
              aria-pressed={callState.localScreenSharing}
              title={
                peerOwnsScreenShare
                  ? `${peerName} is currently sharing their screen`
                  : callState.localScreenSharing
                    ? 'Stop screen sharing'
                    : 'Share screen'
              }
              aria-label={
                peerOwnsScreenShare
                  ? `${peerName} is already sharing their screen`
                  : callState.localScreenSharing
                    ? 'Stop screen sharing'
                    : 'Share screen'
              }
              className={`flex min-w-[68px] flex-col items-center gap-1 rounded-2xl px-2.5 py-2 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
                callState.localScreenSharing
                  ? 'bg-violet-600 text-white shadow-md shadow-violet-950/60'
                  : 'bg-white/[0.06] text-zinc-200 hover:bg-white/[0.12]'
              }`}
            >
              {callState.localScreenSharing ? (
                <MonitorOff className="h-5 w-5" aria-hidden="true" />
              ) : (
                <MonitorUp className="h-5 w-5" aria-hidden="true" />
              )}
              <span>{callState.localScreenSharing ? 'Stop Share' : 'Share'}</span>
            </button>

            <button
              type="button"
              onClick={
                callState.status === 'outgoing_ringing' ? onCancel : onEnd
              }
              data-testid="call-end-btn"
              aria-label={
                callState.status === 'outgoing_ringing'
                  ? 'Cancel call'
                  : 'End call'
              }
              className="flex min-w-[68px] flex-col items-center gap-1 rounded-2xl bg-rose-600 px-2.5 py-2 text-[11px] font-semibold text-white transition hover:bg-rose-500"
            >
              <PhoneOff className="h-5 w-5" aria-hidden="true" />
              <span>
                {callState.status === 'outgoing_ringing' ? 'Cancel' : 'End'}
              </span>
            </button>
          </div>
        </section>
      )}
    </>
  );
};
