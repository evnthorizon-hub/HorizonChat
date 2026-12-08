import React, { useEffect, useRef } from 'react';
import {
  Lock,
  Maximize2,
  Mic,
  MicOff,
  Minimize2,
  MonitorOff,
  MonitorUp,
  Phone,
  PhoneIncoming,
  PhoneOff,
  Volume2,
  Volume1,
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
  onToggleMinimize,
}) => {
  const incomingDialogRef = useRef<HTMLDialogElement | null>(null);
  const remoteAudioRef = useRef<HTMLAudioElement | null>(null);
  const remoteScreenVideoRef = useRef<HTMLVideoElement | null>(null);

  // Attach remote audio stream whenever present
  useEffect(() => {
    const audioEl = remoteAudioRef.current;
    if (!audioEl) return;
    if (audioEl.srcObject !== remoteAudioStream) {
      audioEl.srcObject = remoteAudioStream;
    }
    if (remoteAudioStream && typeof audioEl.play === 'function') {
      audioEl.play().catch(() => {});
    }
  }, [remoteAudioStream]);

  // Attach remote screen-share video stream whenever present
  useEffect(() => {
    const videoEl = remoteScreenVideoRef.current;
    if (!videoEl) return;
    if (videoEl.srcObject !== remoteScreenStream) {
      videoEl.srcObject = remoteScreenStream;
    }
    if (remoteScreenStream && typeof videoEl.play === 'function') {
      videoEl.play().catch(() => {});
    }
  }, [remoteScreenStream, callState.minimized]);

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

  const handleFullscreenScreen = () => {
    const videoEl = remoteScreenVideoRef.current;
    if (videoEl && typeof videoEl.requestFullscreen === 'function') {
      videoEl.requestFullscreen().catch(() => {});
    }
  };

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

      {/* Minimized Floating Active-Call Bar */}
      {isCallVisible && callState.minimized && (
        <div
          data-testid="minimized-call-bar"
          className="fixed inset-x-3 top-[calc(env(safe-area-inset-top,0px)+0.5rem)] z-50 mx-auto flex max-w-xl items-center justify-between gap-2 rounded-2xl border border-violet-400/25 bg-[#121222]/95 px-3 py-2 text-zinc-100 shadow-2xl backdrop-blur-md"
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
          className="fixed inset-0 z-50 flex flex-col justify-between bg-[#07070f]/98 px-4 pb-[calc(env(safe-area-inset-bottom,0px)+1.5rem)] pt-[calc(env(safe-area-inset-top,0px)+1rem)] text-zinc-100 backdrop-blur-xl"
        >
          {/* Top Bar */}
          <div className="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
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
          <div className="mx-auto flex min-h-0 w-full max-w-3xl flex-1 flex-col items-center justify-center gap-4 py-4">
            {/* Local Screen-Share Active Banner */}
            {callState.localScreenSharing && (
              <div
                data-testid="local-screen-share-banner"
                className="flex w-full max-w-md items-center justify-between gap-3 rounded-2xl border border-violet-400/35 bg-violet-500/15 px-3.5 py-2.5 text-xs text-violet-100"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <MonitorUp
                    className="h-4 w-4 shrink-0 text-violet-300"
                    aria-hidden="true"
                  />
                  <span className="truncate font-medium">
                    You are sharing your screen · Voice active
                  </span>
                </div>
                <button
                  type="button"
                  onClick={onToggleScreenShare}
                  data-testid="stop-screen-share-banner-btn"
                  className="shrink-0 rounded-lg bg-violet-600 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-violet-500"
                >
                  Stop
                </button>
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
                data-testid="remote-screen-share-stage"
                className="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden rounded-2xl border border-white/10 bg-black/80"
              >
                <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0e0e1a]/90 px-3 py-2 text-xs">
                  <span className="inline-flex items-center gap-1.5 font-medium text-violet-200">
                    <MonitorUp className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{peerName} is sharing their screen</span>
                  </span>
                  <div className="flex items-center gap-2">
                    <span
                      data-testid="call-status-label"
                      className="font-mono text-[11px] text-emerald-300"
                    >
                      {statusLabel}
                    </span>
                    <button
                      type="button"
                      onClick={handleFullscreenScreen}
                      aria-label="Fullscreen shared screen"
                      className="rounded-lg bg-white/[0.07] p-1 text-zinc-200 hover:bg-white/[0.15]"
                    >
                      <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <video
                  ref={remoteScreenVideoRef}
                  autoPlay
                  playsInline
                  muted
                  data-testid="remote-screen-video"
                  className="h-full max-h-[60vh] w-full flex-1 object-contain"
                />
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
          <div className="mx-auto flex w-full max-w-md items-center justify-around gap-2 rounded-3xl border border-white/[0.08] bg-[#111120]/90 px-3 py-3 shadow-xl">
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
