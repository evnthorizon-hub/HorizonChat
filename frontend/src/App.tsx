import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { App as CapacitorApp } from '@capacitor/app';
import { Capacitor } from '@capacitor/core';
import { PushNotifications } from '@capacitor/push-notifications';
import QRCode from 'qrcode';
import {
  ArrowLeft,
  Ban,
  Check,
  CheckCheck,
  Copy,
  EllipsisVertical,
  Film,
  Home,
  ImagePlus,
  Info,
  KeyRound,
  Lock,
  MessageSquarePlus,
  Mic,
  Pause,
  Phone,
  PhoneIncoming,
  PhoneMissed,
  PhoneOff,
  PhoneOutgoing,
  Play,
  Plus,
  QrCode,
  Reply,
  SendHorizontal,
  ShieldAlert,
  ShieldCheck,
  Smile,
  SmilePlus,
  Sparkles,
  Sticker,
  Trash2,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import {
  API_BASE_URL,
  approveDeviceLink,
  buildRoomWebSocketUrl,
  buildUserWebSocketUrl,
  claimPeerPreKeyBundle,
  clearStoredAccessKey,
  clearStoredToken,
  completeDeviceLink,
  createRoom,
  deleteConversation,
  deleteRoomMessage,
  fetchActiveCall,
  fetchDeviceLinkRequest,
  fetchPreKeyStatus,
  fetchRoomMessages,
  fetchRooms,
  fetchSessionDevices,
  fetchVapidPublicKey,
  getStoredAccessKey,
  getWebSocketProtocols,
  initDeviceLink,
  initOrRestoreSession,
  isAccessKeyRequiredError,
  isNetworkOrTimeoutError,
  joinRoomByCode,
  loadPersistedActiveRoomId,
  loadPersistedRoomMessages,
  loadPersistedRooms,
  loadPersistedUserSnapshot,
  registerPublicKey,
  registerPushToken,
  registerWebPushSubscription,
  removePersistedRoomSnapshot,
  revokeSessionDevice,
  savePersistedActiveRoomId,
  savePersistedRoomMessages,
  savePersistedRooms,
  savePersistedUserSnapshot,
  setStoredAccessKey,
  toggleMessageReaction,
  unregisterPushToken,
  unregisterWebPushSubscription,
  updateProfile,
  uploadEncryptedImage,
  uploadEncryptedMedia,
  uploadPreKeyBundle,
  urlBase64ToUint8Array,
  WebPushSubscriptionPayload,
} from './api';
import { AvatarBadge } from './avatars';
import { CallOverlay } from './components/CallOverlay';
import {
  createInitialCallState,
  HorizonWebRtcCallController,
} from './callManager';
import { HorizonLogoMark, HorizonStartupSplash } from './components/HorizonBrand';
import {
  CachedDecryptedMessageV2,
  ContentTypeV2,
  DeviceIdentityKeys,
  GifSearchResultItem,
  IdentityRecordV2,
  PeerPreKeyBundle,
  PeerTrustEvaluation,
  PendingDeviceLinkBundleV2,
  StickerDefinition,
  acknowledgeSentMessageV2,
  broadcastCrossTabEvent,
  buildDeviceLinkApprovalPayload,
  bytesToBase64,
  cacheLegacyV1DecryptedMessage,
  computePublicKeyFingerprint,
  dataUrlToRawBytes,
  decryptMessageContent,
  decryptRoomMessageV2,
  deriveSharedRoomKey,
  encryptMessageContent,
  encryptRoomMessageV2,
  evaluatePeerKeyTrust,
  extractAudioMimeFromDataUrl,
  finalizeLinkedDeviceSession,
  formatDeviceLinkPairingCode,
  generateSynthesizedWavBytes,
  getCachedDecryptedMessageV2,
  getCrossTabChannel,
  getOrCreateDeviceKeyPair,
  getPeerMinProtocolVersion,
  getPeerV2UpgradeTimestamp,
  hasActiveMultiDeviceSessionsV2,
  initOrLoadSignalBundle,
  isEncryptedEnvelope,
  isEncryptedEnvelopeV1,
  isEncryptedEnvelopeV2,
  isSignalStorageError,
  isValidImageMagicBytes,
  normalizeSupportedAudioMime,
  parseDecryptedGifPayload,
  parseDecryptedImagePayload,
  parseDecryptedStickerPayload,
  parseDecryptedVoicePayload,
  parseDeviceLinkPairingCode,
  parseRatchetEnvelopeHeader,
  preparePendingDeviceLinkState,
  purgeDeletedMessageFromCacheV2,
  purgeRoomMessagesCacheV2,
  selectSupportedAudioMimeType,
  setPeerKeyTrustDecision,
  signDeviceRevocation,
} from './crypto';
import {
  ComposerMediaPicker,
  MediaPickerTab,
} from './components/ComposerMediaPicker';
import { InviteModal } from './components/InviteModal';
import { QrScannerModal } from './components/QrScannerModal';
import { ActiveLinkSessionView, ProfileModal } from './components/ProfileModal';
import {
  HorizonHistoryState,
  NavModalId,
  NavViewId,
  buildDocumentTitle,
  buildNavUrl,
  createNavState,
  isHorizonHistoryState,
  isSameNavTarget,
  parseRoomIdFromLocation,
} from './navigation';
import {
  ActiveCallUiState,
  CallHistoryEventData,
  CallSignalingEvent,
  ChatMessage,
  DecryptedVoiceData,
  Room,
  UserDeviceInfo,
  UserProfile,
  WsIncomingEvent,
} from './types';

const REACTION_EMOJIS = ['👍', '❤️', '😂', '🔥', '😮', '🎉'];

export function parseCallHistoryPayload(
  rawContent: string
): CallHistoryEventData | null {
  if (!rawContent) return null;
  try {
    const parsed = JSON.parse(rawContent) as Record<string, unknown>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      typeof parsed.call_id !== 'string' ||
      typeof parsed.caller_id !== 'string' ||
      typeof parsed.callee_id !== 'string'
    ) {
      return null;
    }
    const rawOutcome = String(parsed.outcome || 'missed');
    const outcome: CallHistoryEventData['outcome'] =
      rawOutcome === 'completed' ||
      rawOutcome === 'missed' ||
      rawOutcome === 'rejected' ||
      rawOutcome === 'cancelled' ||
      rawOutcome === 'failed'
        ? rawOutcome
        : 'missed';
    const rawDur = Number(parsed.duration_seconds);
    return {
      version: typeof parsed.version === 'number' ? parsed.version : 1,
      call_id: parsed.call_id,
      caller_id: parsed.caller_id,
      callee_id: parsed.callee_id,
      outcome,
      reason: typeof parsed.reason === 'string' ? parsed.reason : undefined,
      duration_seconds:
        Number.isFinite(rawDur) && rawDur >= 0 ? Math.floor(rawDur) : 0,
      started_at:
        typeof parsed.started_at === 'string' ? parsed.started_at : undefined,
      answered_at:
        typeof parsed.answered_at === 'string' ? parsed.answered_at : null,
      ended_at: typeof parsed.ended_at === 'string' ? parsed.ended_at : undefined,
    };
  } catch {
    return null;
  }
}

export function formatCallHistoryDuration(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const hrs = Math.floor(safe / 3600);
  const mins = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function describeCallHistoryForUser(
  data: CallHistoryEventData,
  selfUserId: string
): {
  label: string;
  durationLabel: string | null;
  isMissed: boolean;
  isOutgoing: boolean;
  isRejected: boolean;
  previewText: string;
} {
  const isOutgoing = data.caller_id === selfUserId;
  if (data.outcome === 'completed') {
    const dur = formatCallHistoryDuration(data.duration_seconds);
    const label = isOutgoing ? 'Outgoing voice call' : 'Incoming voice call';
    return {
      label,
      durationLabel: dur,
      isMissed: false,
      isOutgoing,
      isRejected: false,
      previewText: `📞 ${label} · ${dur}`,
    };
  }
  if (data.outcome === 'rejected') {
    const label = isOutgoing
      ? data.reason === 'busy'
        ? 'Call busy'
        : 'Call declined'
      : 'Declined voice call';
    return {
      label,
      durationLabel: null,
      isMissed: false,
      isOutgoing,
      isRejected: true,
      previewText: `📞 ${label}`,
    };
  }
  if (data.outcome === 'cancelled') {
    if (isOutgoing) {
      return {
        label: 'Cancelled voice call',
        durationLabel: null,
        isMissed: false,
        isOutgoing: true,
        isRejected: false,
        previewText: '📞 Cancelled voice call',
      };
    }
    return {
      label: 'Missed voice call',
      durationLabel: null,
      isMissed: true,
      isOutgoing: false,
      isRejected: false,
      previewText: '📵 Missed voice call',
    };
  }
  // 'missed' (ring timeout) or unanswered failure
  if (isOutgoing) {
    return {
      label: 'No answer',
      durationLabel: null,
      isMissed: false,
      isOutgoing: true,
      isRejected: false,
      previewText: '📞 No answer',
    };
  }
  return {
    label: 'Missed voice call',
    durationLabel: null,
    isMissed: true,
    isOutgoing: false,
    isRejected: false,
    previewText: '📵 Missed voice call',
  };
}

export function mergeMessagesChronologically(
  existing: ChatMessage[],
  incoming: ChatMessage[]
): ChatMessage[] {
  if (incoming.length === 0) return existing;
  const byId = new Map<string, ChatMessage>();
  const callEventIdByClientKey = new Map<string, string>();
  for (const m of existing) {
    byId.set(m.id, m);
    if (m.message_type === 'call_event' && m.client_msg_id) {
      callEventIdByClientKey.set(m.client_msg_id, m.id);
    }
  }
  for (const m of incoming) {
    let targetId = m.id;
    if (
      m.message_type === 'call_event' &&
      m.client_msg_id &&
      callEventIdByClientKey.has(m.client_msg_id)
    ) {
      targetId = callEventIdByClientKey.get(m.client_msg_id)!;
    }
    const prev = byId.get(targetId);
    if (!prev) {
      byId.set(m.id, m);
      if (m.message_type === 'call_event' && m.client_msg_id) {
        callEventIdByClientKey.set(m.client_msg_id, m.id);
      }
    } else {
      const isDeleted = Boolean(
        m.deleted_for_everyone || prev.deleted_for_everyone
      );
      byId.set(targetId, {
        ...prev,
        ...m,
        id: targetId,
        seq_id:
          typeof m.seq_id === 'number'
            ? m.seq_id
            : prev.seq_id,
        delivered_at: m.delivered_at ?? prev.delivered_at,
        read_at: m.read_at ?? prev.read_at,
        reactions: isDeleted ? [] : (m.reactions ?? prev.reactions),
        deleted_for_everyone: isDeleted,
        deleted_for_everyone_at:
          m.deleted_for_everyone_at ?? prev.deleted_for_everyone_at,
        content: isDeleted ? '' : m.content || prev.content,
        attachment_mime: isDeleted
          ? null
          : (m.attachment_mime ?? prev.attachment_mime),
      });
    }
  }
  const merged = Array.from(byId.values());
  merged.sort((a, b) => {
    const aSeq = typeof a.seq_id === 'number' ? a.seq_id : null;
    const bSeq = typeof b.seq_id === 'number' ? b.seq_id : null;
    if (aSeq !== null && bSeq !== null && aSeq !== bSeq) {
      return aSeq - bSeq;
    }
    const aTs = Date.parse(a.created_at || '') || 0;
    const bTs = Date.parse(b.created_at || '') || 0;
    if (aTs !== bTs) return aTs - bTs;
    return a.id.localeCompare(b.id);
  });
  return merged;
}
const ALLOWED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);
const MAX_IMAGE_SIZE_BYTES = 2 * 1024 * 1024; // 2 MB

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return '';
  }
}

function formatDuration(sec: number): string {
  const total = Math.max(0, Math.round(sec));
  const mins = Math.floor(total / 60);
  const rem = total % 60;
  return `${mins}:${rem.toString().padStart(2, '0')}`;
}

interface VoiceMessagePlayerProps {
  voice: DecryptedVoiceData;
  isMine: boolean;
}

const LONG_PRESS_DURATION_MS = 480;
const LONG_PRESS_MOVE_THRESHOLD_PX = 10;
const MESSAGE_GROUP_WINDOW_MS = 5 * 60 * 1000;

function isInteractiveMessageChild(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(
    target.closest(
      'button, a, audio, video, input, textarea, [role="button"]'
    )
  );
}

const VoiceMessagePlayer: React.FC<VoiceMessagePlayerProps> = ({
  voice,
  isMine,
}) => {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const [playing, setPlaying] = useState(false);
  const [progress, setProgress] = useState(0);
  const [currentTime, setCurrentTime] = useState(0);
  const [playbackError, setPlaybackError] = useState<string | null>(null);
  const fallbackTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (fallbackTimerRef.current) {
        clearInterval(fallbackTimerRef.current);
      }
    };
  }, []);

  const stopPlayback = useCallback(() => {
    if (fallbackTimerRef.current) {
      clearInterval(fallbackTimerRef.current);
      fallbackTimerRef.current = null;
    }
    if (audioRef.current) {
      try {
        if (!audioRef.current.paused) {
          audioRef.current.pause();
        }
        audioRef.current.currentTime = 0;
      } catch {
        // ignore
      }
    }
    setPlaying(false);
    setProgress(0);
    setCurrentTime(0);
  }, []);

  const resolvedMime =
    voice.mimeType ||
    extractAudioMimeFromDataUrl(voice.audioUrl) ||
    'audio/wav';

  const startProgressTimer = (totalMs: number) => {
    if (fallbackTimerRef.current) {
      clearInterval(fallbackTimerRef.current);
    }
    const startedAt = Date.now();
    fallbackTimerRef.current = window.setInterval(() => {
      const audioEl = audioRef.current;
      if (
        audioEl &&
        !audioEl.paused &&
        Number.isFinite(audioEl.duration) &&
        audioEl.duration > 0
      ) {
        const ratio = Math.min(1, audioEl.currentTime / audioEl.duration);
        setProgress(ratio);
        setCurrentTime(audioEl.currentTime);
        if (ratio >= 1 || audioEl.ended) {
          stopPlayback();
        }
        return;
      }
      const elapsed = Date.now() - startedAt;
      const ratio = Math.min(1, elapsed / totalMs);
      setProgress(ratio);
      setCurrentTime(elapsed / 1000);
      if (ratio >= 1) {
        stopPlayback();
      }
    }, 80);
  };

  const togglePlay = async () => {
    if (playing) {
      stopPlayback();
      return;
    }

    setPlaybackError(null);
    const audioEl = audioRef.current;
    if (audioEl?.error) {
      setPlaybackError(
        `Audio format (${resolvedMime}) cannot be decoded on this device.`
      );
      return;
    }

    const totalMs = Math.max(800, voice.duration * 1000);

    if (audioEl && typeof audioEl.play === 'function') {
      try {
        const playPromise = audioEl.play();
        if (playPromise && typeof playPromise.then === 'function') {
          await playPromise;
        }
        setPlaying(true);
        startProgressTimer(totalMs);
      } catch (err) {
        const isJsdomUnimplemented =
          err instanceof Error &&
          (err.name === 'NotImplementedError' ||
            err.message.toLowerCase().includes('not implemented'));
        if (isJsdomUnimplemented) {
          setPlaying(true);
          startProgressTimer(totalMs);
          return;
        }
        stopPlayback();
        setPlaybackError(
          `Unable to play voice message (${resolvedMime} unsupported or blocked by browser).`
        );
      }
    } else {
      setPlaying(true);
      startProgressTimer(totalMs);
    }
  };

  const bars =
    voice.waveform.length > 0 ? voice.waveform : [0.3, 0.6, 0.4, 0.8, 0.5];

  return (
    <div
      data-testid="voice-message-player"
      data-audio-mime={resolvedMime}
      className="flex w-full min-w-[164px] max-w-[236px] flex-col gap-1 py-0.5"
    >
      <div className="flex min-w-0 items-center gap-2 sm:gap-2.5">
        <audio
          ref={audioRef}
          src={voice.audioUrl}
          preload="metadata"
          onEnded={stopPlayback}
          onError={() => {
            stopPlayback();
            setPlaybackError(
              `Audio format (${resolvedMime}) cannot be decoded on this device.`
            );
          }}
        />
        <button
          type="button"
          onClick={togglePlay}
          data-testid="voice-play-btn"
          aria-label={playing ? 'Pause voice message' : 'Play voice message'}
          className={`hc-voice-play-btn flex h-8 w-8 shrink-0 touch-manipulation items-center justify-center rounded-full transition sm:h-9 sm:w-9 ${
            isMine
              ? 'bg-white/20 text-white hover:bg-white/30'
              : 'bg-violet-500/20 text-violet-200 hover:bg-violet-500/30'
          }`}
        >
          {playing ? (
            <Pause className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <Play className="h-3.5 w-3.5 translate-x-0.5" aria-hidden="true" />
          )}
        </button>

        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <div
            data-testid="voice-waveform"
            className="flex h-5 min-w-0 items-center gap-[2px] overflow-hidden"
          >
            {bars.map((peak, idx) => {
              const barRatio = idx / bars.length;
              const active = playing && barRatio <= progress;
              return (
                <span
                  key={idx}
                  style={{ height: `${Math.max(20, Math.round(peak * 100))}%` }}
                  className={`min-w-[2px] max-w-[3.5px] flex-1 rounded-full transition-all duration-100 ${
                    active
                      ? isMine
                        ? 'bg-white'
                        : 'bg-violet-400'
                      : isMine
                        ? 'bg-white/40'
                        : 'bg-zinc-600'
                  }`}
                />
              );
            })}
          </div>
          <div className="flex items-center justify-between gap-2 text-[10px] leading-none font-medium tabular-nums opacity-80">
            <span data-testid="voice-duration" className="font-mono">
              {playing
                ? `${formatDuration(currentTime)} / ${formatDuration(voice.duration)}`
                : formatDuration(voice.duration)}
            </span>
            <span className="shrink-0 text-[9.5px] opacity-85">Voice</span>
          </div>
        </div>
      </div>
      {playbackError && (
        <div
          role="alert"
          data-testid="voice-playback-error"
          className="rounded-lg border border-rose-400/40 bg-rose-950/40 px-2 py-1 text-[10px] text-rose-200"
        >
          {playbackError}
        </div>
      )}
    </div>
  );
};

export const App: React.FC = () => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [deviceKeys, setDeviceKeys] = useState<DeviceIdentityKeys | null>(null);
  const [signalIdentity, setSignalIdentity] = useState<IdentityRecordV2 | null>(
    null
  );
  const [ownFingerprint, setOwnFingerprint] = useState<string>('');
  const [rooms, setRooms] = useState<Room[]>([]);
  const [activeRoomId, setActiveRoomId] = useState<string | null>(null);
  const [rawMessages, setRawMessages] = useState<ChatMessage[]>([]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [activeRoomKey, setActiveRoomKey] = useState<CryptoKey | null>(null);
  const [peerTrust, setPeerTrust] = useState<PeerTrustEvaluation | null>(null);
  const [e2eeError, setE2eeError] = useState<string | null>(null);
  const [roomPreviewMap, setRoomPreviewMap] = useState<Record<string, string>>({});
  const [loadingInit, setLoadingInit] = useState(true);
  const [splashExiting, setSplashExiting] = useState(false);
  const prevLoadingInitRef = useRef(true);
  const [initError, setInitError] = useState<string | null>(null);
  const [initErrorCategory, setInitErrorCategory] = useState<
    'storage' | 'network' | 'unknown' | null
  >(null);
  const [initDiagnostics, setInitDiagnostics] = useState<
    Array<{
      stage: string;
      status: 'ok' | 'error';
      durationMs: number;
      errorCode?: string;
    }>
  >([]);
  const [initStageLabel, setInitStageLabel] = useState<string>(
    'Initializing anonymous identity & local E2EE keys…'
  );
  const [accessKeyRequired, setAccessKeyRequired] = useState(false);
  const [accessKeyInput, setAccessKeyInput] = useState<string>(
    () => getStoredAccessKey() || ''
  );
  const [showAccessKey, setShowAccessKey] = useState(false);
  const [accessKeyError, setAccessKeyError] = useState<string | null>(null);
  const [bootstrapAttempt, setBootstrapAttempt] = useState(0);
  const [cacheBump, setCacheBump] = useState<number>(0);

  // Per-room in-memory decrypted message cache & last seen sequence cursor
  const decryptedMemoryCacheRef = useRef<Map<string, CachedDecryptedMessageV2>>(
    new Map()
  );
  const lastSeenSeqByRoomRef = useRef<Map<string, number>>(new Map());
  const messagesByRoomRef = useRef<Map<string, ChatMessage[]>>(new Map());
  const initialLoadedRoomsRef = useRef<Set<string>>(new Set());
  const historySyncInFlightRef = useRef<Set<string>>(new Set());
  const isOfflineHydratedRef = useRef<boolean>(false);
  const [hasMoreMessagesByRoom, setHasMoreMessagesByRoom] = useState<
    Record<string, boolean>
  >({});
  const [loadingOlderMessages, setLoadingOlderMessages] = useState(false);

  // Room creation & join controls
  const [newRoomName, setNewRoomName] = useState('');
  const [creatingRoom, setCreatingRoom] = useState(false);
  const [joinCodeInput, setJoinCodeInput] = useState('');
  const joinCodeInputRef = useRef<HTMLInputElement | null>(null);
  const [joiningRoom, setJoiningRoom] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);

  // Modals & header/composer/message popovers
  const headerOverflowPopoverId = useId();
  const attachmentPopoverId = useId();
  const messageContextPopoverId = useId();
  const [profileModalOpen, setProfileModalOpen] = useState(false);
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [qrScannerModalOpen, setQrScannerModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [detailsModalOpen, setDetailsModalOpen] = useState(false);
  const [overflowMenuOpen, setOverflowMenuOpen] = useState(false);
  const [attachmentMenuOpen, setAttachmentMenuOpen] = useState(false);
  const [messageContextMenu, setMessageContextMenu] = useState<{
    message: ChatMessage;
    x: number;
    y: number;
    panel: 'actions' | 'react' | 'more';
  } | null>(null);
  const [pendingDeleteEveryoneMsg, setPendingDeleteEveryoneMsg] =
    useState<ChatMessage | null>(null);
  const [pendingDeleteRoom, setPendingDeleteRoom] = useState<Room | null>(null);
  const [deletingInProgress, setDeletingInProgress] = useState(false);

  // One-to-one WebRTC voice calling + in-call screen sharing state
  const [callState, setCallState] = useState<ActiveCallUiState>(() =>
    createInitialCallState()
  );
  const [remoteCallAudioStream, setRemoteCallAudioStream] =
    useState<MediaStream | null>(null);
  const [remoteCallScreenStream, setRemoteCallScreenStream] =
    useState<MediaStream | null>(null);
  const callControllerRef = useRef<HorizonWebRtcCallController | null>(null);
  const userWsRef = useRef<WebSocket | null>(null);
  const callStateRef = useRef<ActiveCallUiState>(callState);
  callStateRef.current = callState;
  const [copiedOwnFp, setCopiedOwnFp] = useState(false);
  const [copiedPeerFp, setCopiedPeerFp] = useState(false);
  const [copiedDetailsCode, setCopiedDetailsCode] = useState(false);
  const [copiedDetailsSessionId, setCopiedDetailsSessionId] = useState(false);
  const [userDevices, setUserDevices] = useState<UserDeviceInfo[]>([]);
  const [webPushStatus, setWebPushStatus] = useState<
    'unsupported' | 'unconfigured' | 'prompt' | 'enabled' | 'blocked'
  >('unsupported');
  const [webPushBusy, setWebPushBusy] = useState(false);
  const [vapidPublicKey, setVapidPublicKey] = useState<string | null>(null);
  const pendingDeviceLinkRef = useRef<{
    linkId: string;
    linkToken: string;
    pendingBundle: PendingDeviceLinkBundleV2;
  } | null>(null);

  // Messaging, reply, reaction & upload states (per-room unsent drafts preserved across navigation)
  const [draftsByRoom, setDraftsByRoom] = useState<Record<string, string>>({});
  const activeRoomIdRef = useRef<string | null>(null);
  activeRoomIdRef.current = activeRoomId;
  const roomsRef = useRef<Room[]>([]);
  roomsRef.current = rooms;
  const draftMessage = activeRoomId ? draftsByRoom[activeRoomId] || '' : '';
  const draftMessageRef = useRef<string>('');
  draftMessageRef.current = draftMessage;
  const sendingMessageRef = useRef<boolean>(false);
  const setDraftMessage = useCallback(
    (valueOrUpdater: string | ((prev: string) => string)) => {
      const targetRoomId = activeRoomIdRef.current;
      if (!targetRoomId) return;
      const syncNext =
        typeof valueOrUpdater === 'function'
          ? valueOrUpdater(draftMessageRef.current)
          : valueOrUpdater;
      draftMessageRef.current = syncNext;
      setDraftsByRoom((prev) => {
        const current = prev[targetRoomId] || '';
        const nextVal =
          typeof valueOrUpdater === 'function'
            ? valueOrUpdater(current)
            : valueOrUpdater;
        if (nextVal === current) return prev;
        if (!nextVal) {
          const next = { ...prev };
          delete next[targetRoomId];
          return next;
        }
        return { ...prev, [targetRoomId]: nextVal };
      });
    },
    []
  );
  const [replyingTo, setReplyingTo] = useState<ChatMessage | null>(null);
  const [uploadingImage, setUploadingImage] = useState(false);

  // Phase 3: Emoji, GIF, Sticker & Voice Recorder states
  const [composerPopover, setComposerPopover] = useState<MediaPickerTab | null>(
    null
  );
  const composerInputRef = useRef<HTMLTextAreaElement | null>(null);

  const [isRecordingVoice, setIsRecordingVoice] = useState(false);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const isRecordingVoiceRef = useRef<boolean>(false);
  const recordingStartRef = useRef<number>(0);
  const recordingTimerRef = useRef<number | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const recordedChunksRef = useRef<Blob[]>([]);

  const [wsConnected, setWsConnected] = useState(false);
  const [peerTypingName, setPeerTypingName] = useState<string | null>(null);
  const [inlineQrUrl, setInlineQrUrl] = useState<string>('');
  const [copiedInlineCode, setCopiedInlineCode] = useState(false);
  const [mobileShowChat, setMobileShowChat] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const reconnectAttemptsRef = useRef<number>(0);
  const typingTimeoutRef = useRef<number | null>(null);
  const lastTypingSentRef = useRef<number>(0);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const securityDialogRef = useRef<HTMLDialogElement | null>(null);
  const detailsDialogRef = useRef<HTMLDialogElement | null>(null);
  const deleteEveryoneDialogRef = useRef<HTMLDialogElement | null>(null);
  const deleteConversationDialogRef = useRef<HTMLDialogElement | null>(null);
  const overflowPopoverRef = useRef<HTMLDivElement | null>(null);
  const attachmentPopoverRef = useRef<HTMLDivElement | null>(null);
  const messageContextPopoverRef = useRef<HTMLDivElement | null>(null);
  const messageContextAnchorRef = useRef<HTMLSpanElement | null>(null);
  const longPressTimerRef = useRef<number | null>(null);
  const longPressOriginRef = useRef<{ x: number; y: number } | null>(null);
  const longPressTriggeredAtRef = useRef<number>(0);
  const feedbackTimerRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const activeRoom = useMemo(
    () => rooms.find((r) => r.id === activeRoomId) || null,
    [rooms, activeRoomId]
  );

  const messageById = useMemo(() => {
    const map = new Map<string, ChatMessage>();
    for (const m of messages) {
      map.set(m.id, m);
    }
    return map;
  }, [messages]);

  const cleanupVoiceRecording = useCallback(() => {
    isRecordingVoiceRef.current = false;
    if (recordingTimerRef.current) {
      clearInterval(recordingTimerRef.current);
      recordingTimerRef.current = null;
    }
    if (mediaRecorderRef.current) {
      try {
        if (mediaRecorderRef.current.state !== 'inactive') {
          mediaRecorderRef.current.stop();
        }
        mediaRecorderRef.current.stream
          ?.getTracks()
          .forEach((t) => t.stop());
      } catch {
        // ignore
      }
      mediaRecorderRef.current = null;
    }
    if (mediaStreamRef.current) {
      try {
        mediaStreamRef.current.getTracks().forEach((t) => t.stop());
      } catch {
        // ignore
      }
      mediaStreamRef.current = null;
    }
    recordedChunksRef.current = [];
    setIsRecordingVoice(false);
    setRecordingSeconds(0);
  }, []);

  const closeOverflowPopover = useCallback(() => {
    const el = overflowPopoverRef.current;
    if (el && typeof el.hidePopover === 'function') {
      try {
        if (el.matches(':popover-open')) {
          el.hidePopover();
        }
      } catch {
        // ignore if already closed
      }
    }
    setOverflowMenuOpen(false);
  }, []);

  const closeAttachmentPopover = useCallback(() => {
    const el = attachmentPopoverRef.current;
    if (el && typeof el.hidePopover === 'function') {
      try {
        if (el.matches(':popover-open')) {
          el.hidePopover();
        }
      } catch {
        // ignore if already closed
      }
    }
    setAttachmentMenuOpen(false);
  }, []);

  useEffect(() => {
    if (!attachmentMenuOpen) return;
    const el = attachmentPopoverRef.current;
    if (el && typeof el.togglePopover === 'function') return;

    const handleOutsidePointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (el?.contains(target)) return;
      const triggerBtn = document.querySelector(
        '[data-testid="open-attachment-menu-btn"]'
      );
      if (triggerBtn?.contains(target)) return;
      setAttachmentMenuOpen(false);
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setAttachmentMenuOpen(false);
      }
    };
    document.addEventListener('pointerdown', handleOutsidePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('pointerdown', handleOutsidePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [attachmentMenuOpen]);

  const showFeedback = useCallback((message: string) => {
    setActionFeedback(message);
    if (feedbackTimerRef.current) {
      clearTimeout(feedbackTimerRef.current);
    }
    feedbackTimerRef.current = window.setTimeout(() => {
      setActionFeedback(null);
      feedbackTimerRef.current = null;
    }, 3500);
  }, []);

  const cancelLongPress = useCallback(() => {
    if (longPressTimerRef.current) {
      clearTimeout(longPressTimerRef.current);
      longPressTimerRef.current = null;
    }
    longPressOriginRef.current = null;
  }, []);

  const closeMessageContextMenu = useCallback(() => {
    cancelLongPress();
    const el = messageContextPopoverRef.current;
    if (el && typeof el.hidePopover === 'function') {
      try {
        if (el.matches(':popover-open')) {
          el.hidePopover();
        }
      } catch {
        // ignore if already closed
      }
    }
    setMessageContextMenu(null);
  }, [cancelLongPress]);

  const openMessageContextMenu = useCallback(
    (
      msg: ChatMessage,
      clientX: number,
      clientY: number,
      initialPanel: 'actions' | 'react' | 'more' = 'actions'
    ) => {
      cancelLongPress();
      const vw = typeof window !== 'undefined' ? window.innerWidth : 1024;
      const vh = typeof window !== 'undefined' ? window.innerHeight : 768;
      const clampedX = Math.max(8, Math.min(clientX, Math.max(8, vw - 252)));
      const clampedY = Math.max(8, Math.min(clientY, Math.max(8, vh - 196)));
      const resolvedPanel =
        msg.deleted_for_everyone && initialPanel === 'actions'
          ? 'more'
          : initialPanel;
      setMessageContextMenu({
        message: msg,
        x: clampedX,
        y: clampedY,
        panel: resolvedPanel,
      });

      const anchor = messageContextAnchorRef.current;
      const pop = messageContextPopoverRef.current;
      if (anchor) {
        anchor.style.left = `${clampedX}px`;
        anchor.style.top = `${clampedY}px`;
      }
      if (pop) {
        const supportsAnchor =
          typeof CSS !== 'undefined' &&
          typeof CSS.supports === 'function' &&
          CSS.supports('position-area: block-end');
        if (!supportsAnchor) {
          pop.style.left = `${clampedX}px`;
          pop.style.top = `${clampedY}px`;
        } else {
          pop.style.removeProperty('left');
          pop.style.removeProperty('top');
        }
        if (typeof pop.showPopover === 'function') {
          try {
            if (pop.matches(':popover-open')) {
              pop.hidePopover();
            }
            (pop.showPopover as (opts?: { source?: HTMLElement }) => void)(
              anchor ? { source: anchor } : undefined
            );
          } catch {
            try {
              pop.showPopover();
            } catch {
              // ignore in environments without Popover API
            }
          }
        }
      }
    },
    [cancelLongPress]
  );

  useEffect(() => {
    if (!messageContextMenu) return;
    const pop = messageContextPopoverRef.current;
    if (pop && typeof pop.showPopover === 'function') return;

    const onOutside = (e: PointerEvent) => {
      if (Date.now() - longPressTriggeredAtRef.current < 350) return;
      const target = e.target as Node | null;
      if (!target) return;
      if (pop?.contains(target)) return;
      setMessageContextMenu(null);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMessageContextMenu(null);
      }
    };
    document.addEventListener('pointerdown', onOutside);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onOutside);
      document.removeEventListener('keydown', onKey);
    };
  }, [messageContextMenu]);

  // =========================================================================
  // Web Browser History API & Android Capacitor Back/Home Navigation Layer
  // =========================================================================
  const navStateRef = useRef<HorizonHistoryState>(
    createNavState(0, 'home', null, null)
  );
  const ignoreSelfPopDepthRef = useRef<number | null>(null);
  const isApplyingPopstateRef = useRef(false);

  const pushNavState = useCallback(
    (view: NavViewId, roomId: string | null, modal: NavModalId | null) => {
      const target = createNavState(
        navStateRef.current.depth + 1,
        view,
        roomId,
        modal
      );
      if (isSameNavTarget(navStateRef.current, target)) {
        return;
      }
      ignoreSelfPopDepthRef.current = null;
      navStateRef.current = target;
      try {
        window.history.pushState(
          target,
          '',
          buildNavUrl(target.view, target.roomId)
        );
      } catch {
        // Ignore restricted History API environments
      }
    },
    []
  );

  const replaceNavState = useCallback(
    (view: NavViewId, roomId: string | null, modal: NavModalId | null) => {
      const target = createNavState(
        navStateRef.current.depth,
        view,
        roomId,
        modal
      );
      navStateRef.current = target;
      try {
        window.history.replaceState(
          target,
          '',
          buildNavUrl(target.view, target.roomId)
        );
      } catch {
        // Ignore restricted History API environments
      }
    },
    []
  );

  const closeTransientOverlays = useCallback(() => {
    setComposerPopover(null);
    closeOverflowPopover();
    closeAttachmentPopover();
    closeMessageContextMenu();
  }, [closeOverflowPopover, closeAttachmentPopover, closeMessageContextMenu]);

  const closeAllModalsStateOnly = useCallback(() => {
    setProfileModalOpen(false);
    setInviteModalOpen(false);
    setQrScannerModalOpen(false);
    setDetailsModalOpen(false);
    setSecurityModalOpen(false);
    setPendingDeleteEveryoneMsg(null);
    setPendingDeleteRoom(null);
  }, []);

  const openNavModal = useCallback(
    (
      modal: NavModalId,
      options?: {
        replace?: boolean;
        deleteEveryoneMsg?: ChatMessage;
        deleteRoom?: Room;
      }
    ) => {
      closeTransientOverlays();
      if (options?.replace) {
        closeAllModalsStateOnly();
      }
      if (modal === 'profile') setProfileModalOpen(true);
      else if (modal === 'invite') setInviteModalOpen(true);
      else if (modal === 'qr_scanner') setQrScannerModalOpen(true);
      else if (modal === 'details') setDetailsModalOpen(true);
      else if (modal === 'security') setSecurityModalOpen(true);
      else if (modal === 'delete_everyone' && options?.deleteEveryoneMsg) {
        setPendingDeleteEveryoneMsg(options.deleteEveryoneMsg);
      } else if (modal === 'delete_room' && options?.deleteRoom) {
        setPendingDeleteRoom(options.deleteRoom);
      }

      const isRoomScopedModal = modal !== 'profile' && modal !== 'qr_scanner';
      const baseView: NavViewId =
        activeRoomIdRef.current &&
        (navStateRef.current.view === 'chat' || isRoomScopedModal)
          ? 'chat'
          : 'home';
      const baseRoomId = baseView === 'chat' ? activeRoomIdRef.current : null;
      if (options?.replace) {
        replaceNavState(baseView, baseRoomId, modal);
      } else {
        pushNavState(baseView, baseRoomId, modal);
      }
    },
    [
      closeTransientOverlays,
      closeAllModalsStateOnly,
      pushNavState,
      replaceNavState,
    ]
  );

  const closeNavModal = useCallback(
    (modal: NavModalId) => {
      if (modal === 'profile') setProfileModalOpen(false);
      else if (modal === 'invite') setInviteModalOpen(false);
      else if (modal === 'qr_scanner') setQrScannerModalOpen(false);
      else if (modal === 'details') setDetailsModalOpen(false);
      else if (modal === 'security') setSecurityModalOpen(false);
      else if (modal === 'delete_everyone') setPendingDeleteEveryoneMsg(null);
      else if (modal === 'delete_room') setPendingDeleteRoom(null);

      if (isApplyingPopstateRef.current) return;
      if (navStateRef.current.modal !== modal) return;

      if (navStateRef.current.depth > 0) {
        const targetDepth = navStateRef.current.depth - 1;
        ignoreSelfPopDepthRef.current = targetDepth;
        navStateRef.current = createNavState(
          targetDepth,
          navStateRef.current.view,
          navStateRef.current.roomId,
          null
        );
        try {
          window.history.back();
        } catch {
          ignoreSelfPopDepthRef.current = null;
        }
      } else {
        replaceNavState(
          navStateRef.current.view,
          navStateRef.current.roomId,
          null
        );
      }
    },
    [replaceNavState]
  );

  const navigateToRoom = useCallback(
    (roomId: string, options?: { replace?: boolean }) => {
      closeTransientOverlays();
      closeAllModalsStateOnly();
      setActiveRoomId(roomId);
      setMobileShowChat(true);
      if (options?.replace) {
        replaceNavState('chat', roomId, null);
      } else {
        pushNavState('chat', roomId, null);
      }
    },
    [
      closeTransientOverlays,
      closeAllModalsStateOnly,
      pushNavState,
      replaceNavState,
    ]
  );

  const navigateToHome = useCallback(
    (options?: { replace?: boolean }) => {
      closeTransientOverlays();
      closeAllModalsStateOnly();
      setMobileShowChat(false);
      setActiveRoomId(null);
      if (options?.replace) {
        replaceNavState('home', null, null);
      } else {
        pushNavState('home', null, null);
      }
    },
    [
      closeTransientOverlays,
      closeAllModalsStateOnly,
      pushNavState,
      replaceNavState,
    ]
  );

  const handleConversationBackButton = useCallback(() => {
    closeTransientOverlays();
    // Per stack-drill-down guidance: when landed directly on a deep-linked URL at depth 0,
    // never call history.back() (which would exit the browser tab); navigate to Home instead.
    if (navStateRef.current.depth > 0) {
      try {
        window.history.back();
        return;
      } catch {
        // fall through to navigateToHome
      }
    }
    navigateToHome();
  }, [closeTransientOverlays, navigateToHome]);

  // Synchronize Web Browser Back & Forward (`popstate`) — never calls pushState inside popstate
  useEffect(() => {
    const handlePopState = (event: PopStateEvent) => {
      const incoming = event.state;
      if (isHorizonHistoryState(incoming)) {
        if (
          ignoreSelfPopDepthRef.current !== null &&
          incoming.depth === ignoreSelfPopDepthRef.current
        ) {
          ignoreSelfPopDepthRef.current = null;
          navStateRef.current = incoming;
          return;
        }
        ignoreSelfPopDepthRef.current = null;
        isApplyingPopstateRef.current = true;
        try {
          closeTransientOverlays();
          const roomExists =
            incoming.view === 'chat' &&
            Boolean(incoming.roomId) &&
            roomsRef.current.some((r) => r.id === incoming.roomId);

          if (roomExists && incoming.roomId) {
            setActiveRoomId(incoming.roomId);
            setMobileShowChat(true);
            navStateRef.current = incoming;
          } else {
            setMobileShowChat(false);
            setActiveRoomId(null);
            navStateRef.current = createNavState(
              incoming.depth,
              'home',
              null,
              incoming.modal === 'profile' ? 'profile' : null
            );
            if (incoming.view === 'chat' && incoming.roomId && !roomExists) {
              // Stale/deleted room in history: clean URL with replaceState (never pushState)
              try {
                window.history.replaceState(
                  navStateRef.current,
                  '',
                  buildNavUrl('home', null)
                );
              } catch {
                // ignore
              }
            }
          }

          const effectiveModal = navStateRef.current.modal;
          setProfileModalOpen(effectiveModal === 'profile');
          setInviteModalOpen(effectiveModal === 'invite' && roomExists);
          setQrScannerModalOpen(effectiveModal === 'qr_scanner');
          setDetailsModalOpen(effectiveModal === 'details' && roomExists);
          setSecurityModalOpen(effectiveModal === 'security' && roomExists);
          if (effectiveModal !== 'delete_everyone') {
            setPendingDeleteEveryoneMsg(null);
          }
          if (effectiveModal !== 'delete_room') {
            setPendingDeleteRoom(null);
          }
        } finally {
          Promise.resolve().then(() => {
            isApplyingPopstateRef.current = false;
          });
        }
        return;
      }

      // Non-HorizonChat history entry (e.g., initial load before replaceState): derive safely from URL
      ignoreSelfPopDepthRef.current = null;
      isApplyingPopstateRef.current = true;
      try {
        closeTransientOverlays();
        closeAllModalsStateOnly();
        const urlRoomId = parseRoomIdFromLocation();
        if (urlRoomId && roomsRef.current.some((r) => r.id === urlRoomId)) {
          setActiveRoomId(urlRoomId);
          setMobileShowChat(true);
          navStateRef.current = createNavState(0, 'chat', urlRoomId, null);
        } else {
          setMobileShowChat(false);
          setActiveRoomId(null);
          navStateRef.current = createNavState(0, 'home', null, null);
        }
      } finally {
        Promise.resolve().then(() => {
          isApplyingPopstateRef.current = false;
        });
      }
    };

    window.addEventListener('popstate', handlePopState);
    return () => {
      window.removeEventListener('popstate', handlePopState);
    };
  }, [closeTransientOverlays, closeAllModalsStateOnly]);

  // Keep document.title synchronized with active view & modal for browser history clarity
  useEffect(() => {
    const activeModal: NavModalId | null = pendingDeleteEveryoneMsg
      ? 'delete_everyone'
      : pendingDeleteRoom
        ? 'delete_room'
        : securityModalOpen
          ? 'security'
          : inviteModalOpen
            ? 'invite'
            : qrScannerModalOpen
              ? 'qr_scanner'
              : detailsModalOpen
              ? 'details'
              : profileModalOpen
                ? 'profile'
                : null;
    const activeTitle = activeRoom
      ? activeRoom.peer?.display_name || activeRoom.name || 'Private Channel'
      : null;
    const isChatView = Boolean(
      activeRoom &&
        (mobileShowChat ||
          navStateRef.current.view === 'chat' ||
          (typeof window !== 'undefined' && window.innerWidth >= 768))
    );
    document.title = buildDocumentTitle(
      isChatView ? 'chat' : 'home',
      activeTitle,
      activeModal
    );
  }, [
    activeRoom,
    mobileShowChat,
    profileModalOpen,
    inviteModalOpen,
    qrScannerModalOpen,
    detailsModalOpen,
    securityModalOpen,
    pendingDeleteEveryoneMsg,
    pendingDeleteRoom,
  ]);

  // Android (Capacitor) Hardware/System Back Button Handler (single listener, zero leaks)
  const androidBackHandlerRef = useRef<() => void>(() => {});
  androidBackHandlerRef.current = () => {
    // 0. If full voice-call overlay is open, minimize to top bar rather than dropping call
    const currentCall = callStateRef.current;
    if (
      currentCall.status !== 'idle' &&
      currentCall.status !== 'incoming_ringing' &&
      !currentCall.minimized
    ) {
      callControllerRef.current?.setMinimized(true);
      return;
    }
    // 1. Close topmost destructive confirmation dialog first
    if (pendingDeleteEveryoneMsg) {
      closeNavModal('delete_everyone');
      return;
    }
    if (pendingDeleteRoom) {
      closeNavModal('delete_room');
      return;
    }
    // 2. Close topmost open popover / menu / picker
    if (messageContextMenu) {
      closeMessageContextMenu();
      return;
    }
    if (overflowMenuOpen) {
      closeOverflowPopover();
      return;
    }
    if (attachmentMenuOpen) {
      closeAttachmentPopover();
      return;
    }
    if (composerPopover) {
      setComposerPopover(null);
      return;
    }
    // 3. Close topmost open modal dialog
    if (securityModalOpen) {
      closeNavModal('security');
      return;
    }
    if (inviteModalOpen) {
      closeNavModal('invite');
      return;
    }
    if (qrScannerModalOpen) {
      closeNavModal('qr_scanner');
      return;
    }
    if (detailsModalOpen) {
      closeNavModal('details');
      return;
    }
    if (profileModalOpen) {
      closeNavModal('profile');
      return;
    }
    // 4. Navigate from an open conversation back to the chat list (Home)
    const isViewingConversation =
      mobileShowChat ||
      (activeRoomId !== null &&
        typeof window !== 'undefined' &&
        window.innerWidth >= 768);
    if (isViewingConversation) {
      handleConversationBackButton();
      return;
    }
    // 5. Already at root screen with no dismissible UI open -> exit Android app cleanly
    CapacitorApp.exitApp().catch(() => {});
  };

  useEffect(() => {
    if (!Capacitor.isNativePlatform()) return;
    let disposed = false;
    let listenerHandle: { remove: () => Promise<void> } | null = null;

    CapacitorApp.addListener('backButton', () => {
      androidBackHandlerRef.current();
    })
      .then((handle) => {
        if (disposed) {
          handle.remove().catch(() => {});
        } else {
          listenerHandle = handle;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (listenerHandle) {
        listenerHandle.remove().catch(() => {});
        listenerHandle = null;
      }
    };
  }, []);

  useEffect(() => {
    setReplyingTo(null);
    setComposerPopover(null);
    if (!isApplyingPopstateRef.current) {
      setDetailsModalOpen(false);
      setPendingDeleteEveryoneMsg(null);
      setPendingDeleteRoom(null);
    }
    closeOverflowPopover();
    closeAttachmentPopover();
    closeMessageContextMenu();
    cleanupVoiceRecording();
  }, [
    activeRoomId,
    cleanupVoiceRecording,
    closeOverflowPopover,
    closeAttachmentPopover,
    closeMessageContextMenu,
  ]);

  useEffect(() => {
    const dialog = securityDialogRef.current;
    if (!dialog) return;
    if (securityModalOpen && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!securityModalOpen && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [securityModalOpen]);

  useEffect(() => {
    const dialog = detailsDialogRef.current;
    if (!dialog) return;
    if (detailsModalOpen && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!detailsModalOpen && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [detailsModalOpen]);

  useEffect(() => {
    const dialog = detailsDialogRef.current;
    if (
      !dialog ||
      typeof HTMLDialogElement === 'undefined' ||
      'closedBy' in HTMLDialogElement.prototype
    ) {
      return;
    }
    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };
    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
    };
    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, [activeRoomId]);

  useEffect(() => {
    const dialog = deleteEveryoneDialogRef.current;
    if (!dialog) return;
    if (pendingDeleteEveryoneMsg && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!pendingDeleteEveryoneMsg && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [pendingDeleteEveryoneMsg]);

  useEffect(() => {
    const dialog = deleteConversationDialogRef.current;
    if (!dialog) return;
    if (pendingDeleteRoom && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!pendingDeleteRoom && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [pendingDeleteRoom]);

  useEffect(() => {
    if (
      typeof HTMLDialogElement === 'undefined' ||
      'closedBy' in HTMLDialogElement.prototype
    ) {
      return;
    }
    const dialogs = [
      deleteEveryoneDialogRef.current,
      deleteConversationDialogRef.current,
    ].filter(Boolean) as HTMLDialogElement[];
    const cleanups: Array<() => void> = [];
    for (const dialog of dialogs) {
      const isOutside = (e: PointerEvent) => {
        const r = dialog.getBoundingClientRect();
        return (
          e.clientX < r.left ||
          e.clientX > r.right ||
          e.clientY < r.top ||
          e.clientY > r.bottom
        );
      };
      let pressedOutside = false;
      const onDown = (e: PointerEvent) => {
        pressedOutside = isOutside(e);
      };
      const onUp = (e: PointerEvent) => {
        if (pressedOutside && isOutside(e)) {
          dialog.close();
        }
      };
      dialog.addEventListener('pointerdown', onDown);
      dialog.addEventListener('pointerup', onUp);
      cleanups.push(() => {
        dialog.removeEventListener('pointerdown', onDown);
        dialog.removeEventListener('pointerup', onUp);
      });
    }
    return () => {
      for (const fn of cleanups) fn();
    };
  }, []);

  // Scroll to bottom when messages or typing state changes
  useEffect(() => {
    if (
      messagesEndRef.current &&
      typeof messagesEndRef.current.scrollIntoView === 'function'
    ) {
      messagesEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages.length, peerTypingName, activeRoomId]);

  // Automatically send read receipts when viewing unread peer messages
  useEffect(() => {
    if (!user || !wsConnected || !activeRoomId) return;
    const unreadPeerMsgIds = rawMessages
      .filter((m) => m.sender_id !== user.id && !m.read_at)
      .map((m) => m.id);
    if (unreadPeerMsgIds.length === 0) return;

    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(
        JSON.stringify({
          type: 'read_receipt',
          message_ids: unreadPeerMsgIds,
        })
      );
    }
  }, [rawMessages, user, wsConnected, activeRoomId]);

  // Generate inline QR code when active room has no peer yet
  useEffect(() => {
    if (!activeRoom) {
      setInlineQrUrl('');
      return;
    }
    let active = true;
    const inviteOrigin = API_BASE_URL || window.location.origin;
    const url = `${inviteOrigin}/?join=${encodeURIComponent(activeRoom.invite_code)}`;
    QRCode.toDataURL(url, {
      width: 176,
      margin: 2,
      color: {
        dark: '#f4f4f6',
        light: '#09090f',
      },
    })
      .then((dataUrl) => {
        if (active) setInlineQrUrl(dataUrl);
      })
      .catch(() => {
        if (active) setInlineQrUrl('');
      });
    return () => {
      active = false;
    };
  }, [activeRoom?.id, activeRoom?.invite_code]);

  const upsertRoom = useCallback((updatedRoom: Room) => {
    setRooms((prev) => {
      const idx = prev.findIndex((r) => r.id === updatedRoom.id);
      if (idx === -1) {
        return [updatedRoom, ...prev];
      }
      const next = [...prev];
      next[idx] = updatedRoom;
      return next;
    });
  }, []);

  const userIdRef = useRef<string | null>(null);
  userIdRef.current = user?.id ?? null;

  const updateRoomMessagesCache = useCallback(
    (
      roomId: string,
      updater: (prev: ChatMessage[]) => ChatMessage[]
    ): ChatMessage[] => {
      const uid = userIdRef.current;
      const existing =
        messagesByRoomRef.current.get(roomId) ??
        (uid ? loadPersistedRoomMessages(uid, roomId) : []);
      const next = updater(existing);
      messagesByRoomRef.current.set(roomId, next);
      const maxSeq = next.reduce(
        (acc, m) =>
          typeof m.seq_id === 'number' && m.seq_id > acc ? m.seq_id : acc,
        lastSeenSeqByRoomRef.current.get(roomId) || 0
      );
      if (maxSeq > 0) {
        lastSeenSeqByRoomRef.current.set(roomId, maxSeq);
      }
      if (uid) {
        savePersistedRoomMessages(uid, roomId, next);
      }
      if (activeRoomIdRef.current === roomId) {
        setRawMessages(next);
      }
      return next;
    },
    []
  );

  const reconcileServerRooms = useCallback(
    (serverRooms: Room[], targetUserId: string) => {
      if (!Array.isArray(serverRooms)) return;
      const serverIds = new Set(serverRooms.map((r) => r.id));
      setRooms((prevRooms) => {
        const prevById = new Map(prevRooms.map((r) => [r.id, r]));
        // Remove local snapshots for conversations deleted on another device
        for (const oldRoom of prevRooms) {
          if (!serverIds.has(oldRoom.id)) {
            messagesByRoomRef.current.delete(oldRoom.id);
            initialLoadedRoomsRef.current.delete(oldRoom.id);
            lastSeenSeqByRoomRef.current.delete(oldRoom.id);
            removePersistedRoomSnapshot(targetUserId, oldRoom.id);
          }
        }
        const merged = serverRooms.map((sr) => {
          const prev = prevById.get(sr.id);
          // Preserve live WS online_user_ids for active room if server response is momentarily empty
          if (
            prev &&
            sr.id === activeRoomIdRef.current &&
            prev.online_user_ids.length > sr.online_user_ids.length
          ) {
            return { ...sr, online_user_ids: prev.online_user_ids };
          }
          return sr;
        });
        savePersistedRooms(targetUserId, merged);
        return merged;
      });
      if (
        activeRoomIdRef.current &&
        !serverIds.has(activeRoomIdRef.current)
      ) {
        const fallbackId = serverRooms[0]?.id ?? null;
        setActiveRoomId(fallbackId);
        savePersistedActiveRoomId(targetUserId, fallbackId);
        setMobileShowChat(false);
        const isMobileViewport =
          typeof window !== 'undefined' && window.innerWidth < 768;
        if (fallbackId && !isMobileViewport) {
          replaceNavState('chat', fallbackId, null);
        } else {
          replaceNavState('home', null, null);
        }
      }
    },
    [replaceNavState]
  );

  // Persist rooms list & activeRoomId whenever they change for the current user
  useEffect(() => {
    if (!user?.id) return;
    savePersistedRooms(user.id, rooms);
  }, [user?.id, rooms]);

  useEffect(() => {
    if (!user?.id) return;
    savePersistedActiveRoomId(user.id, activeRoomId);
  }, [user?.id, activeRoomId]);

  const applyLocalMessageDeletion = useCallback(
    (
      roomId: string,
      messageId: string,
      scope: 'me' | 'everyone',
      deletedAt?: string | null
    ) => {
      decryptedMemoryCacheRef.current.delete(`${roomId}:${messageId}`);
      if (user) {
        purgeDeletedMessageFromCacheV2({
          userId: user.id,
          selfDeviceId: user.device_id || 1,
          roomId,
          serverMessageId: messageId,
        }).catch(() => {});
      }

      if (scope === 'me') {
        const filtered = updateRoomMessagesCache(roomId, (prev) =>
          prev.filter((m) => m.id !== messageId)
        );
        const nextLast =
          filtered.length > 0 ? filtered[filtered.length - 1] : null;
        setRooms((rPrev) =>
          rPrev.map((r) =>
            r.id === roomId && r.last_message?.id === messageId
              ? { ...r, last_message: nextLast }
              : r
          )
        );
        if (activeRoomIdRef.current !== roomId) {
          fetchRooms()
            .then((res) => {
              if (res?.rooms && userIdRef.current) {
                reconcileServerRooms(res.rooms, userIdRef.current);
              }
            })
            .catch(() => {});
        }
      } else {
        const effectiveDeletedAt = deletedAt || new Date().toISOString();
        const toTombstone = (m: ChatMessage): ChatMessage => ({
          ...m,
          content: '',
          attachment_mime: null,
          reactions: [],
          deleted_for_everyone: true,
          deleted_for_everyone_at: effectiveDeletedAt,
          decrypted_text: 'This message was deleted',
          decrypted_image_url: undefined,
          decrypted_voice: undefined,
          decrypted_gif: undefined,
          decrypted_sticker: undefined,
          is_encrypted: false,
          decryption_failed: false,
        });

        updateRoomMessagesCache(roomId, (prev) =>
          prev.map((m) => (m.id === messageId ? toTombstone(m) : m))
        );
        setRooms((rPrev) =>
          rPrev.map((r) =>
            r.id === roomId && r.last_message?.id === messageId
              ? { ...r, last_message: toTombstone(r.last_message) }
              : r
          )
        );
        setRoomPreviewMap((prev) => {
          const next = { ...prev };
          const match = rooms.find((r) => r.id === roomId);
          if (match?.last_message?.id === messageId) {
            next[roomId] = 'This message was deleted';
          }
          return next;
        });
      }

      setReplyingTo((prev) => (prev?.id === messageId ? null : prev));
      setMessageContextMenu((prev) =>
        prev?.message.id === messageId ? null : prev
      );
    },
    [user, rooms, updateRoomMessagesCache, reconcileServerRooms]
  );

  const applyLocalConversationDeletion = useCallback(
    (roomId: string) => {
      for (const key of Array.from(decryptedMemoryCacheRef.current.keys())) {
        if (key.startsWith(`${roomId}:`)) {
          decryptedMemoryCacheRef.current.delete(key);
        }
      }
      messagesByRoomRef.current.delete(roomId);
      initialLoadedRoomsRef.current.delete(roomId);
      lastSeenSeqByRoomRef.current.delete(roomId);
      if (user) {
        removePersistedRoomSnapshot(user.id, roomId);
        purgeRoomMessagesCacheV2(user.id, roomId, user.device_id || 1).catch(
          () => {}
        );
      }
      setRoomPreviewMap((prev) => {
        if (!(roomId in prev)) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
      setDraftsByRoom((prev) => {
        if (!(roomId in prev)) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
      setRooms((prev) => {
        const remaining = prev.filter((r) => r.id !== roomId);
        if (user) {
          savePersistedRooms(user.id, remaining);
        }
        if (activeRoomIdRef.current === roomId) {
          const nextRoomId = remaining[0]?.id ?? null;
          setActiveRoomId(nextRoomId);
          setMobileShowChat(false);
          const isMobileViewport =
            typeof window !== 'undefined' && window.innerWidth < 768;
          if (nextRoomId && !isMobileViewport) {
            replaceNavState('chat', nextRoomId, null);
          } else {
            replaceNavState('home', null, null);
          }
          if (nextRoomId) {
            const cachedNext =
              messagesByRoomRef.current.get(nextRoomId) ??
              (user ? loadPersistedRoomMessages(user.id, nextRoomId) : []);
            setRawMessages(cachedNext);
          } else {
            setRawMessages([]);
            setMessages([]);
          }
        }
        return remaining;
      });
    },
    [user, replaceNavState]
  );

  // Subscribe to BroadcastChannel cross-tab cache & deletion updates
  useEffect(() => {
    if (!user) return;
    const ch = getCrossTabChannel(user.id);
    if (!ch) return;
    const onMsg = (ev: MessageEvent) => {
      if (!ev.data) return;
      if (ev.data.type === 'CACHE_UPDATED') {
        setCacheBump((b) => b + 1);
      } else if (ev.data.type === 'MESSAGE_DELETED') {
        applyLocalMessageDeletion(
          ev.data.roomId,
          ev.data.messageId,
          ev.data.scope === 'me' ? 'me' : 'everyone',
          ev.data.deletedAt
        );
      } else if (ev.data.type === 'CONVERSATION_DELETED') {
        applyLocalConversationDeletion(ev.data.roomId);
      }
    };
    ch.addEventListener('message', onMsg);
    return () => {
      ch.removeEventListener('message', onMsg);
    };
  }, [
    user?.id,
    user?.device_id,
    applyLocalMessageDeletion,
    applyLocalConversationDeletion,
  ]);

  // Initialize WebRTC 1-to-1 voice call & screen-sharing controller
  useEffect(() => {
    const controller = new HorizonWebRtcCallController({
      getSelfUserId: () => userIdRef.current,
      sendSignal: (payload) => {
        const userSocket = userWsRef.current;
        if (userSocket && userSocket.readyState === WebSocket.OPEN) {
          userSocket.send(JSON.stringify(payload));
          return true;
        }
        const roomSocket = wsRef.current;
        if (roomSocket && roomSocket.readyState === WebSocket.OPEN) {
          roomSocket.send(JSON.stringify(payload));
          return true;
        }
        return false;
      },
      onStateChange: (nextState) => {
        setCallState(nextState);
        if (nextState.error) {
          setActionError(nextState.error);
        }
      },
      onRemoteAudioStream: (stream) => {
        setRemoteCallAudioStream(stream);
      },
      onRemoteScreenStream: (stream) => {
        setRemoteCallScreenStream(stream);
      },
      onCallHistoryMessage: (roomId, historyMsg) => {
        updateRoomMessagesCache(roomId, (prev) =>
          mergeMessagesChronologically(prev, [historyMsg])
        );
        setRooms((prevRooms) =>
          prevRooms.map((r) =>
            r.id === roomId ? { ...r, last_message: historyMsg } : r
          )
        );
      },
      onFeedback: (msg) => {
        showFeedback(msg);
      },
    });
    callControllerRef.current = controller;

    const onOnline = () => controller.handleNetworkOnline();
    const onOffline = () => controller.handleNetworkOffline();
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);

    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      void controller.cleanupCall();
      if (callControllerRef.current === controller) {
        callControllerRef.current = null;
      }
    };
  }, [showFeedback, updateRoomMessagesCache]);

  // Persistent authenticated /ws/user signaling connection for incoming calls across all screens
  useEffect(() => {
    if (!user?.id) return;
    let cancelled = false;
    let reconnectTimer: number | null = null;
    let heartbeatTimer: number | null = null;
    let attempts = 0;

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (heartbeatTimer !== null) {
        window.clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const syncPendingCall = () => {
      fetchActiveCall()
        .then((res) => {
          if (!cancelled) {
            callControllerRef.current?.reconcileServerActiveCall(res?.call ?? null);
          }
        })
        .catch(() => {});
    };

    const connectUserSignaling = () => {
      if (cancelled) return;
      const protocols = getWebSocketProtocols();
      if (protocols.length < 2) return;
      const wsUrl = buildUserWebSocketUrl();
      let ws: WebSocket;
      try {
        ws = new WebSocket(wsUrl, protocols);
      } catch {
        return;
      }
      userWsRef.current = ws;

      ws.onopen = () => {
        if (cancelled) {
          ws.close();
          return;
        }
        attempts = 0;
        clearTimers();
        heartbeatTimer = window.setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            try {
              ws.send(JSON.stringify({ type: 'ping' }));
            } catch {
              // ignore
            }
          }
        }, 25_000);
        // Flush any queued ICE restart / SDP offer and reconcile any in-progress call with server
        const callCtrl = callControllerRef.current;
        if (callCtrl) {
          callCtrl.handleSignalingConnected();
          if (callCtrl.getState().status !== 'idle') {
            syncPendingCall();
          }
        }
      };

      ws.onmessage = (event) => {
        if (cancelled) return;
        try {
          const data = JSON.parse(event.data) as WsIncomingEvent;
          if (
            data.type === 'call_ringing' ||
            data.type === 'call_incoming' ||
            data.type === 'call_accepted' ||
            data.type === 'call_answered_elsewhere' ||
            data.type === 'call_busy' ||
            data.type === 'call_offer' ||
            data.type === 'call_answer' ||
            data.type === 'call_ice' ||
            data.type === 'call_screen_state' ||
            data.type === 'call_screen_state_rejected' ||
            data.type === 'call_screen_pause_state' ||
            data.type === 'call_ended'
          ) {
            void callControllerRef.current?.handleSignalingEvent(
              data as CallSignalingEvent
            );
          } else if (data.type === 'error' && data.message) {
            setActionError(data.message);
          }
        } catch {
          // ignore malformed event
        }
      };

      ws.onclose = (ev) => {
        if (userWsRef.current === ws) {
          userWsRef.current = null;
        }
        clearTimers();
        if (cancelled || ev.code === 1008) return;
        const delayMs = Math.min(1500 * Math.pow(1.8, attempts), 15_000);
        attempts += 1;
        reconnectTimer = window.setTimeout(() => {
          if (!cancelled) connectUserSignaling();
        }, delayMs);
      };
    };

    connectUserSignaling();

    const onResume = () => {
      if (document.visibilityState === 'visible') {
        syncPendingCall();
        if (!userWsRef.current || userWsRef.current.readyState === WebSocket.CLOSED) {
          connectUserSignaling();
        }
      }
    };
    const onOnline = () => {
      attempts = 0;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      void callControllerRef.current?.resyncNativeAudioRoute();
      if (
        !userWsRef.current ||
        userWsRef.current.readyState === WebSocket.CLOSED ||
        userWsRef.current.readyState === WebSocket.CLOSING
      ) {
        connectUserSignaling();
      } else if (userWsRef.current.readyState === WebSocket.OPEN) {
        callControllerRef.current?.handleSignalingConnected();
        syncPendingCall();
      }
    };
    document.addEventListener('visibilitychange', onResume);
    window.addEventListener('focus', onResume);
    window.addEventListener('online', onOnline);

    return () => {
      cancelled = true;
      clearTimers();
      document.removeEventListener('visibilitychange', onResume);
      window.removeEventListener('focus', onResume);
      window.removeEventListener('online', onOnline);
      if (userWsRef.current) {
        userWsRef.current.onclose = null;
        userWsRef.current.close();
        userWsRef.current = null;
      }
    };
  }, [user?.id]);

  // Register Android FCM push notifications on native Capacitor Android runtime
  useEffect(() => {
    if (!user?.id) return;
    const isNativeAndroid =
      typeof Capacitor?.isNativePlatform === 'function' &&
      Capacitor.isNativePlatform() &&
      typeof Capacitor?.getPlatform === 'function' &&
      Capacitor.getPlatform() === 'android';
    if (!isNativeAndroid) return;

    let cancelled = false;
    const cleanupHandles: Array<{ remove: () => Promise<void> }> = [];

    const triggerClientCatchUp = () => {
      if (cancelled) return;
      fetchRooms()
        .then((res) => {
          if (!cancelled && res?.rooms && userIdRef.current) {
            reconcileServerRooms(res.rooms, userIdRef.current);
          }
        })
        .catch(() => {});
      window.dispatchEvent(new Event('horizonchat:push-wakeup'));
    };

    async function setupAndroidPush() {
      try {
        try {
          await PushNotifications.createChannel({
            id: 'horizonchat_messages',
            name: 'Messages',
            description: 'Generic new message alerts',
            importance: 4,
            visibility: 0,
            vibration: true,
          });
        } catch {
          // Channel creation may be handled natively by MainActivity
        }

        const regHandle = await PushNotifications.addListener(
          'registration',
          (token) => {
            if (cancelled || !token?.value) return;
            registerPushToken(token.value, 'android').catch(() => {});
          }
        );
        cleanupHandles.push(regHandle);

        const recvHandle = await PushNotifications.addListener(
          'pushNotificationReceived',
          () => {
            triggerClientCatchUp();
          }
        );
        cleanupHandles.push(recvHandle);

        const actionHandle = await PushNotifications.addListener(
          'pushNotificationActionPerformed',
          () => {
            PushNotifications.removeAllDeliveredNotifications().catch(() => {});
            triggerClientCatchUp();
          }
        );
        cleanupHandles.push(actionHandle);

        let permStatus = await PushNotifications.checkPermissions();
        if (permStatus.receive === 'prompt') {
          permStatus = await PushNotifications.requestPermissions();
        }
        if (!cancelled && permStatus.receive === 'granted') {
          await PushNotifications.register();
        }
      } catch {
        // Ignore when Google Play Services or google-services.json is not present on device
      }
    }

    setupAndroidPush();

    return () => {
      cancelled = true;
      for (const h of cleanupHandles) {
        h.remove().catch(() => {});
      }
    };
  }, [user?.id, user?.device_id]);

  const extractWebPushPayload = useCallback(
    (sub: PushSubscription | null): WebPushSubscriptionPayload | null => {
      if (!sub || !sub.endpoint) return null;
      const json = typeof sub.toJSON === 'function' ? sub.toJSON() : null;
      const p256dh = json?.keys?.p256dh || '';
      const auth = json?.keys?.auth || '';
      if (!p256dh || !auth) return null;
      return {
        endpoint: sub.endpoint,
        keys: { p256dh, auth },
      };
    },
    []
  );

  const getOrRegisterWebPushServiceWorker =
    useCallback(async (): Promise<ServiceWorkerRegistration | null> => {
      if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
        return null;
      }
      try {
        if (typeof navigator.serviceWorker.getRegistration === 'function') {
          const existing = await navigator.serviceWorker.getRegistration('/');
          if (existing && existing.pushManager) {
            return existing;
          }
        }
        if (typeof navigator.serviceWorker.register === 'function') {
          const reg = await navigator.serviceWorker.register('/sw.js');
          if (reg && reg.pushManager) {
            return reg;
          }
        }
        if (navigator.serviceWorker.ready) {
          return await navigator.serviceWorker.ready;
        }
      } catch {
        // Ignore service worker registration error
      }
      return null;
    }, []);

  // Synchronize PWA Web Push subscription & handle Service Worker notification click/refresh messages
  useEffect(() => {
    if (!user?.id) return;
    const isNativePlatform =
      typeof Capacitor?.isNativePlatform === 'function' &&
      Capacitor.isNativePlatform();
    if (isNativePlatform) {
      setWebPushStatus('unsupported');
      return;
    }

    const supportsWebPush =
      typeof window !== 'undefined' &&
      typeof navigator !== 'undefined' &&
      'serviceWorker' in navigator &&
      'PushManager' in window &&
      typeof Notification !== 'undefined';

    if (!supportsWebPush) {
      setWebPushStatus('unsupported');
      return;
    }

    let cancelled = false;

    const triggerWebPushCatchUp = () => {
      if (cancelled) return;
      fetchRooms()
        .then((res) => {
          if (!cancelled && res?.rooms && userIdRef.current) {
            reconcileServerRooms(res.rooms, userIdRef.current);
          }
        })
        .catch(() => {});
      window.dispatchEvent(new Event('horizonchat:push-wakeup'));
    };

    const onServiceWorkerMessage = (event: MessageEvent) => {
      if (cancelled || !event?.data) return;
      const msgType = event.data.type;
      if (
        msgType === 'HORIZONCHAT_PUSH_CLICK' ||
        msgType === 'HORIZONCHAT_PUSH_RECEIVED'
      ) {
        triggerWebPushCatchUp();
      } else if (msgType === 'HORIZONCHAT_PUSH_SUBSCRIPTION_CHANGED') {
        const subObj = event.data.subscription;
        if (
          subObj?.endpoint &&
          subObj?.keys?.p256dh &&
          subObj?.keys?.auth
        ) {
          registerWebPushSubscription({
            endpoint: subObj.endpoint,
            keys: {
              p256dh: subObj.keys.p256dh,
              auth: subObj.keys.auth,
            },
          })
            .then(() => {
              if (!cancelled) setWebPushStatus('enabled');
            })
            .catch(() => {});
        }
      }
    };

    if (typeof navigator.serviceWorker.addEventListener === 'function') {
      navigator.serviceWorker.addEventListener('message', onServiceWorkerMessage);
    }

    async function initWebPushState() {
      try {
        const vapidRes = await fetchVapidPublicKey();
        if (cancelled) return;
        if (!vapidRes?.web_push_enabled || !vapidRes?.vapid_public_key) {
          setWebPushStatus('unconfigured');
          return;
        }
        setVapidPublicKey(vapidRes.vapid_public_key);

        if (Notification.permission === 'denied') {
          setWebPushStatus('blocked');
          return;
        }

        if (Notification.permission === 'granted') {
          const reg = await getOrRegisterWebPushServiceWorker();
          if (cancelled || !reg?.pushManager) return;
          const existingSub = await reg.pushManager.getSubscription();
          if (cancelled) return;
          const payload = extractWebPushPayload(existingSub);
          if (payload) {
            await registerWebPushSubscription(payload);
            if (!cancelled) setWebPushStatus('enabled');
            return;
          }
        }

        if (!cancelled) {
          setWebPushStatus('prompt');
        }
      } catch {
        // Server does not have VAPID configured or endpoint unreachable in legacy mock
      }
    }

    initWebPushState();

    return () => {
      cancelled = true;
      if (typeof navigator.serviceWorker?.removeEventListener === 'function') {
        navigator.serviceWorker.removeEventListener(
          'message',
          onServiceWorkerMessage
        );
      }
    };
  }, [
    user?.id,
    user?.device_id,
    extractWebPushPayload,
    getOrRegisterWebPushServiceWorker,
  ]);

  const handleToggleWebPush = useCallback(async () => {
    setWebPushBusy(true);
    try {
      if (webPushStatus === 'enabled') {
        const reg = await getOrRegisterWebPushServiceWorker();
        const existingSub = await reg?.pushManager?.getSubscription();
        if (existingSub) {
          try {
            await existingSub.unsubscribe();
          } catch {
            // ignore browser unsubscribe error
          }
        }
        await unregisterWebPushSubscription();
        setWebPushStatus('prompt');
        return;
      }

      if (typeof Notification === 'undefined') {
        throw new Error('Web Notifications API is not available in this browser.');
      }

      let perm = Notification.permission;
      if (perm !== 'granted') {
        perm = await Notification.requestPermission();
      }
      if (perm !== 'granted') {
        setWebPushStatus(perm === 'denied' ? 'blocked' : 'prompt');
        throw new Error(
          'Notification permission was not granted. Allow notifications in browser settings.'
        );
      }

      let resolvedVapidKey = vapidPublicKey;
      if (!resolvedVapidKey) {
        const vapidRes = await fetchVapidPublicKey();
        if (!vapidRes?.vapid_public_key) {
          setWebPushStatus('unconfigured');
          throw new Error('Server VAPID public key is not configured.');
        }
        resolvedVapidKey = vapidRes.vapid_public_key;
        setVapidPublicKey(resolvedVapidKey);
      }

      const reg = await getOrRegisterWebPushServiceWorker();
      if (!reg || !reg.pushManager) {
        throw new Error(
          'Service Worker PushManager is unavailable (on iOS 16.4+, add HorizonChat to your Home Screen first).'
        );
      }

      let sub = await reg.pushManager.getSubscription();
      if (!sub) {
        const appServerKey = urlBase64ToUint8Array(resolvedVapidKey);
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: appServerKey as unknown as BufferSource,
        });
      }

      const payload = extractWebPushPayload(sub);
      if (!payload) {
        throw new Error('Browser did not return valid Web Push P-256 encryption keys.');
      }

      await registerWebPushSubscription(payload);
      setWebPushStatus('enabled');
    } finally {
      setWebPushBusy(false);
    }
  }, [
    webPushStatus,
    vapidPublicKey,
    extractWebPushPayload,
    getOrRegisterWebPushServiceWorker,
  ]);

  // Initialize anonymous session + E2EE keypair + Signal v2 PreKey bundle + load rooms + process ?join=CODE
  useEffect(() => {
    let mounted = true;
    const bootstrapController =
      typeof AbortController !== 'undefined' ? new AbortController() : null;
    const stageLog: Array<{
      stage: string;
      status: 'ok' | 'error';
      durationMs: number;
      errorCode?: string;
    }> = [];
    let lastFailedStage: string | null = null;

    const sanitizeStageErrorCode = (err: unknown): string => {
      if (isSignalStorageError(err)) return err.code;
      if (isAccessKeyRequiredError(err)) return 'access_key_required';
      if (err && typeof err === 'object') {
        const typed = err as { status?: number; isTimeout?: boolean; name?: string };
        if (typed.isTimeout) return 'timeout';
        if (typeof typed.status === 'number') return `http_${typed.status}`;
        if (
          typeof typed.name === 'string' &&
          /^[A-Za-z0-9_.-]{1,40}$/.test(typed.name)
        ) {
          return typed.name;
        }
      }
      return 'error';
    };

    const runInitStage = async <T,>(
      stage: string,
      fn: (signal?: AbortSignal) => Promise<T>,
      timeoutMs: number
    ): Promise<T> => {
      const startedAt = Date.now();
      let timer: ReturnType<typeof setTimeout> | null = null;
      const stageController =
        typeof AbortController !== 'undefined' ? new AbortController() : null;
      const onBootstrapAbort = () => {
        try {
          stageController?.abort();
        } catch {
          // ignore
        }
      };
      if (bootstrapController?.signal) {
        if (bootstrapController.signal.aborted) {
          onBootstrapAbort();
        } else {
          bootstrapController.signal.addEventListener('abort', onBootstrapAbort, {
            once: true,
          });
        }
      }
      try {
        const result = await Promise.race([
          fn(stageController?.signal),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              try {
                stageController?.abort();
              } catch {
                // ignore
              }
              const timeoutErr = new Error(
                `Initialization stage "${stage}" timed out after ${timeoutMs}ms.`
              ) as Error & { isTimeout?: boolean; stage?: string };
              timeoutErr.name = 'InitStageTimeoutError';
              timeoutErr.isTimeout = true;
              timeoutErr.stage = stage;
              reject(timeoutErr);
            }, timeoutMs);
          }),
        ]);
        const durationMs = Date.now() - startedAt;
        stageLog.push({ stage, status: 'ok', durationMs });
        console.info(`[HorizonChat:init] stage=${stage} status=ok durationMs=${durationMs}`);
        return result;
      } catch (stageErr) {
        const durationMs = Date.now() - startedAt;
        const errorCode = sanitizeStageErrorCode(stageErr);
        lastFailedStage = stage;
        stageLog.push({ stage, status: 'error', durationMs, errorCode });
        console.warn(
          `[HorizonChat:init] stage=${stage} status=error durationMs=${durationMs} code=${errorCode}`
        );
        throw stageErr;
      } finally {
        if (timer !== null) clearTimeout(timer);
        if (bootstrapController?.signal) {
          bootstrapController.signal.removeEventListener('abort', onBootstrapAbort);
        }
      }
    };

    async function bootstrap() {
      try {
        setLoadingInit(true);
        setInitError(null);
        setInitErrorCategory(null);
        setInitDiagnostics([]);
        setInitStageLabel('Initializing anonymous identity & local E2EE keys…');
        try {
          if (
            typeof navigator !== 'undefined' &&
            navigator.storage &&
            typeof navigator.storage.persist === 'function'
          ) {
            navigator.storage.persist().catch(() => {});
          }
        } catch {
          // Ignore if StorageManager API is restricted or unavailable
        }
        const sessionData = await runInitStage(
          'session_restore',
          () => initOrRestoreSession(),
          15_000
        );
        if (!mounted) return;
        setAccessKeyRequired(false);
        setAccessKeyError(null);
        let currentUser = sessionData.user;

        const { keys, fp } = await runInitStage(
          'device_keypair',
          async (signal) => {
            const loadedKeys = await getOrCreateDeviceKeyPair(currentUser.id, {
              signal,
            });
            const loadedFp = await computePublicKeyFingerprint(
              loadedKeys.publicKeyBase64
            );
            return { keys: loadedKeys, fp: loadedFp };
          },
          10_000
        );
        if (!mounted) return;
        setDeviceKeys(keys);
        setOwnFingerprint(fp);

        if (
          !currentUser.public_key ||
          ((currentUser.device_id || 1) === 1 &&
            currentUser.public_key !== keys.publicKeyBase64)
        ) {
          const updatedKeyRes = await runInitStage(
            'register_public_key',
            (signal) => registerPublicKey(keys.publicKeyBase64, { signal }),
            15_000
          );
          if (!mounted) return;
          currentUser = { ...currentUser, ...updatedKeyRes.user };
        }

        // Initialize or load E2EE v2 Signal Identity & PreKey bundle (never silently swallow IndexedDB/storage failures)
        const { identity, uploadPayload } = await runInitStage(
          'signal_v2_init',
          (signal) =>
            initOrLoadSignalBundle(currentUser.id, {
              deviceId: currentUser.device_id || 1,
              serverIdentityKey: currentUser.identity_key,
              serverDeviceIdentityKey: currentUser.device_identity_key,
              deviceCertificate: currentUser.device_certificate,
              signal,
            }),
          15_000
        );
        if (!mounted) return;
        setSignalIdentity(identity);

        if (uploadPayload) {
          try {
            const bundleRes = await runInitStage(
              'prekey_bundle_upload',
              (signal) => uploadPreKeyBundle(uploadPayload, { signal }),
              15_000
            );
            if (mounted && bundleRes?.user) {
              currentUser = { ...currentUser, ...bundleRes.user };
            }
          } catch {
            // Non-fatal if test mock or server has v2 disabled; local v2 identity stays intact
          }
        }

        if (!mounted) return;
        isOfflineHydratedRef.current = false;
        savePersistedUserSnapshot(currentUser);
        setUser(currentUser);
        if (currentUser.devices) {
          setUserDevices(currentUser.devices);
        }

        // Hydrate cached rooms immediately so existing conversations are never wiped on slow/flaky networks
        const cachedRooms = loadPersistedRooms(currentUser.id);
        let currentRooms = cachedRooms;
        if (cachedRooms.length > 0) {
          setRooms(cachedRooms);
        }

        try {
          const roomListRes = await runInitStage(
            'load_rooms',
            (signal) => fetchRooms({ signal }),
            15_000
          );
          if (!mounted) return;
          if (Array.isArray(roomListRes?.rooms)) {
            const serverIds = new Set(roomListRes.rooms.map((r) => r.id));
            for (const oldCached of cachedRooms) {
              if (!serverIds.has(oldCached.id)) {
                removePersistedRoomSnapshot(currentUser.id, oldCached.id);
              }
            }
            currentRooms = roomListRes.rooms;
            setRooms(currentRooms);
            savePersistedRooms(currentUser.id, currentRooms);
          }
        } catch {
          // Keep cached conversations visible on transient network failure instead of replacing with []
          if (mounted && cachedRooms.length > 0) {
            setActionError(
              'Unable to refresh conversations right now. Showing saved conversations.'
            );
          }
        }

        const params = new URLSearchParams(window.location.search);
        const joinParam = params.get('join');
        const urlRoomId = parseRoomIdFromLocation();
        if (joinParam && joinParam.trim()) {
          try {
            const joinRes = await runInitStage(
              'join_from_link',
              (signal) => joinRoomByCode(joinParam.trim(), { signal }),
              15_000
            );
            if (!mounted) return;
            const joined = joinRes.room;
            currentRooms = [
              joined,
              ...currentRooms.filter((r) => r.id !== joined.id),
            ];
            setRooms(currentRooms);
            savePersistedRooms(currentUser.id, currentRooms);
            setActiveRoomId(joined.id);
            setMobileShowChat(true);
            replaceNavState('chat', joined.id, null);
          } catch (joinErr) {
            if (mounted) {
              replaceNavState('home', null, null);
              setActionError(
                joinErr instanceof Error
                  ? joinErr.message
                  : 'Could not join room from invite link.'
              );
            }
          }
        } else if (
          urlRoomId &&
          currentRooms.some((r) => r.id === urlRoomId)
        ) {
          // Direct URL load / refresh on `/?room=<id>`: open that exact conversation at depth 0
          setActiveRoomId(urlRoomId);
          setMobileShowChat(true);
          replaceNavState('chat', urlRoomId, null);
        } else {
          const isMobileViewport =
            typeof window !== 'undefined' && window.innerWidth < 768;
          if (currentRooms.length > 0) {
            const lastActiveId = loadPersistedActiveRoomId(currentUser.id);
            const restoredRoom =
              lastActiveId && currentRooms.some((r) => r.id === lastActiveId)
                ? lastActiveId
                : currentRooms[0].id;
            setActiveRoomId(restoredRoom);
            if (!isMobileViewport) {
              replaceNavState('chat', restoredRoom, null);
            } else {
              replaceNavState('home', null, null);
            }
          } else {
            // Seed clean depth-0 root Home history entry (and strip any stale `?room=` query)
            replaceNavState('home', null, null);
          }
        }
        if (mounted) {
          setInitDiagnostics([...stageLog]);
        }
      } catch (err) {
        if (mounted) {
          setInitDiagnostics([...stageLog]);
          if (isAccessKeyRequiredError(err)) {
            const hadStoredKey = Boolean(getStoredAccessKey());
            clearStoredAccessKey();
            setAccessKeyRequired(true);
            setAccessKeyError(
              hadStoredKey
                ? 'Invalid server access key. Please check the invite key and try again.'
                : null
            );
            setInitError(null);
            setInitErrorCategory(null);
          } else if (
            isSignalStorageError(err) ||
            lastFailedStage === 'signal_v2_init' ||
            lastFailedStage === 'device_keypair'
          ) {
            // Local storage / IndexedDB / WebCrypto failure: surface actionable error without clearing keys
            setInitErrorCategory('storage');
            setInitError(
              err instanceof Error
                ? err.message
                : 'Failed to open local E2EE key storage. Your existing identity and chats were preserved.'
            );
          } else {
            // Offline / transient network recovery: restore cached session & conversations without wiping chat history
            const cachedUser = loadPersistedUserSnapshot();
            if (cachedUser) {
              try {
                const { keys, fp, identity } = await runInitStage(
                  'offline_recovery',
                  async (signal) => {
                    const loadedKeys = await getOrCreateDeviceKeyPair(
                      cachedUser.id,
                      { signal }
                    );
                    const loadedFp = await computePublicKeyFingerprint(
                      loadedKeys.publicKeyBase64
                    );
                    const loadedBundle = await initOrLoadSignalBundle(
                      cachedUser.id,
                      {
                        deviceId: cachedUser.device_id || 1,
                        serverIdentityKey: cachedUser.identity_key,
                        serverDeviceIdentityKey: cachedUser.device_identity_key,
                        deviceCertificate: cachedUser.device_certificate,
                        signal,
                      }
                    );
                    return {
                      keys: loadedKeys,
                      fp: loadedFp,
                      identity: loadedBundle.identity,
                    };
                  },
                  15_000
                );
                if (!mounted) return;
                setDeviceKeys(keys);
                setOwnFingerprint(fp);
                setSignalIdentity(identity);
                isOfflineHydratedRef.current = true;
                setUser(cachedUser);
                if (cachedUser.devices) {
                  setUserDevices(cachedUser.devices);
                }
                const cachedRooms = loadPersistedRooms(cachedUser.id);
                setRooms(cachedRooms);
                const offlineUrlRoomId = parseRoomIdFromLocation();
                if (
                  offlineUrlRoomId &&
                  cachedRooms.some((r) => r.id === offlineUrlRoomId)
                ) {
                  setActiveRoomId(offlineUrlRoomId);
                  setMobileShowChat(true);
                  replaceNavState('chat', offlineUrlRoomId, null);
                } else {
                  const isMobileViewport =
                    typeof window !== 'undefined' && window.innerWidth < 768;
                  if (cachedRooms.length > 0) {
                    const lastActiveId = loadPersistedActiveRoomId(
                      cachedUser.id
                    );
                    const restoredRoom =
                      lastActiveId &&
                      cachedRooms.some((r) => r.id === lastActiveId)
                        ? lastActiveId
                        : cachedRooms[0].id;
                    setActiveRoomId(restoredRoom);
                    if (!isMobileViewport) {
                      replaceNavState('chat', restoredRoom, null);
                    } else {
                      replaceNavState('home', null, null);
                    }
                  } else {
                    replaceNavState('home', null, null);
                  }
                }
                setActionError(
                  'Offline — showing saved conversations. Will sync when reconnected.'
                );
                setInitError(null);
                setInitErrorCategory(null);
                setInitDiagnostics([...stageLog]);
                return;
              } catch (offlineErr) {
                setInitDiagnostics([...stageLog]);
                if (isSignalStorageError(offlineErr)) {
                  setInitErrorCategory('storage');
                  setInitError(offlineErr.message);
                  return;
                }
                // Fall through to standard connection error
              }
            }
            setInitErrorCategory(
              isNetworkOrTimeoutError(err) ? 'network' : 'unknown'
            );
            setInitError(
              err instanceof Error
                ? err.message
                : 'Failed to initialize anonymous session.'
            );
          }
        }
      } finally {
        if (mounted) {
          setLoadingInit(false);
        }
      }
    }
    bootstrap();
    return () => {
      mounted = false;
      try {
        bootstrapController?.abort();
      } catch {
        // ignore
      }
    };
  }, [bootstrapAttempt]);

  // App-level reconnect & foreground recovery: retry failed startup or refresh rooms/session
  useEffect(() => {
    const handleAppReconnect = async () => {
      if (
        typeof document !== 'undefined' &&
        document.visibilityState === 'hidden'
      ) {
        return;
      }
      if (!userIdRef.current) {
        if (initError) {
          setBootstrapAttempt((n) => n + 1);
        }
        return;
      }
      const uid = userIdRef.current;
      try {
        if (isOfflineHydratedRef.current) {
          const sessionRes = await initOrRestoreSession();
          if (sessionRes?.user) {
            isOfflineHydratedRef.current = false;
            savePersistedUserSnapshot(sessionRes.user);
            setUser(sessionRes.user);
            setActionError(null);
          }
        }
        const roomListRes = await fetchRooms();
        if (Array.isArray(roomListRes?.rooms)) {
          reconcileServerRooms(roomListRes.rooms, uid);
        }
      } catch {
        // Keep existing rooms intact on transient reconnect failure
      }
    };

    window.addEventListener('online', handleAppReconnect);
    document.addEventListener('visibilitychange', handleAppReconnect);
    return () => {
      window.removeEventListener('online', handleAppReconnect);
      document.removeEventListener('visibilitychange', handleAppReconnect);
    };
  }, [initError, reconcileServerRooms]);

  // Evaluate peer key trust (v2 Identity Key or v1 ECDH SPKI) & derive shared room key
  useEffect(() => {
    let cancelled = false;
    async function computeRoomKeyAndTrust() {
      const peerObj = activeRoom?.peer;
      const hasAnyPeerKey = Boolean(
        peerObj?.identity_key || peerObj?.public_key
      );
      if (!activeRoom || !deviceKeys || !user || !peerObj || !hasAnyPeerKey) {
        setActiveRoomKey(null);
        setPeerTrust(null);
        setE2eeError(null);
        return;
      }
      try {
        const trust = await evaluatePeerKeyTrust(
          user.id,
          activeRoom.id,
          peerObj.id,
          peerObj.public_key || peerObj.identity_key || '',
          {
            selfIdentityKeyV2:
              user.identity_key ||
              signalIdentity?.accountIdentityKeyB64 ||
              signalIdentity?.identityKeyB64,
            peerIdentityKeyV2: peerObj.identity_key,
          }
        );
        if (cancelled) return;
        setPeerTrust(trust);

        if (trust.keyChanged) {
          setActiveRoomKey(null);
          setE2eeError(null);
          return;
        }

        if (peerObj.public_key) {
          const derived = await deriveSharedRoomKey(
            deviceKeys.privateKey,
            peerObj.public_key,
            activeRoom.id
          );
          if (!cancelled) {
            setActiveRoomKey(derived);
            setE2eeError(null);
          }
        } else {
          setActiveRoomKey(null);
          setE2eeError(null);
        }
      } catch {
        if (!cancelled) {
          setActiveRoomKey(null);
          setPeerTrust(null);
          setE2eeError('Invalid peer encryption key.');
        }
      }
    }
    computeRoomKeyAndTrust();
    return () => {
      cancelled = true;
    };
  }, [
    activeRoom?.id,
    activeRoom?.peer?.id,
    activeRoom?.peer?.public_key,
    activeRoom?.peer?.identity_key,
    deviceKeys,
    signalIdentity?.identityKeyB64,
    user?.id,
    user?.identity_key,
  ]);

  const handleToggleVerifyPeerKey = async () => {
    const peerObj = activeRoom?.peer;
    if (
      !activeRoom ||
      !peerObj ||
      (!peerObj.public_key && !peerObj.identity_key) ||
      !user ||
      !deviceKeys
    ) {
      return;
    }
    const nextVerified = !(peerTrust?.verified && !peerTrust.keyChanged);
    const updatedTrust = await setPeerKeyTrustDecision(
      user.id,
      activeRoom.id,
      peerObj.id,
      peerObj.public_key || peerObj.identity_key || '',
      nextVerified,
      {
        selfIdentityKeyV2:
          user.identity_key ||
          signalIdentity?.accountIdentityKeyB64 ||
          signalIdentity?.identityKeyB64,
        peerIdentityKeyV2: peerObj.identity_key,
      }
    );
    setPeerTrust(updatedTrust);
    if (peerObj.public_key) {
      try {
        const derived = await deriveSharedRoomKey(
          deviceKeys.privateKey,
          peerObj.public_key,
          activeRoom.id
        );
        setActiveRoomKey(derived);
        setE2eeError(null);
      } catch {
        setActiveRoomKey(null);
        setE2eeError('Invalid peer encryption key.');
      }
    }
  };

  // Helper to convert a CachedDecryptedMessageV2 into ChatMessage display fields
  const applyCachedEntryToMessage = useCallback(
    (m: ChatMessage, cached: CachedDecryptedMessageV2): ChatMessage => {
      const mtype = m.message_type || cached.contentType || 'text';
      if (mtype === 'image') {
        if (cached.imageUrl) {
          return {
            ...m,
            decrypted_image_url: cached.imageUrl,
            decrypted_text: cached.text,
            is_encrypted: true,
            decryption_failed: false,
            protocol_version: cached.protocolVersion,
          };
        }
        return {
          ...m,
          decrypted_text: '🔒 Invalid encrypted image payload',
          is_encrypted: true,
          decryption_failed: true,
          protocol_version: cached.protocolVersion,
        };
      }
      if (mtype === 'voice') {
        if (cached.voiceData) {
          return {
            ...m,
            decrypted_voice: cached.voiceData,
            decrypted_text: `🎤 Voice message (${formatDuration(cached.voiceData.duration)})`,
            is_encrypted: true,
            decryption_failed: false,
            protocol_version: cached.protocolVersion,
          };
        }
        return {
          ...m,
          decrypted_text: '🔒 Invalid encrypted voice payload',
          is_encrypted: true,
          decryption_failed: true,
          protocol_version: cached.protocolVersion,
        };
      }
      if (mtype === 'gif') {
        if (cached.gifData) {
          return {
            ...m,
            decrypted_gif: cached.gifData,
            decrypted_text: `🎬 GIF: ${cached.gifData.title}`,
            is_encrypted: true,
            decryption_failed: false,
            protocol_version: cached.protocolVersion,
          };
        }
        return {
          ...m,
          decrypted_text: '🔒 Invalid encrypted GIF payload',
          is_encrypted: true,
          decryption_failed: true,
          protocol_version: cached.protocolVersion,
        };
      }
      if (mtype === 'sticker') {
        if (cached.stickerData) {
          return {
            ...m,
            decrypted_sticker: cached.stickerData,
            decrypted_text: `✨ Sticker: ${cached.stickerData.label}`,
            is_encrypted: true,
            decryption_failed: false,
            protocol_version: cached.protocolVersion,
          };
        }
        return {
          ...m,
          decrypted_text: '🔒 Invalid encrypted sticker payload',
          is_encrypted: true,
          decryption_failed: true,
          protocol_version: cached.protocolVersion,
        };
      }
      return {
        ...m,
        decrypted_text: cached.text,
        is_encrypted: true,
        decryption_failed: false,
        protocol_version: cached.protocolVersion,
      };
    },
    []
  );

  // Stateful, Cache-First, Strictly Sequential Chronological Decryption Pipeline
  useEffect(() => {
    let cancelled = false;
    async function decryptSequentially() {
      if (!activeRoomId || !user) {
        setMessages([]);
        return;
      }

      const currentUserId = user.id;
      const peerObj = activeRoom?.peer || null;
      const decryptedList: ChatMessage[] = [];

      // Process messages strictly in chronological order (never Promise.all)
      for (const m of rawMessages) {
        if (cancelled) return;

        // 0. Deleted-for-everyone tombstones require no decryption
        if (m.deleted_for_everyone) {
          decryptedList.push({
            ...m,
            content: '',
            attachment_mime: null,
            reactions: [],
            deleted_for_everyone: true,
            decrypted_text: 'This message was deleted',
            decrypted_image_url: undefined,
            decrypted_voice: undefined,
            decrypted_gif: undefined,
            decrypted_sticker: undefined,
            is_encrypted: false,
            decryption_failed: false,
          });
          continue;
        }

        // 0b. Call history timeline entries (structured server metadata, never E2EE media)
        if (m.message_type === 'call_event') {
          const parsedCall = parseCallHistoryPayload(m.content);
          if (parsedCall) {
            const desc = describeCallHistoryForUser(parsedCall, currentUserId);
            decryptedList.push({
              ...m,
              call_event_data: parsedCall,
              decrypted_text: desc.previewText,
              is_encrypted: false,
              decryption_failed: false,
            });
          } else {
            decryptedList.push({
              ...m,
              decrypted_text: '📞 Voice call',
              is_encrypted: false,
              decryption_failed: false,
            });
          }
          continue;
        }

        // 1. Check in-memory decrypted cache first (prevents re-running ratchet on metadata updates)
        const memKeyId = `${m.room_id}:${m.id}`;
        const parsedV2Header = isEncryptedEnvelopeV2(m.content)
          ? parseRatchetEnvelopeHeader(m.content)
          : null;
        const effectiveUid =
          m.client_msg_id || parsedV2Header?.header.uid || null;
        const memKeyUid = effectiveUid
          ? `${m.room_id}:uid:${effectiveUid}`
          : null;

        const memHit =
          decryptedMemoryCacheRef.current.get(memKeyId) ||
          (memKeyUid ? decryptedMemoryCacheRef.current.get(memKeyUid) : undefined);

        if (memHit) {
          decryptedMemoryCacheRef.current.set(memKeyId, memHit);
          decryptedList.push(applyCachedEntryToMessage(m, memHit));
          continue;
        }

        // 2. Check IndexedDB decryptedMessages store before touching any keys
        try {
          const idbHit = await getCachedDecryptedMessageV2({
            userId: currentUserId,
            selfDeviceId: user.device_id || 1,
            roomId: m.room_id,
            serverMessageId: m.id,
            clientMsgUid: effectiveUid,
          });
          if (idbHit) {
            decryptedMemoryCacheRef.current.set(memKeyId, idbHit);
            if (memKeyUid) {
              decryptedMemoryCacheRef.current.set(memKeyUid, idbHit);
            }
            if (m.sender_id === currentUserId && effectiveUid) {
              await acknowledgeSentMessageV2({
                userId: currentUserId,
                selfDeviceId: user.device_id || 1,
                roomId: m.room_id,
                clientMsgUid: effectiveUid,
                serverMessageId: m.id,
              });
            }
            decryptedList.push(applyCachedEntryToMessage(m, idbHit));
            continue;
          }
        } catch {
          // Proceed to decrypt
        }

        // 3. Handle E2EE v2 Double Ratchet envelope
        if (isEncryptedEnvelopeV2(m.content)) {
          const mtype = (m.message_type || 'text') as ContentTypeV2;
          const senderMember =
            m.sender_id === currentUserId
              ? user
              : activeRoom?.members?.find((mem) => mem.id === m.sender_id) ||
                peerObj;
          const v2Res = await decryptRoomMessageV2({
            userId: currentUserId,
            selfDeviceId: user.device_id || 1,
            roomId: m.room_id,
            serverMessageId: m.id,
            senderId: m.sender_id,
            senderDeviceId: m.sender_device_id || 1,
            expectedMessageType: mtype,
            expectedReplyToId: m.reply_to_id ?? null,
            expectedPeerIdentityKey:
              m.sender_id === currentUserId
                ? user.identity_key || null
                : peerObj?.identity_key || null,
            senderDevices: senderMember?.devices || null,
            senderRevokedDevices: senderMember?.revoked_devices || null,
            envelope: m.content,
          });

          if (!v2Res.decryptionFailed && v2Res.cachedEntry) {
            decryptedMemoryCacheRef.current.set(memKeyId, v2Res.cachedEntry);
            if (memKeyUid) {
              decryptedMemoryCacheRef.current.set(memKeyUid, v2Res.cachedEntry);
            }
            // Ensure peer trust is upgraded to minProtocolVersion: 2
            if (
              peerObj &&
              m.sender_id === peerObj.id &&
              (peerObj.identity_key || v2Res.peerIdentityKeyFromHeader)
            ) {
              const canonicalPeerAccountIk =
                peerObj.identity_key || v2Res.peerIdentityKeyFromHeader!;
              evaluatePeerKeyTrust(
                currentUserId,
                m.room_id,
                peerObj.id,
                canonicalPeerAccountIk,
                {
                  selfIdentityKeyV2:
                    user.identity_key ||
                    signalIdentity?.accountIdentityKeyB64 ||
                    signalIdentity?.identityKeyB64,
                  peerIdentityKeyV2: canonicalPeerAccountIk,
                }
              )
                .then((t) => {
                  if (!cancelled) setPeerTrust(t);
                })
                .catch(() => {});
            }
            decryptedList.push(applyCachedEntryToMessage(m, v2Res.cachedEntry));
          } else {
            decryptedList.push({
              ...m,
              decrypted_text: `🔒 ${
                v2Res.failureReason ||
                'Encrypted message (Double Ratchet decryption failed)'
              }`,
              is_encrypted: true,
              decryption_failed: true,
              protocol_version: 2,
            });
          }
          continue;
        }

        // 4. Handle E2EE v1 Legacy envelope (with downgrade check)
        if (isEncryptedEnvelopeV1(m.content)) {
          if (peerObj && m.sender_id !== currentUserId) {
            const minVer = getPeerMinProtocolVersion(
              currentUserId,
              m.room_id,
              peerObj.id
            );
            const v2UpgradeTs = getPeerV2UpgradeTimestamp(
              currentUserId,
              m.room_id,
              peerObj.id
            );
            if (
              minVer === 2 &&
              v2UpgradeTs &&
              m.created_at &&
              Date.parse(m.created_at) > Date.parse(v2UpgradeTs) + 2000
            ) {
              decryptedList.push({
                ...m,
                decrypted_text:
                  '⚠️ Blocked insecure E2EE v1 downgrade message (peer already upgraded to v2)',
                is_encrypted: true,
                decryption_failed: true,
                protocol_version: 1,
              });
              continue;
            }
          }

          const res = await decryptMessageContent(
            activeRoomKey,
            m.content,
            m.room_id
          );
          if (m.message_type === 'image') {
            if (res.isEncrypted && !res.decryptionFailed) {
              const parsedImg = parseDecryptedImagePayload(res.text);
              if (parsedImg.imageUrl) {
                const cachedV1 = await cacheLegacyV1DecryptedMessage({
                  userId: currentUserId,
                  roomId: m.room_id,
                  serverMessageId: m.id,
                  senderId: m.sender_id,
                  contentType: 'image',
                  replyToId: m.reply_to_id,
                  text: parsedImg.caption,
                  imageUrl: parsedImg.imageUrl,
                });
                decryptedMemoryCacheRef.current.set(memKeyId, cachedV1);
                decryptedList.push(applyCachedEntryToMessage(m, cachedV1));
                continue;
              }
            }
            decryptedList.push({
              ...m,
              decrypted_text: '🔒 Invalid encrypted image payload',
              is_encrypted: res.isEncrypted,
              decryption_failed: true,
              protocol_version: 1,
            });
            continue;
          }
          if (m.message_type === 'voice') {
            if (res.isEncrypted && !res.decryptionFailed) {
              const parsedVoice = parseDecryptedVoicePayload(res.text);
              if (parsedVoice) {
                const cachedV1 = await cacheLegacyV1DecryptedMessage({
                  userId: currentUserId,
                  roomId: m.room_id,
                  serverMessageId: m.id,
                  senderId: m.sender_id,
                  contentType: 'voice',
                  replyToId: m.reply_to_id,
                  text: `🎤 Voice message (${formatDuration(parsedVoice.duration)})`,
                  voiceData: parsedVoice,
                });
                decryptedMemoryCacheRef.current.set(memKeyId, cachedV1);
                decryptedList.push(applyCachedEntryToMessage(m, cachedV1));
                continue;
              }
            }
            decryptedList.push({
              ...m,
              decrypted_text: '🔒 Invalid encrypted voice payload',
              is_encrypted: res.isEncrypted,
              decryption_failed: true,
              protocol_version: 1,
            });
            continue;
          }
          if (m.message_type === 'gif') {
            if (res.isEncrypted && !res.decryptionFailed) {
              const parsedGif = parseDecryptedGifPayload(res.text);
              if (parsedGif) {
                const cachedV1 = await cacheLegacyV1DecryptedMessage({
                  userId: currentUserId,
                  roomId: m.room_id,
                  serverMessageId: m.id,
                  senderId: m.sender_id,
                  contentType: 'gif',
                  replyToId: m.reply_to_id,
                  text: `🎬 GIF: ${parsedGif.title}`,
                  gifData: parsedGif,
                });
                decryptedMemoryCacheRef.current.set(memKeyId, cachedV1);
                decryptedList.push(applyCachedEntryToMessage(m, cachedV1));
                continue;
              }
            }
            decryptedList.push({
              ...m,
              decrypted_text: '🔒 Invalid encrypted GIF payload',
              is_encrypted: res.isEncrypted,
              decryption_failed: true,
              protocol_version: 1,
            });
            continue;
          }
          if (m.message_type === 'sticker') {
            if (res.isEncrypted && !res.decryptionFailed) {
              const parsedSticker = parseDecryptedStickerPayload(res.text);
              if (parsedSticker) {
                const cachedV1 = await cacheLegacyV1DecryptedMessage({
                  userId: currentUserId,
                  roomId: m.room_id,
                  serverMessageId: m.id,
                  senderId: m.sender_id,
                  contentType: 'sticker',
                  replyToId: m.reply_to_id,
                  text: `✨ Sticker: ${parsedSticker.label}`,
                  stickerData: parsedSticker,
                });
                decryptedMemoryCacheRef.current.set(memKeyId, cachedV1);
                decryptedList.push(applyCachedEntryToMessage(m, cachedV1));
                continue;
              }
            }
            decryptedList.push({
              ...m,
              decrypted_text: '🔒 Invalid encrypted sticker payload',
              is_encrypted: res.isEncrypted,
              decryption_failed: true,
              protocol_version: 1,
            });
            continue;
          }

          if (!res.decryptionFailed) {
            const cachedV1 = await cacheLegacyV1DecryptedMessage({
              userId: currentUserId,
              roomId: m.room_id,
              serverMessageId: m.id,
              senderId: m.sender_id,
              contentType: 'text',
              replyToId: m.reply_to_id,
              text: res.text,
            });
            decryptedMemoryCacheRef.current.set(memKeyId, cachedV1);
          }
          decryptedList.push({
            ...m,
            decrypted_text: res.text,
            is_encrypted: res.isEncrypted,
            decryption_failed: res.decryptionFailed,
            protocol_version: 1,
          });
          continue;
        }

        // Non-encrypted media payloads (image/voice/gif/sticker) are never trusted
        if (m.message_type && m.message_type !== 'text') {
          decryptedList.push({
            ...m,
            decrypted_text: `🔒 Invalid unencrypted ${m.message_type} payload`,
            is_encrypted: false,
            decryption_failed: true,
          });
          continue;
        }

        // Plaintext fallback (text only)
        decryptedList.push({
          ...m,
          decrypted_text: m.content,
          is_encrypted: false,
          decryption_failed: false,
        });
      }

      if (!cancelled) {
        setMessages(decryptedList);
        if (decryptedList.length > 0) {
          const last = decryptedList[decryptedList.length - 1];
          const preview =
            last.message_type === 'image' && !last.decryption_failed
              ? last.decrypted_text
                ? `📷 ${last.decrypted_text}`
                : '📷 Encrypted image'
              : last.decrypted_text || last.content;
          setRoomPreviewMap((prev) => ({
            ...prev,
            [activeRoomId]: preview,
          }));
        } else {
          setRoomPreviewMap((prev) => {
            const next = { ...prev };
            delete next[activeRoomId];
            return next;
          });
        }
      }
    }
    decryptSequentially();
    return () => {
      cancelled = true;
    };
  }, [
    rawMessages,
    activeRoomKey,
    activeRoomId,
    activeRoom?.peer?.id,
    activeRoom?.peer?.identity_key,
    user?.id,
    user?.identity_key,
    signalIdentity?.identityKeyB64,
    cacheBump,
    applyCachedEntryToMessage,
  ]);

  // Decrypt sidebar last_message previews for rooms (using local cache first for v2)
  useEffect(() => {
    if (!deviceKeys || !user) return;
    let cancelled = false;
    const currentPrivateKey = deviceKeys.privateKey;
    const currentUserId = user.id;
    async function decryptPreviews() {
      const updates: Record<string, string> = {};
      for (const r of rooms) {
        if (!r.last_message) continue;
        const lastMsg = r.last_message;
        if (lastMsg.deleted_for_everyone) {
          updates[r.id] = 'This message was deleted';
          continue;
        }
        if (lastMsg.message_type === 'call_event') {
          const parsedCall = parseCallHistoryPayload(lastMsg.content);
          updates[r.id] = parsedCall
            ? describeCallHistoryForUser(parsedCall, currentUserId).previewText
            : '📞 Voice call';
          continue;
        }
        if (!isEncryptedEnvelope(lastMsg.content)) {
          updates[r.id] = lastMsg.content;
          continue;
        }
        // Check local decrypted cache first (works for both v2 and cached v1)
        const parsedHdr = isEncryptedEnvelopeV2(lastMsg.content)
          ? parseRatchetEnvelopeHeader(lastMsg.content)
          : null;
        const uid = lastMsg.client_msg_id || parsedHdr?.header.uid || null;
        try {
          const cached = await getCachedDecryptedMessageV2({
            userId: currentUserId,
            selfDeviceId: user?.device_id || 1,
            roomId: r.id,
            serverMessageId: lastMsg.id,
            clientMsgUid: uid,
          });
          if (cached) {
            if (cached.contentType === 'image') {
              updates[r.id] = cached.text
                ? `📷 ${cached.text}`
                : '📷 Encrypted image';
            } else {
              updates[r.id] = cached.text;
            }
            continue;
          }
        } catch {
          // fall through
        }

        if (isEncryptedEnvelopeV2(lastMsg.content)) {
          updates[r.id] = '🔒 Encrypted message';
          continue;
        }

        if (!r.peer?.public_key) {
          updates[r.id] = '🔒 Encrypted message';
          continue;
        }
        try {
          const trust = await evaluatePeerKeyTrust(
            currentUserId,
            r.id,
            r.peer.id,
            r.peer.public_key,
            {
              selfIdentityKeyV2:
                signalIdentity?.identityKeyB64 || user?.identity_key,
              peerIdentityKeyV2: r.peer.identity_key,
            }
          );
          if (trust.keyChanged) {
            updates[r.id] = '⚠️ Peer key changed';
            continue;
          }
          const rKey = await deriveSharedRoomKey(
            currentPrivateKey,
            r.peer.public_key,
            r.id
          );
          const dec = await decryptMessageContent(
            rKey,
            lastMsg.content,
            r.id
          );
          const mtype = lastMsg.message_type;
          if (mtype === 'image' && !dec.decryptionFailed) {
            const parsedImg = parseDecryptedImagePayload(dec.text);
            updates[r.id] = parsedImg.caption
              ? `📷 ${parsedImg.caption}`
              : '📷 Encrypted image';
          } else if (mtype === 'voice' && !dec.decryptionFailed) {
            updates[r.id] = '🎤 Encrypted voice message';
          } else if (mtype === 'gif' && !dec.decryptionFailed) {
            updates[r.id] = '🎬 Encrypted GIF';
          } else if (mtype === 'sticker' && !dec.decryptionFailed) {
            updates[r.id] = '✨ Encrypted sticker';
          } else {
            updates[r.id] = dec.text;
          }
        } catch {
          updates[r.id] = '🔒 Encrypted message';
        }
      }
      if (!cancelled) {
        setRoomPreviewMap((prev) => ({ ...prev, ...updates }));
      }
    }
    decryptPreviews();
    return () => {
      cancelled = true;
    };
  }, [rooms, deviceKeys, user?.id, user?.identity_key, signalIdentity?.identityKeyB64, cacheBump]);

  // Load room messages (with cursor catch-up for >200 offline messages) and connect WebSocket
  useEffect(() => {
    if (!activeRoomId || !user) {
      setRawMessages([]);
      setMessages([]);
      setWsConnected(false);
      setPeerTypingName(null);
      return;
    }

    let cancelled = false;
    const currentRoomId = activeRoomId;
    const currentUserId = user.id;
    const currentDeviceId = user.device_id || 1;

    // Immediately hydrate active room from per-room memory or persisted encrypted snapshot
    // so switching rooms or restarting offline never shows stale messages or wipes history.
    const cachedForRoom =
      messagesByRoomRef.current.get(currentRoomId) ??
      loadPersistedRoomMessages(currentUserId, currentRoomId);
    messagesByRoomRef.current.set(currentRoomId, cachedForRoom);
    setRawMessages(cachedForRoom);

    async function loadAndCatchUpHistory() {
      if (historySyncInFlightRef.current.has(currentRoomId)) {
        return;
      }
      historySyncInFlightRef.current.add(currentRoomId);

      const reconcileDeletions = (syncData: {
        cleared_before_seq?: number;
        deleted_for_me_ids?: string[];
        deleted_for_everyone_ids?: string[];
      }) => {
        const clearedBefore =
          typeof syncData.cleared_before_seq === 'number'
            ? syncData.cleared_before_seq
            : 0;
        const delForMeSet = new Set(syncData.deleted_for_me_ids || []);
        const delForAllSet = new Set(syncData.deleted_for_everyone_ids || []);

        if (
          delForMeSet.size === 0 &&
          delForAllSet.size === 0 &&
          clearedBefore <= 0
        ) {
          return;
        }

        for (const mid of [...delForMeSet, ...delForAllSet]) {
          decryptedMemoryCacheRef.current.delete(`${currentRoomId}:${mid}`);
          purgeDeletedMessageFromCacheV2({
            userId: currentUserId,
            selfDeviceId: currentDeviceId,
            roomId: currentRoomId,
            serverMessageId: mid,
          }).catch(() => {});
        }

        updateRoomMessagesCache(currentRoomId, (prev) =>
          prev
            .filter((m) => {
              if (delForMeSet.has(m.id)) return false;
              if (
                clearedBefore > 0 &&
                typeof m.seq_id === 'number' &&
                m.seq_id <= clearedBefore
              ) {
                return false;
              }
              return true;
            })
            .map((m) =>
              delForAllSet.has(m.id) && !m.deleted_for_everyone
                ? {
                    ...m,
                    content: '',
                    attachment_mime: null,
                    reactions: [],
                    deleted_for_everyone: true,
                    decrypted_text: 'This message was deleted',
                    is_encrypted: false,
                    decryption_failed: false,
                  }
                : m
            )
        );
      };

      try {
        const lastSeq = lastSeenSeqByRoomRef.current.get(currentRoomId);
        const existingRoomMsgs =
          messagesByRoomRef.current.get(currentRoomId) || [];
        const canUseIncrementalCatchUp =
          initialLoadedRoomsRef.current.has(currentRoomId) &&
          existingRoomMsgs.length > 0 &&
          typeof lastSeq === 'number' &&
          lastSeq > 0;

        if (canUseIncrementalCatchUp) {
          let cursor = lastSeq;
          let safetyPages = 0;
          let latestSync: {
            cleared_before_seq?: number;
            deleted_for_me_ids?: string[];
            deleted_for_everyone_ids?: string[];
          } = {};
          while (!cancelled && safetyPages < 25) {
            safetyPages += 1;
            const page = await fetchRoomMessages(currentRoomId, {
              after_seq: cursor,
              limit: 200,
            });
            if (cancelled) return;
            latestSync = page;
            if (page.messages.length > 0) {
              const maxPageSeq = page.messages.reduce(
                (acc, m) =>
                  typeof m.seq_id === 'number' && m.seq_id > acc
                    ? m.seq_id
                    : acc,
                cursor
              );
              cursor = maxPageSeq;
              lastSeenSeqByRoomRef.current.set(currentRoomId, cursor);
              updateRoomMessagesCache(currentRoomId, (prev) =>
                mergeMessagesChronologically(prev, page.messages)
              );
            }
            if (!page.has_more || page.messages.length === 0) {
              break;
            }
          }
          if (!cancelled) {
            reconcileDeletions(latestSync);
          }
          return;
        }

        const res = await fetchRoomMessages(currentRoomId, { limit: 200 });
        if (!cancelled) {
          initialLoadedRoomsRef.current.add(currentRoomId);
          setHasMoreMessagesByRoom((prev) => ({
            ...prev,
            [currentRoomId]: Boolean(res.has_more),
          }));
          const merged = updateRoomMessagesCache(currentRoomId, (prev) =>
            mergeMessagesChronologically(prev, res.messages)
          );
          const maxSeq = merged.reduce(
            (acc, m) =>
              typeof m.seq_id === 'number' && m.seq_id > acc ? m.seq_id : acc,
            0
          );
          if (maxSeq > 0) {
            lastSeenSeqByRoomRef.current.set(currentRoomId, maxSeq);
          }
          reconcileDeletions(res);
        }
      } catch (err: unknown) {
        // If room was deleted on another device while offline, remove it cleanly.
        // On transient network failures, preserve existing cached messages without wiping!
        const status = (err as { status?: number })?.status;
        if (!cancelled && (status === 403 || status === 404)) {
          applyLocalConversationDeletion(currentRoomId);
        }
      } finally {
        historySyncInFlightRef.current.delete(currentRoomId);
      }
    }

    async function checkAndReplenishPreKeys(remainingHint?: number) {
      try {
        let remaining = remainingHint;
        if (typeof remaining !== 'number') {
          const statusRes = await fetchPreKeyStatus();
          if (cancelled || typeof statusRes?.remaining_opks !== 'number') return;
          remaining = statusRes.remaining_opks;
        }
        const { uploadPayload } = await initOrLoadSignalBundle(currentUserId, {
          deviceId: user?.device_id || 1,
          serverIdentityKey:
            user?.identity_key ||
            signalIdentity?.accountIdentityKeyB64 ||
            signalIdentity?.identityKeyB64 ||
            undefined,
          serverDeviceIdentityKey:
            user?.device_identity_key ||
            signalIdentity?.identityKeyB64 ||
            user?.identity_key ||
            undefined,
          deviceCertificate:
            user?.device_certificate ||
            signalIdentity?.deviceCertificate ||
            undefined,
          remainingServerOpks: remaining,
        });
        if (!cancelled && uploadPayload) {
          await uploadPreKeyBundle(uploadPayload);
        }
      } catch {
        // Ignore in offline or v1-only test mocks
      }
    }

    loadAndCatchUpHistory();

    let heartbeatInterval: number | null = null;

    function clearHeartbeat() {
      if (heartbeatInterval !== null) {
        clearInterval(heartbeatInterval);
        heartbeatInterval = null;
      }
    }

    function connectWs() {
      if (cancelled) return;
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      clearHeartbeat();
      if (wsRef.current) {
        try {
          wsRef.current.onclose = null;
          wsRef.current.close();
        } catch {
          // ignore
        }
        wsRef.current = null;
      }
      const wsUrl = buildRoomWebSocketUrl(currentRoomId);
      const ws = new WebSocket(wsUrl, getWebSocketProtocols());
      wsRef.current = ws;

      ws.onopen = () => {
        if (cancelled) return;
        reconnectAttemptsRef.current = 0;
        setWsConnected(true);
        loadAndCatchUpHistory();
        checkAndReplenishPreKeys();
        clearHeartbeat();
        heartbeatInterval = window.setInterval(() => {
          if (
            !cancelled &&
            wsRef.current === ws &&
            ws.readyState === WebSocket.OPEN &&
            (typeof document === 'undefined' ||
              document.visibilityState !== 'hidden')
          ) {
            try {
              ws.send(JSON.stringify({ type: 'ping' }));
            } catch {
              // ignore send error
            }
          }
        }, 25000);
      };

      ws.onmessage = (event) => {
        if (cancelled) return;
        try {
          const data = JSON.parse(event.data) as WsIncomingEvent;

          if (data.type === 'presence' || data.type === 'peer_joined') {
            const selfMember = data.members.find((m) => m.id === currentUserId);
            if (selfMember?.devices) {
              setUserDevices(selfMember.devices);
              setUser((prev) =>
                prev
                  ? {
                      ...prev,
                      devices: selfMember.devices ?? prev.devices,
                      revoked_devices:
                        selfMember.revoked_devices ?? prev.revoked_devices,
                    }
                  : prev
              );
            }
            setRooms((prev) =>
              prev.map((r) => {
                if (r.id !== currentRoomId) return r;
                const peerMember =
                  data.members.find((m) => m.id !== currentUserId) || null;
                return {
                  ...r,
                  members: data.members,
                  online_user_ids: data.online_user_ids,
                  peer: peerMember
                    ? {
                        ...peerMember,
                        online: data.online_user_ids.includes(peerMember.id),
                      }
                    : null,
                };
              })
            );
          } else if (data.type === 'profile_updated') {
            if (data.user.id === currentUserId) {
              setUser((prev) =>
                prev
                  ? {
                      ...prev,
                      display_name: data.user.display_name,
                      avatar: data.user.avatar,
                      devices: data.user.devices ?? prev.devices,
                      revoked_devices:
                        data.user.revoked_devices ?? prev.revoked_devices,
                    }
                  : prev
              );
              if (data.user.devices) {
                setUserDevices(data.user.devices);
              }
            }
            setRooms((prev) =>
              prev.map((r) => {
                if (r.id !== currentRoomId) return r;
                const peerMember =
                  data.members.find((m) => m.id !== currentUserId) || null;
                return {
                  ...r,
                  members: data.members,
                  online_user_ids: data.online_user_ids,
                  peer: peerMember
                    ? {
                        ...peerMember,
                        online: data.online_user_ids.includes(peerMember.id),
                      }
                    : null,
                };
              })
            );
            updateRoomMessagesCache(currentRoomId, (prev) =>
              prev.map((m) =>
                m.sender_id === data.user.id
                  ? {
                      ...m,
                      sender_name: data.user.display_name,
                      sender_avatar: data.user.avatar,
                    }
                  : m
              )
            );
          } else if (data.type === 'typing') {
            if (data.user_id !== currentUserId) {
              setPeerTypingName(data.is_typing ? data.display_name : null);
            }
          } else if (data.type === 'message') {
            const incoming = data.message;
            if (incoming.sender_id !== currentUserId) {
              setPeerTypingName(null);
            }
            if (incoming.sender_id === currentUserId && incoming.client_msg_id) {
              acknowledgeSentMessageV2({
                userId: currentUserId,
                selfDeviceId: currentDeviceId,
                roomId: currentRoomId,
                clientMsgUid: incoming.client_msg_id,
                serverMessageId: incoming.id,
              }).catch(() => {});
            }
            updateRoomMessagesCache(currentRoomId, (prev) =>
              mergeMessagesChronologically(prev, [incoming])
            );
            setRooms((prev) =>
              prev.map((r) =>
                r.id === currentRoomId ? { ...r, last_message: incoming } : r
              )
            );
          } else if (data.type === 'receipt_update') {
            const idSet = new Set(data.message_ids);
            updateRoomMessagesCache(currentRoomId, (prev) =>
              prev.map((m) => {
                if (!idSet.has(m.id)) return m;
                if (data.status === 'read') {
                  return {
                    ...m,
                    delivered_at: m.delivered_at || data.timestamp,
                    read_at: data.timestamp,
                  };
                }
                return {
                  ...m,
                  delivered_at: m.delivered_at || data.timestamp,
                };
              })
            );
          } else if (data.type === 'reaction_updated') {
            updateRoomMessagesCache(currentRoomId, (prev) =>
              prev.map((m) =>
                m.id === data.message_id
                  ? { ...m, reactions: data.reactions }
                  : m
              )
            );
          } else if (data.type === 'message_deleted') {
            applyLocalMessageDeletion(
              data.room_id || currentRoomId,
              data.message_id,
              data.scope === 'me' ? 'me' : 'everyone',
              data.deleted_at
            );
          } else if (data.type === 'conversation_deleted') {
            applyLocalConversationDeletion(data.room_id);
          } else if (
            data.type === 'call_ringing' ||
            data.type === 'call_incoming' ||
            data.type === 'call_accepted' ||
            data.type === 'call_answered_elsewhere' ||
            data.type === 'call_busy' ||
            data.type === 'call_offer' ||
            data.type === 'call_answer' ||
            data.type === 'call_ice' ||
            data.type === 'call_screen_state' ||
            data.type === 'call_screen_state_rejected' ||
            data.type === 'call_screen_pause_state' ||
            data.type === 'call_ended'
          ) {
            void callControllerRef.current?.handleSignalingEvent(
              data as CallSignalingEvent
            );
          } else if (data.type === 'prekeys_low') {
            checkAndReplenishPreKeys(data.remaining_opks);
          } else if (data.type === 'session_revoked') {
            void callControllerRef.current?.cleanupCall();
            unregisterPushToken().catch(() => {});
            unregisterWebPushSubscription().catch(() => {});
            clearStoredToken();
            setWsConnected(false);
            setActionError(
              data.message || 'This device session has been revoked.'
            );
          } else if (data.type === 'error' && data.message) {
            setActionError(data.message);
          }
        } catch {
          // Ignore malformed event
        }
      };

      ws.onclose = (ev) => {
        if (cancelled) return;
        clearHeartbeat();
        setWsConnected(false);
        setPeerTypingName(null);
        if (ev.code === 1008) {
          setActionError(
            (prev) =>
              prev || 'This device session has been revoked or unauthorized.'
          );
        } else {
          const attempt = reconnectAttemptsRef.current;
          reconnectAttemptsRef.current = attempt + 1;
          const delayMs = Math.min(1000 * Math.pow(1.8, attempt), 15000);
          reconnectTimerRef.current = window.setTimeout(() => {
            connectWs();
          }, delayMs);
        }
      };

      ws.onerror = () => {
        // onclose will handle reconnect
      };
    }

    function handleVisibilityOrOnlineRecovery() {
      if (cancelled) return;
      if (
        typeof document !== 'undefined' &&
        document.visibilityState === 'hidden'
      ) {
        return;
      }
      const currentWs = wsRef.current;
      if (!currentWs || currentWs.readyState === WebSocket.CLOSED || currentWs.readyState === WebSocket.CLOSING) {
        reconnectAttemptsRef.current = 0;
        connectWs();
      } else if (currentWs.readyState === WebSocket.OPEN) {
        try {
          currentWs.send(JSON.stringify({ type: 'ping' }));
        } catch {
          // ignore
        }
        loadAndCatchUpHistory();
      }
    }

    connectWs();
    document.addEventListener('visibilitychange', handleVisibilityOrOnlineRecovery);
    window.addEventListener('online', handleVisibilityOrOnlineRecovery);
    window.addEventListener('horizonchat:push-wakeup', handleVisibilityOrOnlineRecovery);

    return () => {
      cancelled = true;
      clearHeartbeat();
      document.removeEventListener(
        'visibilitychange',
        handleVisibilityOrOnlineRecovery
      );
      window.removeEventListener('online', handleVisibilityOrOnlineRecovery);
      window.removeEventListener(
        'horizonchat:push-wakeup',
        handleVisibilityOrOnlineRecovery
      );
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      if (typingTimeoutRef.current) {
        clearTimeout(typingTimeoutRef.current);
        typingTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [activeRoomId, user?.id, user?.device_id]);

  const handleLoadOlderMessages = async () => {
    if (!activeRoomId || !user || loadingOlderMessages) return;
    const currentMsgs = messagesByRoomRef.current.get(activeRoomId) || rawMessages;
    const oldestSeq = currentMsgs.reduce<number | null>((minSeq, m) => {
      if (typeof m.seq_id !== 'number') return minSeq;
      return minSeq === null || m.seq_id < minSeq ? m.seq_id : minSeq;
    }, null);
    if (oldestSeq === null || oldestSeq <= 1) {
      setHasMoreMessagesByRoom((prev) => ({ ...prev, [activeRoomId]: false }));
      return;
    }
    setLoadingOlderMessages(true);
    try {
      const res = await fetchRoomMessages(activeRoomId, {
        before_seq: oldestSeq,
        limit: 200,
      });
      setHasMoreMessagesByRoom((prev) => ({
        ...prev,
        [activeRoomId]: Boolean(res.has_more),
      }));
      if (res.messages.length > 0) {
        updateRoomMessagesCache(activeRoomId, (prev) =>
          mergeMessagesChronologically(prev, res.messages)
        );
      }
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to load earlier messages.'
      );
    } finally {
      setLoadingOlderMessages(false);
    }
  };

  const handleCreateRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creatingRoom) return;
    setCreatingRoom(true);
    setActionError(null);
    try {
      const res = await createRoom(newRoomName.trim() || undefined);
      upsertRoom(res.room);
      setNewRoomName('');
      navigateToRoom(res.room.id);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to create room.'
      );
    } finally {
      setCreatingRoom(false);
    }
  };

  const joinRoomWithCode = useCallback(
    async (rawCode: string) => {
      const code = rawCode.trim();
      if (!code || joiningRoom) return;
      setJoiningRoom(true);
      setActionError(null);
      try {
        const res = await joinRoomByCode(code);
        upsertRoom(res.room);
        setJoinCodeInput('');
        navigateToRoom(res.room.id);
      } catch (err) {
        setActionError(
          err instanceof Error ? err.message : 'Failed to join room.'
        );
      } finally {
        setJoiningRoom(false);
      }
    },
    [joiningRoom, upsertRoom, navigateToRoom]
  );

  const handleJoinRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    await joinRoomWithCode(joinCodeInput);
  };

  const handleQrCodeScanned = useCallback(
    (inviteCode: string) => {
      closeNavModal('qr_scanner');
      setJoinCodeInput(inviteCode);
      void joinRoomWithCode(inviteCode);
    },
    [closeNavModal, joinRoomWithCode]
  );

  const handleQrManualFallback = useCallback(() => {
    closeNavModal('qr_scanner');
    window.setTimeout(() => {
      joinCodeInputRef.current?.focus();
    }, 0);
  }, [closeNavModal]);

  const handleSaveProfile = async (displayName: string, avatar: string) => {
    const res = await updateProfile(displayName, avatar);
    setUser((prev) => ({
      ...res.user,
      public_key: prev?.public_key ?? res.user.public_key,
      identity_key: prev?.identity_key ?? res.user.identity_key,
      signed_prekey_id: prev?.signed_prekey_id ?? res.user.signed_prekey_id,
      signed_prekey: prev?.signed_prekey ?? res.user.signed_prekey,
      signed_prekey_signature:
        prev?.signed_prekey_signature ?? res.user.signed_prekey_signature,
      device_id: prev?.device_id ?? res.user.device_id,
      device_name: prev?.device_name ?? res.user.device_name,
      device_identity_key:
        prev?.device_identity_key ?? res.user.device_identity_key,
      devices: res.user.devices ?? prev?.devices,
      revoked_devices: res.user.revoked_devices ?? prev?.revoked_devices,
    }));
  };

  const handleRefreshDevices = useCallback(async () => {
    try {
      const res = await fetchSessionDevices();
      if (Array.isArray(res?.devices)) {
        setUserDevices(res.devices);
        setUser((prev) =>
          prev
            ? {
                ...prev,
                devices: res.devices,
                revoked_devices: res.revoked_devices ?? prev.revoked_devices,
              }
            : prev
        );
      }
    } catch {
      // ignore in legacy mock tests
    }
  }, []);

  const handleRevokeDevice = useCallback(
    async (targetDeviceId: number) => {
      if (!user) return;
      const targetDev = (userDevices.length > 0
        ? userDevices
        : user.devices || []
      ).find((d) => d.device_id === targetDeviceId);
      const targetIk = targetDev?.device_identity_key || user.identity_key;
      let payload: {
        revocation_signature?: string;
        revoked_at?: string;
      } = {};
      if (targetIk) {
        try {
          const signed = await signDeviceRevocation({
            userId: user.id,
            deviceId: user.device_id || 1,
            targetDeviceId,
            targetDeviceIdentityKeyB64: targetIk,
          });
          payload = {
            revocation_signature: signed.revocationSignature,
            revoked_at: signed.revokedAt,
          };
        } catch {
          // proceed with authenticated token revocation
        }
      }
      const res = await revokeSessionDevice(targetDeviceId, payload);
      if (Array.isArray(res?.devices)) {
        setUserDevices(res.devices);
        setUser((prev) =>
          prev
            ? {
                ...prev,
                devices: res.devices,
                revoked_devices: res.revoked_devices ?? prev.revoked_devices,
              }
            : prev
        );
      }
    },
    [user, userDevices]
  );

  const handleApproveDeviceLink = useCallback(
    async (
      rawPairingCode: string
    ): Promise<{ assignedDeviceId: number; syncedMessageCount: number }> => {
      if (!user) {
        throw new Error('No active session.');
      }
      const parsed = parseDeviceLinkPairingCode(rawPairingCode);
      if (!parsed) {
        throw new Error(
          'Invalid pairing code format. Expected hc-link:v2:<linkId>:<ephemeralPub>.'
        );
      }
      const linkInfo = await fetchDeviceLinkRequest(parsed.linkId);
      if (
        parsed.linkEphemeralPubB64 &&
        linkInfo.link_ephemeral_pub !== parsed.linkEphemeralPubB64
      ) {
        throw new Error(
          'Security error: Pairing code ephemeral key does not match server record (MITM blocked).'
        );
      }
      const approvalPayload = await buildDeviceLinkApprovalPayload({
        userId: user.id,
        approverDeviceId: user.device_id || 1,
        accountIdentityKeyB64:
          user.identity_key ||
          signalIdentity?.accountIdentityKeyB64 ||
          signalIdentity?.identityKeyB64,
        linkId: linkInfo.link_id,
        assignedDeviceId: linkInfo.candidate_device_id,
        newDeviceIdentityKeyB64: linkInfo.device_identity_key,
        linkEphemeralPubB64: linkInfo.link_ephemeral_pub,
      });
      await approveDeviceLink(linkInfo.link_id, {
        assigned_device_id: approvalPayload.assigned_device_id,
        device_certificate: approvalPayload.device_certificate,
        approver_ephemeral_pub: approvalPayload.approver_ephemeral_pub,
        encrypted_sync_payload: approvalPayload.encrypted_sync_payload,
      });
      await handleRefreshDevices();
      return {
        assignedDeviceId: approvalPayload.assigned_device_id,
        syncedMessageCount: approvalPayload.syncedMessageCount,
      };
    },
    [user, signalIdentity, handleRefreshDevices]
  );

  const handleStartLinkThisDevice = useCallback(
    async (deviceName: string): Promise<ActiveLinkSessionView> => {
      const pendingBundle = preparePendingDeviceLinkState(deviceName);
      let initRes;
      try {
        initRes = await initDeviceLink(pendingBundle.initPayload);
      } catch (err) {
        if (isAccessKeyRequiredError(err)) {
          closeNavModal('profile');
          setAccessKeyRequired(true);
        }
        throw err;
      }
      pendingDeviceLinkRef.current = {
        linkId: initRes.link_id,
        linkToken: initRes.link_token,
        pendingBundle,
      };
      const pairingCode = formatDeviceLinkPairingCode(
        initRes.link_id,
        initRes.link_ephemeral_pub
      );
      return {
        linkId: initRes.link_id,
        pairingCode,
        qrDataUrl: '',
        expiresAt: initRes.expires_at,
      };
    },
    [closeNavModal]
  );

  const handlePollCompleteLinkThisDevice = useCallback(async (): Promise<boolean> => {
    const pending = pendingDeviceLinkRef.current;
    if (!pending) return false;
    const res = await completeDeviceLink(pending.linkId, pending.linkToken);
    if (res.status === 'pending') {
      return false;
    }
    const accountIk = res.user.identity_key;
    if (!accountIk || !res.device_certificate) {
      throw new Error('Missing account identity key or device certificate.');
    }
    const finalized = await finalizeLinkedDeviceSession({
      userId: res.user.id,
      deviceId: res.device_id,
      accountIdentityKeyB64: accountIk,
      deviceCertificate: res.device_certificate,
      pendingBundle: pending.pendingBundle,
      linkId: pending.linkId,
      approverEphemeralPubB64: res.approver_ephemeral_pub,
      encryptedSyncPayloadB64: res.encrypted_sync_payload,
    });
    pendingDeviceLinkRef.current = null;
    try {
      await uploadPreKeyBundle(finalized.uploadPayload);
    } catch {
      // non-fatal
    }
    const keys = await getOrCreateDeviceKeyPair(res.user.id);
    const fp = await computePublicKeyFingerprint(keys.publicKeyBase64);
    setDeviceKeys(keys);
    setOwnFingerprint(fp);
    setSignalIdentity(finalized.identity);
    decryptedMemoryCacheRef.current.clear();
    lastSeenSeqByRoomRef.current.clear();
    messagesByRoomRef.current.clear();
    initialLoadedRoomsRef.current.clear();
    savePersistedUserSnapshot(res.user);
    setUser(res.user);
    if (res.user.devices) {
      setUserDevices(res.user.devices);
    }
    const roomsRes = await fetchRooms();
    setRooms(roomsRes.rooms);
    savePersistedRooms(res.user.id, roomsRes.rooms);
    if (roomsRes.rooms.length > 0) {
      setActiveRoomId(roomsRes.rooms[0].id);
      setMobileShowChat(true);
      replaceNavState('chat', roomsRes.rooms[0].id, null);
    } else {
      setActiveRoomId(null);
      replaceNavState('home', null, null);
    }
    setCacheBump((b) => b + 1);
    return true;
  }, [replaceNavState]);

  /**
   * Encrypts an outbound message or media attachment using E2EE v2 (X3DH + Double Ratchet)
   * when the peer has published a v2 PreKey bundle, or falls back to E2EE v1 ONLY if the
   * peer has never upgraded to v2 (`minProtocolVersion === 1`).
   * Rejects downgrade attempts if the peer was previously pinned at `minProtocolVersion === 2`.
   */
  const prepareOutboundEncryptedPayload = async (params: {
    contentType: ContentTypeV2;
    replyToId: string | null;
    textBody?: string;
    rawAttachmentBytes?: Uint8Array | null;
    attachmentMime?: string;
    mediaMeta?: Record<string, unknown>;
    legacyV1PlaintextJson: string;
    cachedDisplay: {
      text: string;
      imageUrl?: string;
      voiceData?: CachedDecryptedMessageV2['voiceData'];
      gifData?: CachedDecryptedMessageV2['gifData'];
      stickerData?: CachedDecryptedMessageV2['stickerData'];
    };
  }): Promise<{
    envelope: string;
    clientMsgUid: string;
  }> => {
    if (!activeRoomId || !user || !activeRoom?.peer) {
      throw new Error('Cannot encrypt message without an active room and peer.');
    }
    const peerObj = activeRoom.peer;
    const minVer = getPeerMinProtocolVersion(user.id, activeRoomId, peerObj.id);
    const peerHasV2 = Boolean(peerObj.identity_key && peerObj.signed_prekey);

    if (minVer === 2 && !peerHasV2) {
      throw new Error(
        'Security error: Peer previously used E2EE v2; downgrade to legacy v1 blocked.'
      );
    }

    if (peerHasV2 && peerObj.identity_key) {
      let peerBundle: PeerPreKeyBundle | null = null;
      let peerDeviceBundles: PeerPreKeyBundle[] | null = null;
      let selfCompanionBundles: PeerPreKeyBundle[] | null = null;

      const selfMemberInRoom = activeRoom.members?.find(
        (m) => m.id === user.id
      );
      const effectiveSelfDevices =
        selfMemberInRoom?.devices && selfMemberInRoom.devices.length > 0
          ? selfMemberInRoom.devices
          : userDevices.length > 0
            ? userDevices
            : user.devices || null;
      const effectiveSelfRevoked =
        selfMemberInRoom?.revoked_devices || user.revoked_devices || null;

      const hasSession = await hasActiveMultiDeviceSessionsV2({
        userId: user.id,
        selfDeviceId: user.device_id || 1,
        roomId: activeRoomId,
        peerId: peerObj.id,
        peerIdentityKey: peerObj.identity_key,
        peerDevices: peerObj.devices || null,
        selfDevices: effectiveSelfDevices,
      });

      if (!hasSession) {
        const claimed = await claimPeerPreKeyBundle(activeRoomId, {
          reason: 'initial',
        });
        peerBundle = claimed.bundle;
        peerDeviceBundles =
          claimed.peer_device_bundles ||
          (claimed.bundle ? [claimed.bundle] : null);
        selfCompanionBundles = claimed.self_companion_bundles || null;
      }

      const v2Out = await encryptRoomMessageV2({
        userId: user.id,
        selfDeviceId: user.device_id || 1,
        selfAccountIdentityKey: user.identity_key,
        roomId: activeRoomId,
        peerId: peerObj.id,
        peerIdentityKey: peerObj.identity_key,
        peerDevices: peerObj.devices || null,
        peerRevokedDevices: peerObj.revoked_devices || null,
        selfDevices: effectiveSelfDevices,
        selfRevokedDevices: effectiveSelfRevoked,
        peerBundleIfNoSession: peerBundle,
        peerDeviceBundles,
        selfCompanionBundles,
        contentType: params.contentType,
        replyToId: params.replyToId,
        textBody: params.textBody,
        rawAttachmentBytes: params.rawAttachmentBytes,
        attachmentMime: params.attachmentMime,
        mediaMeta: params.mediaMeta,
        cachedDisplay: params.cachedDisplay,
      });

      decryptedMemoryCacheRef.current.set(
        `${activeRoomId}:uid:${v2Out.clientMsgUid}`,
        v2Out.cachedEntry
      );

      return {
        envelope: v2Out.envelope,
        clientMsgUid: v2Out.clientMsgUid,
      };
    }

    if (!activeRoomKey) {
      throw new Error(
        'Cannot send message until peer joins and E2EE key exchange completes.'
      );
    }

    const clientMsgUid = `${Date.now()}-${Math.random()
      .toString(36)
      .slice(2, 8)}`;
    const encryptedContent = await encryptMessageContent(
      activeRoomKey,
      params.legacyV1PlaintextJson,
      activeRoomId
    );
    return {
      envelope: encryptedContent,
      clientMsgUid,
    };
  };

  const sendTypingState = (isTyping: boolean) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: 'typing', is_typing: isTyping }));
  };

  const handleDraftChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const val = e.target.value;
    setDraftMessage(val);

    const now = Date.now();
    if (val.trim().length > 0) {
      if (now - lastTypingSentRef.current > 1200) {
        sendTypingState(true);
        lastTypingSentRef.current = now;
      }
      if (typingTimeoutRef.current) {
        clearTimeout(typingTimeoutRef.current);
      }
      typingTimeoutRef.current = window.setTimeout(() => {
        sendTypingState(false);
        lastTypingSentRef.current = 0;
      }, 2000);
    } else {
      if (typingTimeoutRef.current) {
        clearTimeout(typingTimeoutRef.current);
      }
      sendTypingState(false);
      lastTypingSentRef.current = 0;
    }
  };

  const handleInsertEmoji = (emoji: string) => {
    if (!emoji) return;
    const input = composerInputRef.current;
    const isInputFocused =
      Boolean(input) &&
      typeof document !== 'undefined' &&
      document.activeElement === input;
    if (
      input &&
      isInputFocused &&
      typeof input.selectionStart === 'number' &&
      typeof input.selectionEnd === 'number'
    ) {
      const start = input.selectionStart;
      const end = input.selectionEnd;
      setDraftMessage((prev) => {
        const clampedStart = Math.min(start, prev.length);
        const clampedEnd = Math.min(Math.max(clampedStart, end), prev.length);
        return `${prev.slice(0, clampedStart)}${emoji}${prev.slice(clampedEnd)}`;
      });
      requestAnimationFrame(() => {
        try {
          // Only update selection range while focused so Android WebView does not
          // forcibly focus the textarea and raise the soft keyboard behind the picker.
          if (document.activeElement === input) {
            const caret = start + emoji.length;
            input.setSelectionRange(caret, caret);
          }
        } catch {
          // ignore if unfocused or detached
        }
      });
      return;
    }
    setDraftMessage((prev) => `${prev}${emoji}`);
  };

  const handleSendGif = async (gifItem: GifSearchResultItem) => {
    const canSendAny = Boolean(
      activeRoomId &&
        !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (!activeRoomId || !canSendAny) return;
    setActionError(null);
    try {
      let resolvedGifUrl = gifItem.gifUrl;
      let rawData = dataUrlToRawBytes(gifItem.gifUrl);

      // When sending a bundled local `/gifs/...` asset in a real browser, encrypt its raw GIF bytes directly
      if (!rawData && gifItem.gifUrl.startsWith('/gifs/')) {
        try {
          const assetRes = await fetch(gifItem.gifUrl);
          if (assetRes.ok) {
            const buf = await assetRes.arrayBuffer();
            const bytes = new Uint8Array(buf);
            if (
              isValidImageMagicBytes(bytes, 'image/gif') &&
              bytes.byteLength <= 3 * 1024 * 1024
            ) {
              rawData = { mimeType: 'image/gif', bytes };
              resolvedGifUrl = `data:image/gif;base64,${bytesToBase64(bytes)}`;
            }
          }
        } catch {
          // Keep local `/gifs/...` path if fetch is mocked or unavailable
        }
      }

      const payloadJson = JSON.stringify({
        type: 'gif',
        gifUrl: resolvedGifUrl,
        title: gifItem.title,
      });
      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'gif',
        replyToId: replyingTo?.id || null,
        rawAttachmentBytes: rawData ? rawData.bytes : null,
        attachmentMime: rawData ? rawData.mimeType : 'image/gif',
        mediaMeta: {
          id: gifItem.id,
          title: gifItem.title,
          gifUrl: rawData ? undefined : resolvedGifUrl,
          previewUrl: gifItem.previewUrl,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: `🎬 GIF: ${gifItem.title}`,
          gifData: {
            gifUrl: resolvedGifUrl,
            title: gifItem.title,
          },
        },
      });
      const res = await uploadEncryptedMedia(activeRoomId, {
        message_type: 'gif',
        mime_type: 'image/gif',
        size_bytes: rawData ? rawData.bytes.byteLength : payloadJson.length,
        content: envelope,
        reply_to_id: replyingTo?.id || null,
        client_msg_id: clientMsgUid,
      });
      if (user) {
        await acknowledgeSentMessageV2({
          userId: user.id,
          selfDeviceId: user.device_id || 1,
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }
      updateRoomMessagesCache(activeRoomId, (prev) =>
        mergeMessagesChronologically(prev, [res.message])
      );
      setRooms((prev) =>
        prev.map((r) =>
          r.id === activeRoomId ? { ...r, last_message: res.message } : r
        )
      );
      setComposerPopover(null);
      setReplyingTo(null);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to send encrypted GIF.'
      );
    }
  };

  const handleSendSticker = async (sticker: StickerDefinition) => {
    const canSendAny = Boolean(
      activeRoomId &&
        !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (!activeRoomId || !canSendAny) return;
    setActionError(null);
    try {
      let rawBinaryBytes: Uint8Array | null = null;
      let effectiveMime: string = 'application/x-horizon-sticker';
      let displayStickerUrl = sticker.svgDataUrl;

      // For bundled transparent WebP / PNG stickers, encrypt raw binary bytes in E2EE v2 when available
      if (
        sticker.svgDataUrl.startsWith('/stickers/') &&
        (sticker.mimeType === 'image/webp' || sticker.mimeType === 'image/png')
      ) {
        try {
          const assetRes = await fetch(sticker.svgDataUrl);
          if (assetRes.ok) {
            const buf = await assetRes.arrayBuffer();
            const bytes = new Uint8Array(buf);
            if (
              isValidImageMagicBytes(bytes, sticker.mimeType) &&
              bytes.byteLength <= 512 * 1024
            ) {
              rawBinaryBytes = bytes;
              effectiveMime = sticker.mimeType;
              displayStickerUrl = `data:${sticker.mimeType};base64,${bytesToBase64(bytes)}`;
            }
          }
        } catch {
          // Fall back to catalog sticker reference if fetch is mocked or offline cache unavailable
        }
      }

      const payloadJson = JSON.stringify({
        type: 'sticker',
        stickerId: sticker.id,
        packId: sticker.packId,
        label: sticker.label,
        svgDataUrl: sticker.svgDataUrl,
        animated: sticker.animated,
      });
      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'sticker',
        replyToId: replyingTo?.id || null,
        rawAttachmentBytes: rawBinaryBytes,
        attachmentMime: effectiveMime,
        mediaMeta: {
          stickerId: sticker.id,
          packId: sticker.packId,
          label: sticker.label,
          svgDataUrl: rawBinaryBytes ? undefined : sticker.svgDataUrl,
          animated: sticker.animated,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: `✨ Sticker: ${sticker.label}`,
          stickerData: {
            stickerId: sticker.id,
            packId: sticker.packId,
            label: sticker.label,
            svgDataUrl: displayStickerUrl,
            animated: sticker.animated,
          },
        },
      });
      const res = await uploadEncryptedMedia(activeRoomId, {
        message_type: 'sticker',
        mime_type: effectiveMime,
        size_bytes: rawBinaryBytes
          ? rawBinaryBytes.byteLength
          : payloadJson.length,
        content: envelope,
        reply_to_id: replyingTo?.id || null,
        client_msg_id: clientMsgUid,
      });
      if (user) {
        await acknowledgeSentMessageV2({
          userId: user.id,
          selfDeviceId: user.device_id || 1,
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }
      updateRoomMessagesCache(activeRoomId, (prev) =>
        mergeMessagesChronologically(prev, [res.message])
      );
      setRooms((prev) =>
        prev.map((r) =>
          r.id === activeRoomId ? { ...r, last_message: res.message } : r
        )
      );
      setComposerPopover(null);
      setReplyingTo(null);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to send encrypted sticker.'
      );
    }
  };

  const startVoiceRecording = async () => {
    const canSendAny = Boolean(
      activeRoomId &&
        !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (isRecordingVoice || isRecordingVoiceRef.current || !activeRoomId || !canSendAny) {
      return;
    }
    setActionError(null);
    setComposerPopover(null);
    isRecordingVoiceRef.current = true;
    setIsRecordingVoice(true);
    setRecordingSeconds(0);
    recordingStartRef.current = Date.now();
    recordedChunksRef.current = [];

    recordingTimerRef.current = window.setInterval(() => {
      const elapsedSec = (Date.now() - recordingStartRef.current) / 1000;
      setRecordingSeconds(elapsedSec);
    }, 100);

    try {
      if (
        navigator.mediaDevices &&
        typeof navigator.mediaDevices.getUserMedia === 'function' &&
        typeof window.MediaRecorder !== 'undefined'
      ) {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        if (!isRecordingVoiceRef.current) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        mediaStreamRef.current = stream;
        // Reset start timestamp after any interactive OS permission dialog completes
        recordingStartRef.current = Date.now();
        setRecordingSeconds(0);
        const { recorderMimeType } = selectSupportedAudioMimeType();
        let recorder: MediaRecorder;
        try {
          recorder = recorderMimeType
            ? new MediaRecorder(stream, { mimeType: recorderMimeType })
            : new MediaRecorder(stream);
        } catch {
          recorder = new MediaRecorder(stream);
        }
        mediaRecorderRef.current = recorder;
        recorder.ondataavailable = (ev) => {
          if (ev.data && ev.data.size > 0) {
            recordedChunksRef.current.push(ev.data);
          }
        };
        recorder.start(100);
      }
    } catch (err) {
      mediaRecorderRef.current = null;
      const isPermissionDenied =
        err instanceof Error &&
        (err.name === 'NotAllowedError' ||
          err.name === 'PermissionDeniedError' ||
          err.name === 'SecurityError');
      if (isPermissionDenied) {
        cleanupVoiceRecording();
        setActionError(
          'Microphone permission was denied. Please allow microphone access to record voice messages.'
        );
      }
    }
  };

  const cancelVoiceRecording = () => {
    cleanupVoiceRecording();
  };

  const finishAndSendVoiceRecording = async () => {
    const canSendAny = Boolean(
      activeRoomId &&
        !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (!isRecordingVoice || !activeRoomId || !canSendAny) return;
    const elapsedSec = Math.max(
      1.0,
      Number(((Date.now() - recordingStartRef.current) / 1000).toFixed(1))
    );

    const recorder = mediaRecorderRef.current;
    const negotiatedFallback = selectSupportedAudioMimeType().normalizedMimeType;
    const recorderMimeRaw = recorder?.mimeType || negotiatedFallback || 'audio/webm';

    // Stop active MediaRecorder first so it flushes its final ondataavailable buffer before we copy chunks
    if (recorder && recorder.state !== 'inactive') {
      await new Promise<void>((resolve) => {
        let settled = false;
        const finishStop = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        const prevOnStop = recorder.onstop;
        recorder.onstop = (ev) => {
          if (typeof prevOnStop === 'function') {
            try {
              prevOnStop.call(recorder, ev);
            } catch {
              // ignore
            }
          }
          finishStop();
        };
        try {
          recorder.stop();
          setTimeout(finishStop, 60);
        } catch {
          finishStop();
        }
      });
    }

    const chunks = [...recordedChunksRef.current];
    cleanupVoiceRecording();

    try {
      let dataUrl: string;
      let rawAudioBytes: Uint8Array;
      let mimeType = 'audio/wav';
      let byteLength: number;
      let waveform: number[];
      let duration = elapsedSec;

      if (recorder && chunks.length > 0) {
        const blob = new Blob(chunks, {
          type: recorderMimeRaw,
        });
        const detectedMime =
          normalizeSupportedAudioMime(blob.type) ||
          normalizeSupportedAudioMime(recorderMimeRaw) ||
          negotiatedFallback ||
          'audio/webm';
        mimeType = detectedMime;
        const arrayBuf = await blob.arrayBuffer();
        const rawBytes = new Uint8Array(arrayBuf);
        if (rawBytes.byteLength > 16) {
          rawAudioBytes = rawBytes;
          byteLength = rawBytes.byteLength;
          dataUrl = `data:${mimeType};base64,${bytesToBase64(rawBytes)}`;
          waveform = Array.from({ length: 24 }, (_, i) =>
            Number((0.25 + 0.6 * Math.abs(Math.sin(i * 0.45))).toFixed(2))
          );
        } else {
          const synth = generateSynthesizedWavBytes(elapsedSec);
          mimeType = 'audio/wav';
          rawAudioBytes = synth.bytes;
          byteLength = synth.bytes.byteLength;
          dataUrl = `data:audio/wav;base64,${bytesToBase64(synth.bytes)}`;
          waveform = synth.waveform;
          duration = synth.duration;
        }
      } else {
        const synth = generateSynthesizedWavBytes(elapsedSec);
        mimeType = 'audio/wav';
        rawAudioBytes = synth.bytes;
        byteLength = synth.bytes.byteLength;
        dataUrl = `data:audio/wav;base64,${bytesToBase64(synth.bytes)}`;
        waveform = synth.waveform;
        duration = synth.duration;
      }

      const payloadJson = JSON.stringify({
        type: 'voice',
        dataUrl,
        mimeType,
        duration,
        waveform,
      });

      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'voice',
        replyToId: replyingTo?.id || null,
        rawAttachmentBytes: rawAudioBytes,
        attachmentMime: mimeType,
        mediaMeta: {
          duration,
          waveform,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: `🎤 Voice message (${formatDuration(duration)})`,
          voiceData: {
            audioUrl: dataUrl,
            duration,
            waveform,
            mimeType,
          },
        },
      });

      const res = await uploadEncryptedMedia(activeRoomId, {
        message_type: 'voice',
        mime_type: mimeType,
        size_bytes: byteLength,
        content: envelope,
        reply_to_id: replyingTo?.id || null,
        client_msg_id: clientMsgUid,
      });

      if (user) {
        await acknowledgeSentMessageV2({
          userId: user.id,
          selfDeviceId: user.device_id || 1,
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }

      updateRoomMessagesCache(activeRoomId, (prev) =>
        mergeMessagesChronologically(prev, [res.message])
      );
      setRooms((prev) =>
        prev.map((r) =>
          r.id === activeRoomId ? { ...r, last_message: res.message } : r
        )
      );
      setReplyingTo(null);
    } catch (err) {
      setActionError(
        err instanceof Error
          ? err.message
          : 'Failed to encrypt and send voice message.'
      );
    }
  };

  const handleSendMessage = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (sendingMessageRef.current) return;
    const trimmed = draftMessageRef.current.trim();
    if (!trimmed || !activeRoomId) return;

    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      setActionError('Connection is offline. Reconnecting…');
      return;
    }

    if (peerTrust?.keyChanged) {
      setActionError(
        "Peer's E2EE public key has changed. Please review and verify their new fingerprint in Security Info before sending messages."
      );
      return;
    }

    const canSendAny = Boolean(
      activeRoomKey ||
        (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey)
    );
    if (!canSendAny) {
      setActionError(
        'Cannot send message until peer joins and E2EE key exchange completes.'
      );
      return;
    }

    if (typingTimeoutRef.current) {
      clearTimeout(typingTimeoutRef.current);
      typingTimeoutRef.current = null;
    }
    lastTypingSentRef.current = 0;

    sendingMessageRef.current = true;
    try {
      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'text',
        replyToId: replyingTo?.id || null,
        textBody: trimmed,
        legacyV1PlaintextJson: trimmed,
        cachedDisplay: {
          text: trimmed,
        },
      });
      ws.send(
        JSON.stringify({
          type: 'message',
          content: envelope,
          reply_to_id: replyingTo?.id || null,
          client_msg_id: clientMsgUid,
        })
      );
      draftMessageRef.current = '';
      setDraftMessage('');
      setReplyingTo(null);
      setComposerPopover(null);
    } catch (err) {
      setActionError(
        err instanceof Error
          ? err.message
          : 'Failed to encrypt message with E2EE room key.'
      );
    } finally {
      sendingMessageRef.current = false;
    }
  };

  const handleToggleReaction = async (messageId: string, emoji: string) => {
    if (!activeRoomId) return;
    closeMessageContextMenu();
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(
        JSON.stringify({
          type: 'reaction',
          message_id: messageId,
          emoji,
        })
      );
      return;
    }
    try {
      const res = await toggleMessageReaction(activeRoomId, messageId, emoji);
      setRawMessages((prev) =>
        prev.map((m) =>
          m.id === messageId ? { ...m, reactions: res.reactions } : m
        )
      );
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to update reaction.'
      );
    }
  };

  const handleDeleteMessageForMe = async (message: ChatMessage) => {
    if (!activeRoomId || !user) return;
    closeMessageContextMenu();
    setDeletingInProgress(true);
    setActionError(null);
    try {
      await deleteRoomMessage(activeRoomId, message.id, 'me');
      applyLocalMessageDeletion(activeRoomId, message.id, 'me');
      broadcastCrossTabEvent({
        type: 'MESSAGE_DELETED',
        userId: user.id,
        roomId: activeRoomId,
        messageId: message.id,
        scope: 'me',
      });
      showFeedback('Message deleted for you.');
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to delete message.'
      );
    } finally {
      setDeletingInProgress(false);
    }
  };

  const handleConfirmDeleteForEveryone = async () => {
    if (!activeRoomId || !user || !pendingDeleteEveryoneMsg) return;
    const targetMsg = pendingDeleteEveryoneMsg;
    setDeletingInProgress(true);
    setActionError(null);
    try {
      const res = await deleteRoomMessage(activeRoomId, targetMsg.id, 'everyone');
      const deletedAt = res.deleted_at || new Date().toISOString();
      applyLocalMessageDeletion(activeRoomId, targetMsg.id, 'everyone', deletedAt);
      broadcastCrossTabEvent({
        type: 'MESSAGE_DELETED',
        userId: user.id,
        roomId: activeRoomId,
        messageId: targetMsg.id,
        scope: 'everyone',
        deletedAt,
      });
      closeNavModal('delete_everyone');
      showFeedback('Message deleted for everyone.');
    } catch (err) {
      setActionError(
        err instanceof Error
          ? err.message
          : 'Failed to delete message for everyone.'
      );
      closeNavModal('delete_everyone');
    } finally {
      setDeletingInProgress(false);
    }
  };

  const handleConfirmDeleteConversation = async () => {
    if (!user || !pendingDeleteRoom) return;
    const targetRoomId = pendingDeleteRoom.id;
    setDeletingInProgress(true);
    setActionError(null);
    try {
      await deleteConversation(targetRoomId);
      setPendingDeleteRoom(null);
      setDetailsModalOpen(false);
      applyLocalConversationDeletion(targetRoomId);
      broadcastCrossTabEvent({
        type: 'CONVERSATION_DELETED',
        userId: user.id,
        roomId: targetRoomId,
      });
      showFeedback('Conversation deleted from your devices.');
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to delete conversation.'
      );
      closeNavModal('delete_room');
    } finally {
      setDeletingInProgress(false);
    }
  };

  const handleImageFileSelect = async (
    e: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !activeRoomId) return;

    const canSendAny = Boolean(
      !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (!canSendAny) {
      setActionError(
        'Cannot share encrypted images until E2EE key exchange is active.'
      );
      return;
    }

    const mimeType = file.type.toLowerCase();
    if (!ALLOWED_IMAGE_TYPES.has(mimeType)) {
      setActionError(
        'Unsupported image type. Allowed formats: PNG, JPEG, WEBP, GIF.'
      );
      return;
    }

    if (file.size > MAX_IMAGE_SIZE_BYTES) {
      setActionError('Image exceeds the maximum size limit of 2 MB.');
      return;
    }

    setUploadingImage(true);
    setActionError(null);
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      if (!isValidImageMagicBytes(bytes, mimeType)) {
        throw new Error(
          'Invalid image file signature. File content does not match image header.'
        );
      }

      const caption = draftMessage.trim();
      const dataUrl = `data:${mimeType};base64,${bytesToBase64(bytes)}`;
      const payloadJson = JSON.stringify({
        type: 'image',
        dataUrl,
        caption,
      });

      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'image',
        replyToId: replyingTo?.id || null,
        rawAttachmentBytes: bytes,
        attachmentMime: mimeType,
        mediaMeta: {
          caption,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: caption,
          imageUrl: dataUrl,
        },
      });

      const res = await uploadEncryptedImage(activeRoomId, {
        mime_type: mimeType,
        size_bytes: file.size,
        content: envelope,
        reply_to_id: replyingTo?.id || null,
        client_msg_id: clientMsgUid,
      });

      if (user) {
        await acknowledgeSentMessageV2({
          userId: user.id,
          selfDeviceId: user.device_id || 1,
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }

      updateRoomMessagesCache(activeRoomId, (prev) =>
        mergeMessagesChronologically(prev, [res.message])
      );
      setRooms((prev) =>
        prev.map((r) =>
          r.id === activeRoomId ? { ...r, last_message: res.message } : r
        )
      );
      setDraftMessage('');
      setReplyingTo(null);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to encrypt and send image.'
      );
    } finally {
      setUploadingImage(false);
    }
  };

  const handleCopyInlineCode = async () => {
    if (!activeRoom) return;
    try {
      await navigator.clipboard.writeText(activeRoom.invite_code);
    } catch {
      // ignore
    }
    setCopiedInlineCode(true);
    setTimeout(() => setCopiedInlineCode(false), 2000);
  };

  const handleCopyFingerprint = async (text: string, target: 'own' | 'peer') => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // ignore
    }
    if (target === 'own') {
      setCopiedOwnFp(true);
      setTimeout(() => setCopiedOwnFp(false), 2000);
    } else {
      setCopiedPeerFp(true);
      setTimeout(() => setCopiedPeerFp(false), 2000);
    }
  };

  const handleCopyDetailsText = async (
    text: string,
    target: 'code' | 'session'
  ) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // ignore
    }
    if (target === 'code') {
      setCopiedDetailsCode(true);
      setTimeout(() => setCopiedDetailsCode(false), 2000);
    } else {
      setCopiedDetailsSessionId(true);
      setTimeout(() => setCopiedDetailsSessionId(false), 2000);
    }
  };

  const handleAccessKeySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = accessKeyInput.trim();
    if (!cleaned) {
      setAccessKeyError('Please enter the private server access key.');
      return;
    }
    setStoredAccessKey(cleaned);
    setAccessKeyError(null);
    setAccessKeyRequired(false);
    setBootstrapAttempt((prev) => prev + 1);
  };

  // Seamless zero-delay splash exit transition once real app initialization finishes
  useEffect(() => {
    const wasLoading = prevLoadingInitRef.current;
    prevLoadingInitRef.current = loadingInit;
    if (loadingInit) {
      setSplashExiting(false);
      return;
    }
    if (!wasLoading) return;
    if (accessKeyRequired || initError || !user) {
      setSplashExiting(false);
      return;
    }
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReducedMotion) {
      setSplashExiting(false);
      return;
    }
    setSplashExiting(true);
    const exitTimer = window.setTimeout(() => {
      setSplashExiting(false);
    }, 290);
    return () => {
      clearTimeout(exitTimer);
    };
  }, [loadingInit, accessKeyRequired, initError, user]);

  if (loadingInit) {
    return <HorizonStartupSplash statusLabel={initStageLabel} exiting={false} />;
  }

  if (accessKeyRequired) {
    return (
      <div
        data-testid="access-key-prompt"
        className="safe-viewport-pad flex min-h-dvh w-full max-w-full items-center justify-center bg-[#09090f] text-zinc-200"
      >
        <div className="w-full max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-5 shadow-2xl sm:p-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-violet-500/15 text-violet-300">
              <KeyRound className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <h1
                id="access-key-form-title"
                className="text-base font-semibold text-white"
              >
                Private HorizonChat Server
              </h1>
              <p className="text-xs text-zinc-400">
                Invite-only end-to-end encrypted relay
              </p>
            </div>
          </div>

          <form
            onSubmit={handleAccessKeySubmit}
            method="POST"
            action="/api/session"
            aria-labelledby="access-key-form-title"
            className="mt-5 flex flex-col gap-3"
            noValidate
          >
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="server-access-key-input"
                  className="text-xs font-medium text-zinc-300"
                >
                  Server Access Key <span aria-hidden="true">*</span>
                </label>
                <button
                  type="button"
                  data-testid="toggle-access-key-visibility"
                  aria-pressed={showAccessKey}
                  aria-label={showAccessKey ? 'Hide access key' : 'Show access key'}
                  onClick={() => setShowAccessKey((prev) => !prev)}
                  className="text-[11px] font-medium text-violet-300 hover:text-violet-200"
                >
                  {showAccessKey ? 'Hide' : 'Show'}
                </button>
              </div>
              <input
                id="server-access-key-input"
                name="server_access_key"
                data-testid="server-access-key-input"
                type={showAccessKey ? 'text' : 'password'}
                value={accessKeyInput}
                onChange={(e) => {
                  setAccessKeyInput(e.target.value);
                  if (accessKeyError) {
                    setAccessKeyError(null);
                  }
                }}
                autoComplete="current-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                enterKeyHint="done"
                aria-invalid={accessKeyError ? 'true' : undefined}
                aria-describedby={
                  accessKeyError
                    ? 'access-key-help access-key-error'
                    : 'access-key-help'
                }
                required
                className="w-full rounded-xl border border-white/10 bg-black/40 px-3.5 py-2.5 text-base text-white placeholder-zinc-500 focus:border-violet-500 focus:outline-none"
              />
              <p id="access-key-help" className="text-[11px] text-zinc-400">
                Enter the shared invite key provided by the host. Once verified, it is saved locally on this device.
              </p>
            </div>

            {accessKeyError && (
              <div
                id="access-key-error"
                data-testid="access-key-error"
                role="alert"
                className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
              >
                {accessKeyError}
              </div>
            )}

            <button
              type="submit"
              data-testid="submit-access-key-btn"
              className="mt-1 w-full rounded-xl bg-violet-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-violet-500"
            >
              Unlock HorizonChat
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (initError || !user) {
    const isStorageFailure = initErrorCategory === 'storage';
    return (
      <div
        data-testid="init-error-screen"
        data-error-category={initErrorCategory || 'network'}
        className="safe-viewport-pad flex min-h-dvh w-full max-w-full items-center justify-center bg-[#09090f] text-zinc-200"
      >
        <div className="w-full max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-5 text-center shadow-2xl sm:p-6">
          <h1 className="text-base font-semibold text-white">
            {isStorageFailure
              ? 'Local Key Storage Error'
              : 'Connection Unavailable'}
          </h1>
          <p
            data-testid="init-error-message"
            className="mt-2 break-words text-xs text-zinc-400"
          >
            {initError || 'Could not reach the HorizonChat server.'}
          </p>
          {isStorageFailure && (
            <p className="mt-2 text-[11px] text-zinc-500">
              Your existing local identity and encrypted chats were not cleared. Retry or close background app windows and try again.
            </p>
          )}
          {initDiagnostics.length > 0 && (
            <div
              data-testid="init-diagnostics"
              className="mt-3 rounded-xl border border-white/[0.06] bg-black/30 px-3 py-2 text-left font-mono text-[10px] text-zinc-400"
            >
              {initDiagnostics.map((entry, idx) => (
                <div key={`${entry.stage}-${idx}`} className="truncate">
                  {entry.stage}: {entry.status}
                  {entry.errorCode ? ` (${entry.errorCode})` : ''} • {entry.durationMs}ms
                </div>
              ))}
            </div>
          )}
          <div className="mt-4 flex items-center justify-center gap-2">
            <button
              type="button"
              data-testid="retry-init-btn"
              onClick={() => setBootstrapAttempt((prev) => prev + 1)}
              className="rounded-xl bg-violet-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-violet-500"
            >
              {isStorageFailure ? 'Retry Startup' : 'Retry Connection'}
            </button>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-xl border border-white/[0.09] bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-zinc-300 transition hover:bg-white/[0.08] hover:text-white"
            >
              Reload App
            </button>
          </div>
        </div>
      </div>
    );
  }

  const peer = activeRoom?.peer || null;
  const isPeerOnline = Boolean(
    peer && activeRoom?.online_user_ids.includes(peer.id)
  );
  const isKeyChanged = Boolean(peerTrust?.keyChanged);
  const isPeerVerified = Boolean(peerTrust?.verified && !peerTrust.keyChanged);
  const isPeerV2Capable = Boolean(peer?.identity_key && peer?.signed_prekey);
  const isE2eeReady = Boolean(
    !isKeyChanged && (isPeerV2Capable || (activeRoomKey && peer?.public_key))
  );
  const showMobileConversation = Boolean(mobileShowChat && activeRoom);

  return (
    <div className="relative flex h-dvh w-full max-w-full overflow-hidden bg-[#09090f] text-zinc-100">
      {splashExiting && (
        <HorizonStartupSplash statusLabel={initStageLabel} exiting={true} />
      )}
      {/* Left Sidebar */}
      <aside
        className={`relative z-10 h-full w-full min-w-0 max-w-full flex-col overflow-x-hidden border-r border-white/[0.07] bg-[#0d0d16] md:w-80 md:shrink-0 lg:w-88 ${
          showMobileConversation ? 'hidden md:flex' : 'flex'
        }`}
      >
        {/* Brand Header (Home Navigation) */}
        <header className="safe-top-header flex shrink-0 items-center justify-between gap-3 border-b border-white/[0.06] bg-[#0d0d16]">
          <button
            type="button"
            onClick={() => navigateToHome()}
            data-testid="nav-home-brand-btn"
            aria-label="Go to HorizonChat home"
            title="Home — All conversations"
            className="inline-flex min-h-10 min-w-0 items-center gap-2.5 rounded-xl py-1 pr-2 text-left transition hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-500"
          >
            <div className="h-8 w-8 shrink-0 overflow-hidden rounded-[10px] shadow-sm shadow-violet-950/50 ring-1 ring-violet-300/20">
              <HorizonLogoMark className="h-full w-full" />
            </div>
            <span className="truncate text-base font-semibold leading-none tracking-tight text-white">
              Horizon<span className="text-violet-300">Chat</span>
            </span>
          </button>
        </header>

        {/* Anonymous Device Identity Card */}
        <div className="safe-inline-pad shrink-0 border-b border-white/[0.06] py-3">
          <div className="flex min-w-0 items-center justify-between gap-3 rounded-xl border border-white/[0.07] bg-[#131320] px-3.5 py-2.5">
            <div className="flex min-w-0 items-center gap-2.5">
              <AvatarBadge
                avatar={user.avatar}
                name={user.display_name}
                size="sm"
                online={true}
                showStatus={true}
              />
              <div
                data-testid="current-user-name"
                className="truncate text-sm font-medium text-white"
              >
                {user.display_name}
              </div>
            </div>
            <button
              type="button"
              onClick={() => openNavModal('profile')}
              data-testid="edit-profile-btn"
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
            >
              <Sparkles className="h-3.5 w-3.5 text-violet-400" aria-hidden="true" />
              Identity
            </button>
          </div>
        </div>

        {/* Create / Join Controls */}
        <div className="hc-sidebar-forms safe-inline-pad shrink-0 space-y-2.5 border-b border-white/[0.06] py-3.5">
          <form
            onSubmit={handleCreateRoom}
            className="hc-sidebar-form-row flex w-full min-w-0 gap-2"
          >
            <input
              type="text"
              name="room_label"
              size={1}
              value={newRoomName}
              onChange={(e) => setNewRoomName(e.target.value)}
              maxLength={48}
              placeholder="Room label (optional)…"
              aria-label="New room label"
              className="min-h-11 min-w-0 flex-1 text-ellipsis rounded-xl border border-white/[0.08] bg-[#09090f] px-3 py-2 text-base text-white placeholder:text-[13px] placeholder:text-zinc-500 outline-none transition focus:border-violet-500 md:min-h-9.5 md:py-1.5 md:text-xs md:placeholder:text-xs"
            />
            <button
              type="submit"
              disabled={creatingRoom}
              data-testid="create-room-btn"
              className="inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-xl bg-violet-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm shadow-violet-950/40 transition hover:bg-violet-500 disabled:opacity-50 md:min-h-9.5 md:px-3 md:py-1.5"
            >
              <MessageSquarePlus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>New Room</span>
            </button>
          </form>

          <form
            onSubmit={handleJoinRoom}
            className="hc-sidebar-form-row flex w-full min-w-0 gap-2"
          >
            <div className="relative flex min-w-0 flex-1 items-center">
              <KeyRound
                aria-hidden="true"
                className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-zinc-500"
              />
              <input
                ref={joinCodeInputRef}
                type="text"
                name="invite_code"
                size={1}
                value={joinCodeInput}
                onChange={(e) => setJoinCodeInput(e.target.value.toUpperCase())}
                maxLength={16}
                autoCorrect="off"
                autoCapitalize="characters"
                spellCheck={false}
                enterKeyHint="go"
                placeholder="Invite code (XXXX-XXXX-XX)"
                aria-label="Invite code"
                data-testid="join-code-input"
                className="min-h-11 w-full min-w-0 text-ellipsis rounded-xl border border-white/[0.08] bg-[#09090f] py-2 pl-8.5 pr-3 font-mono text-base tracking-normal text-white [&:not(:placeholder-shown)]:uppercase placeholder:font-sans placeholder:text-[13px] placeholder:tracking-normal placeholder:text-zinc-500 outline-none transition focus:border-violet-500 md:min-h-9.5 md:py-1.5 md:text-xs md:placeholder:text-xs"
              />
            </div>
            <button
              type="button"
              disabled={joiningRoom}
              onClick={() => openNavModal('qr_scanner')}
              data-testid="scan-qr-btn"
              aria-label="Scan QR Code to join room"
              title="Scan QR Code"
              className="inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-xl border border-violet-500/30 bg-violet-500/15 px-3 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25 hover:text-white disabled:opacity-40 md:min-h-9.5 md:px-2.5 md:py-1.5"
            >
              <QrCode className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Scan QR</span>
            </button>
            <button
              type="submit"
              disabled={joiningRoom || !joinCodeInput.trim()}
              data-testid="join-room-btn"
              className="inline-flex min-h-11 min-w-[4.5rem] shrink-0 items-center justify-center whitespace-nowrap rounded-xl border border-white/[0.09] bg-white/[0.05] px-3.5 py-2 text-xs font-semibold text-zinc-200 transition hover:bg-white/[0.1] hover:text-white disabled:opacity-40 md:min-h-9.5 md:min-w-[4rem] md:py-1.5"
            >
              Join
            </button>
          </form>

          {actionError && (
            <div
              role="alert"
              data-testid="action-error-banner"
              className="flex items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
            >
              <span className="min-w-0 flex-1 break-words">{actionError}</span>
              <button
                type="button"
                onClick={() => setActionError(null)}
                aria-label="Dismiss error"
                className="shrink-0 text-rose-300 hover:text-white"
              >
                ✕
              </button>
            </div>
          )}

          {actionFeedback && (
            <div
              role="status"
              aria-live="polite"
              data-testid="action-feedback-banner"
              className="flex items-center justify-between gap-2 rounded-xl border border-violet-500/30 bg-violet-500/10 px-3 py-2 text-xs text-violet-200"
            >
              <span className="min-w-0 flex-1 break-words">{actionFeedback}</span>
              <button
                type="button"
                onClick={() => setActionFeedback(null)}
                aria-label="Dismiss notice"
                className="shrink-0 text-violet-300 hover:text-white"
              >
                ✕
              </button>
            </div>
          )}
        </div>

        {/* Rooms List */}
        <div className="safe-channels-scroll flex-1 overflow-y-auto pt-3.5">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
              Channels ({rooms.length})
            </span>
          </div>

          {rooms.length === 0 ? (
            <div className="rounded-xl border border-dashed border-white/[0.08] bg-[#11111c]/50 px-5 py-6 text-center">
              <Users className="mx-auto h-6 w-6 text-zinc-500" aria-hidden="true" />
              <p className="mt-2.5 text-xs font-medium text-zinc-200">
                No active channels
              </p>
              <p className="mt-1 text-[11px] leading-relaxed text-zinc-500">
                Create a private 1-to-1 room or enter an invite code above.
              </p>
            </div>
          ) : (
            <ul className="space-y-1.5" aria-label="Private channels">
              {rooms.map((room) => {
                const isSelected = room.id === activeRoomId;
                const roomPeer = room.peer;
                const peerOnline = Boolean(
                  roomPeer && room.online_user_ids.includes(roomPeer.id)
                );
                const displayTitle = roomPeer
                  ? roomPeer.display_name
                  : room.name || 'Private Channel';
                const previewText = room.last_message
                  ? room.last_message.deleted_for_everyone
                    ? 'This message was deleted'
                    : roomPreviewMap[room.id] ||
                      (isEncryptedEnvelope(room.last_message.content)
                        ? '🔒 Encrypted message'
                        : room.last_message.content)
                  : null;

                return (
                  <li key={room.id}>
                    <button
                      type="button"
                      onClick={() => navigateToRoom(room.id)}
                      data-testid={`room-item-${room.invite_code}`}
                      className={`flex w-full items-center gap-3 rounded-xl border p-2.5 text-left transition ${
                        isSelected
                          ? 'border-violet-500/40 bg-violet-500/12'
                          : 'border-transparent hover:bg-white/[0.04]'
                      }`}
                    >
                      <AvatarBadge
                        avatar={roomPeer ? roomPeer.avatar : 'eclipse'}
                        name={displayTitle}
                        size="md"
                        online={peerOnline}
                        showStatus={Boolean(roomPeer)}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-medium text-white">
                            {displayTitle}
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-zinc-400">
                            {room.invite_code}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-xs text-zinc-400">
                          {room.last_message && previewText ? (
                            room.last_message.deleted_for_everyone ? (
                              <span className="italic text-zinc-500">
                                This message was deleted
                              </span>
                            ) : (
                              <span>
                                <span className="font-medium text-zinc-300">
                                  {room.last_message.sender_id === user.id
                                    ? 'You: '
                                    : `${room.last_message.sender_name}: `}
                                </span>
                                {previewText}
                              </span>
                            )
                          ) : roomPeer ? (
                            <span className="text-emerald-400/90">
                              Peer connected • E2EE Ready
                            </span>
                          ) : (
                            <span className="text-zinc-500">
                              Waiting for peer to join…
                            </span>
                          )}
                        </div>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </aside>

      {/* Main Conversation Pane */}
      <main
        className={`relative z-10 h-full w-full min-w-0 max-w-full flex-1 flex-col overflow-x-hidden bg-[#09090f] ${
          showMobileConversation ? 'flex' : 'hidden md:flex'
        }`}
      >
        {!activeRoom ? (
          <div className="flex flex-1 flex-col items-center justify-center p-6 text-center sm:p-8">
            <div className="h-14 w-14 overflow-hidden rounded-2xl border border-white/[0.1] shadow-lg shadow-violet-950/40">
              <HorizonLogoMark className="h-full w-full" />
            </div>
            <h1 className="mt-4 text-xl font-semibold tracking-tight text-white">
              HorizonChat
            </h1>
            <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-zinc-400">
              Anonymous 1-to-1 end-to-end encrypted messaging. Keys are generated locally on your device — the server never sees your private keys or message plaintext.
            </p>
            <button
              type="button"
              onClick={handleCreateRoom}
              className="mt-5 inline-flex items-center gap-2 rounded-xl bg-violet-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-violet-500"
            >
              <MessageSquarePlus className="h-4 w-4" />
              Create Private Room
            </button>
          </div>
        ) : (
          <>
            {/* Active Room Header */}
            <header className="safe-top-header safe-top-header-chat flex w-full min-w-0 max-w-full shrink-0 flex-nowrap items-center justify-between gap-2 border-b border-white/[0.07] bg-[#0d0d16]/95 backdrop-blur-md">
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <button
                  type="button"
                  onClick={handleConversationBackButton}
                  data-testid="conversation-back-btn"
                  aria-label="Back to room list"
                  className="header-icon-btn inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl text-zinc-300 transition hover:bg-white/[0.06] hover:text-white md:hidden"
                >
                  <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => openNavModal('details')}
                  data-testid="conversation-header-info-btn"
                  className="flex min-w-0 flex-1 items-center gap-2.5 rounded-xl py-0.5 pr-1 text-left transition hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-500 sm:flex-initial sm:pr-2"
                >
                  <AvatarBadge
                    avatar={peer ? peer.avatar : 'eclipse'}
                    name={peer ? peer.display_name : activeRoom.name}
                    size="md"
                    online={isPeerOnline}
                    showStatus={Boolean(peer)}
                  />
                  <div className="min-w-0">
                    <div
                      data-testid="active-room-title"
                      className="truncate text-sm font-semibold leading-tight text-white sm:text-[15px]"
                    >
                      {peer ? peer.display_name : activeRoom.name}
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-[11px] leading-tight">
                      {peer ? (
                        <>
                          <span
                            aria-hidden="true"
                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                              isPeerOnline ? 'bg-emerald-400' : 'bg-zinc-600'
                            }`}
                          />
                          <span
                            data-testid="peer-status-text"
                            className={`truncate ${
                              isPeerOnline ? 'text-emerald-400/90' : 'text-zinc-500'
                            }`}
                          >
                            {isPeerOnline ? 'Online' : 'Offline'}
                          </span>
                        </>
                      ) : (
                        <span
                          data-testid="peer-status-text"
                          className="truncate text-zinc-500"
                        >
                          Waiting for peer
                        </span>
                      )}
                    </div>
                  </div>
                </button>
              </div>

              <div className="relative flex shrink-0 items-center gap-1.5">
                {activeRoom.peer && (
                  <button
                    type="button"
                    data-testid="start-voice-call-btn"
                    disabled={callState.status !== 'idle'}
                    aria-label={`Start voice call with ${activeRoom.peer.display_name}`}
                    title="Voice call"
                    onClick={() => {
                      if (!activeRoom.peer) return;
                      void callControllerRef.current?.startOutgoingCall(
                        activeRoom.id,
                        {
                          id: activeRoom.peer.id,
                          display_name: activeRoom.peer.display_name,
                          avatar: activeRoom.peer.avatar,
                        }
                      );
                    }}
                    className="header-icon-btn inline-flex h-9 w-9 items-center justify-center rounded-xl border border-white/[0.07] bg-white/[0.03] text-zinc-300 transition hover:bg-violet-500/20 hover:text-violet-200 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    <Phone className="h-4 w-4" aria-hidden="true" />
                  </button>
                )}
                <button
                  type="button"
                  data-testid="open-header-menu-btn"
                  aria-label={
                    isKeyChanged
                      ? 'Conversation options (security alert)'
                      : 'Conversation options'
                  }
                  aria-expanded={overflowMenuOpen}
                  popoverTarget={headerOverflowPopoverId}
                  onClick={() => {
                    const el = overflowPopoverRef.current;
                    if (!el || typeof el.togglePopover !== 'function') {
                      setOverflowMenuOpen((prev) => !prev);
                    }
                  }}
                  className="header-icon-btn relative inline-flex h-9 w-9 items-center justify-center rounded-xl border border-white/[0.07] bg-white/[0.03] text-zinc-300 transition hover:bg-white/[0.08] hover:text-white aria-expanded:bg-white/[0.1] aria-expanded:text-white"
                >
                  <EllipsisVertical className="h-4 w-4" aria-hidden="true" />
                  {isKeyChanged && (
                    <span
                      aria-hidden="true"
                      className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-rose-500 ring-2 ring-[#0d0d16]"
                    />
                  )}
                </button>

                <div
                  ref={overflowPopoverRef}
                  id={headerOverflowPopoverId}
                  popover="auto"
                  data-open={overflowMenuOpen ? 'true' : 'false'}
                  data-testid="header-overflow-menu"
                  onToggle={(e) => {
                    const nextOpen =
                      (
                        e as React.SyntheticEvent<HTMLDivElement> & {
                          newState?: string;
                        }
                      ).newState === 'open';
                    setOverflowMenuOpen(nextOpen);
                  }}
                  className="header-overflow-popover z-50 min-w-48 rounded-2xl border border-white/[0.09] bg-[#131320]/98 p-1.5 text-zinc-100 shadow-2xl backdrop-blur-xl"
                >
                  <button
                    type="button"
                    data-testid="menu-home-btn"
                    onClick={() => {
                      closeOverflowPopover();
                      navigateToHome();
                    }}
                    className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white"
                  >
                    <Home
                      className="h-4 w-4 shrink-0 text-violet-400"
                      aria-hidden="true"
                    />
                    <span>All conversations</span>
                  </button>
                  <button
                    type="button"
                    data-testid="open-details-modal-btn"
                    onClick={() => {
                      closeOverflowPopover();
                      openNavModal('details');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white"
                  >
                    <Info
                      className="h-4 w-4 shrink-0 text-violet-400"
                      aria-hidden="true"
                    />
                    <span>Conversation details</span>
                  </button>
                  <button
                    type="button"
                    data-testid="open-invite-modal-btn"
                    onClick={() => {
                      closeOverflowPopover();
                      openNavModal('invite');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white"
                  >
                    <QrCode
                      className="h-4 w-4 shrink-0 text-violet-400"
                      aria-hidden="true"
                    />
                    <span>Invite / QR</span>
                  </button>
                  <button
                    type="button"
                    data-testid="open-security-modal-btn"
                    onClick={() => {
                      closeOverflowPopover();
                      openNavModal('security');
                    }}
                    className="flex w-full items-center justify-between gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white"
                  >
                    <span className="flex items-center gap-2.5">
                      {isKeyChanged ? (
                        <ShieldAlert
                          className="h-4 w-4 shrink-0 text-rose-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <ShieldCheck
                          className="h-4 w-4 shrink-0 text-violet-400"
                          aria-hidden="true"
                        />
                      )}
                      <span>Security</span>
                    </span>
                    {isKeyChanged && (
                      <span className="rounded-full bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                        Alert
                      </span>
                    )}
                  </button>
                  <hr className="my-1 border-white/[0.07]" />
                  <button
                    type="button"
                    data-testid="open-delete-conversation-btn"
                    onClick={() => {
                      closeOverflowPopover();
                      openNavModal('delete_room', { deleteRoom: activeRoom });
                    }}
                    className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-rose-300 transition hover:bg-rose-500/12 hover:text-rose-200"
                  >
                    <Trash2
                      className="h-4 w-4 shrink-0 text-rose-400"
                      aria-hidden="true"
                    />
                    <span>Delete conversation</span>
                  </button>
                </div>
              </div>
            </header>

            {/* Mobile-only compact feedback/error bar when sidebar is hidden */}
            {(actionFeedback || actionError) && (
              <div className="safe-chat-banner w-full min-w-0 border-b border-white/[0.06] bg-[#0e0e18] md:hidden">
                {actionError && (
                  <div
                    role="alert"
                    className="flex items-center justify-between gap-2 text-xs text-rose-200"
                  >
                    <span className="min-w-0 flex-1 break-words">{actionError}</span>
                    <button
                      type="button"
                      onClick={() => setActionError(null)}
                      aria-label="Dismiss error"
                      className="shrink-0 text-rose-300 hover:text-white"
                    >
                      ✕
                    </button>
                  </div>
                )}
                {actionFeedback && !actionError && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-center justify-between gap-2 text-xs text-violet-200"
                  >
                    <span className="min-w-0 flex-1 break-words">{actionFeedback}</span>
                    <button
                      type="button"
                      onClick={() => setActionFeedback(null)}
                      aria-label="Dismiss notice"
                      className="shrink-0 text-violet-300 hover:text-white"
                    >
                      ✕
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Messages Scroll Area */}
            <div
              role="log"
              aria-live="polite"
              aria-label="Conversation messages"
              onScroll={cancelLongPress}
              className="safe-chat-messages min-w-0 flex-1 overflow-x-hidden overflow-y-auto"
            >
              {/* Warning Banner if Peer's Public Key Changed */}
              {isKeyChanged && peerTrust && (
                <div
                  role="alert"
                  data-testid="key-change-warning"
                  className="mx-auto mb-5 max-w-xl rounded-xl border border-rose-500/40 bg-rose-950/30 p-3.5 text-xs text-rose-100 sm:p-4"
                >
                  <div className="flex items-start gap-3">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <div className="min-w-0 flex-1">
                      <h3 className="font-semibold text-white">
                        {peerTrust.previouslyVerified
                          ? "Security Warning: Verified Peer's Encryption Key Changed!"
                          : "Security Warning: Peer's Encryption Key Changed!"}
                      </h3>
                      <p className="mt-1 text-rose-200/90">
                        {peer?.display_name || 'Your peer'}&apos;s ECDH public key no longer matches their previously recorded fingerprint. Messaging is paused because HorizonChat never silently trusts a changed key.
                      </p>
                      <button
                        type="button"
                        onClick={() => openNavModal('security')}
                        data-testid="review-key-change-btn"
                        className="mt-2.5 inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-rose-500"
                      >
                        Review Fingerprints
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {e2eeError && (
                <div
                  role="alert"
                  className="mx-auto mb-4 flex max-w-lg items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200 sm:px-4"
                >
                  <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                  <span className="min-w-0 flex-1 break-words">{e2eeError}</span>
                </div>
              )}

              {/* Inline Invite & QR Banner when Peer hasn't joined yet */}
              {!peer && (
                <div
                  data-testid="waiting-for-peer-card"
                  className="mx-auto mb-6 w-full max-w-lg rounded-2xl border border-white/[0.08] bg-[#11111c] p-4 shadow-lg sm:p-5"
                >
                  <div className="flex flex-col items-center gap-4 sm:flex-row">
                    {inlineQrUrl && (
                      <img
                        src={inlineQrUrl}
                        alt={`QR Code for ${activeRoom.invite_code}`}
                        data-testid="inline-qr-image"
                        className="h-32 w-32 shrink-0 rounded-xl border border-white/[0.08] bg-[#09090f] p-2"
                      />
                    )}
                    <div className="w-full min-w-0 flex-1 text-center sm:text-left">
                      <span className="inline-flex items-center gap-1 rounded-full border border-violet-500/25 bg-violet-500/10 px-2.5 py-0.5 text-[10px] font-medium text-violet-300">
                        <UserCheck className="h-3 w-3 shrink-0" /> 1-to-1 E2EE Invite Ready
                      </span>
                      <h3 className="mt-2 text-sm font-semibold text-white">
                        Share this code with your peer
                      </h3>
                      <p className="mt-1 text-xs text-zinc-400">
                        Once your peer joins, ECDH P-256 keys are exchanged automatically for end-to-end encrypted messaging:
                      </p>
                      <div className="mt-3 flex flex-wrap items-center justify-center gap-2 sm:justify-start">
                        <code
                          data-testid="active-invite-code"
                          className="max-w-full break-all rounded-xl border border-white/[0.09] bg-[#09090f] px-3 py-1.5 font-mono text-xs font-semibold tracking-widest text-zinc-100"
                        >
                          {activeRoom.invite_code}
                        </code>
                        <button
                          type="button"
                          onClick={handleCopyInlineCode}
                          data-testid="copy-invite-code-btn"
                          className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500"
                        >
                          {copiedInlineCode ? (
                            <>
                              <Check className="h-3.5 w-3.5" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copy
                            </>
                          )}
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {messages.length === 0 ? (
                <div className="my-12 text-center">
                  <p className="text-xs text-zinc-500">
                    {isE2eeReady
                      ? 'End-to-end encryption is active. Send an encrypted message below.'
                      : 'Waiting for peer to join to establish end-to-end encrypted channel.'}
                  </p>
                </div>
              ) : (
                <div className="flex flex-col" data-testid="message-list">
                  {hasMoreMessagesByRoom[activeRoom.id] && (
                    <div className="flex justify-center pb-2">
                      <button
                        type="button"
                        disabled={loadingOlderMessages}
                        onClick={handleLoadOlderMessages}
                        data-testid="load-older-messages-btn"
                        className="rounded-xl border border-white/[0.08] bg-[#131320] px-3 py-1 text-xs font-medium text-zinc-300 transition hover:bg-white/[0.08] hover:text-white disabled:opacity-50"
                      >
                        {loadingOlderMessages
                          ? 'Loading earlier messages…'
                          : 'Load earlier messages'}
                      </button>
                    </div>
                  )}
                  {messages.map((msg, idx) => {
                    if (msg.message_type === 'call_event') {
                      const callData =
                        msg.call_event_data ||
                        parseCallHistoryPayload(msg.content);
                      const summary = callData
                        ? describeCallHistoryForUser(callData, user.id)
                        : {
                            label: 'Voice call',
                            durationLabel: null,
                            isMissed: false,
                            isOutgoing: msg.sender_id === user.id,
                            isRejected: false,
                            previewText: '📞 Voice call',
                          };
                      return (
                        <div
                          key={msg.id}
                          data-testid="call-history-item"
                          data-call-id={callData?.call_id || msg.id}
                          data-call-outcome={callData?.outcome || 'unknown'}
                          data-call-missed={summary.isMissed ? 'true' : 'false'}
                          className="my-2 flex justify-center px-2"
                        >
                          <div
                            className={`inline-flex max-w-[90%] items-center gap-2 rounded-2xl border px-3.5 py-1.5 text-xs shadow-sm ${
                              summary.isMissed
                                ? 'border-rose-500/30 bg-rose-500/12 text-rose-200'
                                : summary.isRejected
                                  ? 'border-amber-500/20 bg-amber-500/10 text-amber-100/90'
                                  : 'border-white/[0.08] bg-[#141422]/90 text-zinc-200'
                            }`}
                          >
                            {summary.isMissed ? (
                              <PhoneMissed
                                className="h-3.5 w-3.5 shrink-0 text-rose-400"
                                aria-hidden="true"
                              />
                            ) : summary.isRejected ? (
                              <PhoneOff
                                className="h-3.5 w-3.5 shrink-0 text-amber-300"
                                aria-hidden="true"
                              />
                            ) : summary.isOutgoing ? (
                              <PhoneOutgoing
                                className="h-3.5 w-3.5 shrink-0 text-emerald-400"
                                aria-hidden="true"
                              />
                            ) : (
                              <PhoneIncoming
                                className="h-3.5 w-3.5 shrink-0 text-violet-300"
                                aria-hidden="true"
                              />
                            )}
                            <span className="font-medium">{summary.label}</span>
                            {summary.durationLabel && (
                              <span
                                data-testid="call-history-duration"
                                className="font-mono text-[11px] opacity-80"
                              >
                                · {summary.durationLabel}
                              </span>
                            )}
                            <time
                              dateTime={msg.created_at}
                              className="text-[10px] opacity-65"
                            >
                              {formatTime(msg.created_at)}
                            </time>
                          </div>
                        </div>
                      );
                    }

                    const isMine = msg.sender_id === user.id;
                    const displayContent = msg.decrypted_text ?? msg.content;
                    const parentMsg = msg.reply_to_id
                      ? messageById.get(msg.reply_to_id) || null
                      : null;

                    const prevMsg = idx > 0 ? messages[idx - 1] : null;
                    const nextMsg =
                      idx < messages.length - 1 ? messages[idx + 1] : null;
                    const msgTimeMs = Date.parse(msg.created_at);
                    const prevTimeMs = prevMsg ? Date.parse(prevMsg.created_at) : NaN;
                    const nextTimeMs = nextMsg ? Date.parse(nextMsg.created_at) : NaN;
                    const isSameSenderAsPrev = Boolean(
                      prevMsg &&
                        prevMsg.message_type !== 'call_event' &&
                        prevMsg.sender_id === msg.sender_id &&
                        (!Number.isFinite(msgTimeMs) ||
                          !Number.isFinite(prevTimeMs) ||
                          Math.abs(msgTimeMs - prevTimeMs) < MESSAGE_GROUP_WINDOW_MS)
                    );
                    const isSameSenderAsNext = Boolean(
                      nextMsg &&
                        nextMsg.message_type !== 'call_event' &&
                        nextMsg.sender_id === msg.sender_id &&
                        (!Number.isFinite(msgTimeMs) ||
                          !Number.isFinite(nextTimeMs) ||
                          Math.abs(nextTimeMs - msgTimeMs) < MESSAGE_GROUP_WINDOW_MS)
                    );
                    const prevHadReactions = Boolean(
                      prevMsg && (prevMsg.reactions?.length || 0) > 0
                    );
                    const showIncomingAvatar = !isMine && !isSameSenderAsNext;
                    const showIncomingSenderName =
                      !isMine && !msg.deleted_for_everyone && !isSameSenderAsPrev;
                    const isSelected = messageContextMenu?.message.id === msg.id;

                    const reactionGroups = new Map<
                      string,
                      { count: number; reactedByMe: boolean; names: string[] }
                    >();
                    for (const r of msg.reactions || []) {
                      const prev = reactionGroups.get(r.emoji) || {
                        count: 0,
                        reactedByMe: false,
                        names: [],
                      };
                      prev.count += 1;
                      if (r.user_id === user.id) prev.reactedByMe = true;
                      prev.names.push(r.user_name);
                      reactionGroups.set(r.emoji, prev);
                    }

                    const receiptStatus: 'sent' | 'delivered' | 'read' =
                      msg.read_at
                        ? 'read'
                        : msg.delivered_at
                          ? 'delivered'
                          : 'sent';
                    const isDeletedForEveryone = Boolean(msg.deleted_for_everyone);
                    const hasTextBody = Boolean(
                      !isDeletedForEveryone &&
                        ((!msg.message_type || msg.message_type === 'text') ||
                          (msg.message_type === 'image' && displayContent) ||
                          msg.decryption_failed)
                    );
                    const isInlineMetaText = Boolean(
                      hasTextBody &&
                        !msg.decryption_failed &&
                        (!msg.message_type || msg.message_type === 'text')
                    );
                    const isMediaOnly = Boolean(
                      !isDeletedForEveryone &&
                        !msg.decryption_failed &&
                        !msg.reply_to_id &&
                        ((msg.message_type === 'image' &&
                          Boolean(msg.decrypted_image_url) &&
                          !displayContent) ||
                          (msg.message_type === 'gif' && Boolean(msg.decrypted_gif)))
                    );
                    const isSticker = Boolean(
                      !isDeletedForEveryone &&
                        !msg.decryption_failed &&
                        msg.message_type === 'sticker' &&
                        Boolean(msg.decrypted_sticker)
                    );

                    const bubbleRadiusClass = isMine
                      ? isSameSenderAsPrev && isSameSenderAsNext
                        ? 'rounded-[18px] rounded-r-[6px]'
                        : isSameSenderAsPrev
                          ? 'rounded-[18px] rounded-tr-[6px] rounded-br-[5px]'
                          : isSameSenderAsNext
                            ? 'rounded-[18px] rounded-br-[6px]'
                            : 'rounded-[18px] rounded-br-[5px]'
                      : isSameSenderAsPrev && isSameSenderAsNext
                        ? 'rounded-[18px] rounded-l-[6px]'
                        : isSameSenderAsPrev
                          ? 'rounded-[18px] rounded-tl-[6px] rounded-bl-[5px]'
                          : isSameSenderAsNext
                            ? 'rounded-[18px] rounded-bl-[6px]'
                            : 'rounded-[18px] rounded-bl-[5px]';

                    const bubblePadClass = isMediaOnly
                      ? 'p-1.5'
                      : isSticker
                        ? 'px-2 py-1.5'
                        : 'px-2.5 py-1.5 sm:px-3 sm:py-1.5';

                    const rowSpacingClass =
                      idx === 0
                        ? ''
                        : isSameSenderAsPrev
                          ? prevHadReactions
                            ? 'mt-1.5'
                            : 'mt-0.5'
                          : 'mt-2.5';

                    const metaEl = (
                      <div
                        className={`flex shrink-0 items-center justify-end gap-1 text-right text-[10px] leading-none tabular-nums select-none ${
                          isInlineMetaText ? 'ml-auto pt-0.5' : 'mt-1'
                        } ${
                          isMediaOnly ? 'px-1 pb-0.5' : ''
                        } ${
                          isDeletedForEveryone
                            ? 'text-zinc-500'
                            : isMine
                              ? 'text-violet-100/80'
                              : 'text-zinc-400'
                        }`}
                      >
                        {msg.is_encrypted &&
                          !msg.decryption_failed &&
                          !isDeletedForEveryone && (
                            <Lock
                              className="h-2.5 w-2.5 shrink-0 opacity-70"
                              aria-label="End-to-end encrypted"
                            />
                          )}
                        <span>{formatTime(msg.created_at)}</span>
                        {isMine && !isDeletedForEveryone && (
                          <span
                            data-testid="message-receipt"
                            data-receipt={receiptStatus}
                            className="inline-flex shrink-0 items-center"
                            title={
                              receiptStatus === 'read'
                                ? 'Read'
                                : receiptStatus === 'delivered'
                                  ? 'Delivered'
                                  : 'Sent'
                            }
                            aria-label={
                              receiptStatus === 'read'
                                ? 'Read'
                                : receiptStatus === 'delivered'
                                  ? 'Delivered'
                                  : 'Sent'
                            }
                          >
                            {receiptStatus === 'read' ? (
                              <CheckCheck
                                className="h-3.5 w-3.5 text-cyan-200"
                                aria-hidden="true"
                              />
                            ) : receiptStatus === 'delivered' ? (
                              <CheckCheck
                                className="h-3.5 w-3.5 text-violet-100/90"
                                aria-hidden="true"
                              />
                            ) : (
                              <Check
                                className="h-3 w-3 text-violet-100/70"
                                aria-hidden="true"
                              />
                            )}
                            <span className="sr-only">
                              {receiptStatus === 'read'
                                ? 'Read'
                                : receiptStatus === 'delivered'
                                  ? 'Delivered'
                                  : 'Sent'}
                            </span>
                          </span>
                        )}
                      </div>
                    );

                    return (
                      <div
                        key={msg.id}
                        data-testid="message-item"
                        data-message-id={msg.id}
                        data-selected={isSelected ? 'true' : 'false'}
                        data-grouped={isSameSenderAsPrev ? 'true' : 'false'}
                        className={`group flex flex-col ${rowSpacingClass} ${
                          isMine ? 'items-end' : 'items-start'
                        }`}
                      >
                        <div
                          className={`flex max-w-[85%] min-w-0 items-end gap-1.5 sm:max-w-[74%] lg:max-w-[66%] ${
                            isMine ? 'flex-row-reverse' : 'flex-row'
                          }`}
                        >
                          {!isMine &&
                            (showIncomingAvatar ? (
                              <AvatarBadge
                                avatar={msg.sender_avatar}
                                name={msg.sender_name}
                                size="sm"
                              />
                            ) : (
                              <div className="w-7 shrink-0" aria-hidden="true" />
                            ))}

                          <div
                            data-testid="message-bubble"
                            onContextMenu={(e) => {
                              const activeSel =
                                typeof window !== 'undefined'
                                  ? window.getSelection()?.toString().trim()
                                  : '';
                              if (activeSel) return;
                              e.preventDefault();
                              openMessageContextMenu(
                                msg,
                                e.clientX,
                                e.clientY,
                                'actions'
                              );
                            }}
                            onKeyDown={(e) => {
                              if (
                                e.key === 'ContextMenu' ||
                                (e.shiftKey && e.key === 'F10')
                              ) {
                                e.preventDefault();
                                const rect =
                                  e.currentTarget.getBoundingClientRect();
                                openMessageContextMenu(
                                  msg,
                                  rect.left + rect.width / 2,
                                  rect.bottom + 4,
                                  'actions'
                                );
                              }
                            }}
                            onPointerDown={(e) => {
                              if (e.isPrimary === false) {
                                cancelLongPress();
                                return;
                              }
                              if (isInteractiveMessageChild(e.target)) {
                                return;
                              }
                              if (
                                e.pointerType === 'touch' ||
                                e.pointerType === 'pen'
                              ) {
                                const startX = e.clientX;
                                const startY = e.clientY;
                                cancelLongPress();
                                longPressOriginRef.current = {
                                  x: startX,
                                  y: startY,
                                };
                                longPressTimerRef.current = window.setTimeout(
                                  () => {
                                    longPressTriggeredAtRef.current = Date.now();
                                    try {
                                      if (
                                        typeof navigator !== 'undefined' &&
                                        typeof navigator.vibrate === 'function'
                                      ) {
                                        navigator.vibrate(12);
                                      }
                                    } catch {
                                      // Ignore unsupported haptic API
                                    }
                                    openMessageContextMenu(
                                      msg,
                                      startX,
                                      startY,
                                      'actions'
                                    );
                                  },
                                  LONG_PRESS_DURATION_MS
                                );
                              }
                            }}
                            onPointerMove={(e) => {
                              const origin = longPressOriginRef.current;
                              if (!origin) return;
                              if (
                                Math.hypot(
                                  e.clientX - origin.x,
                                  e.clientY - origin.y
                                ) > LONG_PRESS_MOVE_THRESHOLD_PX
                              ) {
                                cancelLongPress();
                              }
                            }}
                            onPointerUp={cancelLongPress}
                            onPointerCancel={cancelLongPress}
                            onPointerLeave={cancelLongPress}
                            onClick={(e) => {
                              if (
                                Date.now() - longPressTriggeredAtRef.current <
                                400
                              ) {
                                e.preventDefault();
                                e.stopPropagation();
                              }
                            }}
                            className={`hc-msg-bubble relative w-fit min-w-0 max-w-full shadow-sm ${bubbleRadiusClass} ${bubblePadClass} ${
                              isDeletedForEveryone
                                ? 'border border-white/[0.08] bg-[#12121e] text-zinc-400'
                                : msg.decryption_failed
                                  ? 'border border-amber-500/40 bg-amber-950/30 text-amber-200'
                                  : isMine
                                    ? 'bg-violet-600 text-white'
                                    : 'border border-white/[0.07] bg-[#141422] text-zinc-100'
                            } ${
                              isSelected
                                ? 'ring-2 ring-violet-400/90 shadow-[0_0_0_3px_rgba(139,92,246,0.22)] brightness-110'
                                : ''
                            }`}
                          >
                            {showIncomingSenderName && (
                              <div className="mb-0.5 text-[11px] font-medium leading-tight text-violet-300">
                                {msg.sender_name}
                              </div>
                            )}

                            {isDeletedForEveryone ? (
                              <div className="flex flex-wrap items-end gap-x-2 gap-y-0.5">
                                <div
                                  data-testid="deleted-message-placeholder"
                                  className="flex items-center gap-1.5 text-xs italic text-zinc-400"
                                >
                                  <Ban
                                    className="h-3.5 w-3.5 shrink-0 text-zinc-500"
                                    aria-hidden="true"
                                  />
                                  <span>This message was deleted</span>
                                </div>
                                {metaEl}
                              </div>
                            ) : (
                              <>
                                {/* Quoted Reply Preview */}
                                {msg.reply_to_id && (
                                  <div
                                    data-testid="message-reply-quote"
                                    className={`mb-1.5 rounded-lg border-l-2 px-2 py-1 text-[11px] leading-snug ${
                                      isMine
                                        ? 'border-white/60 bg-black/20 text-violet-100'
                                        : 'border-violet-400 bg-[#0b0b13] text-zinc-300'
                                    }`}
                                  >
                                    {parentMsg && !parentMsg.deleted_for_everyone ? (
                                      <>
                                        <div className="text-[10px] font-semibold leading-tight opacity-90">
                                          {parentMsg.sender_name}
                                        </div>
                                        <div className="truncate opacity-80">
                                          {parentMsg.message_type === 'image'
                                            ? parentMsg.decrypted_text
                                              ? `📷 ${parentMsg.decrypted_text}`
                                              : '📷 Encrypted image'
                                            : parentMsg.decrypted_text ||
                                              '🔒 Encrypted message'}
                                        </div>
                                      </>
                                    ) : (
                                      <span className="italic opacity-75">
                                        {parentMsg?.deleted_for_everyone
                                          ? 'This message was deleted'
                                          : 'Original message deleted'}
                                      </span>
                                    )}
                                  </div>
                                )}

                                {/* Decrypted Image Attachment */}
                                {msg.message_type === 'image' &&
                                  msg.decrypted_image_url &&
                                  !msg.decryption_failed && (
                                    <div
                                      className={`overflow-hidden rounded-[12px] border border-white/10 bg-black/20 ${
                                        displayContent ? 'mb-1' : ''
                                      }`}
                                    >
                                      <img
                                        src={msg.decrypted_image_url}
                                        alt={displayContent || 'Encrypted shared image'}
                                        data-testid="message-image"
                                        className="max-h-60 w-auto max-w-full object-contain"
                                      />
                                    </div>
                                  )}

                                {/* Decrypted Voice Message Player */}
                                {msg.message_type === 'voice' &&
                                  msg.decrypted_voice &&
                                  !msg.decryption_failed && (
                                    <VoiceMessagePlayer
                                      voice={msg.decrypted_voice}
                                      isMine={isMine}
                                    />
                                  )}

                                {/* Decrypted GIF Attachment */}
                                {msg.message_type === 'gif' &&
                                  msg.decrypted_gif &&
                                  !msg.decryption_failed && (
                                    <div className="overflow-hidden rounded-[12px] border border-white/10 bg-black/20 p-0.5">
                                      <img
                                        src={msg.decrypted_gif.gifUrl}
                                        alt={msg.decrypted_gif.title}
                                        loading="lazy"
                                        decoding="async"
                                        referrerPolicy="no-referrer"
                                        crossOrigin="anonymous"
                                        data-testid="message-gif"
                                        className="max-h-48 w-auto max-w-full rounded-[10px] object-contain sm:max-w-[232px]"
                                      />
                                      <span className="mt-0.5 block truncate px-1 text-[10px] leading-tight opacity-75">
                                        GIF • {msg.decrypted_gif.title}
                                      </span>
                                    </div>
                                  )}

                                {/* Decrypted Animated or 3D Sticker */}
                                {msg.message_type === 'sticker' &&
                                  msg.decrypted_sticker &&
                                  !msg.decryption_failed && (
                                    <div className="flex flex-col items-center p-0.5">
                                      <img
                                        src={msg.decrypted_sticker.svgDataUrl}
                                        alt={msg.decrypted_sticker.label}
                                        loading="lazy"
                                        decoding="async"
                                        data-testid="message-sticker"
                                        className="h-28 w-28 object-contain drop-shadow-[0_4px_12px_rgba(0,0,0,0.35)] sm:h-32 sm:w-32"
                                      />
                                      <span className="mt-0.5 text-[10px] leading-tight opacity-80">
                                        {msg.decrypted_sticker.label}
                                      </span>
                                    </div>
                                  )}

                                {/* Text or Caption or Error (with inline meta wrap for compact text bubbles) */}
                                {isInlineMetaText ? (
                                  <div className="flex flex-wrap items-end gap-x-2 gap-y-0.5">
                                    <p className="min-w-0 max-w-full whitespace-pre-wrap break-words select-text text-[13.5px] leading-[1.38] sm:text-sm sm:leading-[1.42]">
                                      {displayContent}
                                    </p>
                                    {metaEl}
                                  </div>
                                ) : (
                                  <>
                                    {hasTextBody && (
                                      <p className="min-w-0 max-w-full whitespace-pre-wrap break-words select-text text-[13.5px] leading-[1.38] sm:text-sm sm:leading-[1.42]">
                                        {displayContent}
                                      </p>
                                    )}
                                    {metaEl}
                                  </>
                                )}
                              </>
                            )}
                          </div>
                        </div>

                        {/* Active Emoji Reaction Pills */}
                        {reactionGroups.size > 0 && (
                          <div
                            data-testid="message-reactions-bar"
                            className={`mt-0.5 flex flex-wrap items-center gap-1 ${
                              isMine ? '' : 'pl-8'
                            }`}
                          >
                            {Array.from(reactionGroups.entries()).map(
                              ([emoji, info]) => (
                                <button
                                  key={emoji}
                                  type="button"
                                  onClick={() => handleToggleReaction(msg.id, emoji)}
                                  data-testid="reaction-pill"
                                  title={info.names.join(', ')}
                                  className={`inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[11px] leading-none transition ${
                                    info.reactedByMe
                                      ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                                      : 'border-white/[0.08] bg-[#131320] text-zinc-300 hover:border-white/[0.16]'
                                  }`}
                                >
                                  <span>{emoji}</span>
                                  <span className="text-[10px] font-semibold">
                                    {info.count}
                                  </span>
                                </button>
                              )
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Typing Indicator */}
              {peerTypingName && (
                <div
                  data-testid="typing-indicator"
                  className="mt-3 flex items-center gap-2"
                >
                  <div className="inline-flex items-center gap-2 rounded-2xl rounded-bl-sm border border-white/[0.07] bg-[#141422] px-3.5 py-2 text-xs text-zinc-300">
                    <span className="font-medium">{peerTypingName} is typing</span>
                    <span className="inline-flex items-center gap-1">
                      <span className="typing-dot-1 h-1.5 w-1.5 rounded-full bg-violet-400" />
                      <span className="typing-dot-2 h-1.5 w-1.5 rounded-full bg-violet-400" />
                      <span className="typing-dot-3 h-1.5 w-1.5 rounded-full bg-violet-400" />
                    </span>
                  </div>
                </div>
              )}

              <div ref={messagesEndRef} />
            </div>

            {/* Message Composer & Phase 3 Media Pickers */}
            <footer className="safe-bottom-bar relative w-full min-w-0 max-w-full shrink-0 border-t border-white/[0.07] bg-[#0d0d16]">
              {/* Unified Gboard-Style Emoji, GIF & Sticker Picker */}
              {composerPopover && (
                <ComposerMediaPicker
                  activeTab={composerPopover}
                  onTabChange={setComposerPopover}
                  onClose={() => setComposerPopover(null)}
                  onInsertEmoji={handleInsertEmoji}
                  onSendGif={handleSendGif}
                  onSendSticker={handleSendSticker}
                />
              )}

              {/* Replying-to Banner */}
              {replyingTo && (
                <div
                  data-testid="reply-composer-banner"
                  className="mb-1.5 flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#131320] px-2.5 py-1.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 text-[11px] font-medium text-violet-300">
                      <Reply className="h-3 w-3" aria-hidden="true" />
                      <span>Replying to {replyingTo.sender_name}</span>
                    </div>
                    <div className="truncate text-[11px] text-zinc-400">
                      {replyingTo.message_type === 'image'
                        ? replyingTo.decrypted_text
                          ? `📷 ${replyingTo.decrypted_text}`
                          : '📷 Encrypted image'
                        : replyingTo.decrypted_text || '🔒 Encrypted message'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setReplyingTo(null)}
                    data-testid="cancel-reply-btn"
                    aria-label="Cancel reply"
                    className="shrink-0 rounded-lg p-1 text-zinc-400 hover:bg-white/[0.06] hover:text-white"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              )}

              {/* Active Voice Recording Bar */}
              {isRecordingVoice && (
                <div
                  data-testid="voice-recording-bar"
                  className="mb-1.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/35 bg-rose-950/25 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="h-2 w-2 animate-pulse rounded-full bg-rose-500" />
                    <span
                      data-testid="voice-recording-timer"
                      className="font-mono font-semibold text-rose-200"
                    >
                      {formatDuration(recordingSeconds)}
                    </span>
                    <span className="text-zinc-300">
                      Recording encrypted voice note…
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={cancelVoiceRecording}
                      data-testid="cancel-voice-btn"
                      className="rounded-lg border border-rose-500/30 px-3 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/15"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={finishAndSendVoiceRecording}
                      data-testid="send-voice-btn"
                      className="rounded-lg bg-violet-600 px-3.5 py-1 text-xs font-semibold text-white hover:bg-violet-500"
                    >
                      Send Voice
                    </button>
                  </div>
                </div>
              )}

              <form
                onSubmit={handleSendMessage}
                className="flex w-full min-w-0 items-end gap-1 min-[360px]:gap-1.5 sm:gap-2"
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  onChange={(e) => {
                    closeAttachmentPopover();
                    handleImageFileSelect(e);
                  }}
                  data-testid="image-file-input"
                  className="hidden"
                />

                {/* Consolidated "+" Attachment Trigger & Accessible Popover */}
                <div className="relative flex shrink-0 items-center">
                  <button
                    type="button"
                    disabled={!isE2eeReady || !wsConnected}
                    data-testid="open-attachment-menu-btn"
                    aria-label="Add attachment"
                    aria-expanded={attachmentMenuOpen}
                    popoverTarget={attachmentPopoverId}
                    onClick={() => {
                      const el = attachmentPopoverRef.current;
                      if (!el || typeof el.togglePopover !== 'function') {
                        setAttachmentMenuOpen((prev) => !prev);
                      }
                    }}
                    className="composer-icon-btn inline-flex h-10 w-10 shrink-0 touch-manipulation items-center justify-center rounded-2xl border border-white/[0.08] bg-[#131320] text-zinc-300 transition hover:bg-white/[0.07] hover:text-white aria-expanded:border-violet-500/40 aria-expanded:bg-violet-500/15 aria-expanded:text-violet-200 disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-11"
                  >
                    <Plus
                      className={`h-4 w-4 transition-transform duration-150 ${
                        attachmentMenuOpen ? 'rotate-45' : ''
                      }`}
                      aria-hidden="true"
                    />
                  </button>

                  <div
                    ref={attachmentPopoverRef}
                    id={attachmentPopoverId}
                    popover="auto"
                    data-open={attachmentMenuOpen ? 'true' : 'false'}
                    data-testid="composer-attachment-menu"
                    onToggle={(e) => {
                      const nextOpen =
                        (
                          e as React.SyntheticEvent<HTMLDivElement> & {
                            newState?: string;
                          }
                        ).newState === 'open';
                      setAttachmentMenuOpen(nextOpen);
                    }}
                    className="composer-attachment-popover z-50 min-w-52 rounded-2xl border border-white/[0.09] bg-[#131320]/98 p-1.5 text-zinc-100 shadow-2xl backdrop-blur-xl"
                  >
                    <button
                      type="button"
                      disabled={!isE2eeReady || uploadingImage || !wsConnected}
                      onClick={() => {
                        closeAttachmentPopover();
                        setComposerPopover(null);
                        fileInputRef.current?.click();
                      }}
                      data-testid="attach-image-btn"
                      aria-label="Share encrypted image"
                      className="flex w-full touch-manipulation items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <span className="flex items-center gap-2.5">
                        <ImagePlus
                          className="h-4 w-4 shrink-0 text-violet-400"
                          aria-hidden="true"
                        />
                        <span>Photo or image</span>
                      </span>
                      <span
                        aria-hidden="true"
                        className="text-[10px] text-zinc-500"
                      >
                        ≤2 MB
                      </span>
                    </button>

                    <button
                      type="button"
                      disabled={!isE2eeReady || !wsConnected}
                      onClick={() => {
                        closeAttachmentPopover();
                        setComposerPopover((prev) =>
                          prev === 'gif' ? null : 'gif'
                        );
                      }}
                      data-testid="open-gif-picker-btn"
                      aria-label="Open GIF picker"
                      className="flex w-full touch-manipulation items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Film
                        className="h-4 w-4 shrink-0 text-violet-400"
                        aria-hidden="true"
                      />
                      <span>GIF</span>
                    </button>

                    <button
                      type="button"
                      disabled={!isE2eeReady || !wsConnected}
                      onClick={() => {
                        closeAttachmentPopover();
                        setComposerPopover((prev) =>
                          prev === 'sticker' ? null : 'sticker'
                        );
                      }}
                      data-testid="open-sticker-picker-btn"
                      aria-label="Open sticker picker"
                      className="flex w-full touch-manipulation items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium text-zinc-200 transition hover:bg-white/[0.07] hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Sticker
                        className="h-4 w-4 shrink-0 text-violet-400"
                        aria-hidden="true"
                      />
                      <span>Sticker</span>
                    </button>
                  </div>
                </div>

                {/* Unified Message Input Pill + Dedicated Emoji Button */}
                <div className="flex min-w-0 flex-1 items-end rounded-2xl border border-white/[0.08] bg-[#09090f] pr-1 transition focus-within:border-violet-500">
                  <textarea
                    ref={composerInputRef}
                    rows={1}
                    value={draftMessage}
                    onChange={handleDraftChange}
                    onKeyDown={(e) => {
                      if (
                        e.key === 'Enter' &&
                        !e.shiftKey &&
                        !e.nativeEvent.isComposing
                      ) {
                        e.preventDefault();
                        handleSendMessage();
                      }
                    }}
                    maxLength={2000}
                    disabled={!isE2eeReady}
                    placeholder={
                      isKeyChanged
                        ? "Messaging paused — verify peer's changed encryption key to continue"
                        : isE2eeReady
                          ? 'Write an encrypted message…'
                          : 'Waiting for peer to join…'
                    }
                    aria-label="Message input"
                    data-testid="message-input"
                    className="max-h-32 min-h-10 min-w-0 flex-1 resize-none bg-transparent py-2.5 pl-3 pr-1 text-base text-white placeholder-zinc-500 outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-[2.625rem] sm:pl-3.5 sm:pr-1.5 sm:text-sm"
                  />
                  <button
                    type="button"
                    disabled={!isE2eeReady || !wsConnected}
                    onClick={() => {
                      closeAttachmentPopover();
                      setComposerPopover((prev) =>
                        prev === 'emoji' ? null : 'emoji'
                      );
                    }}
                    data-testid="open-emoji-picker-btn"
                    aria-label="Open emoji picker"
                    aria-pressed={composerPopover === 'emoji'}
                    title="Emoji Picker"
                    className={`composer-icon-btn mb-0.5 inline-flex h-9 w-9 shrink-0 touch-manipulation items-center justify-center rounded-xl transition disabled:cursor-not-allowed disabled:opacity-40 sm:mb-1 ${
                      composerPopover === 'emoji'
                        ? 'bg-violet-500/20 text-violet-300'
                        : 'text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-200'
                    }`}
                  >
                    <Smile className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>

                {/* Tap-to-record / Tap-to-send Voice Toggle Button */}
                <button
                  type="button"
                  disabled={!isE2eeReady || !wsConnected}
                  onClick={() => {
                    closeAttachmentPopover();
                    if (isRecordingVoice) {
                      finishAndSendVoiceRecording();
                    } else {
                      startVoiceRecording();
                    }
                  }}
                  onContextMenu={(e) => e.preventDefault()}
                  data-testid="voice-record-btn"
                  aria-pressed={isRecordingVoice}
                  aria-label={
                    isRecordingVoice
                      ? 'Stop recording and send voice message'
                      : 'Record voice message'
                  }
                  title={
                    isRecordingVoice
                      ? 'Tap to finish and send voice note'
                      : 'Tap to start recording voice note'
                  }
                  className={`composer-icon-btn inline-flex h-10 w-10 shrink-0 touch-manipulation select-none items-center justify-center rounded-2xl border transition disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-11 ${
                    isRecordingVoice
                      ? 'border-rose-500 bg-rose-600 text-white'
                      : 'border-white/[0.08] bg-[#131320] text-zinc-300 hover:bg-white/[0.06] hover:text-white'
                  }`}
                >
                  <Mic className="h-4 w-4" aria-hidden="true" />
                </button>

                <button
                  type="submit"
                  disabled={!draftMessage.trim() || !wsConnected || !isE2eeReady}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => closeAttachmentPopover()}
                  data-testid="send-message-btn"
                  aria-label="Send message"
                  className="composer-icon-btn inline-flex h-10 w-10 shrink-0 touch-manipulation items-center justify-center rounded-2xl bg-violet-600 text-white transition hover:bg-violet-500 disabled:opacity-40 sm:h-11 sm:w-11"
                >
                  <SendHorizontal className="h-4 w-4" aria-hidden="true" />
                </button>
              </form>
            </footer>
          </>
        )}
      </main>

      {/* Modals */}
      <ProfileModal
        open={profileModalOpen}
        user={user}
        onClose={() => closeNavModal('profile')}
        onSave={handleSaveProfile}
        devices={userDevices}
        onRefreshDevices={handleRefreshDevices}
        onRevokeDevice={handleRevokeDevice}
        onApproveDeviceLink={handleApproveDeviceLink}
        onStartLinkThisDevice={handleStartLinkThisDevice}
        onPollCompleteLinkThisDevice={handlePollCompleteLinkThisDevice}
        webPushStatus={webPushStatus}
        webPushBusy={webPushBusy}
        onToggleWebPush={handleToggleWebPush}
      />

      <InviteModal
        open={inviteModalOpen}
        room={activeRoom}
        onClose={() => closeNavModal('invite')}
      />

      {/* Conversation Details Dialog */}
      <dialog
        ref={detailsDialogRef}
        {...({ closedby: 'any' } as any)}
        aria-labelledby="details-modal-title"
        onClose={() => closeNavModal('details')}
        className="m-auto w-[calc(100%-1.5rem)] max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
      >
        {activeRoom && (
          <div className="p-4 sm:p-6">
            <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
              <div className="flex min-w-0 items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
                  <Info className="h-4 w-4" aria-hidden="true" />
                </div>
                <div className="min-w-0">
                  <h1
                    id="details-modal-title"
                    className="text-base font-semibold tracking-tight text-white"
                  >
                    Conversation Details
                  </h1>
                  <p className="text-xs text-zinc-400">
                    1-to-1 private channel metadata
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => closeNavModal('details')}
                aria-label="Close conversation details"
                className="shrink-0 rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="mt-4 space-y-3.5">
              <div className="flex items-center gap-3 rounded-xl border border-white/[0.06] bg-[#161623] p-3.5">
                <AvatarBadge
                  avatar={peer ? peer.avatar : 'eclipse'}
                  name={peer ? peer.display_name : activeRoom.name}
                  size="lg"
                  online={isPeerOnline}
                  showStatus={Boolean(peer)}
                />
                <div className="min-w-0">
                  <div className="truncate text-sm font-semibold text-white">
                    {peer ? peer.display_name : activeRoom.name}
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5 text-xs text-zinc-400">
                    {peer ? (
                      <>
                        <span
                          aria-hidden="true"
                          className={`h-1.5 w-1.5 rounded-full ${
                            isPeerOnline ? 'bg-emerald-400' : 'bg-zinc-600'
                          }`}
                        />
                        <span>{isPeerOnline ? 'Online' : 'Offline'}</span>
                      </>
                    ) : (
                      <span>Waiting for peer to join</span>
                    )}
                  </div>
                </div>
              </div>

              <div>
                <span className="mb-1 block text-xs font-medium text-zinc-300">
                  Room Invite Code
                </span>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#09090f] px-3 py-2.5 sm:px-3.5">
                  <code
                    data-testid="details-invite-code"
                    className="min-w-0 break-all font-mono text-xs font-semibold tracking-wider text-zinc-100"
                  >
                    {activeRoom.invite_code}
                  </code>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyDetailsText(activeRoom.invite_code, 'code')
                    }
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                  >
                    {copiedDetailsCode ? (
                      <>
                        <Check
                          className="h-3 w-3 text-emerald-400"
                          aria-hidden="true"
                        />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div>
                <span className="mb-1 block text-xs font-medium text-zinc-300">
                  Session ID
                </span>
                <div className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#09090f] px-3.5 py-2.5">
                  <code
                    data-testid="details-session-id"
                    className="truncate font-mono text-xs text-zinc-300"
                  >
                    ID • {user.id.slice(0, 8)}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopyDetailsText(user.id, 'session')}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                  >
                    {copiedDetailsSessionId ? (
                      <>
                        <Check
                          className="h-3 w-3 text-emerald-400"
                          aria-hidden="true"
                        />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              </div>
              <div className="mt-4 border-t border-white/[0.07] pt-3.5">
                <button
                  type="button"
                  data-testid="details-delete-conversation-btn"
                  onClick={() =>
                    openNavModal('delete_room', {
                      replace: true,
                      deleteRoom: activeRoom,
                    })
                  }
                  className="flex w-full items-center justify-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs font-medium text-rose-200 transition hover:bg-rose-500/20"
                >
                  <Trash2 className="h-3.5 w-3.5 text-rose-400" aria-hidden="true" />
                  Delete conversation
                </button>
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-4">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => openNavModal('invite', { replace: true })}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.04] px-3 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
                >
                  <QrCode
                    className="h-3.5 w-3.5 text-violet-400"
                    aria-hidden="true"
                  />
                  Invite / QR
                </button>
                <button
                  type="button"
                  onClick={() => openNavModal('security', { replace: true })}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.04] px-3 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
                >
                  <ShieldCheck
                    className="h-3.5 w-3.5 text-violet-400"
                    aria-hidden="true"
                  />
                  Security
                </button>
              </div>
              <button
                type="button"
                autoFocus
                onClick={() => closeNavModal('details')}
                className="rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.14]"
              >
                Done
              </button>
            </div>
          </div>
        )}
      </dialog>

      {/* Security / Contact Info Key Verification Dialog */}
      <dialog
        ref={securityDialogRef}
        aria-labelledby="security-modal-title"
        onClose={() => closeNavModal('security')}
        className="m-auto w-[calc(100%-1.5rem)] max-w-lg rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
      >
        <div className="p-4 sm:p-6">
          <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <h1
                  id="security-modal-title"
                  className="text-base font-semibold tracking-tight text-white"
                >
                  Security &amp; Contact Verification
                </h1>
                <p className="text-xs text-zinc-400">
                  {isPeerV2Capable
                    ? 'Signal X3DH + Double Ratchet (E2EE v2) & 2-Party Safety Number'
                    : 'ECDH P-256 Public-Key Fingerprints (SHA-256)'}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => closeNavModal('security')}
              aria-label="Close security verification dialog"
              className="shrink-0 rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#161623] px-3.5 py-2.5">
              <span className="text-xs font-medium text-zinc-300">
                Encryption Status
              </span>
              <span
                data-testid="e2ee-status-badge"
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                  isKeyChanged
                    ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                    : isPeerVerified
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                      : isE2eeReady
                        ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300'
                        : 'border-white/[0.1] bg-white/[0.04] text-zinc-300'
                }`}
              >
                {isKeyChanged ? (
                  <>
                    <ShieldAlert
                      className="h-3 w-3 text-rose-300"
                      aria-hidden="true"
                    />
                    Key Changed!
                  </>
                ) : isPeerVerified ? (
                  <>
                    <ShieldCheck
                      className="h-3 w-3 text-emerald-300"
                      aria-hidden="true"
                    />
                    E2EE Verified
                  </>
                ) : (
                  <>
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    {isE2eeReady ? 'E2EE Active' : 'Awaiting Peer Key'}
                  </>
                )}
              </span>
            </div>
            <div className="rounded-xl border border-white/[0.06] bg-[#161623] p-3.5 text-xs leading-relaxed text-zinc-300">
              <strong className="font-semibold text-white">
                How to verify end-to-end encryption:
              </strong>{' '}
              Compare the SHA-256 fingerprints or 60-digit Safety Number below with your peer through a{' '}
              <span className="font-semibold text-violet-300">
                separate trusted channel
              </span>{' '}
              (such as in person, a voice call, or another verified messenger). Until verified out-of-band, first-seen keys rely on Trust-On-First-Use (TOFU).
            </div>

            <div
              data-testid="e2ee-limitations-note"
              className="rounded-xl border border-white/[0.06] bg-[#13131e] p-3 text-[11px] leading-relaxed text-zinc-400"
            >
              <strong className="font-semibold text-zinc-200">
                Cryptographic Model &amp; Limitations:
              </strong>{' '}
              HorizonChat supports E2EE v2 (X3DH + Double Ratchet with per-message forward secrecy, post-compromise healing on reply, and per-attachment AES-256-GCM keys) alongside legacy E2EE v1 (static ECDH P-256) for backward compatibility. Decrypted history is cached locally in IndexedDB so messages remain readable across reloads; reactions, reply references, message types, and delivery/read timestamps are visible to the server.
            </div>

            {peerTrust?.safetyNumber60 && (
              <div>
                <span className="mb-1.5 block text-xs font-medium text-violet-300">
                  2-Party 60-Digit Safety Number (HC-SN-v2)
                </span>
                <div
                  data-testid="safety-number-60"
                  className="break-all rounded-xl border border-violet-500/30 bg-[#09090f] p-3 font-mono text-xs tracking-wider text-violet-100"
                >
                  {peerTrust.safetyNumber60}
                </div>
              </div>
            )}

            {isKeyChanged && peerTrust && (
              <div
                role="alert"
                data-testid="modal-key-change-alert"
                className="rounded-xl border border-rose-500/40 bg-rose-950/35 p-3.5 text-xs text-rose-100"
              >
                <div className="font-semibold text-rose-200">
                  {peerTrust.previouslyVerified
                    ? "⚠️ Verified Peer's Public Key Has Changed!"
                    : "⚠️ Peer's Public Key Has Changed!"}
                </div>
                <p className="mt-1 text-rose-200/90">
                  This peer&apos;s public key changed since you last communicated. Never trust a changed key without verifying the new fingerprint with your peer over a separate trusted channel.
                </p>
                {peerTrust.previousFingerprint && (
                  <div className="mt-2 break-all rounded-lg border border-rose-500/30 bg-[#09090f] p-2 font-mono text-[11px] text-rose-300">
                    <span className="block text-[10px] uppercase text-rose-400">
                      Previous Fingerprint:
                    </span>
                    {peerTrust.previousFingerprint}
                  </div>
                )}
              </div>
            )}

            {/* Own Fingerprint */}
            <div>
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 truncate text-xs font-medium text-zinc-300">
                  Your Fingerprint ({user.display_name})
                </span>
                <button
                  type="button"
                  onClick={() => handleCopyFingerprint(ownFingerprint, 'own')}
                  data-testid="copy-own-fingerprint-btn"
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                >
                  {copiedOwnFp ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy
                    </>
                  )}
                </button>
              </div>
              <div
                data-testid="own-fingerprint"
                className="break-all rounded-xl border border-white/[0.08] bg-[#09090f] p-3 font-mono text-xs tracking-wider text-zinc-200"
              >
                {ownFingerprint || 'Generating…'}
              </div>
            </div>

            {/* Peer Fingerprint */}
            <div>
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 truncate text-xs font-medium text-zinc-300">
                  Peer Fingerprint ({peer ? peer.display_name : 'No peer connected'})
                </span>
                {peerTrust?.currentFingerprint && (
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyFingerprint(peerTrust.currentFingerprint, 'peer')
                    }
                    data-testid="copy-peer-fingerprint-btn"
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                  >
                    {copiedPeerFp ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy
                      </>
                    )}
                  </button>
                )}
              </div>
              <div
                data-testid="peer-fingerprint"
                className="break-all rounded-xl border border-white/[0.08] bg-[#09090f] p-3 font-mono text-xs tracking-wider text-zinc-200"
              >
                {peerTrust?.currentFingerprint
                  ? peerTrust.currentFingerprint
                  : 'Waiting for peer to join room and publish ECDH public key…'}
              </div>
            </div>
          </div>

          <div className="mt-6 flex flex-wrap items-center justify-between gap-2.5 border-t border-white/[0.07] pt-4">
            {peer && peerTrust ? (
              isKeyChanged ? (
                <button
                  type="button"
                  onClick={handleToggleVerifyPeerKey}
                  data-testid="accept-changed-key-btn"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-rose-500"
                >
                  <ShieldCheck className="h-4 w-4" />
                  Trust &amp; Verify New Key
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleToggleVerifyPeerKey}
                  data-testid="verify-peer-key-btn"
                  className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition ${
                    isPeerVerified
                      ? 'border border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                      : 'bg-violet-600 text-white hover:bg-violet-500'
                  }`}
                >
                  <ShieldCheck className="h-4 w-4" />
                  {isPeerVerified
                    ? 'Verified ✓ (Click to Unverify)'
                    : 'Mark Peer as Verified'}
                </button>
              )
            ) : (
              <span className="text-xs text-zinc-500">
                Verification available once peer joins
              </span>
            )}

            <button
              type="button"
              onClick={() => closeNavModal('security')}
              className="rounded-xl bg-white/[0.08] px-5 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.14]"
            >
              Done
            </button>
          </div>
        </div>
      </dialog>
      {/* Invisible anchor & Contextual Long-Press / Right-Click Message Action Popover */}
      <span ref={messageContextAnchorRef} className="menu-anchor" aria-hidden="true" />
      <div
        ref={messageContextPopoverRef}
        id={messageContextPopoverId}
        popover="auto"
        data-open={messageContextMenu ? 'true' : 'false'}
        data-testid="message-action-menu"
        aria-label="Message actions"
        onToggle={(e) => {
          const nextOpen =
            (
              e as React.SyntheticEvent<HTMLDivElement> & {
                newState?: string;
              }
            ).newState === 'open';
          if (!nextOpen) {
            setMessageContextMenu(null);
          }
        }}
        className="message-context-popover z-50 min-w-56 rounded-2xl border border-white/[0.1] bg-[#131320]/98 p-1.5 text-zinc-100 shadow-2xl backdrop-blur-xl"
      >
        {messageContextMenu && (
          <div className="flex flex-col gap-1.5">
            {/* Primary Contextual Action Row: Reply, React, More */}
            <div
              data-testid="message-action-bar"
              className="flex items-center justify-between gap-1"
            >
              {!messageContextMenu.message.deleted_for_everyone && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      const target = messageContextMenu.message;
                      closeMessageContextMenu();
                      setReplyingTo(target);
                      composerInputRef.current?.focus();
                    }}
                    data-testid="reply-message-btn"
                    aria-label="Reply to message"
                    className="hc-msg-action-btn inline-flex flex-1 touch-manipulation items-center justify-center gap-1.5 rounded-xl px-2.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
                  >
                    <Reply className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Reply</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setMessageContextMenu((prev) =>
                        prev
                          ? {
                              ...prev,
                              panel: prev.panel === 'react' ? 'actions' : 'react',
                            }
                          : null
                      )
                    }
                    data-testid="react-message-btn"
                    aria-label="Add emoji reaction"
                    aria-expanded={messageContextMenu.panel === 'react'}
                    className={`hc-msg-action-btn inline-flex flex-1 touch-manipulation items-center justify-center gap-1.5 rounded-xl px-2.5 py-2 text-xs font-medium transition ${
                      messageContextMenu.panel === 'react'
                        ? 'bg-violet-500/20 text-violet-200'
                        : 'text-zinc-200 hover:bg-white/[0.08] hover:text-white'
                    }`}
                  >
                    <SmilePlus
                      className="h-3.5 w-3.5 shrink-0"
                      aria-hidden="true"
                    />
                    <span>React</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() =>
                  setMessageContextMenu((prev) =>
                    prev
                      ? {
                          ...prev,
                          panel: prev.panel === 'more' ? 'actions' : 'more',
                        }
                      : null
                  )
                }
                data-testid="message-menu-btn"
                aria-label="More message options"
                aria-expanded={messageContextMenu.panel === 'more'}
                className={`hc-msg-action-btn inline-flex flex-1 touch-manipulation items-center justify-center gap-1.5 rounded-xl px-2.5 py-2 text-xs font-medium transition ${
                  messageContextMenu.panel === 'more'
                    ? 'bg-white/[0.1] text-white'
                    : 'text-zinc-200 hover:bg-white/[0.08] hover:text-white'
                }`}
              >
                <EllipsisVertical
                  className="h-3.5 w-3.5 shrink-0"
                  aria-hidden="true"
                />
                <span>More</span>
              </button>
            </div>

            {/* Contextual Emoji Reaction Picker */}
            {messageContextMenu.panel === 'react' &&
              !messageContextMenu.message.deleted_for_everyone && (
                <div
                  data-testid="reaction-picker"
                  className="flex flex-wrap items-center justify-center gap-1 border-t border-white/[0.07] pt-1.5"
                >
                  {REACTION_EMOJIS.map((emoji) => (
                    <button
                      key={emoji}
                      type="button"
                      onClick={() =>
                        handleToggleReaction(
                          messageContextMenu.message.id,
                          emoji
                        )
                      }
                      data-testid={`reaction-option-${emoji}`}
                      aria-label={`React with ${emoji}`}
                      className="hc-msg-action-btn inline-flex touch-manipulation items-center justify-center rounded-full px-1.5 py-1 text-base transition hover:scale-115 hover:bg-white/[0.08]"
                    >
                      {emoji}
                    </button>
                  ))}
                </div>
              )}

            {/* Contextual More Options (Authorized Deletion Actions Only) */}
            {messageContextMenu.panel === 'more' && (
              <div
                data-testid="message-context-menu"
                className="space-y-0.5 border-t border-white/[0.07] pt-1.5"
              >
                <button
                  type="button"
                  disabled={deletingInProgress}
                  data-testid="delete-for-me-btn"
                  onClick={() =>
                    handleDeleteMessageForMe(messageContextMenu.message)
                  }
                  className="flex w-full touch-manipulation items-start gap-2.5 rounded-xl px-3 py-2 text-left transition hover:bg-white/[0.07] disabled:opacity-50"
                >
                  <Trash2
                    className="mt-0.5 h-4 w-4 shrink-0 text-zinc-400"
                    aria-hidden="true"
                  />
                  <span className="min-w-0">
                    <span className="block text-xs font-medium text-zinc-100">
                      Delete for me
                    </span>
                    <span className="block text-[11px] text-zinc-400">
                      Hide only on your devices
                    </span>
                  </span>
                </button>

                {messageContextMenu.message.sender_id === user.id &&
                  !messageContextMenu.message.deleted_for_everyone && (
                    <button
                      type="button"
                      disabled={deletingInProgress}
                      data-testid="delete-for-everyone-btn"
                      onClick={() => {
                        const target = messageContextMenu.message;
                        closeMessageContextMenu();
                        openNavModal('delete_everyone', {
                          deleteEveryoneMsg: target,
                        });
                      }}
                      className="flex w-full touch-manipulation items-start gap-2.5 rounded-xl px-3 py-2 text-left transition hover:bg-rose-500/12 disabled:opacity-50"
                    >
                      <Trash2
                        className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                        aria-hidden="true"
                      />
                      <span className="min-w-0">
                        <span className="block text-xs font-medium text-rose-300">
                          Delete for everyone
                        </span>
                        <span className="block text-[11px] text-rose-300/70">
                          Remove for both participants
                        </span>
                      </span>
                    </button>
                  )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Confirm Delete Message for Everyone Dialog */}
      <dialog
        ref={deleteEveryoneDialogRef}
        {...({ closedby: 'any' } as any)}
        aria-labelledby="delete-everyone-title"
        data-testid="confirm-delete-everyone-dialog"
        onClose={() => closeNavModal('delete_everyone')}
        className="m-auto w-[calc(100%-1.5rem)] max-w-sm rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
      >
        <div className="p-4 sm:p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400">
              <Trash2 className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1
                id="delete-everyone-title"
                className="text-base font-semibold tracking-tight text-white"
              >
                Delete message for everyone?
              </h1>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                This permanently removes your message for both participants and
                replaces it with a &ldquo;This message was deleted&rdquo;
                placeholder.
              </p>
            </div>
          </div>
          <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              autoFocus
              disabled={deletingInProgress}
              data-testid="cancel-delete-everyone-btn"
              onClick={() => closeNavModal('delete_everyone')}
              className="rounded-xl border border-white/[0.08] bg-white/[0.04] px-4 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={deletingInProgress}
              data-testid="confirm-delete-everyone-btn"
              onClick={handleConfirmDeleteForEveryone}
              className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:opacity-50"
            >
              {deletingInProgress ? 'Deleting…' : 'Delete for everyone'}
            </button>
          </div>
        </div>
      </dialog>

      {/* Confirm Delete Conversation Dialog */}
      <dialog
        ref={deleteConversationDialogRef}
        {...({ closedby: 'any' } as any)}
        aria-labelledby="delete-conversation-title"
        data-testid="confirm-delete-conversation-dialog"
        onClose={() => closeNavModal('delete_room')}
        className="m-auto w-[calc(100%-1.5rem)] max-w-sm rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
      >
        <div className="p-4 sm:p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400">
              <Trash2 className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1
                id="delete-conversation-title"
                className="text-base font-semibold tracking-tight text-white"
              >
                Delete conversation?
              </h1>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                This removes{' '}
                <span className="font-medium text-zinc-200">
                  {pendingDeleteRoom?.peer?.display_name ||
                    pendingDeleteRoom?.name ||
                    'this conversation'}
                </span>{' '}
                and its history from your chat list across your devices. The
                other participant&apos;s conversation and history will not be
                affected.
              </p>
            </div>
          </div>
          <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              autoFocus
              disabled={deletingInProgress}
              data-testid="cancel-delete-conversation-btn"
              onClick={() => closeNavModal('delete_room')}
              className="rounded-xl border border-white/[0.08] bg-white/[0.04] px-4 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={deletingInProgress}
              data-testid="confirm-delete-conversation-btn"
              onClick={handleConfirmDeleteConversation}
              className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:opacity-50"
            >
              {deletingInProgress ? 'Deleting…' : 'Delete conversation'}
            </button>
          </div>
        </div>
      </dialog>
      {/* Camera QR Code Room Scanner Modal */}
      <QrScannerModal
        open={qrScannerModalOpen}
        busy={joiningRoom}
        onClose={() => closeNavModal('qr_scanner')}
        onManualFallback={handleQrManualFallback}
        onCodeScanned={handleQrCodeScanned}
      />

      {/* One-to-One Encrypted Voice Call & In-Call Screen Sharing Overlay */}
      <CallOverlay
        callState={callState}
        remoteAudioStream={remoteCallAudioStream}
        remoteScreenStream={remoteCallScreenStream}
        onAccept={() => {
          void callControllerRef.current?.acceptIncomingCall();
        }}
        onReject={() => {
          void callControllerRef.current?.rejectIncomingCall();
        }}
        onCancel={() => {
          void callControllerRef.current?.cancelOutgoingCall();
        }}
        onEnd={() => {
          void callControllerRef.current?.endCall('hangup');
        }}
        onToggleMute={() => {
          callControllerRef.current?.toggleMute();
        }}
        onToggleSpeaker={() => {
          void callControllerRef.current?.toggleSpeaker();
        }}
        onToggleScreenShare={() => {
          if (callState.localScreenSharing) {
            void callControllerRef.current?.stopScreenShare();
          } else {
            void callControllerRef.current?.startScreenShare();
          }
        }}
        onToggleScreenAudioMute={() => {
          callControllerRef.current?.toggleScreenAudioMute();
        }}
        onToggleRemoteScreenPause={() => {
          callControllerRef.current?.toggleRemoteScreenPause();
        }}
        onToggleMinimize={(minimized) => {
          callControllerRef.current?.setMinimized(minimized);
        }}
      />
    </div>
  );
};
