import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  ArrowLeft,
  Check,
  CheckCheck,
  Copy,
  Film,
  ImagePlus,
  KeyRound,
  Lock,
  MessageSquarePlus,
  Mic,
  Pause,
  Play,
  QrCode,
  Radio,
  Reply,
  Search,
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
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  buildRoomWebSocketUrl,
  claimPeerPreKeyBundle,
  createRoom,
  deleteRoomMessage,
  fetchPreKeyStatus,
  fetchRoomMessages,
  fetchRooms,
  getWebSocketProtocols,
  initOrRestoreSession,
  joinRoomByCode,
  registerPublicKey,
  toggleMessageReaction,
  updateProfile,
  uploadEncryptedImage,
  uploadEncryptedMedia,
  uploadPreKeyBundle,
} from './api';
import { AvatarBadge } from './avatars';
import {
  CachedDecryptedMessageV2,
  ContentTypeV2,
  DeviceIdentityKeys,
  EMOJI_CATALOG,
  GifSearchResultItem,
  IdentityRecordV2,
  PeerPreKeyBundle,
  PeerTrustEvaluation,
  RECENT_EMOJIS_STORAGE_KEY,
  STICKER_CATALOG,
  StickerDefinition,
  acknowledgeSentMessageV2,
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
  generateSynthesizedWavBytes,
  getCachedDecryptedMessageV2,
  getCrossTabChannel,
  getOrCreateDeviceKeyPair,
  getPeerMinProtocolVersion,
  getPeerV2UpgradeTimestamp,
  hasActiveRoomSessionV2,
  initOrLoadSignalBundle,
  isEncryptedEnvelope,
  isEncryptedEnvelopeV1,
  isEncryptedEnvelopeV2,
  isValidImageMagicBytes,
  parseDecryptedGifPayload,
  parseDecryptedImagePayload,
  parseDecryptedStickerPayload,
  parseDecryptedVoicePayload,
  parseRatchetEnvelopeHeader,
  purgeDeletedMessageFromCacheV2,
  searchGifsFromProvider,
  setPeerKeyTrustDecision,
} from './crypto';
import { InviteModal } from './components/InviteModal';
import { ProfileModal } from './components/ProfileModal';
import {
  ChatMessage,
  DecryptedVoiceData,
  Room,
  UserProfile,
  WsIncomingEvent,
} from './types';

const REACTION_EMOJIS = ['👍', '❤️', '😂', '🔥', '😮', '🎉'];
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

const VoiceMessagePlayer: React.FC<VoiceMessagePlayerProps> = ({
  voice,
  isMine,
}) => {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const [playing, setPlaying] = useState(false);
  const [progress, setProgress] = useState(0);
  const [currentTime, setCurrentTime] = useState(0);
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
        audioRef.current.pause();
        audioRef.current.currentTime = 0;
      } catch {
        // ignore
      }
    }
    setPlaying(false);
    setProgress(0);
    setCurrentTime(0);
  }, []);

  const togglePlay = () => {
    if (playing) {
      stopPlayback();
      return;
    }

    setPlaying(true);
    const totalMs = Math.max(800, voice.duration * 1000);
    const startedAt = Date.now();

    if (audioRef.current) {
      audioRef.current.play().catch(() => {
        // Headless/autoplay fallback handled by interval below
      });
    }

    fallbackTimerRef.current = window.setInterval(() => {
      const elapsed = Date.now() - startedAt;
      const ratio = Math.min(1, elapsed / totalMs);
      setProgress(ratio);
      setCurrentTime(elapsed / 1000);
      if (ratio >= 1) {
        stopPlayback();
      }
    }, 80);
  };

  const bars =
    voice.waveform.length > 0 ? voice.waveform : [0.3, 0.6, 0.4, 0.8, 0.5];

  return (
    <div
      data-testid="voice-message-player"
      className="flex min-w-[210px] max-w-[260px] items-center gap-3 py-1"
    >
      <audio ref={audioRef} src={voice.audioUrl} preload="metadata" />
      <button
        type="button"
        onClick={togglePlay}
        data-testid="voice-play-btn"
        aria-label={playing ? 'Pause voice message' : 'Play voice message'}
        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full transition ${
          isMine
            ? 'bg-white/20 text-white hover:bg-white/30'
            : 'bg-violet-500/20 text-violet-200 hover:bg-violet-500/30'
        }`}
      >
        {playing ? (
          <Pause className="h-4 w-4" />
        ) : (
          <Play className="h-4 w-4 translate-x-0.5" />
        )}
      </button>

      <div className="flex flex-1 flex-col gap-1.5">
        <div
          data-testid="voice-waveform"
          className="flex h-6 items-center gap-[3px]"
        >
          {bars.map((peak, idx) => {
            const barRatio = idx / bars.length;
            const active = playing && barRatio <= progress;
            return (
              <span
                key={idx}
                style={{ height: `${Math.max(20, Math.round(peak * 100))}%` }}
                className={`w-1 rounded-full transition-all duration-100 ${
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
        <div className="flex items-center justify-between text-[10px] font-medium opacity-80">
          <span data-testid="voice-duration" className="font-mono">
            {playing
              ? `${formatDuration(currentTime)} / ${formatDuration(voice.duration)}`
              : formatDuration(voice.duration)}
          </span>
          <span>Voice Note</span>
        </div>
      </div>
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
  const [initError, setInitError] = useState<string | null>(null);
  const [cacheBump, setCacheBump] = useState<number>(0);

  // Per-room in-memory decrypted message cache & last seen sequence cursor
  const decryptedMemoryCacheRef = useRef<Map<string, CachedDecryptedMessageV2>>(
    new Map()
  );
  const lastSeenSeqByRoomRef = useRef<Map<string, number>>(new Map());

  // Room creation & join controls
  const [newRoomName, setNewRoomName] = useState('');
  const [creatingRoom, setCreatingRoom] = useState(false);
  const [joinCodeInput, setJoinCodeInput] = useState('');
  const [joiningRoom, setJoiningRoom] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  // Modals
  const [profileModalOpen, setProfileModalOpen] = useState(false);
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [copiedOwnFp, setCopiedOwnFp] = useState(false);
  const [copiedPeerFp, setCopiedPeerFp] = useState(false);

  // Messaging, reply, reaction & upload states
  const [draftMessage, setDraftMessage] = useState('');
  const [replyingTo, setReplyingTo] = useState<ChatMessage | null>(null);
  const [reactionPickerMsgId, setReactionPickerMsgId] = useState<string | null>(
    null
  );
  const [uploadingImage, setUploadingImage] = useState(false);

  // Phase 3: Emoji, GIF, Sticker & Voice Recorder states
  const [composerPopover, setComposerPopover] = useState<
    'emoji' | 'gif' | 'sticker' | null
  >(null);
  const [emojiSearch, setEmojiSearch] = useState('');
  const [emojiCategory, setEmojiCategory] = useState<
    'all' | 'recent' | 'smileys' | 'hearts' | 'cosmic' | 'objects'
  >('all');
  const [recentEmojis, setRecentEmojis] = useState<string[]>(() => {
    try {
      const stored = window.localStorage.getItem(RECENT_EMOJIS_STORAGE_KEY);
      return stored ? (JSON.parse(stored) as string[]) : ['🚀', '💜', '🔥', '✨'];
    } catch {
      return ['🚀', '💜', '🔥', '✨'];
    }
  });

  const [gifQuery, setGifQuery] = useState('');
  const [gifResults, setGifResults] = useState<GifSearchResultItem[]>([]);
  const [selectedGifPreview, setSelectedGifPreview] =
    useState<GifSearchResultItem | null>(null);

  const [stickerPackFilter, setStickerPackFilter] = useState<
    'all' | 'cosmic' | 'cyber' | 'vibes'
  >('all');
  const [selectedStickerPreview, setSelectedStickerPreview] =
    useState<StickerDefinition | null>(null);

  const [isRecordingVoice, setIsRecordingVoice] = useState(false);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const recordingStartRef = useRef<number>(0);
  const recordingTimerRef = useRef<number | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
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

  useEffect(() => {
    setReplyingTo(null);
    setReactionPickerMsgId(null);
    setComposerPopover(null);
  }, [activeRoomId]);

  useEffect(() => {
    if (composerPopover !== 'gif') return;
    let active = true;
    searchGifsFromProvider(gifQuery).then((res) => {
      if (active) setGifResults(res);
    });
    return () => {
      active = false;
    };
  }, [composerPopover, gifQuery]);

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
    const url = `${window.location.origin}/?join=${encodeURIComponent(activeRoom.invite_code)}`;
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

  // Subscribe to BroadcastChannel cross-tab cache updates
  useEffect(() => {
    if (!user) return;
    const ch = getCrossTabChannel(user.id);
    if (!ch) return;
    const onMsg = (ev: MessageEvent) => {
      if (ev.data && ev.data.type === 'CACHE_UPDATED') {
        setCacheBump((b) => b + 1);
      }
    };
    ch.addEventListener('message', onMsg);
    return () => {
      ch.removeEventListener('message', onMsg);
    };
  }, [user?.id]);

  // Initialize anonymous session + E2EE keypair + Signal v2 PreKey bundle + load rooms + process ?join=CODE
  useEffect(() => {
    let mounted = true;
    async function bootstrap() {
      try {
        setLoadingInit(true);
        const sessionData = await initOrRestoreSession();
        if (!mounted) return;
        let currentUser = sessionData.user;

        const keys = await getOrCreateDeviceKeyPair(currentUser.id);
        const fp = await computePublicKeyFingerprint(keys.publicKeyBase64);
        if (!mounted) return;
        setDeviceKeys(keys);
        setOwnFingerprint(fp);

        if (currentUser.public_key !== keys.publicKeyBase64) {
          const updatedKeyRes = await registerPublicKey(keys.publicKeyBase64);
          if (!mounted) return;
          currentUser = { ...currentUser, ...updatedKeyRes.user };
        }

        // Initialize or load E2EE v2 Signal Identity & PreKey bundle
        try {
          const { identity, uploadPayload } = await initOrLoadSignalBundle(
            currentUser.id,
            {
              serverIdentityKey: currentUser.identity_key,
            }
          );
          if (mounted) {
            setSignalIdentity(identity);
          }
          if (uploadPayload) {
            try {
              const bundleRes = await uploadPreKeyBundle(uploadPayload);
              if (mounted && bundleRes?.user) {
                currentUser = { ...currentUser, ...bundleRes.user };
              }
            } catch {
              // Ignore if test mock or server has v2 disabled
            }
          }
        } catch {
          // Non-fatal in legacy test mocks
        }

        if (!mounted) return;
        setUser(currentUser);

        const roomListRes = await fetchRooms();
        if (!mounted) return;
        let currentRooms = roomListRes.rooms;
        setRooms(currentRooms);

        const params = new URLSearchParams(window.location.search);
        const joinParam = params.get('join');
        if (joinParam && joinParam.trim()) {
          try {
            const joinRes = await joinRoomByCode(joinParam.trim());
            if (!mounted) return;
            const joined = joinRes.room;
            currentRooms = [
              joined,
              ...currentRooms.filter((r) => r.id !== joined.id),
            ];
            setRooms(currentRooms);
            setActiveRoomId(joined.id);
            setMobileShowChat(true);
            window.history.replaceState({}, '', window.location.pathname);
          } catch (joinErr) {
            if (mounted) {
              setActionError(
                joinErr instanceof Error
                  ? joinErr.message
                  : 'Could not join room from invite link.'
              );
            }
          }
        } else if (currentRooms.length > 0) {
          setActiveRoomId(currentRooms[0].id);
        }
      } catch (err) {
        if (mounted) {
          setInitError(
            err instanceof Error
              ? err.message
              : 'Failed to initialize anonymous session.'
          );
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
    };
  }, []);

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
            selfIdentityKeyV2: signalIdentity?.identityKeyB64 || user.identity_key,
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
        selfIdentityKeyV2: signalIdentity?.identityKeyB64 || user.identity_key,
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
          const v2Res = await decryptRoomMessageV2({
            userId: currentUserId,
            roomId: m.room_id,
            serverMessageId: m.id,
            senderId: m.sender_id,
            expectedMessageType: mtype,
            expectedReplyToId: m.reply_to_id ?? null,
            expectedPeerIdentityKey: peerObj?.identity_key || null,
            envelope: m.content,
          });

          if (!v2Res.decryptionFailed && v2Res.cachedEntry) {
            decryptedMemoryCacheRef.current.set(memKeyId, v2Res.cachedEntry);
            if (memKeyUid) {
              decryptedMemoryCacheRef.current.set(memKeyUid, v2Res.cachedEntry);
            }
            // Ensure peer trust is upgraded to minProtocolVersion: 2
            if (peerObj && v2Res.peerIdentityKeyFromHeader) {
              evaluatePeerKeyTrust(
                currentUserId,
                m.room_id,
                peerObj.id,
                v2Res.peerIdentityKeyFromHeader,
                {
                  selfIdentityKeyV2:
                    signalIdentity?.identityKeyB64 || user.identity_key,
                  peerIdentityKeyV2: v2Res.peerIdentityKeyFromHeader,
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

    async function loadAndCatchUpHistory() {
      try {
        const lastSeq = lastSeenSeqByRoomRef.current.get(currentRoomId);
        if (typeof lastSeq === 'number' && lastSeq > 0) {
          let cursor = lastSeq;
          let safetyPages = 0;
          while (!cancelled && safetyPages < 25) {
            safetyPages += 1;
            const page = await fetchRoomMessages(currentRoomId, {
              after_seq: cursor,
              limit: 200,
            });
            if (cancelled) return;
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
              setRawMessages((prev) => {
                const existingIds = new Set(prev.map((p) => p.id));
                const appended = page.messages.filter(
                  (m) => !existingIds.has(m.id)
                );
                return appended.length > 0 ? [...prev, ...appended] : prev;
              });
            }
            if (!page.has_more || page.messages.length === 0) {
              break;
            }
          }
          return;
        }

        const res = await fetchRoomMessages(currentRoomId);
        if (!cancelled) {
          const maxSeq = res.messages.reduce(
            (acc, m) =>
              typeof m.seq_id === 'number' && m.seq_id > acc ? m.seq_id : acc,
            0
          );
          if (maxSeq > 0) {
            lastSeenSeqByRoomRef.current.set(currentRoomId, maxSeq);
          }
          setRawMessages(res.messages);
        }
      } catch {
        // Ignore transient history error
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
          serverIdentityKey:
            signalIdentity?.identityKeyB64 || user?.identity_key || undefined,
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

    function connectWs() {
      if (cancelled) return;
      const wsUrl = buildRoomWebSocketUrl(currentRoomId);
      const ws = new WebSocket(wsUrl, getWebSocketProtocols());
      wsRef.current = ws;

      ws.onopen = () => {
        if (cancelled) return;
        reconnectAttemptsRef.current = 0;
        setWsConnected(true);
        loadAndCatchUpHistory();
        checkAndReplenishPreKeys();
      };

      ws.onmessage = (event) => {
        if (cancelled) return;
        try {
          const data = JSON.parse(event.data) as WsIncomingEvent;

          if (data.type === 'presence' || data.type === 'peer_joined') {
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
            setRawMessages((prev) =>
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
            if (typeof incoming.seq_id === 'number') {
              const prevSeq =
                lastSeenSeqByRoomRef.current.get(currentRoomId) || 0;
              if (incoming.seq_id > prevSeq) {
                lastSeenSeqByRoomRef.current.set(
                  currentRoomId,
                  incoming.seq_id
                );
              }
            }
            if (incoming.sender_id === currentUserId && incoming.client_msg_id) {
              acknowledgeSentMessageV2({
                userId: currentUserId,
                roomId: currentRoomId,
                clientMsgUid: incoming.client_msg_id,
                serverMessageId: incoming.id,
              }).catch(() => {});
            }
            setRawMessages((prev) => {
              if (prev.some((m) => m.id === incoming.id)) {
                return prev;
              }
              return [...prev, incoming];
            });
            setRooms((prev) =>
              prev.map((r) =>
                r.id === currentRoomId ? { ...r, last_message: incoming } : r
              )
            );
          } else if (data.type === 'receipt_update') {
            const idSet = new Set(data.message_ids);
            setRawMessages((prev) =>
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
            setRawMessages((prev) =>
              prev.map((m) =>
                m.id === data.message_id
                  ? { ...m, reactions: data.reactions }
                  : m
              )
            );
          } else if (data.type === 'message_deleted') {
            decryptedMemoryCacheRef.current.delete(
              `${currentRoomId}:${data.message_id}`
            );
            purgeDeletedMessageFromCacheV2({
              userId: currentUserId,
              roomId: currentRoomId,
              serverMessageId: data.message_id,
            }).catch(() => {});
            setRawMessages((prev) => {
              const filtered = prev.filter((m) => m.id !== data.message_id);
              const nextLast =
                filtered.length > 0 ? filtered[filtered.length - 1] : null;
              setRooms((rPrev) =>
                rPrev.map((r) =>
                  r.id === currentRoomId ? { ...r, last_message: nextLast } : r
                )
              );
              return filtered;
            });
            setReplyingTo((prev) =>
              prev?.id === data.message_id ? null : prev
            );
          } else if (data.type === 'prekeys_low') {
            checkAndReplenishPreKeys(data.remaining_opks);
          } else if (data.type === 'error' && data.message) {
            setActionError(data.message);
          }
        } catch {
          // Ignore malformed event
        }
      };

      ws.onclose = (ev) => {
        if (cancelled) return;
        setWsConnected(false);
        setPeerTypingName(null);
        if (ev.code !== 1008) {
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

    connectWs();

    return () => {
      cancelled = true;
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
  }, [activeRoomId, user?.id]);

  const handleCreateRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creatingRoom) return;
    setCreatingRoom(true);
    setActionError(null);
    try {
      const res = await createRoom(newRoomName.trim() || undefined);
      upsertRoom(res.room);
      setActiveRoomId(res.room.id);
      setNewRoomName('');
      setMobileShowChat(true);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to create room.'
      );
    } finally {
      setCreatingRoom(false);
    }
  };

  const handleJoinRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    const code = joinCodeInput.trim();
    if (!code || joiningRoom) return;
    setJoiningRoom(true);
    setActionError(null);
    try {
      const res = await joinRoomByCode(code);
      upsertRoom(res.room);
      setActiveRoomId(res.room.id);
      setJoinCodeInput('');
      setMobileShowChat(true);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to join room.'
      );
    } finally {
      setJoiningRoom(false);
    }
  };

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
    }));
  };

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
      const hasSession = await hasActiveRoomSessionV2(
        user.id,
        activeRoomId,
        peerObj.identity_key
      );
      if (!hasSession) {
        const claimed = await claimPeerPreKeyBundle(activeRoomId, {
          reason: 'initial',
        });
        peerBundle = claimed.bundle;
      }

      const v2Out = await encryptRoomMessageV2({
        userId: user.id,
        roomId: activeRoomId,
        peerId: peerObj.id,
        peerIdentityKey: peerObj.identity_key,
        peerBundleIfNoSession: peerBundle,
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
    setDraftMessage((prev) => `${prev}${emoji}`);
    setRecentEmojis((prev) => {
      const updated = [emoji, ...prev.filter((e) => e !== emoji)].slice(0, 12);
      try {
        window.localStorage.setItem(
          RECENT_EMOJIS_STORAGE_KEY,
          JSON.stringify(updated)
        );
      } catch {
        // ignore
      }
      return updated;
    });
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
      const payloadJson = JSON.stringify({
        type: 'gif',
        gifUrl: gifItem.gifUrl,
        title: gifItem.title,
      });
      const rawData = dataUrlToRawBytes(gifItem.gifUrl);
      const { envelope, clientMsgUid } = await prepareOutboundEncryptedPayload({
        contentType: 'gif',
        replyToId: replyingTo?.id || null,
        rawAttachmentBytes: rawData ? rawData.bytes : null,
        attachmentMime: rawData ? rawData.mimeType : 'image/gif',
        mediaMeta: {
          id: gifItem.id,
          title: gifItem.title,
          gifUrl: rawData ? undefined : gifItem.gifUrl,
          previewUrl: gifItem.previewUrl,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: `🎬 GIF: ${gifItem.title}`,
          gifData: {
            gifUrl: gifItem.gifUrl,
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
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }
      setRawMessages((prev) =>
        prev.some((m) => m.id === res.message.id) ? prev : [...prev, res.message]
      );
      setSelectedGifPreview(null);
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
        rawAttachmentBytes: null,
        attachmentMime: 'application/x-horizon-sticker',
        mediaMeta: {
          stickerId: sticker.id,
          packId: sticker.packId,
          label: sticker.label,
          svgDataUrl: sticker.svgDataUrl,
          animated: sticker.animated,
        },
        legacyV1PlaintextJson: payloadJson,
        cachedDisplay: {
          text: `✨ Sticker: ${sticker.label}`,
          stickerData: {
            stickerId: sticker.id,
            packId: sticker.packId,
            label: sticker.label,
            svgDataUrl: sticker.svgDataUrl,
            animated: sticker.animated,
          },
        },
      });
      const res = await uploadEncryptedMedia(activeRoomId, {
        message_type: 'sticker',
        mime_type: 'application/x-horizon-sticker',
        size_bytes: payloadJson.length,
        content: envelope,
        reply_to_id: replyingTo?.id || null,
        client_msg_id: clientMsgUid,
      });
      if (user) {
        await acknowledgeSentMessageV2({
          userId: user.id,
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }
      setRawMessages((prev) =>
        prev.some((m) => m.id === res.message.id) ? prev : [...prev, res.message]
      );
      setSelectedStickerPreview(null);
      setComposerPopover(null);
      setReplyingTo(null);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to send encrypted sticker.'
      );
    }
  };

  const cleanupVoiceRecording = useCallback(() => {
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
    recordedChunksRef.current = [];
    setIsRecordingVoice(false);
    setRecordingSeconds(0);
  }, []);

  const startVoiceRecording = async () => {
    const canSendAny = Boolean(
      activeRoomId &&
        !peerTrust?.keyChanged &&
        (activeRoomKey ||
          (activeRoom?.peer?.identity_key && activeRoom?.peer?.signed_prekey))
    );
    if (isRecordingVoice || !activeRoomId || !canSendAny) {
      return;
    }
    setActionError(null);
    setComposerPopover(null);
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
        const recorder = new MediaRecorder(stream);
        mediaRecorderRef.current = recorder;
        recorder.ondataavailable = (ev) => {
          if (ev.data && ev.data.size > 0) {
            recordedChunksRef.current.push(ev.data);
          }
        };
        recorder.start(100);
      }
    } catch {
      mediaRecorderRef.current = null;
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
          type: recorder.mimeType || 'audio/webm',
        });
        const rawMime = (blob.type || 'audio/webm').split(';')[0].trim();
        mimeType = [
          'audio/webm',
          'audio/ogg',
          'audio/wav',
          'audio/mp4',
          'audio/mpeg',
        ].includes(rawMime)
          ? rawMime
          : 'audio/webm';
        const arrayBuf = await blob.arrayBuffer();
        const rawBytes = new Uint8Array(arrayBuf);
        if (rawBytes.byteLength > 64) {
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
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }

      setRawMessages((prev) =>
        prev.some((m) => m.id === res.message.id) ? prev : [...prev, res.message]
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
    const trimmed = draftMessage.trim();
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
      setDraftMessage('');
      setReplyingTo(null);
      setComposerPopover(null);
    } catch (err) {
      setActionError(
        err instanceof Error
          ? err.message
          : 'Failed to encrypt message with E2EE room key.'
      );
    }
  };

  const handleToggleReaction = async (messageId: string, emoji: string) => {
    if (!activeRoomId) return;
    setReactionPickerMsgId(null);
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

  const handleDeleteMessage = async (messageId: string) => {
    if (!activeRoomId) return;
    try {
      await deleteRoomMessage(activeRoomId, messageId);
      decryptedMemoryCacheRef.current.delete(`${activeRoomId}:${messageId}`);
      if (user) {
        purgeDeletedMessageFromCacheV2({
          userId: user.id,
          roomId: activeRoomId,
          serverMessageId: messageId,
        }).catch(() => {});
      }
      setRawMessages((prev) => prev.filter((m) => m.id !== messageId));
      setReplyingTo((prev) => (prev?.id === messageId ? null : prev));
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to delete message.'
      );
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
          roomId: activeRoomId,
          clientMsgUid,
          serverMessageId: res.message.id,
        }).catch(() => {});
      }

      setRawMessages((prev) => {
        if (prev.some((m) => m.id === res.message.id)) return prev;
        return [...prev, res.message];
      });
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

  const filteredEmojis = useMemo(() => {
    const q = emojiSearch.trim().toLowerCase();
    return EMOJI_CATALOG.filter((item) => {
      if (
        emojiCategory !== 'all' &&
        emojiCategory !== 'recent' &&
        item.category !== emojiCategory
      ) {
        return false;
      }
      if (!q) return true;
      return (
        item.name.includes(q) || item.keywords.some((kw) => kw.includes(q))
      );
    });
  }, [emojiSearch, emojiCategory]);

  const filteredStickers = useMemo(() => {
    if (stickerPackFilter === 'all') return STICKER_CATALOG;
    return STICKER_CATALOG.filter((s) => s.packId === stickerPackFilter);
  }, [stickerPackFilter]);

  if (loadingInit) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090f] text-zinc-200">
        <div className="flex flex-col items-center gap-3">
          <div className="h-8 w-8 animate-spin rounded-full border-2 border-violet-500 border-t-transparent" />
          <p className="text-xs font-medium text-zinc-400">
            Initializing anonymous identity &amp; local E2EE keys…
          </p>
        </div>
      </div>
    );
  }

  if (initError || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090f] p-6 text-zinc-200">
        <div className="max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-6 text-center shadow-2xl">
          <h1 className="text-base font-semibold text-white">
            Connection Unavailable
          </h1>
          <p className="mt-2 text-xs text-zinc-400">
            {initError || 'Could not reach the HorizonChat server.'}
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-4 rounded-xl bg-violet-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-violet-500"
          >
            Retry Connection
          </button>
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

  return (
    <div className="relative flex h-dvh w-full overflow-hidden bg-[#09090f] text-zinc-100">
      {/* Left Sidebar */}
      <aside
        className={`relative z-10 flex h-full w-full flex-col border-r border-white/[0.07] bg-[#0d0d16] md:w-80 lg:w-88 ${
          mobileShowChat && activeRoom ? 'hidden md:flex' : 'flex'
        }`}
      >
        {/* Brand Header */}
        <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-violet-600 text-white shadow-sm">
              <Radio className="h-4 w-4" />
            </div>
            <div>
              <span className="text-sm font-semibold tracking-tight text-white">
                Horizon<span className="text-violet-400">Chat</span>
              </span>
              <span className="block text-[11px] text-zinc-400">
                Anonymous 1-to-1 E2EE
              </span>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 rounded-full border border-white/[0.08] bg-white/[0.03] px-2.5 py-0.5 text-[10px] font-medium text-zinc-300">
            <ShieldCheck className="h-3 w-3 text-violet-400" />
            E2EE
          </span>
        </div>

        {/* Anonymous Device Identity Card */}
        <div className="border-b border-white/[0.06] p-3.5">
          <div className="flex items-center justify-between gap-2.5 rounded-xl border border-white/[0.07] bg-[#131320] p-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <AvatarBadge
                avatar={user.avatar}
                name={user.display_name}
                size="md"
                online={true}
                showStatus={true}
              />
              <div className="min-w-0">
                <div
                  data-testid="current-user-name"
                  className="truncate text-sm font-medium text-white"
                >
                  {user.display_name}
                </div>
                <div className="truncate font-mono text-[11px] text-zinc-400">
                  ID • {user.id.slice(0, 6)}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setProfileModalOpen(true)}
              data-testid="edit-profile-btn"
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
            >
              <Sparkles className="h-3.5 w-3.5 text-violet-400" />
              Identity
            </button>
          </div>
        </div>

        {/* Create / Join Controls */}
        <div className="space-y-2.5 border-b border-white/[0.06] p-3.5">
          <form onSubmit={handleCreateRoom} className="flex gap-2">
            <input
              type="text"
              value={newRoomName}
              onChange={(e) => setNewRoomName(e.target.value)}
              maxLength={48}
              placeholder="Room label (optional)…"
              aria-label="New room label"
              className="min-w-0 flex-1 rounded-xl border border-white/[0.08] bg-[#09090f] px-3 py-2 text-xs text-white placeholder-zinc-500 outline-none transition focus:border-violet-500"
            />
            <button
              type="submit"
              disabled={creatingRoom}
              data-testid="create-room-btn"
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-violet-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
            >
              <MessageSquarePlus className="h-3.5 w-3.5" />
              New Room
            </button>
          </form>

          <form onSubmit={handleJoinRoom} className="flex gap-2">
            <div className="relative flex-1">
              <KeyRound className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={joinCodeInput}
                onChange={(e) => setJoinCodeInput(e.target.value.toUpperCase())}
                maxLength={16}
                placeholder="Invite code (XXXX-XXXX-XX)"
                aria-label="Invite code"
                data-testid="join-code-input"
                className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-2 pl-8 pr-2.5 font-mono text-xs uppercase tracking-wider text-white placeholder-zinc-500 outline-none transition focus:border-violet-500"
              />
            </div>
            <button
              type="submit"
              disabled={joiningRoom || !joinCodeInput.trim()}
              data-testid="join-room-btn"
              className="inline-flex shrink-0 items-center rounded-xl border border-white/[0.09] bg-white/[0.05] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.1] hover:text-white disabled:opacity-40"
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
              <span>{actionError}</span>
              <button
                type="button"
                onClick={() => setActionError(null)}
                className="text-rose-300 hover:text-white"
              >
                ✕
              </button>
            </div>
          )}
        </div>

        {/* Rooms List */}
        <div className="flex-1 overflow-y-auto p-3">
          <div className="mb-2 flex items-center justify-between px-1.5">
            <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
              Channels ({rooms.length})
            </span>
          </div>

          {rooms.length === 0 ? (
            <div className="mt-6 rounded-xl border border-dashed border-white/[0.08] bg-[#11111c]/50 p-6 text-center">
              <Users className="mx-auto h-6 w-6 text-zinc-500" />
              <p className="mt-2 text-xs font-medium text-zinc-300">
                No active channels
              </p>
              <p className="mt-1 text-[11px] text-zinc-500">
                Create a private 1-to-1 room or enter an invite code above.
              </p>
            </div>
          ) : (
            <ul className="space-y-1" aria-label="Private channels">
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
                  ? roomPreviewMap[room.id] ||
                    (isEncryptedEnvelope(room.last_message.content)
                      ? '🔒 Encrypted message'
                      : room.last_message.content)
                  : null;

                return (
                  <li key={room.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveRoomId(room.id);
                        setMobileShowChat(true);
                      }}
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
                            <span>
                              <span className="font-medium text-zinc-300">
                                {room.last_message.sender_id === user.id
                                  ? 'You: '
                                  : `${room.last_message.sender_name}: `}
                              </span>
                              {previewText}
                            </span>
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
        className={`relative z-10 flex h-full flex-1 flex-col bg-[#09090f] ${
          !mobileShowChat && activeRoom ? 'hidden md:flex' : 'flex'
        }`}
      >
        {!activeRoom ? (
          <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-white/[0.08] bg-[#131320] text-violet-400">
              <Radio className="h-6 w-6" />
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
            <header className="flex items-center justify-between border-b border-white/[0.07] bg-[#0d0d16]/90 px-3.5 py-3 backdrop-blur-md sm:px-6">
              <div className="flex min-w-0 items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setMobileShowChat(false)}
                  aria-label="Back to room list"
                  className="rounded-lg border border-white/[0.08] p-2 text-zinc-300 hover:bg-white/[0.06] md:hidden"
                >
                  <ArrowLeft className="h-4 w-4" />
                </button>
                <AvatarBadge
                  avatar={peer ? peer.avatar : 'eclipse'}
                  name={peer ? peer.display_name : activeRoom.name}
                  size="md"
                  online={isPeerOnline}
                  showStatus={Boolean(peer)}
                />
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2
                      data-testid="active-room-title"
                      className="truncate text-sm font-semibold text-white sm:text-base"
                    >
                      {peer ? peer.display_name : activeRoom.name}
                    </h2>
                    <span className="hidden rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 font-mono text-[10px] text-zinc-300 sm:inline-block">
                      {activeRoom.invite_code}
                    </span>
                    <button
                      type="button"
                      onClick={() => setSecurityModalOpen(true)}
                      data-testid="e2ee-status-badge"
                      title="Open Security & Fingerprint Verification"
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium transition ${
                        isKeyChanged
                          ? 'border-rose-500/40 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25'
                          : isPeerVerified
                            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                            : isE2eeReady
                              ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                              : 'border-white/[0.1] bg-white/[0.04] text-zinc-300 hover:bg-white/[0.08]'
                      }`}
                    >
                      {isKeyChanged ? (
                        <>
                          <ShieldAlert className="h-2.5 w-2.5 text-rose-300" />
                          Key Changed!
                        </>
                      ) : isPeerVerified ? (
                        <>
                          <ShieldCheck className="h-2.5 w-2.5 text-emerald-300" />
                          E2EE Verified
                        </>
                      ) : (
                        <>
                          <Lock className="h-2.5 w-2.5" />
                          {isE2eeReady ? 'E2EE Active' : 'Awaiting Peer Key'}
                        </>
                      )}
                    </button>
                  </div>
                  <div className="mt-0.5 flex items-center gap-2 text-[11px]">
                    {peer ? (
                      <span
                        data-testid="peer-status-text"
                        className={
                          isPeerOnline ? 'text-emerald-400' : 'text-zinc-400'
                        }
                      >
                        {isPeerOnline ? '● Peer Online' : '○ Peer Offline'}
                      </span>
                    ) : (
                      <span
                        data-testid="peer-status-text"
                        className="text-zinc-400"
                      >
                        Waiting for peer to join…
                      </span>
                    )}
                    <span className="text-zinc-600">•</span>
                    <span className="inline-flex items-center gap-1 text-zinc-400">
                      {wsConnected ? (
                        <>
                          <Wifi className="h-3 w-3 text-violet-400" />
                          Live
                        </>
                      ) : (
                        <>
                          <WifiOff className="h-3 w-3 text-amber-400" />
                          Reconnecting…
                        </>
                      )}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1.5 sm:gap-2">
                <button
                  type="button"
                  onClick={() => setSecurityModalOpen(true)}
                  data-testid="open-security-modal-btn"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.04] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-violet-400" />
                  <span className="hidden sm:inline">Security</span>
                </button>
                <button
                  type="button"
                  onClick={() => setInviteModalOpen(true)}
                  data-testid="open-invite-modal-btn"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.04] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08] hover:text-white"
                >
                  <QrCode className="h-3.5 w-3.5 text-violet-400" />
                  <span className="hidden xs:inline sm:inline">Invite / QR</span>
                </button>
              </div>
            </header>

            {/* Messages Scroll Area */}
            <div
              role="log"
              aria-live="polite"
              aria-label="Conversation messages"
              className="flex-1 overflow-y-auto px-3.5 py-4 sm:px-6"
            >
              {/* Warning Banner if Peer's Public Key Changed */}
              {isKeyChanged && peerTrust && (
                <div
                  role="alert"
                  data-testid="key-change-warning"
                  className="mx-auto mb-5 max-w-xl rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-100"
                >
                  <div className="flex items-start gap-3">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <div className="flex-1">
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
                        onClick={() => setSecurityModalOpen(true)}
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
                  className="mx-auto mb-4 flex max-w-lg items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200"
                >
                  <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                  <span>{e2eeError}</span>
                </div>
              )}

              {/* Inline Invite & QR Banner when Peer hasn't joined yet */}
              {!peer && (
                <div
                  data-testid="waiting-for-peer-card"
                  className="mx-auto mb-6 max-w-lg rounded-2xl border border-white/[0.08] bg-[#11111c] p-5 shadow-lg"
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
                    <div className="flex-1 text-center sm:text-left">
                      <span className="inline-flex items-center gap-1 rounded-full border border-violet-500/25 bg-violet-500/10 px-2.5 py-0.5 text-[10px] font-medium text-violet-300">
                        <UserCheck className="h-3 w-3" /> 1-to-1 E2EE Invite Ready
                      </span>
                      <h3 className="mt-2 text-sm font-semibold text-white">
                        Share this code with your peer
                      </h3>
                      <p className="mt-1 text-xs text-zinc-400">
                        Once your peer joins, ECDH P-256 keys are exchanged automatically for end-to-end encrypted messaging:
                      </p>
                      <div className="mt-3 flex items-center justify-center gap-2 sm:justify-start">
                        <code
                          data-testid="active-invite-code"
                          className="rounded-xl border border-white/[0.09] bg-[#09090f] px-3 py-1.5 font-mono text-xs font-semibold tracking-widest text-zinc-100"
                        >
                          {activeRoom.invite_code}
                        </code>
                        <button
                          type="button"
                          onClick={handleCopyInlineCode}
                          data-testid="copy-invite-code-btn"
                          className="inline-flex items-center gap-1.5 rounded-xl bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500"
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
                <div className="space-y-3" data-testid="message-list">
                  {messages.map((msg) => {
                    const isMine = msg.sender_id === user.id;
                    const displayContent = msg.decrypted_text ?? msg.content;
                    const parentMsg = msg.reply_to_id
                      ? messageById.get(msg.reply_to_id) || null
                      : null;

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

                    return (
                      <div
                        key={msg.id}
                        data-testid="message-item"
                        className={`group flex flex-col ${
                          isMine ? 'items-end' : 'items-start'
                        }`}
                      >
                        <div
                          className={`flex max-w-[88%] items-end gap-2 sm:max-w-[72%] ${
                            isMine ? 'flex-row-reverse' : 'flex-row'
                          }`}
                        >
                          {!isMine && (
                            <AvatarBadge
                              avatar={msg.sender_avatar}
                              name={msg.sender_name}
                              size="sm"
                            />
                          )}

                          <div
                            className={`relative rounded-2xl px-3.5 py-2.5 shadow-sm ${
                              msg.decryption_failed
                                ? 'border border-amber-500/40 bg-amber-950/30 text-amber-200'
                                : isMine
                                  ? 'rounded-br-sm bg-violet-600 text-white'
                                  : 'rounded-bl-sm border border-white/[0.07] bg-[#141422] text-zinc-100'
                            }`}
                          >
                            {!isMine && (
                              <div className="mb-0.5 text-[11px] font-medium text-violet-300">
                                {msg.sender_name}
                              </div>
                            )}

                            {/* Quoted Reply Preview */}
                            {msg.reply_to_id && (
                              <div
                                data-testid="message-reply-quote"
                                className={`mb-2 rounded-lg border-l-2 px-2.5 py-1 text-xs ${
                                  isMine
                                    ? 'border-white/60 bg-black/20 text-violet-100'
                                    : 'border-violet-400 bg-[#0b0b13] text-zinc-300'
                                }`}
                              >
                                {parentMsg ? (
                                  <>
                                    <div className="text-[10px] font-semibold opacity-90">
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
                                    Original message deleted
                                  </span>
                                )}
                              </div>
                            )}

                            {/* Decrypted Image Attachment */}
                            {msg.message_type === 'image' &&
                              msg.decrypted_image_url &&
                              !msg.decryption_failed && (
                                <div className="mb-1.5 overflow-hidden rounded-xl border border-white/10 bg-black/20">
                                  <img
                                    src={msg.decrypted_image_url}
                                    alt={displayContent || 'Encrypted shared image'}
                                    data-testid="message-image"
                                    className="max-h-64 w-auto max-w-full object-contain"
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
                                <div className="mb-1 overflow-hidden rounded-xl border border-white/10 bg-black/20 p-1">
                                  <img
                                    src={msg.decrypted_gif.gifUrl}
                                    alt={msg.decrypted_gif.title}
                                    referrerPolicy="no-referrer"
                                    crossOrigin="anonymous"
                                    data-testid="message-gif"
                                    className="h-36 w-36 rounded-lg object-cover"
                                  />
                                  <span className="mt-1 block text-[10px] opacity-80">
                                    GIF • {msg.decrypted_gif.title}
                                  </span>
                                </div>
                              )}

                            {/* Decrypted Animated Sticker */}
                            {msg.message_type === 'sticker' &&
                              msg.decrypted_sticker &&
                              !msg.decryption_failed && (
                                <div className="mb-1 flex flex-col items-center p-1">
                                  <img
                                    src={msg.decrypted_sticker.svgDataUrl}
                                    alt={msg.decrypted_sticker.label}
                                    data-testid="message-sticker"
                                    className="h-28 w-28 object-contain"
                                  />
                                  <span className="mt-1 text-[10px] opacity-80">
                                    {msg.decrypted_sticker.label}
                                  </span>
                                </div>
                              )}

                            {/* Text or Caption or Error */}
                            {((!msg.message_type || msg.message_type === 'text') ||
                              (msg.message_type === 'image' && displayContent) ||
                              msg.decryption_failed) && (
                              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">
                                {displayContent}
                              </p>
                            )}

                            {/* Timestamp, Lock & Delivery/Read Receipt */}
                            <div
                              className={`mt-1 flex items-center justify-end gap-1.5 text-right text-[10px] ${
                                isMine ? 'text-violet-100/80' : 'text-zinc-400'
                              }`}
                            >
                              {msg.is_encrypted && !msg.decryption_failed && (
                                <Lock
                                  className="h-2.5 w-2.5 opacity-70"
                                  aria-label="End-to-end encrypted"
                                />
                              )}
                              <span>{formatTime(msg.created_at)}</span>
                              {isMine && (
                                <span
                                  data-testid="message-receipt"
                                  data-receipt={receiptStatus}
                                  className="inline-flex items-center gap-0.5"
                                  title={
                                    receiptStatus === 'read'
                                      ? 'Read'
                                      : receiptStatus === 'delivered'
                                        ? 'Delivered'
                                        : 'Sent'
                                  }
                                >
                                  {receiptStatus === 'read' ? (
                                    <>
                                      <CheckCheck className="h-3.5 w-3.5 text-cyan-200" />
                                      <span className="text-[9px] font-medium text-cyan-100">
                                        Read
                                      </span>
                                    </>
                                  ) : receiptStatus === 'delivered' ? (
                                    <>
                                      <CheckCheck className="h-3.5 w-3.5 text-violet-100" />
                                      <span className="text-[9px] text-violet-100/90">
                                        Delivered
                                      </span>
                                    </>
                                  ) : (
                                    <>
                                      <Check className="h-3 w-3 text-violet-100/70" />
                                      <span className="text-[9px] text-violet-100/70">
                                        Sent
                                      </span>
                                    </>
                                  )}
                                </span>
                              )}
                            </div>
                          </div>

                          {/* Message Action Controls (Reply, React, Delete) */}
                          <div className="flex items-center gap-1 self-center opacity-80 transition group-hover:opacity-100">
                            <button
                              type="button"
                              onClick={() => setReplyingTo(msg)}
                              data-testid="reply-message-btn"
                              aria-label="Reply to message"
                              title="Reply"
                              className="rounded-lg border border-white/[0.07] bg-[#131320] p-1.5 text-zinc-400 transition hover:border-white/[0.15] hover:text-white"
                            >
                              <Reply className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setReactionPickerMsgId((prev) =>
                                  prev === msg.id ? null : msg.id
                                )
                              }
                              data-testid="react-message-btn"
                              aria-label="Add emoji reaction"
                              title="React"
                              className="rounded-lg border border-white/[0.07] bg-[#131320] p-1.5 text-zinc-400 transition hover:border-white/[0.15] hover:text-white"
                            >
                              <SmilePlus className="h-3.5 w-3.5" />
                            </button>
                            {isMine && (
                              <button
                                type="button"
                                onClick={() => handleDeleteMessage(msg.id)}
                                data-testid="delete-message-btn"
                                aria-label="Delete message"
                                title="Delete message"
                                className="rounded-lg border border-white/[0.07] bg-[#131320] p-1.5 text-zinc-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Emoji Picker Popover for Message Reaction */}
                        {reactionPickerMsgId === msg.id && (
                          <div
                            data-testid="reaction-picker"
                            className="mt-1.5 flex items-center gap-1 rounded-full border border-white/[0.1] bg-[#161625] px-2.5 py-1 shadow-xl"
                          >
                            {REACTION_EMOJIS.map((emoji) => (
                              <button
                                key={emoji}
                                type="button"
                                onClick={() => handleToggleReaction(msg.id, emoji)}
                                data-testid={`reaction-option-${emoji}`}
                                className="rounded-full p-1 text-sm transition hover:scale-125 hover:bg-white/[0.08]"
                              >
                                {emoji}
                              </button>
                            ))}
                          </div>
                        )}

                        {/* Active Emoji Reaction Pills */}
                        {reactionGroups.size > 0 && (
                          <div
                            data-testid="message-reactions-bar"
                            className="mt-1 flex flex-wrap items-center gap-1"
                          >
                            {Array.from(reactionGroups.entries()).map(
                              ([emoji, info]) => (
                                <button
                                  key={emoji}
                                  type="button"
                                  onClick={() => handleToggleReaction(msg.id, emoji)}
                                  data-testid="reaction-pill"
                                  title={info.names.join(', ')}
                                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs transition ${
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
            <footer className="relative border-t border-white/[0.07] bg-[#0d0d16] p-3 sm:px-6">
              {/* Floating Composer Popover for Emoji Picker, GIF Search & Sticker Packs */}
              {composerPopover && (
                <div
                  data-testid="composer-media-popover"
                  className="mb-3 rounded-2xl border border-white/[0.09] bg-[#131320] p-3.5 shadow-2xl"
                >
                  <div className="mb-3 flex items-center justify-between border-b border-white/[0.07] pb-2">
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => setComposerPopover('emoji')}
                        data-testid="tab-emoji-picker"
                        className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                          composerPopover === 'emoji'
                            ? 'bg-violet-600 text-white'
                            : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                        }`}
                      >
                        😀 Emojis
                      </button>
                      <button
                        type="button"
                        onClick={() => setComposerPopover('gif')}
                        data-testid="tab-gif-picker"
                        className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                          composerPopover === 'gif'
                            ? 'bg-violet-600 text-white'
                            : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                        }`}
                      >
                        🎬 GIFs
                      </button>
                      <button
                        type="button"
                        onClick={() => setComposerPopover('sticker')}
                        data-testid="tab-sticker-picker"
                        className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                          composerPopover === 'sticker'
                            ? 'bg-violet-600 text-white'
                            : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                        }`}
                      >
                        ✨ Stickers
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => setComposerPopover(null)}
                      aria-label="Close media picker"
                      className="rounded-lg p-1 text-zinc-400 hover:bg-white/[0.06] hover:text-white"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  {/* 1. Searchable Emoji Picker Panel */}
                  {composerPopover === 'emoji' && (
                    <div data-testid="emoji-picker-panel" className="space-y-2.5">
                      <div className="relative">
                        <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                        <input
                          type="text"
                          value={emojiSearch}
                          onChange={(e) => setEmojiSearch(e.target.value)}
                          placeholder="Search emojis (e.g. rocket, heart, fire)…"
                          aria-label="Search emojis"
                          data-testid="emoji-search-input"
                          className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-1.5 pl-8 pr-3 text-xs text-white placeholder-zinc-500 outline-none focus:border-violet-500"
                        />
                      </div>

                      <div className="flex flex-wrap gap-1">
                        {(
                          [
                            ['all', 'All'],
                            ['recent', 'Recent'],
                            ['smileys', 'Smileys'],
                            ['hearts', 'Hearts'],
                            ['cosmic', 'Cosmic'],
                            ['objects', 'Objects'],
                          ] as const
                        ).map(([catId, label]) => (
                          <button
                            key={catId}
                            type="button"
                            onClick={() => setEmojiCategory(catId)}
                            data-testid={`emoji-cat-${catId}`}
                            className={`rounded-lg px-2 py-0.5 text-[11px] font-medium transition ${
                              emojiCategory === catId
                                ? 'bg-violet-500/25 text-violet-200'
                                : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>

                      {recentEmojis.length > 0 &&
                        (emojiCategory === 'all' || emojiCategory === 'recent') &&
                        !emojiSearch.trim() && (
                          <div data-testid="recent-emojis-section">
                            <span className="mb-1 block text-[10px] font-medium uppercase tracking-wider text-zinc-400">
                              Recently Used
                            </span>
                            <div className="flex flex-wrap gap-1">
                              {recentEmojis.map((em) => (
                                <button
                                  key={`recent-${em}`}
                                  type="button"
                                  onClick={() => handleInsertEmoji(em)}
                                  data-testid={`recent-emoji-${em}`}
                                  className="rounded-lg bg-[#09090f] p-1.5 text-base transition hover:bg-white/[0.08]"
                                >
                                  {em}
                                </button>
                              ))}
                            </div>
                          </div>
                        )}

                      {emojiCategory !== 'recent' && (
                        <div
                          data-testid="emoji-grid"
                          className="grid max-h-36 grid-cols-7 gap-1 overflow-y-auto pt-1 sm:grid-cols-10"
                        >
                          {filteredEmojis.map((item) => (
                            <button
                              key={item.emoji}
                              type="button"
                              onClick={() => handleInsertEmoji(item.emoji)}
                              title={item.name}
                              data-testid={`emoji-item-${item.emoji}`}
                              className="rounded-lg p-1.5 text-base transition hover:bg-white/[0.08]"
                            >
                              {item.emoji}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* 2. GIF Search & Preview Panel */}
                  {composerPopover === 'gif' && (
                    <div data-testid="gif-picker-panel" className="space-y-3">
                      <div className="relative">
                        <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                        <input
                          type="text"
                          value={gifQuery}
                          onChange={(e) => setGifQuery(e.target.value)}
                          placeholder="Search GIFs (e.g. warp, party, wave, neon)…"
                          aria-label="Search GIFs"
                          data-testid="gif-search-input"
                          className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-1.5 pl-8 pr-3 text-xs text-white placeholder-zinc-500 outline-none focus:border-violet-500"
                        />
                      </div>

                      {selectedGifPreview && (
                        <div
                          data-testid="gif-preview-card"
                          className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.1] bg-[#09090f] p-2.5"
                        >
                          <div className="flex items-center gap-2.5">
                            <img
                              src={selectedGifPreview.previewUrl}
                              alt={selectedGifPreview.title}
                              className="h-12 w-12 rounded-lg object-cover"
                            />
                            <div>
                              <div className="text-xs font-medium text-white">
                                {selectedGifPreview.title}
                              </div>
                              <div className="text-[10px] text-zinc-400">
                                Ready to encrypt &amp; send
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleSendGif(selectedGifPreview)}
                            data-testid="send-gif-btn"
                            className="rounded-xl bg-violet-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500"
                          >
                            Send GIF
                          </button>
                        </div>
                      )}

                      <div className="grid max-h-40 grid-cols-2 gap-2 overflow-y-auto sm:grid-cols-4">
                        {gifResults.map((gif) => (
                          <button
                            key={gif.id}
                            type="button"
                            onClick={() => setSelectedGifPreview(gif)}
                            data-testid={`gif-item-${gif.id}`}
                            className={`flex flex-col items-center rounded-xl border p-1.5 text-center transition ${
                              selectedGifPreview?.id === gif.id
                                ? 'border-violet-500 bg-violet-500/15'
                                : 'border-white/[0.06] bg-[#09090f] hover:border-white/[0.15]'
                            }`}
                          >
                            <img
                              src={gif.previewUrl}
                              alt={gif.title}
                              className="h-14 w-full rounded-lg object-cover"
                            />
                            <span className="mt-1 w-full truncate text-[10px] text-zinc-300">
                              {gif.title}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* 3. Sticker Packs & Preview Panel */}
                  {composerPopover === 'sticker' && (
                    <div data-testid="sticker-picker-panel" className="space-y-3">
                      <div className="flex flex-wrap gap-1">
                        {(
                          [
                            ['all', 'All Packs'],
                            ['cosmic', 'Cosmic Voyagers'],
                            ['cyber', 'Cyber Signals'],
                            ['vibes', 'Night Vibes'],
                          ] as const
                        ).map(([packId, label]) => (
                          <button
                            key={packId}
                            type="button"
                            onClick={() => setStickerPackFilter(packId)}
                            data-testid={`sticker-pack-${packId}`}
                            className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition ${
                              stickerPackFilter === packId
                                ? 'bg-violet-500/25 text-violet-200'
                                : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>

                      {selectedStickerPreview && (
                        <div
                          data-testid="sticker-preview-card"
                          className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.1] bg-[#09090f] p-2.5"
                        >
                          <div className="flex items-center gap-2.5">
                            <img
                              src={selectedStickerPreview.svgDataUrl}
                              alt={selectedStickerPreview.label}
                              className="h-12 w-12 object-contain"
                            />
                            <div>
                              <div className="text-xs font-medium text-white">
                                {selectedStickerPreview.label}
                              </div>
                              <div className="text-[10px] text-zinc-400">
                                {selectedStickerPreview.packName} • Animated E2EE Sticker
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              handleSendSticker(selectedStickerPreview)
                            }
                            data-testid="send-sticker-btn"
                            className="rounded-xl bg-violet-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500"
                          >
                            Send Sticker
                          </button>
                        </div>
                      )}

                      <div className="grid max-h-40 grid-cols-2 gap-2 overflow-y-auto sm:grid-cols-4">
                        {filteredStickers.map((st) => (
                          <button
                            key={st.id}
                            type="button"
                            onClick={() => setSelectedStickerPreview(st)}
                            data-testid={`sticker-item-${st.id}`}
                            className={`flex flex-col items-center rounded-xl border p-2 transition ${
                              selectedStickerPreview?.id === st.id
                                ? 'border-violet-500 bg-violet-500/15'
                                : 'border-white/[0.06] bg-[#09090f] hover:border-white/[0.15]'
                            }`}
                          >
                            <img
                              src={st.svgDataUrl}
                              alt={st.label}
                              className="h-12 w-12 object-contain"
                            />
                            <span className="mt-1 truncate text-[10px] text-zinc-300">
                              {st.label}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Replying-to Banner */}
              {replyingTo && (
                <div
                  data-testid="reply-composer-banner"
                  className="mb-2.5 flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#131320] px-3.5 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 font-medium text-violet-300">
                      <Reply className="h-3 w-3" />
                      <span>Replying to {replyingTo.sender_name}</span>
                    </div>
                    <div className="truncate text-zinc-400">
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
                    className="rounded-lg p-1 text-zinc-400 hover:bg-white/[0.06] hover:text-white"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              )}

              {/* Active Voice Recording Bar */}
              {isRecordingVoice && (
                <div
                  data-testid="voice-recording-bar"
                  className="mb-2.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/35 bg-rose-950/25 px-3.5 py-2.5 text-xs"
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
                className="flex items-end gap-1.5 sm:gap-2"
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  onChange={handleImageFileSelect}
                  data-testid="image-file-input"
                  className="hidden"
                />
                <button
                  type="button"
                  disabled={!isE2eeReady || uploadingImage || !wsConnected}
                  onClick={() => fileInputRef.current?.click()}
                  data-testid="attach-image-btn"
                  aria-label="Share encrypted image"
                  title="Share encrypted image (PNG, JPEG, WEBP, GIF up to 2 MB)"
                  className="inline-flex h-10 w-9 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#131320] text-zinc-300 transition hover:bg-white/[0.06] hover:text-white disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-10"
                >
                  <ImagePlus className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  disabled={!isE2eeReady || !wsConnected}
                  onClick={() =>
                    setComposerPopover((prev) =>
                      prev === 'emoji' ? null : 'emoji'
                    )
                  }
                  data-testid="open-emoji-picker-btn"
                  aria-label="Open emoji picker"
                  title="Emoji Picker"
                  className="inline-flex h-10 w-9 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#131320] text-zinc-300 transition hover:bg-white/[0.06] hover:text-white disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-10"
                >
                  <Smile className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  disabled={!isE2eeReady || !wsConnected}
                  onClick={() =>
                    setComposerPopover((prev) => (prev === 'gif' ? null : 'gif'))
                  }
                  data-testid="open-gif-picker-btn"
                  aria-label="Open GIF picker"
                  title="GIF Search"
                  className="inline-flex h-10 w-9 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#131320] text-zinc-300 transition hover:bg-white/[0.06] hover:text-white disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-10"
                >
                  <Film className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  disabled={!isE2eeReady || !wsConnected}
                  onClick={() =>
                    setComposerPopover((prev) =>
                      prev === 'sticker' ? null : 'sticker'
                    )
                  }
                  data-testid="open-sticker-picker-btn"
                  aria-label="Open sticker picker"
                  title="Stickers"
                  className="inline-flex h-10 w-9 shrink-0 items-center justify-center rounded-xl border border-white/[0.08] bg-[#131320] text-zinc-300 transition hover:bg-white/[0.06] hover:text-white disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-10"
                >
                  <Sticker className="h-4 w-4" />
                </button>

                <div className="relative flex-1">
                  <textarea
                    rows={1}
                    value={draftMessage}
                    onChange={handleDraftChange}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !e.shiftKey) {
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
                    className="max-h-32 w-full resize-none rounded-xl border border-white/[0.08] bg-[#09090f] px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 outline-none transition focus:border-violet-500 disabled:cursor-not-allowed disabled:opacity-50"
                  />
                </div>

                {/* Hold-to-record / Click-to-record Voice Button */}
                <button
                  type="button"
                  disabled={!isE2eeReady || !wsConnected}
                  onPointerDown={() => {
                    if (!isRecordingVoice) {
                      startVoiceRecording();
                    }
                  }}
                  onPointerUp={() => {
                    if (
                      isRecordingVoice &&
                      Date.now() - recordingStartRef.current >= 450
                    ) {
                      finishAndSendVoiceRecording();
                    }
                  }}
                  onClick={() => {
                    if (!isRecordingVoice) {
                      startVoiceRecording();
                    }
                  }}
                  data-testid="voice-record-btn"
                  aria-label="Hold or click to record voice message"
                  title="Hold to record and release to send (or click to record)"
                  className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border transition disabled:cursor-not-allowed disabled:opacity-40 sm:h-11 sm:w-11 ${
                    isRecordingVoice
                      ? 'border-rose-500 bg-rose-600 text-white'
                      : 'border-white/[0.08] bg-[#131320] text-zinc-300 hover:bg-white/[0.06] hover:text-white'
                  }`}
                >
                  <Mic className="h-4 w-4" />
                </button>

                <button
                  type="submit"
                  disabled={!draftMessage.trim() || !wsConnected || !isE2eeReady}
                  data-testid="send-message-btn"
                  aria-label="Send message"
                  className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-violet-600 text-white transition hover:bg-violet-500 disabled:opacity-40 sm:h-11 sm:w-11"
                >
                  <SendHorizontal className="h-4 w-4" />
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
        onClose={() => setProfileModalOpen(false)}
        onSave={handleSaveProfile}
      />

      <InviteModal
        open={inviteModalOpen}
        room={activeRoom}
        onClose={() => setInviteModalOpen(false)}
      />

      {/* Security / Contact Info Key Verification Dialog */}
      <dialog
        ref={securityDialogRef}
        aria-labelledby="security-modal-title"
        onClose={() => setSecurityModalOpen(false)}
        className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl"
      >
        <div className="p-5 sm:p-6">
          <div className="flex items-center justify-between border-b border-white/[0.07] pb-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div>
                <h2
                  id="security-modal-title"
                  className="text-base font-semibold tracking-tight text-white"
                >
                  Security &amp; Contact Verification
                </h2>
                <p className="text-xs text-zinc-400">
                  {isPeerV2Capable
                    ? 'Signal X3DH + Double Ratchet (E2EE v2) & 2-Party Safety Number'
                    : 'ECDH P-256 Public-Key Fingerprints (SHA-256)'}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSecurityModalOpen(false)}
              aria-label="Close security verification dialog"
              className="rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-4 space-y-4">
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
                  className="rounded-xl border border-violet-500/30 bg-[#09090f] p-3 font-mono text-xs tracking-wider text-violet-100"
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
                  <div className="mt-2 rounded-lg border border-rose-500/30 bg-[#09090f] p-2 font-mono text-[11px] text-rose-300">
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
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-300">
                  Your Fingerprint ({user.display_name})
                </span>
                <button
                  type="button"
                  onClick={() => handleCopyFingerprint(ownFingerprint, 'own')}
                  data-testid="copy-own-fingerprint-btn"
                  className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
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
                className="rounded-xl border border-white/[0.08] bg-[#09090f] p-3 font-mono text-xs tracking-wider text-zinc-200"
              >
                {ownFingerprint || 'Generating…'}
              </div>
            </div>

            {/* Peer Fingerprint */}
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-300">
                  Peer Fingerprint ({peer ? peer.display_name : 'No peer connected'})
                </span>
                {peerTrust?.currentFingerprint && (
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyFingerprint(peerTrust.currentFingerprint, 'peer')
                    }
                    data-testid="copy-peer-fingerprint-btn"
                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08]"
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
                className="rounded-xl border border-white/[0.08] bg-[#09090f] p-3 font-mono text-xs tracking-wider text-zinc-200"
              >
                {peerTrust?.currentFingerprint
                  ? peerTrust.currentFingerprint
                  : 'Waiting for peer to join room and publish ECDH public key…'}
              </div>
            </div>
          </div>

          <div className="mt-6 flex items-center justify-between gap-3 border-t border-white/[0.07] pt-4">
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
              onClick={() => setSecurityModalOpen(false)}
              className="rounded-xl bg-white/[0.08] px-5 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.14]"
            >
              Done
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
};
