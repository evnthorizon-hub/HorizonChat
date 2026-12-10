export type AvatarPresetId =
  | 'nebula'
  | 'supernova'
  | 'pulsar'
  | 'quasar'
  | 'eclipse'
  | 'cosmos'
  | 'aurora'
  | 'vortex'
  | 'bot-atlas'
  | 'bot-nova'
  | 'bot-cipher'
  | 'bot-echo'
  | 'bot-volt'
  | 'adv-astra'
  | 'adv-orion'
  | 'adv-lyra'
  | 'thumb-zen'
  | 'thumb-spark'
  | 'fox-kitsune'
  | 'owl-athena'
  | 'cat-neko'
  | 'fun-blaze'
  | 'fun-starlight'
  | 'pix-glitch'
  | 'pix-knight'
  | 'geo-prism'
  | 'geo-mirage'
  | 'geo-zenith';

export interface DeviceCertificateLinkV2 {
  issuer_device_id: number;
  issuer_identity_key: string;
  subject_device_id: number;
  subject_identity_key: string;
  issued_at: string;
  signature: string;
}

export interface UserDeviceInfo {
  device_id: number;
  device_name: string;
  registration_id: number;
  device_identity_key: string | null;
  device_certificate?: DeviceCertificateLinkV2[] | null;
  signed_prekey_id: number | null;
  signed_prekey: string | null;
  signed_prekey_signature: string | null;
  signed_prekey_updated_at?: string | null;
  created_at?: string;
  last_active_at?: string | null;
  is_current?: boolean;
}

export interface RevokedDeviceInfo {
  device_id: number;
  device_name: string;
  device_identity_key: string | null;
  revoked_at: string;
  revoked_by_device_id?: number | null;
  revocation_signature?: string | null;
}

export interface UserProfile {
  id: string;
  display_name: string;
  avatar: AvatarPresetId | string;
  public_key?: string | null;
  identity_key?: string | null;
  registration_id?: number | null;
  signed_prekey_id?: number | null;
  signed_prekey?: string | null;
  signed_prekey_signature?: string | null;
  signed_prekey_updated_at?: string | null;
  device_id?: number;
  device_name?: string;
  device_identity_key?: string | null;
  device_certificate?: DeviceCertificateLinkV2[] | null;
  devices?: UserDeviceInfo[];
  revoked_devices?: RevokedDeviceInfo[];
  created_at?: string;
}

export interface RoomMember {
  id: string;
  display_name: string;
  avatar: AvatarPresetId | string;
  public_key?: string | null;
  identity_key?: string | null;
  registration_id?: number | null;
  signed_prekey_id?: number | null;
  signed_prekey?: string | null;
  signed_prekey_signature?: string | null;
  signed_prekey_updated_at?: string | null;
  devices?: UserDeviceInfo[];
  revoked_devices?: RevokedDeviceInfo[];
  joined_at?: string;
  online?: boolean;
}

export interface MessageReaction {
  emoji: string;
  user_id: string;
  user_name: string;
}

export interface DecryptedVoiceData {
  audioUrl: string;
  duration: number;
  waveform: number[];
  mimeType?: string;
}

export interface DecryptedGifData {
  gifUrl: string;
  title: string;
}

export interface DecryptedStickerData {
  stickerId: string;
  packId: string;
  label: string;
  svgDataUrl: string;
  animated: boolean;
}

export interface CallHistoryEventData {
  version?: number;
  call_id: string;
  caller_id: string;
  callee_id: string;
  outcome: 'completed' | 'missed' | 'rejected' | 'cancelled' | 'failed';
  reason?: string;
  duration_seconds: number;
  started_at?: string;
  answered_at?: string | null;
  ended_at?: string;
}

export interface ChatMessage {
  id: string;
  seq_id?: number;
  room_id: string;
  sender_id: string;
  sender_device_id?: number;
  sender_name: string;
  sender_avatar: string;
  content: string;
  message_type?: 'text' | 'image' | 'voice' | 'gif' | 'sticker' | 'call_event';
  attachment_mime?: string | null;
  reply_to_id?: string | null;
  delivered_at?: string | null;
  read_at?: string | null;
  deleted_for_everyone?: boolean;
  deleted_for_everyone_at?: string | null;
  reactions?: MessageReaction[];
  created_at: string;
  client_msg_id?: string | null;
  decrypted_text?: string;
  decrypted_image_url?: string;
  decrypted_voice?: DecryptedVoiceData;
  decrypted_gif?: DecryptedGifData;
  decrypted_sticker?: DecryptedStickerData;
  call_event_data?: CallHistoryEventData;
  is_encrypted?: boolean;
  decryption_failed?: boolean;
  protocol_version?: 1 | 2;
}

export interface Room {
  id: string;
  name: string;
  invite_code: string;
  created_by: string;
  created_at: string;
  members: RoomMember[];
  peer: RoomMember | null;
  last_message: ChatMessage | null;
  online_user_ids: string[];
}

export type WsIncomingEvent =
  | {
      type: 'presence';
      room_id: string;
      online_user_ids: string[];
      members: RoomMember[];
    }
  | {
      type: 'peer_joined';
      room_id: string;
      peer: RoomMember;
      members: RoomMember[];
      online_user_ids: string[];
    }
  | {
      type: 'profile_updated';
      user: UserProfile;
      members: RoomMember[];
      online_user_ids: string[];
    }
  | {
      type: 'typing';
      room_id: string;
      user_id: string;
      display_name: string;
      is_typing: boolean;
    }
  | {
      type: 'message';
      room_id: string;
      message: ChatMessage;
    }
  | {
      type: 'receipt_update';
      room_id: string;
      status: 'delivered' | 'read';
      message_ids: string[];
      timestamp: string;
    }
  | {
      type: 'reaction_updated';
      room_id: string;
      message_id: string;
      reactions: MessageReaction[];
    }
  | {
      type: 'message_deleted';
      room_id: string;
      message_id: string;
      scope?: 'me' | 'everyone';
      deleted_at?: string | null;
    }
  | {
      type: 'conversation_deleted';
      room_id: string;
      cleared_before_seq?: number;
    }
  | {
      type: 'prekeys_low';
      remaining_opks: number;
      device_id?: number;
    }
  | {
      type: 'session_revoked';
      device_id: number;
      message: string;
    }
  | {
      type: 'pong';
    }
  | {
      type: 'error';
      message: string;
    }
  | CallSignalingEvent;

export interface CallParticipantInfo {
  id: string;
  display_name: string;
  avatar: string;
}

export interface CallSessionInfo {
  call_id: string;
  room_id: string;
  state: 'ringing' | 'active' | 'ended';
  caller: CallParticipantInfo;
  callee: CallParticipantInfo;
  screen_sharing_user_id?: string | null;
  screen_share_viewer_paused?: boolean;
  created_at?: string;
  answered_at?: string | null;
}

export type CallSignalingEvent =
  | {
      type: 'call_ringing';
      call: CallSessionInfo;
    }
  | {
      type: 'call_incoming';
      call: CallSessionInfo;
    }
  | {
      type: 'call_accepted';
      call_id: string;
      room_id: string;
      call?: CallSessionInfo;
    }
  | {
      type: 'call_answered_elsewhere';
      call_id: string;
      room_id: string;
    }
  | {
      type: 'call_busy';
      room_id: string;
      reason: 'caller_busy' | 'callee_busy';
    }
  | {
      type: 'call_offer';
      call_id: string;
      room_id: string;
      from_user_id: string;
      sdp: { type: 'offer'; sdp: string };
      screen_share?: boolean;
      renegotiate?: boolean;
    }
  | {
      type: 'call_answer';
      call_id: string;
      room_id: string;
      from_user_id: string;
      sdp: { type: 'answer'; sdp: string };
      screen_share?: boolean;
      renegotiate?: boolean;
    }
  | {
      type: 'call_ice';
      call_id: string;
      room_id: string;
      from_user_id: string;
      candidate: RTCIceCandidateInit;
    }
  | {
      type: 'call_screen_state';
      call_id: string;
      room_id: string;
      from_user_id: string;
      owner_user_id?: string | null;
      sharing: boolean;
    }
  | {
      type: 'call_screen_state_rejected';
      call_id: string;
      room_id: string;
      action: 'start' | 'stop';
      reason: 'already_active' | 'not_owner';
      owner_user_id?: string | null;
      message?: string;
    }
  | {
      type: 'call_screen_pause_state';
      call_id: string;
      room_id: string;
      from_user_id: string;
      owner_user_id?: string | null;
      paused: boolean;
    }
  | {
      type: 'call_ended';
      call_id: string;
      room_id?: string;
      reason: string;
      ended_by?: string;
      history_message?: ChatMessage;
    };

export type CallUiStatus =
  | 'idle'
  | 'outgoing_ringing'
  | 'incoming_ringing'
  | 'connecting'
  | 'active'
  | 'reconnecting';

export interface ActiveCallUiState {
  status: CallUiStatus;
  callId: string | null;
  roomId: string | null;
  direction: 'outgoing' | 'incoming' | null;
  peer: CallParticipantInfo | null;
  muted: boolean;
  speakerOn: boolean;
  audioRoute: 'earpiece' | 'speaker' | 'headset';
  localScreenSharing: boolean;
  localScreenAudioAvailable: boolean;
  localScreenAudioMuted: boolean;
  localScreenAudioStatus?: 'capturing' | 'blocked_by_app' | 'silent' | 'unavailable';
  remoteScreenSharing: boolean;
  screenShareOwnerId: string | null;
  remoteScreenPaused: boolean;
  peerViewingPaused: boolean;
  durationSeconds: number;
  minimized: boolean;
  error: string | null;
  notice: string | null;
  turnConfigured: boolean;
}
