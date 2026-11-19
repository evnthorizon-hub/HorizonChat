export type AvatarPresetId =
  | 'nebula'
  | 'supernova'
  | 'pulsar'
  | 'quasar'
  | 'eclipse'
  | 'cosmos'
  | 'aurora'
  | 'vortex';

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

export interface ChatMessage {
  id: string;
  seq_id?: number;
  room_id: string;
  sender_id: string;
  sender_name: string;
  sender_avatar: string;
  content: string;
  message_type?: 'text' | 'image' | 'voice' | 'gif' | 'sticker';
  attachment_mime?: string | null;
  reply_to_id?: string | null;
  delivered_at?: string | null;
  read_at?: string | null;
  reactions?: MessageReaction[];
  created_at: string;
  client_msg_id?: string | null;
  decrypted_text?: string;
  decrypted_image_url?: string;
  decrypted_voice?: DecryptedVoiceData;
  decrypted_gif?: DecryptedGifData;
  decrypted_sticker?: DecryptedStickerData;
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
    }
  | {
      type: 'prekeys_low';
      remaining_opks: number;
    }
  | {
      type: 'pong';
    }
  | {
      type: 'error';
      message: string;
    };
