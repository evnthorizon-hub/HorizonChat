import { ChatMessage, MessageReaction, Room, UserProfile } from './types';
import {
  PeerPreKeyBundle,
  PreKeyBundleUploadPayload,
} from './signalProtocol';

export const SESSION_STORAGE_KEY = 'horizonchat_session_token';

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(SESSION_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string): void {
  try {
    window.localStorage.setItem(SESSION_STORAGE_KEY, token);
  } catch {
    // Ignore storage errors in restricted environments
  }
}

export function clearStoredToken(): void {
  try {
    window.localStorage.removeItem(SESSION_STORAGE_KEY);
  } catch {
    // Ignore storage errors in restricted environments
  }
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await fetch(path, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let errorDetail = `Request failed (${response.status})`;
    try {
      const errJson = await response.json();
      if (typeof errJson.detail === 'string') {
        errorDetail = errJson.detail;
      } else if (Array.isArray(errJson.detail) && errJson.detail[0]?.msg) {
        errorDetail = errJson.detail[0].msg;
      }
    } catch {
      // keep default message
    }
    throw new Error(errorDetail);
  }

  return response.json() as Promise<T>;
}

export async function initOrRestoreSession(publicKey?: string): Promise<{
  user: UserProfile;
  session_token: string;
}> {
  const data = await apiRequest<{
    user: UserProfile;
    session_token: string;
  }>('/api/session', {
    method: 'POST',
    body: JSON.stringify(publicKey ? { public_key: publicKey } : {}),
  });
  if (data.session_token) {
    setStoredToken(data.session_token);
  }
  return data;
}

export async function revokeCurrentSession(): Promise<{ revoked: boolean }> {
  const res = await apiRequest<{ revoked: boolean }>('/api/session', {
    method: 'DELETE',
  });
  clearStoredToken();
  return res;
}

export async function registerPublicKey(
  public_key: string
): Promise<{ user: UserProfile }> {
  return apiRequest<{ user: UserProfile }>('/api/session/public-key', {
    method: 'PUT',
    body: JSON.stringify({ public_key }),
  });
}

export async function uploadPreKeyBundle(
  payload: PreKeyBundleUploadPayload
): Promise<{
  user: UserProfile;
  remaining_opks: number;
  signed_prekey_id: number;
  signed_prekey_updated_at: string;
}> {
  return apiRequest<{
    user: UserProfile;
    remaining_opks: number;
    signed_prekey_id: number;
    signed_prekey_updated_at: string;
  }>('/api/session/prekey-bundle', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function fetchPreKeyStatus(): Promise<{
  has_bundle: boolean;
  remaining_opks: number;
  signed_prekey_id: number | null;
  signed_prekey_updated_at: string | null;
}> {
  return apiRequest<{
    has_bundle: boolean;
    remaining_opks: number;
    signed_prekey_id: number | null;
    signed_prekey_updated_at: string | null;
  }>('/api/session/prekey-status');
}

export async function claimPeerPreKeyBundle(
  roomId: string,
  options?: {
    reason?: 'initial' | 'session_reset';
    exclude_opk_id?: number | null;
  }
): Promise<{ bundle: PeerPreKeyBundle }> {
  return apiRequest<{ bundle: PeerPreKeyBundle }>(
    `/api/rooms/${encodeURIComponent(roomId)}/prekey-bundle`,
    {
      method: 'POST',
      body: JSON.stringify({
        reason: options?.reason || 'initial',
        exclude_opk_id: options?.exclude_opk_id ?? null,
      }),
    }
  );
}

export async function updateProfile(
  display_name: string,
  avatar: string
): Promise<{ user: UserProfile }> {
  return apiRequest<{ user: UserProfile }>('/api/session/profile', {
    method: 'PATCH',
    body: JSON.stringify({ display_name, avatar }),
  });
}

export async function fetchRooms(): Promise<{ rooms: Room[] }> {
  return apiRequest<{ rooms: Room[] }>('/api/rooms');
}

export async function createRoom(name?: string): Promise<{ room: Room }> {
  return apiRequest<{ room: Room }>('/api/rooms', {
    method: 'POST',
    body: JSON.stringify(name ? { name } : {}),
  });
}

export async function joinRoomByCode(
  invite_code: string
): Promise<{ room: Room; newly_joined: boolean }> {
  return apiRequest<{ room: Room; newly_joined: boolean }>('/api/rooms/join', {
    method: 'POST',
    body: JSON.stringify({ invite_code }),
  });
}

export async function fetchRoomMessages(
  roomId: string,
  options?: {
    limit?: number;
    after_seq?: number | null;
    before_seq?: number | null;
  }
): Promise<{ messages: ChatMessage[]; has_more?: boolean }> {
  const params = new URLSearchParams();
  if (typeof options?.limit === 'number') {
    params.set('limit', String(options.limit));
  }
  if (typeof options?.after_seq === 'number') {
    params.set('after_seq', String(options.after_seq));
  }
  if (typeof options?.before_seq === 'number') {
    params.set('before_seq', String(options.before_seq));
  }
  const qs = params.toString();
  const url = `/api/rooms/${encodeURIComponent(roomId)}/messages${
    qs ? `?${qs}` : ''
  }`;
  return apiRequest<{ messages: ChatMessage[]; has_more?: boolean }>(url);
}

export async function uploadEncryptedImage(
  roomId: string,
  payload: {
    mime_type: string;
    size_bytes: number;
    content: string;
    reply_to_id?: string | null;
    client_msg_id?: string | null;
  }
): Promise<{ message: ChatMessage }> {
  return apiRequest<{ message: ChatMessage }>(
    `/api/rooms/${encodeURIComponent(roomId)}/images`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
}

export async function uploadEncryptedMedia(
  roomId: string,
  payload: {
    message_type: 'voice' | 'gif' | 'sticker' | 'image';
    mime_type: string;
    size_bytes: number;
    content: string;
    reply_to_id?: string | null;
    client_msg_id?: string | null;
  }
): Promise<{ message: ChatMessage }> {
  return apiRequest<{ message: ChatMessage }>(
    `/api/rooms/${encodeURIComponent(roomId)}/media`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
}

export async function toggleMessageReaction(
  roomId: string,
  messageId: string,
  emoji: string
): Promise<{ message_id: string; reactions: MessageReaction[] }> {
  return apiRequest<{ message_id: string; reactions: MessageReaction[] }>(
    `/api/rooms/${encodeURIComponent(roomId)}/messages/${encodeURIComponent(
      messageId
    )}/reactions`,
    {
      method: 'POST',
      body: JSON.stringify({ emoji }),
    }
  );
}

export async function deleteRoomMessage(
  roomId: string,
  messageId: string
): Promise<{ deleted: boolean; message_id: string }> {
  return apiRequest<{ deleted: boolean; message_id: string }>(
    `/api/rooms/${encodeURIComponent(roomId)}/messages/${encodeURIComponent(
      messageId
    )}`,
    {
      method: 'DELETE',
    }
  );
}

export function buildRoomWebSocketUrl(roomId: string): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = window.location.host;
  return `${protocol}//${host}/ws/${encodeURIComponent(roomId)}`;
}

export function getWebSocketProtocols(): string[] {
  const token = getStoredToken();
  return token ? ['horizonchat', `bearer.${token}`] : ['horizonchat'];
}
