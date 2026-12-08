import {
  CallSessionInfo,
  ChatMessage,
  DeviceCertificateLinkV2,
  MessageReaction,
  RevokedDeviceInfo,
  Room,
  UserDeviceInfo,
  UserProfile,
} from './types';
import {
  OneTimePreKeyPublic,
  PeerPreKeyBundle,
  PreKeyBundleUploadPayload,
} from './signalProtocol';

export const SESSION_STORAGE_KEY = 'horizonchat_session_token';
export const SERVER_ACCESS_KEY_STORAGE_KEY = 'horizonchat_server_access_key';
const SESSION_USER_SNAPSHOT_KEY = 'horizonchat_session_user_v1';
const ROOMS_SNAPSHOT_PREFIX = 'horizonchat_rooms_v1:';
const ROOM_MESSAGES_SNAPSHOT_PREFIX = 'horizonchat_room_msgs_v1:';
const ACTIVE_ROOM_STORAGE_PREFIX = 'horizonchat_active_room_v1:';
const MAX_PERSISTED_MESSAGES_PER_ROOM = 200;

let inFlightSessionInit: Promise<{
  user: UserProfile;
  session_token: string;
}> | null = null;

const RAW_API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim() || '';
export const API_BASE_URL = RAW_API_BASE.replace(/\/+$/, '');

export function resolveApiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return API_BASE_URL ? `${API_BASE_URL}${normalizedPath}` : normalizedPath;
}

export function getStoredAccessKey(): string | null {
  try {
    const val = window.localStorage.getItem(SERVER_ACCESS_KEY_STORAGE_KEY);
    return val ? val.trim() || null : null;
  } catch {
    return null;
  }
}

export function setStoredAccessKey(accessKey: string): void {
  try {
    const cleaned = accessKey.trim();
    if (cleaned) {
      window.localStorage.setItem(SERVER_ACCESS_KEY_STORAGE_KEY, cleaned);
    } else {
      window.localStorage.removeItem(SERVER_ACCESS_KEY_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
}

export function clearStoredAccessKey(): void {
  try {
    window.localStorage.removeItem(SERVER_ACCESS_KEY_STORAGE_KEY);
  } catch {
    // Ignore storage errors in restricted environments
  }
}

export const DEFAULT_API_TIMEOUT_MS = 12_000;

export function isAccessKeyRequiredError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  if ((err as { accessKeyRequired?: boolean }).accessKeyRequired === true) {
    return true;
  }
  const msg =
    err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes('server access key required');
}

export function isApiTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return (err as { isTimeout?: boolean }).isTimeout === true;
}

export function isNetworkOrTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const typed = err as {
    isTimeout?: boolean;
    isNetworkError?: boolean;
    status?: number;
    name?: string;
  };
  if (typed.isTimeout || typed.isNetworkError) return true;
  if (typeof typed.status === 'number' && typed.status >= 500) return true;
  const msg =
    err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return (
    msg.includes('failed to fetch') ||
    msg.includes('networkerror') ||
    msg.includes('load failed') ||
    msg.includes('timed out') ||
    msg.includes('unable to reach the horizonchat server')
  );
}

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
    window.localStorage.removeItem(SESSION_USER_SNAPSHOT_KEY);
  } catch {
    // Ignore storage errors in restricted environments
  }
}

function stripMessagePlaintextForSnapshot(msg: ChatMessage): ChatMessage {
  return {
    id: msg.id,
    seq_id: msg.seq_id,
    room_id: msg.room_id,
    sender_id: msg.sender_id,
    sender_device_id: msg.sender_device_id,
    sender_name: msg.sender_name,
    sender_avatar: msg.sender_avatar,
    content: msg.deleted_for_everyone ? '' : msg.content,
    message_type: msg.message_type,
    attachment_mime: msg.deleted_for_everyone ? null : msg.attachment_mime,
    reply_to_id: msg.reply_to_id,
    delivered_at: msg.delivered_at,
    read_at: msg.read_at,
    deleted_for_everyone: msg.deleted_for_everyone,
    deleted_for_everyone_at: msg.deleted_for_everyone_at,
    reactions: msg.deleted_for_everyone ? [] : msg.reactions,
    created_at: msg.created_at,
    client_msg_id: msg.client_msg_id,
  };
}

export function savePersistedUserSnapshot(user: UserProfile): void {
  try {
    window.localStorage.setItem(SESSION_USER_SNAPSHOT_KEY, JSON.stringify(user));
  } catch {
    // Ignore storage quota errors
  }
}

export function loadPersistedUserSnapshot(): UserProfile | null {
  try {
    if (!getStoredToken()) return null;
    const raw = window.localStorage.getItem(SESSION_USER_SNAPSHOT_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as UserProfile;
    return parsed && typeof parsed.id === 'string' ? parsed : null;
  } catch {
    return null;
  }
}

export function savePersistedRooms(userId: string, rooms: Room[]): void {
  if (!userId) return;
  try {
    const sanitized = rooms.map((r) => ({
      ...r,
      last_message: r.last_message
        ? stripMessagePlaintextForSnapshot(r.last_message)
        : null,
    }));
    window.localStorage.setItem(
      `${ROOMS_SNAPSHOT_PREFIX}${userId}`,
      JSON.stringify(sanitized)
    );
  } catch {
    // Ignore storage quota errors
  }
}

export function loadPersistedRooms(userId: string): Room[] {
  if (!userId) return [];
  try {
    const raw = window.localStorage.getItem(`${ROOMS_SNAPSHOT_PREFIX}${userId}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as Room[]) : [];
  } catch {
    return [];
  }
}

export function savePersistedActiveRoomId(
  userId: string,
  roomId: string | null
): void {
  if (!userId) return;
  try {
    const key = `${ACTIVE_ROOM_STORAGE_PREFIX}${userId}`;
    if (roomId) {
      window.localStorage.setItem(key, roomId);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // Ignore storage errors
  }
}

export function loadPersistedActiveRoomId(userId: string): string | null {
  if (!userId) return null;
  try {
    const val = window.localStorage.getItem(
      `${ACTIVE_ROOM_STORAGE_PREFIX}${userId}`
    );
    return val ? val.trim() || null : null;
  } catch {
    return null;
  }
}

export function savePersistedRoomMessages(
  userId: string,
  roomId: string,
  messages: ChatMessage[]
): void {
  if (!userId || !roomId) return;
  try {
    const tail = messages
      .slice(-MAX_PERSISTED_MESSAGES_PER_ROOM)
      .map(stripMessagePlaintextForSnapshot);
    window.localStorage.setItem(
      `${ROOM_MESSAGES_SNAPSHOT_PREFIX}${userId}:${roomId}`,
      JSON.stringify(tail)
    );
  } catch {
    // Ignore storage quota errors (e.g. very large media envelopes)
  }
}

export function loadPersistedRoomMessages(
  userId: string,
  roomId: string
): ChatMessage[] {
  if (!userId || !roomId) return [];
  try {
    const raw = window.localStorage.getItem(
      `${ROOM_MESSAGES_SNAPSHOT_PREFIX}${userId}:${roomId}`
    );
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ChatMessage[]) : [];
  } catch {
    return [];
  }
}

export function removePersistedRoomSnapshot(
  userId: string,
  roomId: string
): void {
  if (!userId || !roomId) return;
  try {
    window.localStorage.removeItem(
      `${ROOM_MESSAGES_SNAPSHOT_PREFIX}${userId}:${roomId}`
    );
    if (loadPersistedActiveRoomId(userId) === roomId) {
      savePersistedActiveRoomId(userId, null);
    }
  } catch {
    // Ignore storage errors
  }
}

async function apiRequest<T>(
  path: string,
  options: RequestInit & { timeoutMs?: number } = {}
): Promise<T> {
  const { timeoutMs = DEFAULT_API_TIMEOUT_MS, signal: callerSignal, ...fetchOptions } =
    options;
  const token = getStoredToken();
  const accessKey = getStoredAccessKey();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(fetchOptions.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  if (accessKey) {
    headers['X-Horizon-Access-Key'] = accessKey;
  }

  const controller =
    typeof AbortController !== 'undefined' ? new AbortController() : null;
  let timedOut = false;
  let timeoutId: ReturnType<typeof setTimeout> | null = null;
  const createTimeoutError = () => {
    const timeoutErr = new Error(
      'Request timed out while contacting the HorizonChat server. Check your connection and try again.'
    ) as Error & { isTimeout?: boolean; isNetworkError?: boolean };
    timeoutErr.name = 'TimeoutError';
    timeoutErr.isTimeout = true;
    return timeoutErr;
  };
  const onCallerAbort = () => {
    try {
      controller?.abort();
    } catch {
      // ignore
    }
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      onCallerAbort();
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }

  let timeoutPromise: Promise<never> | null = null;
  if (timeoutMs > 0) {
    timeoutPromise = new Promise<never>((_, reject) => {
      timeoutId = setTimeout(() => {
        timedOut = true;
        try {
          controller?.abort();
        } catch {
          // ignore
        }
        reject(createTimeoutError());
      }, timeoutMs);
    });
    timeoutPromise.catch(() => {});
  }

  const raceWithTimeout = <R,>(promise: Promise<R>): Promise<R> => {
    if (!timeoutPromise) return promise;
    promise.catch(() => {});
    return Promise.race([promise, timeoutPromise]);
  };

  try {
    let response: Response;
    try {
      response = await raceWithTimeout(
        fetch(resolveApiUrl(path), {
          ...fetchOptions,
          headers,
          ...(controller ? { signal: controller.signal } : {}),
        })
      );
    } catch (rawErr) {
      if (timedOut) {
        throw createTimeoutError();
      }
      if (rawErr instanceof Error) {
        const netErr = rawErr as Error & { isNetworkError?: boolean };
        if (netErr.name !== 'AbortError') {
          netErr.isNetworkError = true;
        }
        throw netErr;
      }
      const wrapped = new Error(
        'Unable to reach the HorizonChat server. Check your connection and try again.'
      ) as Error & { isNetworkError?: boolean };
      wrapped.isNetworkError = true;
      throw wrapped;
    }

    if (!response.ok) {
      let errorDetail = `Request failed (${response.status})`;
      try {
        const errJson = await raceWithTimeout(response.json());
        if (typeof errJson.detail === 'string') {
          errorDetail = errJson.detail;
        } else if (Array.isArray(errJson.detail) && errJson.detail[0]?.msg) {
          errorDetail = errJson.detail[0].msg;
        }
      } catch (bodyErr) {
        if (timedOut || isApiTimeoutError(bodyErr)) {
          throw createTimeoutError();
        }
        // keep default message
      }
      const err = new Error(errorDetail) as Error & {
        status?: number;
        accessKeyRequired?: boolean;
      };
      err.status = response.status;
      if (
        response.status === 403 &&
        (response.headers?.get?.('X-Horizon-Access-Key-Required') === 'true' ||
          errorDetail.toLowerCase().includes('server access key required'))
      ) {
        err.accessKeyRequired = true;
      }
      throw err;
    }

    const contentType = response.headers?.get?.('content-type') || '';
    if (contentType.toLowerCase().includes('text/html')) {
      throw new Error(
        'Unable to reach the HorizonChat server. Ensure the backend relay is running and configured.'
      );
    }

    try {
      return (await raceWithTimeout(response.json())) as T;
    } catch (bodyErr) {
      if (timedOut || isApiTimeoutError(bodyErr)) {
        throw createTimeoutError();
      }
      if (
        bodyErr instanceof Error &&
        bodyErr.name === 'AbortError' &&
        callerSignal?.aborted
      ) {
        throw bodyErr;
      }
      throw new Error(
        'Unable to reach the HorizonChat server. Received an invalid API response.'
      );
    }
  } finally {
    if (timeoutId !== null) clearTimeout(timeoutId);
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}

export async function initOrRestoreSession(
  publicKey?: string,
  options?: { timeoutMs?: number }
): Promise<{
  user: UserProfile;
  session_token: string;
}> {
  if (inFlightSessionInit) {
    return inFlightSessionInit;
  }
  const reqPromise = (async () => {
    const data = await apiRequest<{
      user: UserProfile;
      session_token: string;
    }>('/api/session', {
      method: 'POST',
      body: JSON.stringify(publicKey ? { public_key: publicKey } : {}),
      ...(typeof options?.timeoutMs === 'number'
        ? { timeoutMs: options.timeoutMs }
        : {}),
    });
    if (data.session_token) {
      setStoredToken(data.session_token);
    }
    if (data.user) {
      savePersistedUserSnapshot(data.user);
    }
    return data;
  })();

  inFlightSessionInit = reqPromise;
  try {
    return await reqPromise;
  } finally {
    if (inFlightSessionInit === reqPromise) {
      inFlightSessionInit = null;
    }
  }
}

export async function revokeCurrentSession(): Promise<{ revoked: boolean }> {
  try {
    await unregisterPushToken();
  } catch {
    // Best-effort client cleanup; server DELETE /api/session also purges token atomically
  }
  const res = await apiRequest<{ revoked: boolean }>('/api/session', {
    method: 'DELETE',
  });
  clearStoredToken();
  return res;
}

export async function registerPushToken(
  fcm_token: string,
  platform: 'android' = 'android'
): Promise<{
  registered: boolean;
  device_id: number;
  platform: string;
  updated_at: string;
  push_enabled: boolean;
}> {
  return apiRequest<{
    registered: boolean;
    device_id: number;
    platform: string;
    updated_at: string;
    push_enabled: boolean;
  }>('/api/session/push-token', {
    method: 'PUT',
    body: JSON.stringify({ fcm_token, platform }),
  });
}

export async function unregisterPushToken(): Promise<{
  removed: boolean;
  deleted: boolean;
  device_id: number;
}> {
  return apiRequest<{
    removed: boolean;
    deleted: boolean;
    device_id: number;
  }>('/api/session/push-token', {
    method: 'DELETE',
  });
}

export interface WebPushSubscriptionPayload {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
}

export function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const cleaned = base64String.trim();
  const padding = '='.repeat((4 - (cleaned.length % 4)) % 4);
  const base64 = (cleaned + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = window.atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i += 1) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export async function fetchVapidPublicKey(): Promise<{
  vapid_public_key: string | null;
  web_push_enabled: boolean;
}> {
  return apiRequest<{
    vapid_public_key: string | null;
    web_push_enabled: boolean;
  }>('/api/push/vapid-public-key');
}

export async function registerWebPushSubscription(
  subscription: WebPushSubscriptionPayload
): Promise<{
  registered: boolean;
  device_id: number;
  platform: string;
  updated_at: string;
  web_push_enabled: boolean;
}> {
  return apiRequest<{
    registered: boolean;
    device_id: number;
    platform: string;
    updated_at: string;
    web_push_enabled: boolean;
  }>('/api/session/web-push-subscription', {
    method: 'PUT',
    body: JSON.stringify(subscription),
  });
}

export async function unregisterWebPushSubscription(): Promise<{
  removed: boolean;
  deleted: boolean;
  device_id: number;
}> {
  return apiRequest<{
    removed: boolean;
    deleted: boolean;
    device_id: number;
  }>('/api/session/web-push-subscription', {
    method: 'DELETE',
  });
}

export async function registerPublicKey(
  public_key: string,
  options?: { signal?: AbortSignal; timeoutMs?: number }
): Promise<{ user: UserProfile }> {
  return apiRequest<{ user: UserProfile }>('/api/session/public-key', {
    method: 'PUT',
    body: JSON.stringify({ public_key }),
    signal: options?.signal,
    ...(typeof options?.timeoutMs === 'number'
      ? { timeoutMs: options.timeoutMs }
      : {}),
  });
}

export async function uploadPreKeyBundle(
  payload: PreKeyBundleUploadPayload,
  options?: { signal?: AbortSignal; timeoutMs?: number }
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
    signal: options?.signal,
    ...(typeof options?.timeoutMs === 'number'
      ? { timeoutMs: options.timeoutMs }
      : {}),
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
    target_user_id?: string | null;
    target_device_id?: number | null;
  }
): Promise<{
  bundle: PeerPreKeyBundle;
  peer_device_bundles?: PeerPreKeyBundle[];
  self_companion_bundles?: PeerPreKeyBundle[];
}> {
  return apiRequest<{
    bundle: PeerPreKeyBundle;
    peer_device_bundles?: PeerPreKeyBundle[];
    self_companion_bundles?: PeerPreKeyBundle[];
  }>(
    `/api/rooms/${encodeURIComponent(roomId)}/prekey-bundle`,
    {
      method: 'POST',
      body: JSON.stringify({
        reason: options?.reason || 'initial',
        exclude_opk_id: options?.exclude_opk_id ?? null,
        target_user_id: options?.target_user_id ?? null,
        target_device_id: options?.target_device_id ?? null,
      }),
    }
  );
}

export async function fetchSessionDevices(): Promise<{
  current_device_id: number;
  max_devices: number;
  devices: UserDeviceInfo[];
  revoked_devices: RevokedDeviceInfo[];
}> {
  return apiRequest<{
    current_device_id: number;
    max_devices: number;
    devices: UserDeviceInfo[];
    revoked_devices: RevokedDeviceInfo[];
  }>('/api/session/devices');
}

export async function revokeSessionDevice(
  deviceId: number,
  payload?: {
    revocation_signature?: string | null;
    revoked_at?: string | null;
  }
): Promise<{
  revoked: boolean;
  revoked_device_id: number;
  revoked_at: string;
  devices: UserDeviceInfo[];
  revoked_devices: RevokedDeviceInfo[];
}> {
  return apiRequest<{
    revoked: boolean;
    revoked_device_id: number;
    revoked_at: string;
    devices: UserDeviceInfo[];
    revoked_devices: RevokedDeviceInfo[];
  }>(`/api/session/devices/${encodeURIComponent(String(deviceId))}/revoke`, {
    method: 'POST',
    body: JSON.stringify(payload || {}),
  });
}

export async function initDeviceLink(payload: {
  device_name: string;
  link_ephemeral_pub: string;
  device_identity_key: string;
  registration_id: number;
  signed_prekey_id: number;
  signed_prekey: string;
  signed_prekey_signature: string;
  one_time_prekeys: OneTimePreKeyPublic[];
}): Promise<{
  link_id: string;
  link_token: string;
  device_name: string;
  link_ephemeral_pub: string;
  device_identity_key: string;
  expires_at: string;
  created_at: string;
}> {
  return apiRequest('/api/devices/link/init', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchDeviceLinkRequest(linkId: string): Promise<{
  link_id: string;
  device_name: string;
  candidate_device_id: number;
  link_ephemeral_pub: string;
  device_identity_key: string;
  registration_id: number;
  signed_prekey_id: number;
  signed_prekey: string;
  signed_prekey_signature: string;
  expires_at: string;
}> {
  return apiRequest(`/api/devices/link/${encodeURIComponent(linkId)}`);
}

export async function approveDeviceLink(
  linkId: string,
  payload: {
    assigned_device_id: number;
    device_certificate: DeviceCertificateLinkV2[];
    approver_ephemeral_pub?: string | null;
    encrypted_sync_payload?: string | null;
  }
): Promise<{
  link_id: string;
  approved: boolean;
  user_id: string;
  assigned_device_id: number;
  device_name: string;
}> {
  return apiRequest(
    `/api/devices/link/${encodeURIComponent(linkId)}/approve`,
    {
      method: 'POST',
      body: JSON.stringify({
        link_id: linkId,
        ...payload,
      }),
    }
  );
}

export async function completeDeviceLink(
  linkId: string,
  linkToken: string
): Promise<
  | { status: 'pending' }
  | {
      status: 'completed';
      user: UserProfile;
      device_id: number;
      device_name: string;
      session_token: string;
      device_certificate: DeviceCertificateLinkV2[] | null;
      approver_ephemeral_pub: string | null;
      encrypted_sync_payload: string | null;
    }
> {
  const response = await fetch(
    resolveApiUrl(`/api/devices/link/${encodeURIComponent(linkId)}/complete`),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        link_id: linkId,
        link_token: linkToken,
      }),
    }
  );

  if (response.status === 202) {
    return { status: 'pending' };
  }

  if (!response.ok) {
    let errorDetail = `Request failed (${response.status})`;
    try {
      const errJson = await response.json();
      if (typeof errJson.detail === 'string') {
        errorDetail = errJson.detail;
      }
    } catch {
      // ignore
    }
    throw new Error(errorDetail);
  }

  const contentType = response.headers?.get?.('content-type') || '';
  if (contentType.toLowerCase().includes('text/html')) {
    throw new Error(
      'Unable to reach the HorizonChat server. Ensure the backend relay is running and configured.'
    );
  }

  let data: {
    user: UserProfile;
    device_id: number;
    device_name: string;
    session_token: string;
    device_certificate: DeviceCertificateLinkV2[] | null;
    approver_ephemeral_pub: string | null;
    encrypted_sync_payload: string | null;
  };
  try {
    data = (await response.json()) as typeof data;
  } catch {
    throw new Error(
      'Unable to reach the HorizonChat server. Received an invalid API response.'
    );
  }
  if (data.session_token) {
    setStoredToken(data.session_token);
  }
  return {
    status: 'completed',
    ...data,
  };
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

export async function fetchRooms(options?: {
  signal?: AbortSignal;
  timeoutMs?: number;
}): Promise<{ rooms: Room[] }> {
  return apiRequest<{ rooms: Room[] }>('/api/rooms', {
    signal: options?.signal,
    ...(typeof options?.timeoutMs === 'number'
      ? { timeoutMs: options.timeoutMs }
      : {}),
  });
}

export async function createRoom(name?: string): Promise<{ room: Room }> {
  return apiRequest<{ room: Room }>('/api/rooms', {
    method: 'POST',
    body: JSON.stringify(name ? { name } : {}),
  });
}

export async function joinRoomByCode(
  invite_code: string,
  options?: { signal?: AbortSignal; timeoutMs?: number }
): Promise<{ room: Room; newly_joined: boolean }> {
  return apiRequest<{ room: Room; newly_joined: boolean }>('/api/rooms/join', {
    method: 'POST',
    body: JSON.stringify({ invite_code }),
    signal: options?.signal,
    ...(typeof options?.timeoutMs === 'number'
      ? { timeoutMs: options.timeoutMs }
      : {}),
  });
}

export async function fetchRoomMessages(
  roomId: string,
  options?: {
    limit?: number;
    after_seq?: number | null;
    before_seq?: number | null;
  }
): Promise<{
  messages: ChatMessage[];
  has_more?: boolean;
  cleared_before_seq?: number;
  deleted_for_me_ids?: string[];
  deleted_for_everyone_ids?: string[];
}> {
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
  return apiRequest<{
    messages: ChatMessage[];
    has_more?: boolean;
    cleared_before_seq?: number;
    deleted_for_me_ids?: string[];
    deleted_for_everyone_ids?: string[];
  }>(url);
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
  messageId: string,
  scope: 'me' | 'everyone' = 'everyone'
): Promise<{
  deleted: boolean;
  message_id: string;
  scope?: 'me' | 'everyone';
  deleted_at?: string | null;
}> {
  const qs = `?scope=${encodeURIComponent(scope)}`;
  return apiRequest<{
    deleted: boolean;
    message_id: string;
    scope?: 'me' | 'everyone';
    deleted_at?: string | null;
  }>(
    `/api/rooms/${encodeURIComponent(roomId)}/messages/${encodeURIComponent(
      messageId
    )}${qs}`,
    {
      method: 'DELETE',
    }
  );
}

export async function deleteConversation(
  roomId: string
): Promise<{
  deleted: boolean;
  room_id: string;
  cleared_before_seq?: number;
}> {
  return apiRequest<{
    deleted: boolean;
    room_id: string;
    cleared_before_seq?: number;
  }>(`/api/rooms/${encodeURIComponent(roomId)}`, {
    method: 'DELETE',
  });
}

export async function fetchCallIceServers(): Promise<{
  ice_servers: RTCIceServer[];
  turn_configured: boolean;
  ttl_seconds: number;
}> {
  return apiRequest<{
    ice_servers: RTCIceServer[];
    turn_configured: boolean;
    ttl_seconds: number;
  }>('/api/calls/ice-servers');
}

export async function fetchActiveCall(): Promise<{
  call: CallSessionInfo | null;
}> {
  return apiRequest<{ call: CallSessionInfo | null }>('/api/calls/active');
}

export function buildUserWebSocketUrl(): string {
  const rawWsBase =
    (import.meta.env.VITE_WS_BASE_URL as string | undefined)?.trim() || '';
  if (rawWsBase) {
    const normalizedWsBase = rawWsBase
      .replace(/^http:/i, 'ws:')
      .replace(/^https:/i, 'wss:')
      .replace(/\/+$/, '');
    return `${normalizedWsBase}/ws/user`;
  }
  if (/^https?:\/\//i.test(API_BASE_URL)) {
    const derivedWsBase = API_BASE_URL.replace(/^http:/i, 'ws:').replace(
      /^https:/i,
      'wss:'
    );
    return `${derivedWsBase}/ws/user`;
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws/user`;
}

export function buildRoomWebSocketUrl(roomId: string): string {
  const encodedRoom = encodeURIComponent(roomId);
  const rawWsBase =
    (import.meta.env.VITE_WS_BASE_URL as string | undefined)?.trim() || '';
  if (rawWsBase) {
    const normalizedWsBase = rawWsBase
      .replace(/^http:/i, 'ws:')
      .replace(/^https:/i, 'wss:')
      .replace(/\/+$/, '');
    return `${normalizedWsBase}/ws/${encodedRoom}`;
  }
  if (/^https?:\/\//i.test(API_BASE_URL)) {
    const derivedWsBase = API_BASE_URL.replace(/^http:/i, 'ws:').replace(
      /^https:/i,
      'wss:'
    );
    return `${derivedWsBase}/ws/${encodedRoom}`;
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = window.location.host;
  return `${protocol}//${host}/ws/${encodedRoom}`;
}

export function getWebSocketProtocols(): string[] {
  const token = getStoredToken();
  return token ? ['horizonchat', `bearer.${token}`] : ['horizonchat'];
}
