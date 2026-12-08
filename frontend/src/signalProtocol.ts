import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import type {
  DeviceCertificateLinkV2,
  RevokedDeviceInfo,
  UserDeviceInfo,
} from './types';

export type { DeviceCertificateLinkV2 };

export const E2EE_V2_PREFIX = 'e2ee:v2:';
export const E2EE_V2_MULTI_PREFIX = 'e2ee:v2:m:';
export const MAX_DEVICES_PER_IDENTITY_V2 = 4;
export const MAX_HISTORY_SYNC_MESSAGES_PER_ROOM = 100;

const SAFE_V2_IMAGE_DATA_URL_RE =
  /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

const SAFE_V2_AUDIO_DATA_URL_RE =
  /^data:audio\/(webm|ogg|wav|mp4|mpeg);base64,[A-Za-z0-9+/=]+$/;

const SAFE_V2_GIF_URL_RE =
  /^(data:image\/gif;base64,[A-Za-z0-9+/=]+|\/gifs\/[A-Za-z0-9/_.-]+\.gif|https:\/\/(upload|thumb)\.wikimedia\.org\/wikipedia\/commons\/[A-Za-z0-9/%_.,~()-]+|https:\/\/(media|media1|c)\.tenor\.com\/[A-Za-z0-9/_.-]+)$/;

const SAFE_V2_STICKER_URL_RE =
  /^(data:image\/(svg\+xml|png|webp|gif);base64,[A-Za-z0-9+/=]+|\/stickers\/[A-Za-z0-9/_.-]+\.(webp|png|gif|svg))$/;
export const MAX_SKIPPED_MESSAGE_KEYS = 1000;
export const MAX_ARCHIVED_SESSIONS = 5;
export const MAX_RETAINED_SIGNED_PREKEYS = 5;
export const SPK_ROTATION_INTERVAL_MS = 7 * 24 * 3600 * 1000; // 7 days
export const SPK_GRACE_PERIOD_MS = 30 * 24 * 3600 * 1000; // 30 days
export const OPK_REPLENISH_THRESHOLD = 15;
export const OPK_BATCH_SIZE = 50;

export type ContentTypeV2 = 'text' | 'image' | 'voice' | 'gif' | 'sticker';

export interface OneTimePreKeyPublic {
  key_id: number;
  public_key: string;
}

export interface PreKeyBundleUploadPayload {
  registration_id: number;
  identity_key: string;
  device_identity_key?: string | null;
  device_certificate?: DeviceCertificateLinkV2[] | null;
  signed_prekey_id: number;
  signed_prekey: string;
  signed_prekey_signature: string;
  one_time_prekeys: OneTimePreKeyPublic[];
  force_identity_reset?: boolean;
}

export interface PeerPreKeyBundle {
  user_id: string;
  device_id?: number;
  device_name?: string;
  registration_id: number;
  account_identity_key?: string;
  identity_key: string;
  device_identity_key?: string;
  device_certificate?: DeviceCertificateLinkV2[] | null;
  signed_prekey_id: number;
  signed_prekey: string;
  signed_prekey_signature: string;
  one_time_prekey: OneTimePreKeyPublic | null;
}

export interface RatchetHeaderV2 {
  v: 2;
  t: 1 | 3;
  sid: string;
  uid: string;
  dh: string;
  pn: number;
  n: number;
  ik?: string;
  ek?: string;
  spk?: number;
  opk?: number | null;
  tu?: string;
  td?: number;
}

export interface MultiDeviceTargetEntryV2 {
  h: string;
  c: string;
}

export interface MultiDeviceEnvelopeV2 {
  v: 2;
  uid: string;
  sd: number;
  targets: Record<string, MultiDeviceTargetEntryV2>;
}

export interface InnerTextPayloadV2 {
  v: 2;
  roomId: string;
  senderId: string;
  contentType: 'text';
  replyToId: string | null;
  ts: string;
  body: string;
}

export interface MediaFileDescriptorV2 {
  keyB64: string;
  ivB64: string;
  sha256B64: string;
  mime: string;
  size: number;
}

export interface MediaMetaDescriptorV2 {
  caption?: string;
  duration?: number;
  waveform?: number[];
  id?: string;
  title?: string;
  previewUrl?: string;
  gifUrl?: string;
  stickerId?: string;
  packId?: string;
  label?: string;
  svgDataUrl?: string;
  animated?: boolean;
}

export interface InnerMediaPayloadV2 {
  v: 2;
  roomId: string;
  senderId: string;
  contentType: 'image' | 'voice' | 'gif' | 'sticker';
  replyToId: string | null;
  ts: string;
  file?: MediaFileDescriptorV2 | null;
  meta: MediaMetaDescriptorV2;
}

export type InnerPayloadV2 = InnerTextPayloadV2 | InnerMediaPayloadV2;

export interface SkippedMessageKeyEntry {
  mkB64: string;
  createdAt: number;
}

export interface RatchetSessionState {
  sid: string;
  roomId: string;
  selfUserId: string;
  peerUserId: string;
  initiatorUserId: string;
  initiatorIdentityKeyB64?: string;
  selfIdentityKeyB64: string;
  peerIdentityKeyB64: string;
  ephemeralPubB64: string;
  usedSpkId: number;
  usedOpkId: number | null;
  rkB64: string;
  cksB64: string | null;
  ckrB64: string | null;
  dhSelfPrivB64: string;
  dhSelfPubB64: string;
  dhPeerPubB64: string | null;
  ns: number;
  nr: number;
  pn: number;
  hasReceivedPeerReply: boolean;
  skippedMessageKeys: Record<string, SkippedMessageKeyEntry>;
  createdAt: string;
  updatedAt: string;
}

export interface RoomSessionRecord {
  roomId: string;
  peerId: string;
  peerIdentityKey: string;
  activeSid: string;
  sessionsById: Record<string, RatchetSessionState>;
  updatedAt: string;
}

export interface IdentityRecordV2 {
  userId: string;
  deviceId?: number;
  registrationId: number;
  ikDhPrivB64: string;
  ikDhPubB64: string;
  ikSigPrivB64: string;
  ikSigPubB64: string;
  identityKeyB64: string; // 64B (ikDhPub || ikSigPub)
  accountIdentityKeyB64?: string;
  deviceCertificate?: DeviceCertificateLinkV2[] | null;
  currentSpkId: number;
  nextOpkId: number;
  createdAt: string;
  spkUpdatedAt: string;
}

export interface PendingDeviceLinkBundleV2 {
  deviceName: string;
  registrationId: number;
  linkEphemeralPrivB64: string;
  linkEphemeralPubB64: string;
  ikDhPrivB64: string;
  ikDhPubB64: string;
  ikSigPrivB64: string;
  ikSigPubB64: string;
  deviceIdentityKeyB64: string;
  spkRecord: SignedPreKeyRecordV2;
  opkRecords: OneTimePreKeyRecordV2[];
  initPayload: {
    device_name: string;
    link_ephemeral_pub: string;
    device_identity_key: string;
    registration_id: number;
    signed_prekey_id: number;
    signed_prekey: string;
    signed_prekey_signature: string;
    one_time_prekeys: OneTimePreKeyPublic[];
  };
}

export interface SignedPreKeyRecordV2 {
  spkId: number;
  privB64: string;
  pubB64: string;
  signatureB64: string;
  createdAt: string;
}

export interface OneTimePreKeyRecordV2 {
  opkId: number;
  privB64: string;
  pubB64: string;
  createdAt: string;
}

export interface CachedDecryptedMessageV2 {
  cacheKey: string;
  roomId: string;
  messageId?: string;
  clientMsgUid: string;
  senderId: string;
  contentType: ContentTypeV2;
  replyToId: string | null;
  text: string;
  imageUrl?: string;
  voiceData?: {
    audioUrl: string;
    duration: number;
    waveform: number[];
    mimeType?: string;
  };
  gifData?: {
    gifUrl: string;
    title: string;
  };
  stickerData?: {
    stickerId: string;
    packId: string;
    label: string;
    svgDataUrl: string;
    animated: boolean;
  };
  protocolVersion: 1 | 2;
  decryptedAt: string;
}

export interface OutboxEntryV2 {
  outboxKey: string; // `${roomId}:${clientMsgUid}`
  clientMsgUid: string;
  roomId: string;
  peerId: string;
  envelope: string;
  contentType: ContentTypeV2;
  mimeType?: string;
  sizeBytes?: number;
  replyToId: string | null;
  createdAt: string;
}

// ============================================================================
// Encoding & Byte Utilities
// ============================================================================

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const totalLen = arrays.reduce((acc, a) => acc + a.byteLength, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

export function uint32BeBytes(val: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, val >>> 0, false);
  return buf;
}

export function int32BeBytes(val: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setInt32(0, val | 0, false);
  return buf;
}

export function isAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc === 0;
}

export function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

export function utf8ToBytes(str: string): Uint8Array {
  return utf8Encoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes);
}

// ============================================================================
// Validation & Transcript Helpers
// ============================================================================

export function isValidV2IdentityKeyBase64(identityKeyB64: string): boolean {
  if (typeof identityKeyB64 !== 'string') return false;
  const cleaned = identityKeyB64.trim();
  if (cleaned.length !== 88) return false;
  try {
    const raw = base64ToBytes(cleaned);
    if (raw.byteLength !== 64) return false;
    const dhPub = raw.slice(0, 32);
    const sigPub = raw.slice(32, 64);
    if (isAllZeroBytes(dhPub) || isAllZeroBytes(sigPub)) return false;
    ed25519.Point.fromBytes(sigPub);
    return true;
  } catch {
    return false;
  }
}

export function isValidX25519PublicKeyBase64(pubB64: string): boolean {
  if (typeof pubB64 !== 'string') return false;
  const cleaned = pubB64.trim();
  if (cleaned.length !== 44) return false;
  try {
    const raw = base64ToBytes(cleaned);
    return raw.byteLength === 32 && !isAllZeroBytes(raw);
  } catch {
    return false;
  }
}

export function buildSpkSignatureTranscript(
  userId: string,
  spkId: number,
  ikPub64: Uint8Array,
  spkPub32: Uint8Array
): Uint8Array {
  if (ikPub64.byteLength !== 64 || spkPub32.byteLength !== 32) {
    throw new Error('Invalid key lengths for SPK signature transcript.');
  }
  return concatBytes(
    utf8ToBytes('HorizonChat-X3DH-SPK-v2|'),
    utf8ToBytes(userId),
    utf8ToBytes('|'),
    uint32BeBytes(spkId),
    ikPub64,
    spkPub32
  );
}

export function signSignedPreKey(
  userId: string,
  spkId: number,
  ikPub64: Uint8Array,
  ikSigPriv32: Uint8Array,
  spkPub32: Uint8Array
): string {
  const transcript = buildSpkSignatureTranscript(userId, spkId, ikPub64, spkPub32);
  const sig = ed25519.sign(transcript, ikSigPriv32);
  return bytesToBase64(sig);
}

export function verifySignedPreKeySignature(
  userId: string,
  spkId: number,
  identityKeyB64: string,
  spkPubB64: string,
  signatureB64: string
): boolean {
  try {
    if (!isValidV2IdentityKeyBase64(identityKeyB64)) return false;
    if (!isValidX25519PublicKeyBase64(spkPubB64)) return false;
    const ikBytes = base64ToBytes(identityKeyB64);
    const spkBytes = base64ToBytes(spkPubB64);
    const sigBytes = base64ToBytes(signatureB64);
    if (sigBytes.byteLength !== 64) return false;
    const sigPub = ikBytes.slice(32, 64);
    for (const candidateUid of [userId, 'device-link']) {
      const transcript = buildSpkSignatureTranscript(
        candidateUid,
        spkId,
        ikBytes,
        spkBytes
      );
      if (ed25519.verify(sigBytes, transcript, sigPub)) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

export function buildDeviceCertificateTranscript(params: {
  userId: string;
  issuerDeviceId: number;
  issuerIk64: Uint8Array;
  subjectDeviceId: number;
  subjectIk64: Uint8Array;
  issuedAt: string;
}): Uint8Array {
  if (params.issuerIk64.byteLength !== 64 || params.subjectIk64.byteLength !== 64) {
    throw new Error('Invalid identity key lengths for device certificate transcript.');
  }
  return concatBytes(
    utf8ToBytes('HorizonChat-DeviceCert-v2|'),
    utf8ToBytes(params.userId),
    utf8ToBytes('|'),
    uint32BeBytes(params.issuerDeviceId),
    params.issuerIk64,
    uint32BeBytes(params.subjectDeviceId),
    params.subjectIk64,
    utf8ToBytes(params.issuedAt)
  );
}

export function signDeviceCertificateLink(params: {
  userId: string;
  issuerDeviceId: number;
  issuerIdentityKeyB64: string;
  issuerSigPrivB64: string;
  subjectDeviceId: number;
  subjectIdentityKeyB64: string;
  issuedAt?: string;
}): DeviceCertificateLinkV2 {
  const issuedAt = params.issuedAt || new Date().toISOString();
  const issuerIk64 = base64ToBytes(params.issuerIdentityKeyB64);
  const subjectIk64 = base64ToBytes(params.subjectIdentityKeyB64);
  const issuerSigPriv32 = base64ToBytes(params.issuerSigPrivB64);
  const transcript = buildDeviceCertificateTranscript({
    userId: params.userId,
    issuerDeviceId: params.issuerDeviceId,
    issuerIk64,
    subjectDeviceId: params.subjectDeviceId,
    subjectIk64,
    issuedAt,
  });
  const sig = ed25519.sign(transcript, issuerSigPriv32);
  return {
    issuer_device_id: params.issuerDeviceId,
    issuer_identity_key: params.issuerIdentityKeyB64.trim(),
    subject_device_id: params.subjectDeviceId,
    subject_identity_key: params.subjectIdentityKeyB64.trim(),
    issued_at: issuedAt,
    signature: bytesToBase64(sig),
  };
}

export function verifyDeviceCertificateChain(params: {
  userId: string;
  accountIdentityKeyB64: string;
  targetDeviceId: number;
  targetDeviceIdentityKeyB64: string;
  certificate?: DeviceCertificateLinkV2[] | { links?: DeviceCertificateLinkV2[] } | null;
  revokedDevices?: Array<{ device_id: number; revoked_at: string }> | null;
}): boolean {
  try {
    const {
      userId,
      accountIdentityKeyB64,
      targetDeviceId,
      targetDeviceIdentityKeyB64,
      certificate,
      revokedDevices,
    } = params;
    if (
      !isValidV2IdentityKeyBase64(accountIdentityKeyB64) ||
      !isValidV2IdentityKeyBase64(targetDeviceIdentityKeyB64)
    ) {
      return false;
    }

    const revokedMap = new Map<number, string>();
    for (const rev of revokedDevices || []) {
      if (typeof rev.device_id === 'number' && typeof rev.revoked_at === 'string') {
        revokedMap.set(rev.device_id, rev.revoked_at);
      }
    }
    if (revokedMap.has(targetDeviceId)) {
      return false;
    }

    const rootIk = accountIdentityKeyB64.trim();
    const targetIk = targetDeviceIdentityKeyB64.trim();
    if (targetDeviceId === 1) {
      return targetIk === rootIk;
    }

    const links: DeviceCertificateLinkV2[] | null = Array.isArray(certificate)
      ? certificate
      : certificate && typeof certificate === 'object' && Array.isArray(certificate.links)
        ? certificate.links
        : null;

    if (!links || links.length === 0 || links.length > MAX_DEVICES_PER_IDENTITY_V2) {
      return false;
    }

    let expectedIssuerId = 1;
    let expectedIssuerIk = rootIk;
    let prevIssuedAt = '';
    const seenSubjects = new Set<number>([1]);

    for (const link of links) {
      if (
        !link ||
        typeof link.issuer_device_id !== 'number' ||
        link.issuer_device_id < 1 ||
        typeof link.subject_device_id !== 'number' ||
        link.subject_device_id < 2 ||
        typeof link.issuer_identity_key !== 'string' ||
        typeof link.subject_identity_key !== 'string' ||
        typeof link.issued_at !== 'string' ||
        typeof link.signature !== 'string'
      ) {
        return false;
      }

      if (
        link.issuer_device_id !== expectedIssuerId ||
        link.issuer_identity_key.trim() !== expectedIssuerIk
      ) {
        return false;
      }
      if (seenSubjects.has(link.subject_device_id)) {
        return false;
      }
      seenSubjects.add(link.subject_device_id);

      const issuerRevokedAt = revokedMap.get(link.issuer_device_id);
      if (issuerRevokedAt && link.issued_at >= issuerRevokedAt) {
        return false;
      }
      if (prevIssuedAt && link.issued_at < prevIssuedAt) {
        return false;
      }

      if (
        !isValidV2IdentityKeyBase64(link.issuer_identity_key) ||
        !isValidV2IdentityKeyBase64(link.subject_identity_key)
      ) {
        return false;
      }

      const issIk64 = base64ToBytes(link.issuer_identity_key);
      const subIk64 = base64ToBytes(link.subject_identity_key);
      const sigBytes = base64ToBytes(link.signature);
      if (sigBytes.byteLength !== 64) {
        return false;
      }

      const transcript = buildDeviceCertificateTranscript({
        userId,
        issuerDeviceId: link.issuer_device_id,
        issuerIk64: issIk64,
        subjectDeviceId: link.subject_device_id,
        subjectIk64: subIk64,
        issuedAt: link.issued_at,
      });
      if (!ed25519.verify(sigBytes, transcript, issIk64.slice(32, 64))) {
        return false;
      }

      expectedIssuerId = link.subject_device_id;
      expectedIssuerIk = link.subject_identity_key.trim();
      prevIssuedAt = link.issued_at;
    }

    const lastLink = links[links.length - 1];
    return (
      lastLink.subject_device_id === targetDeviceId &&
      lastLink.subject_identity_key.trim() === targetIk
    );
  } catch {
    return false;
  }
}

export function buildDeviceRevocationTranscript(params: {
  userId: string;
  revokerDeviceId: number;
  targetDeviceId: number;
  targetIk64: Uint8Array;
  revokedAt: string;
}): Uint8Array {
  if (params.targetIk64.byteLength !== 64) {
    throw new Error('Invalid target identity key length for revocation transcript.');
  }
  return concatBytes(
    utf8ToBytes('HorizonChat-DeviceRevoke-v2|'),
    utf8ToBytes(params.userId),
    utf8ToBytes('|'),
    uint32BeBytes(params.revokerDeviceId),
    uint32BeBytes(params.targetDeviceId),
    params.targetIk64,
    utf8ToBytes(params.revokedAt)
  );
}

export function signDeviceRevocationSignature(params: {
  userId: string;
  revokerDeviceId: number;
  revokerSigPrivB64: string;
  targetDeviceId: number;
  targetDeviceIdentityKeyB64: string;
  revokedAt?: string;
}): {
  revocationSignature: string;
  revokedAt: string;
} {
  const revokedAt = params.revokedAt || new Date().toISOString();
  const targetIk64 = base64ToBytes(params.targetDeviceIdentityKeyB64);
  const revokerSigPriv32 = base64ToBytes(params.revokerSigPrivB64);
  const transcript = buildDeviceRevocationTranscript({
    userId: params.userId,
    revokerDeviceId: params.revokerDeviceId,
    targetDeviceId: params.targetDeviceId,
    targetIk64,
    revokedAt,
  });
  const sig = ed25519.sign(transcript, revokerSigPriv32);
  return {
    revocationSignature: bytesToBase64(sig),
    revokedAt,
  };
}

export function verifyDeviceRevocationSignature(params: {
  userId: string;
  revokerDeviceId: number;
  revokerDeviceIdentityKeyB64: string;
  targetDeviceId: number;
  targetDeviceIdentityKeyB64: string;
  revokedAt: string;
  signatureB64: string;
}): boolean {
  try {
    if (
      !isValidV2IdentityKeyBase64(params.revokerDeviceIdentityKeyB64) ||
      !isValidV2IdentityKeyBase64(params.targetDeviceIdentityKeyB64)
    ) {
      return false;
    }
    const revIk64 = base64ToBytes(params.revokerDeviceIdentityKeyB64);
    const tgtIk64 = base64ToBytes(params.targetDeviceIdentityKeyB64);
    const sigBytes = base64ToBytes(params.signatureB64);
    if (sigBytes.byteLength !== 64) return false;
    const transcript = buildDeviceRevocationTranscript({
      userId: params.userId,
      revokerDeviceId: params.revokerDeviceId,
      targetDeviceId: params.targetDeviceId,
      targetIk64: tgtIk64,
      revokedAt: params.revokedAt,
    });
    return ed25519.verify(sigBytes, transcript, revIk64.slice(32, 64));
  } catch {
    return false;
  }
}

export function computeSessionIdV2(
  roomId: string,
  initiatorIkB64: string,
  responderIkB64: string,
  ephemeralPubB64: string
): string {
  const input = concatBytes(
    utf8ToBytes('HorizonChat-SID-v2:'),
    utf8ToBytes(roomId),
    utf8ToBytes('|'),
    base64ToBytes(initiatorIkB64),
    base64ToBytes(responderIkB64),
    base64ToBytes(ephemeralPubB64)
  );
  const digest = sha256(input);
  return bytesToHex(digest.slice(0, 16));
}

export function buildX3DHTranscript(params: {
  roomId: string;
  initiatorUserId: string;
  initiatorIk64: Uint8Array;
  responderUserId: string;
  responderIk64: Uint8Array;
  ephemeralPub32: Uint8Array;
  spkPub32: Uint8Array;
  spkId: number;
  opkId: number | null;
}): Uint8Array {
  const sep = new Uint8Array([0x00]);
  return concatBytes(
    utf8ToBytes('HorizonChat-X3DH-v2'),
    sep,
    utf8ToBytes(params.roomId),
    sep,
    utf8ToBytes(params.initiatorUserId),
    params.initiatorIk64,
    sep,
    utf8ToBytes(params.responderUserId),
    params.responderIk64,
    params.ephemeralPub32,
    params.spkPub32,
    uint32BeBytes(params.spkId),
    int32BeBytes(params.opkId ?? -1)
  );
}

export function buildMessageAadV2(params: {
  roomId: string;
  senderId: string;
  recipientId: string;
  contentType: ContentTypeV2;
  senderIkB64: string;
  recipientIkB64: string;
  headerB64: string;
}): Uint8Array {
  return concatBytes(
    utf8ToBytes('HorizonChat-MSG-v2|'),
    utf8ToBytes(params.roomId),
    utf8ToBytes('|'),
    utf8ToBytes(params.senderId),
    utf8ToBytes('|'),
    utf8ToBytes(params.recipientId),
    utf8ToBytes('|'),
    utf8ToBytes(params.contentType),
    utf8ToBytes('|'),
    base64ToBytes(params.senderIkB64),
    base64ToBytes(params.recipientIkB64),
    utf8ToBytes(params.headerB64)
  );
}

// ============================================================================
// Two-Party Safety Number (HC-SN-v2, Exact 106-Byte Buffer, 5,200 SHA-512)
// ============================================================================

export function buildSafetyNumberPartyBuffer(
  userId: string,
  identityKeyB64: string
): Uint8Array {
  const normalizedUserId = userId.trim().toLowerCase();
  const userIdBytes = utf8ToBytes(normalizedUserId);
  const fixedUserId = new Uint8Array(36);
  fixedUserId.set(userIdBytes.slice(0, 36), 0);

  const ikBytes = base64ToBytes(identityKeyB64.trim());
  if (ikBytes.byteLength !== 64) {
    throw new Error('Safety Number requires a 64-byte E2EE v2 Identity Key.');
  }

  const domainTag = utf8ToBytes('HCSNv2'); // 6 bytes
  const buf = concatBytes(domainTag, fixedUserId, ikBytes);
  if (buf.byteLength !== 106) {
    throw new Error(`Invalid Safety Number party buffer length: ${buf.byteLength}`);
  }
  return buf;
}

function computePartyIteratedDigest(bufU: Uint8Array): {
  finalDigest64: Uint8Array;
  digits30: string;
} {
  let h: Uint8Array = bufU;
  for (let i = 0; i < 5200; i++) {
    h = sha512(concatBytes(h, bufU));
  }
  const blocks: string[] = [];
  for (let j = 0; j < 6; j++) {
    const off = j * 5;
    const val40 =
      h[off] * 0x100000000 +
      ((h[off + 1] << 24) >>> 0) +
      (h[off + 2] << 16) +
      (h[off + 3] << 8) +
      h[off + 4];
    const mod = val40 % 100000;
    blocks.push(mod.toString(10).padStart(5, '0'));
  }
  return {
    finalDigest64: h,
    digits30: blocks.join(' '),
  };
}

export function computeSafetyNumberV2(
  userAId: string,
  ikABase64: string,
  userBId: string,
  ikBBase64: string
): {
  numeric60: string;
  hexFingerprint: string;
} {
  const bufA = buildSafetyNumberPartyBuffer(userAId, ikABase64);
  const bufB = buildSafetyNumberPartyBuffer(userBId, ikBBase64);
  const resA = computePartyIteratedDigest(bufA);
  const resB = computePartyIteratedDigest(bufB);

  const cmp = compareBytesLex(bufA, bufB);
  const first = cmp <= 0 ? resA : resB;
  const second = cmp <= 0 ? resB : resA;

  const combinedHash = sha256(concatBytes(first.finalDigest64, second.finalDigest64));
  const hexUpper = bytesToHex(combinedHash).toUpperCase();
  const hexBlocks: string[] = [];
  for (let i = 0; i < hexUpper.length; i += 4) {
    hexBlocks.push(hexUpper.slice(i, i + 4));
  }

  return {
    numeric60: `${first.digits30} ${second.digits30}`,
    hexFingerprint: hexBlocks.join(' '),
  };
}

// ============================================================================
// Double Ratchet KDF & Pure State Machine Functions
// ============================================================================

function x25519Dh(priv32: Uint8Array, pub32: Uint8Array): Uint8Array {
  const shared = x25519.getSharedSecret(priv32, pub32);
  if (shared.byteLength !== 32 || isAllZeroBytes(shared)) {
    throw new Error('Rejected low-order X25519 point.');
  }
  return shared;
}

function kdfRk(rk32: Uint8Array, dhOut32: Uint8Array): {
  nextRk: Uint8Array;
  nextCk: Uint8Array;
} {
  const derived = hkdf(
    sha256,
    dhOut32,
    rk32,
    utf8ToBytes('HorizonChat-DR-RK-v2'),
    64
  );
  return {
    nextRk: derived.slice(0, 32),
    nextCk: derived.slice(32, 64),
  };
}

function kdfCk(ck32: Uint8Array): {
  mk: Uint8Array;
  nextCk: Uint8Array;
} {
  const mk = hmac(sha256, ck32, new Uint8Array([0x01]));
  const nextCk = hmac(sha256, ck32, new Uint8Array([0x02]));
  return { mk, nextCk };
}

export function deriveMessageAesKeyAndIv(mk32: Uint8Array): {
  aesKeyBytes: Uint8Array;
  ivBytes: Uint8Array;
} {
  const expanded = hkdf(
    sha256,
    mk32,
    new Uint8Array(32),
    utf8ToBytes('HorizonChat-DR-MSG-v2'),
    44
  );
  return {
    aesKeyBytes: expanded.slice(0, 32),
    ivBytes: expanded.slice(32, 44),
  };
}

export async function aesGcmEncryptBytes(
  keyBytes32: Uint8Array,
  ivBytes12: Uint8Array,
  plaintextBytes: Uint8Array,
  aadBytes: Uint8Array
): Promise<Uint8Array> {
  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyBytes32.buffer.slice(
      keyBytes32.byteOffset,
      keyBytes32.byteOffset + keyBytes32.byteLength
    ) as ArrayBuffer,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  const ctBuf = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes12.buffer.slice(
        ivBytes12.byteOffset,
        ivBytes12.byteOffset + ivBytes12.byteLength
      ) as ArrayBuffer,
      additionalData: aadBytes.buffer.slice(
        aadBytes.byteOffset,
        aadBytes.byteOffset + aadBytes.byteLength
      ) as ArrayBuffer,
    },
    cryptoKey,
    plaintextBytes.buffer.slice(
      plaintextBytes.byteOffset,
      plaintextBytes.byteOffset + plaintextBytes.byteLength
    ) as ArrayBuffer
  );
  return new Uint8Array(ctBuf);
}

export async function aesGcmDecryptBytes(
  keyBytes32: Uint8Array,
  ivBytes12: Uint8Array,
  ciphertextBytes: Uint8Array,
  aadBytes: Uint8Array
): Promise<Uint8Array> {
  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyBytes32.buffer.slice(
      keyBytes32.byteOffset,
      keyBytes32.byteOffset + keyBytes32.byteLength
    ) as ArrayBuffer,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
  const ptBuf = await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes12.buffer.slice(
        ivBytes12.byteOffset,
        ivBytes12.byteOffset + ivBytes12.byteLength
      ) as ArrayBuffer,
      additionalData: aadBytes.buffer.slice(
        aadBytes.byteOffset,
        aadBytes.byteOffset + aadBytes.byteLength
      ) as ArrayBuffer,
    },
    cryptoKey,
    ciphertextBytes.buffer.slice(
      ciphertextBytes.byteOffset,
      ciphertextBytes.byteOffset + ciphertextBytes.byteLength
    ) as ArrayBuffer
  );
  return new Uint8Array(ptBuf);
}

export function initInitiatorSessionFromBundle(params: {
  roomId: string;
  selfIdentity: IdentityRecordV2;
  peerBundle: PeerPreKeyBundle;
}): RatchetSessionState {
  const { roomId, selfIdentity, peerBundle } = params;
  if (
    !verifySignedPreKeySignature(
      peerBundle.user_id,
      peerBundle.signed_prekey_id,
      peerBundle.identity_key,
      peerBundle.signed_prekey,
      peerBundle.signed_prekey_signature
    )
  ) {
    throw new Error('Peer Signed PreKey signature verification failed.');
  }

  const ekPair = x25519.keygen();
  const selfIkDhPriv = base64ToBytes(selfIdentity.ikDhPrivB64);
  const selfIk64 = base64ToBytes(selfIdentity.identityKeyB64);
  const peerIk64 = base64ToBytes(peerBundle.identity_key);
  const peerIkDhPub = peerIk64.slice(0, 32);
  const peerSpkPub = base64ToBytes(peerBundle.signed_prekey);

  const dh1 = x25519Dh(selfIkDhPriv, peerSpkPub);
  const dh2 = x25519Dh(ekPair.secretKey, peerIkDhPub);
  const dh3 = x25519Dh(ekPair.secretKey, peerSpkPub);

  let ikmParts: Uint8Array[] = [
    new Uint8Array(32).fill(0xff),
    dh1,
    dh2,
    dh3,
  ];
  let usedOpkId: number | null = null;
  if (peerBundle.one_time_prekey) {
    const peerOpkPub = base64ToBytes(peerBundle.one_time_prekey.public_key);
    const dh4 = x25519Dh(ekPair.secretKey, peerOpkPub);
    ikmParts.push(dh4);
    usedOpkId = peerBundle.one_time_prekey.key_id;
  }

  const transcript = buildX3DHTranscript({
    roomId,
    initiatorUserId: selfIdentity.userId,
    initiatorIk64: selfIk64,
    responderUserId: peerBundle.user_id,
    responderIk64: peerIk64,
    ephemeralPub32: ekPair.publicKey,
    spkPub32: peerSpkPub,
    spkId: peerBundle.signed_prekey_id,
    opkId: usedOpkId,
  });

  const rk0 = hkdf(
    sha256,
    concatBytes(...ikmParts),
    new Uint8Array(32),
    transcript,
    32
  );

  const dhSelf = x25519.keygen();
  const { nextRk: rk1, nextCk: cks0 } = kdfRk(
    rk0,
    x25519Dh(dhSelf.secretKey, peerSpkPub)
  );

  const ekPubB64 = bytesToBase64(ekPair.publicKey);
  const sid = computeSessionIdV2(
    roomId,
    selfIdentity.identityKeyB64,
    peerBundle.identity_key,
    ekPubB64
  );
  const now = new Date().toISOString();

  return {
    sid,
    roomId,
    selfUserId: selfIdentity.userId,
    peerUserId: peerBundle.user_id,
    initiatorUserId: selfIdentity.userId,
    initiatorIdentityKeyB64: selfIdentity.identityKeyB64,
    selfIdentityKeyB64: selfIdentity.identityKeyB64,
    peerIdentityKeyB64: peerBundle.identity_key,
    ephemeralPubB64: ekPubB64,
    usedSpkId: peerBundle.signed_prekey_id,
    usedOpkId,
    rkB64: bytesToBase64(rk1),
    cksB64: bytesToBase64(cks0),
    ckrB64: null,
    dhSelfPrivB64: bytesToBase64(dhSelf.secretKey),
    dhSelfPubB64: bytesToBase64(dhSelf.publicKey),
    dhPeerPubB64: peerBundle.signed_prekey,
    ns: 0,
    nr: 0,
    pn: 0,
    hasReceivedPeerReply: false,
    skippedMessageKeys: {},
    createdAt: now,
    updatedAt: now,
  };
}

export function initResponderSessionFromPreKeyHeader(params: {
  roomId: string;
  selfIdentity: IdentityRecordV2;
  peerUserId: string;
  header: RatchetHeaderV2;
  spkRecord: SignedPreKeyRecordV2;
  opkRecord: OneTimePreKeyRecordV2 | null;
}): RatchetSessionState {
  const { roomId, selfIdentity, peerUserId, header, spkRecord, opkRecord } = params;
  if (header.t !== 3 || !header.ik || !header.ek || typeof header.spk !== 'number') {
    throw new Error('Invalid PreKey message header for responder initialization.');
  }
  if (!isValidV2IdentityKeyBase64(header.ik)) {
    throw new Error('Invalid initiator Identity Key in PreKey header.');
  }
  if (!isValidX25519PublicKeyBase64(header.ek)) {
    throw new Error('Invalid initiator Ephemeral Key in PreKey header.');
  }
  const expectedSid = computeSessionIdV2(
    roomId,
    header.ik,
    selfIdentity.identityKeyB64,
    header.ek
  );
  if (header.sid !== expectedSid) {
    throw new Error('Session ID mismatch in PreKey header.');
  }

  const peerIk64 = base64ToBytes(header.ik);
  const peerIkDhPub = peerIk64.slice(0, 32);
  const peerEkPub = base64ToBytes(header.ek);
  const selfIk64 = base64ToBytes(selfIdentity.identityKeyB64);
  const selfIkDhPriv = base64ToBytes(selfIdentity.ikDhPrivB64);
  const selfSpkPriv = base64ToBytes(spkRecord.privB64);
  const selfSpkPub = base64ToBytes(spkRecord.pubB64);

  const dh1 = x25519Dh(selfSpkPriv, peerIkDhPub);
  const dh2 = x25519Dh(selfIkDhPriv, peerEkPub);
  const dh3 = x25519Dh(selfSpkPriv, peerEkPub);

  const ikmParts: Uint8Array[] = [
    new Uint8Array(32).fill(0xff),
    dh1,
    dh2,
    dh3,
  ];
  const headerOpkId = header.opk ?? null;
  if (headerOpkId !== null) {
    if (!opkRecord || opkRecord.opkId !== headerOpkId) {
      throw new Error(`Missing One-Time PreKey #${headerOpkId} for X3DH responder.`);
    }
    const selfOpkPriv = base64ToBytes(opkRecord.privB64);
    const dh4 = x25519Dh(selfOpkPriv, peerEkPub);
    ikmParts.push(dh4);
  }

  const transcript = buildX3DHTranscript({
    roomId,
    initiatorUserId: peerUserId,
    initiatorIk64: peerIk64,
    responderUserId: selfIdentity.userId,
    responderIk64: selfIk64,
    ephemeralPub32: peerEkPub,
    spkPub32: selfSpkPub,
    spkId: spkRecord.spkId,
    opkId: headerOpkId,
  });

  const rk0 = hkdf(
    sha256,
    concatBytes(...ikmParts),
    new Uint8Array(32),
    transcript,
    32
  );

  const now = new Date().toISOString();
  return {
    sid: expectedSid,
    roomId,
    selfUserId: selfIdentity.userId,
    peerUserId,
    initiatorUserId: peerUserId,
    initiatorIdentityKeyB64: header.ik,
    selfIdentityKeyB64: selfIdentity.identityKeyB64,
    peerIdentityKeyB64: header.ik,
    ephemeralPubB64: header.ek,
    usedSpkId: spkRecord.spkId,
    usedOpkId: headerOpkId,
    rkB64: bytesToBase64(rk0),
    cksB64: null,
    ckrB64: null,
    dhSelfPrivB64: spkRecord.privB64,
    dhSelfPubB64: spkRecord.pubB64,
    dhPeerPubB64: null,
    ns: 0,
    nr: 0,
    pn: 0,
    hasReceivedPeerReply: true,
    skippedMessageKeys: {},
    createdAt: now,
    updatedAt: now,
  };
}

export function stepRatchetForSend(
  session: RatchetSessionState,
  messageUid: string
): {
  updatedSession: RatchetSessionState;
  header: RatchetHeaderV2;
  messageKey32: Uint8Array;
} {
  const next: RatchetSessionState = {
    ...session,
    skippedMessageKeys: { ...session.skippedMessageKeys },
  };

  if (!next.cksB64) {
    if (!next.dhPeerPubB64) {
      throw new Error('Cannot send on session before peer DH ratchet key is known.');
    }
    const dhSelf = x25519.keygen();
    const rk = base64ToBytes(next.rkB64);
    const peerDh = base64ToBytes(next.dhPeerPubB64);
    const { nextRk, nextCk } = kdfRk(rk, x25519Dh(dhSelf.secretKey, peerDh));
    next.pn = next.ns;
    next.ns = 0;
    next.dhSelfPrivB64 = bytesToBase64(dhSelf.secretKey);
    next.dhSelfPubB64 = bytesToBase64(dhSelf.publicKey);
    next.rkB64 = bytesToBase64(nextRk);
    next.cksB64 = bytesToBase64(nextCk);
  }

  const cks = base64ToBytes(next.cksB64);
  const { mk, nextCk } = kdfCk(cks);
  const msgNum = next.ns;
  next.cksB64 = bytesToBase64(nextCk);
  next.ns = msgNum + 1;
  next.updatedAt = new Date().toISOString();

  const isSelfInitiator = next.initiatorIdentityKeyB64
    ? next.initiatorIdentityKeyB64 === next.selfIdentityKeyB64
    : next.initiatorUserId === next.selfUserId;
  const isPreKeyMsg = isSelfInitiator && !next.hasReceivedPeerReply;

  const header: RatchetHeaderV2 = isPreKeyMsg
    ? {
        v: 2,
        t: 3,
        sid: next.sid,
        uid: messageUid,
        dh: next.dhSelfPubB64,
        pn: next.pn,
        n: msgNum,
        ik: next.selfIdentityKeyB64,
        ek: next.ephemeralPubB64,
        spk: next.usedSpkId,
        opk: next.usedOpkId,
      }
    : {
        v: 2,
        t: 1,
        sid: next.sid,
        uid: messageUid,
        dh: next.dhSelfPubB64,
        pn: next.pn,
        n: msgNum,
      };

  return {
    updatedSession: next,
    header,
    messageKey32: mk,
  };
}

function skipMessageKeys(
  session: RatchetSessionState,
  untilCounter: number
): void {
  if (untilCounter <= session.nr) return;
  if (!session.ckrB64 || !session.dhPeerPubB64) {
    throw new Error('Cannot skip message keys without an active receiving chain.');
  }
  if (untilCounter - session.nr > MAX_SKIPPED_MESSAGE_KEYS) {
    throw new Error('Skipped message counter delta exceeds MAX_SKIPPED_MESSAGE_KEYS.');
  }

  let ckr = base64ToBytes(session.ckrB64);
  const now = Date.now();
  while (session.nr < untilCounter) {
    const { mk, nextCk } = kdfCk(ckr);
    ckr = nextCk;
    const skipKeyId = `${session.dhPeerPubB64}:${session.nr}`;
    session.skippedMessageKeys[skipKeyId] = {
      mkB64: bytesToBase64(mk),
      createdAt: now,
    };
    session.nr += 1;
  }
  session.ckrB64 = bytesToBase64(ckr);

  // Enforce bounded skippedMessageKeys cache via FIFO eviction
  const keys = Object.keys(session.skippedMessageKeys);
  if (keys.length > MAX_SKIPPED_MESSAGE_KEYS) {
    keys.sort(
      (a, b) =>
        session.skippedMessageKeys[a].createdAt -
        session.skippedMessageKeys[b].createdAt
    );
    const excess = keys.length - MAX_SKIPPED_MESSAGE_KEYS;
    for (let i = 0; i < excess; i++) {
      delete session.skippedMessageKeys[keys[i]];
    }
  }
}

export function stepRatchetForReceive(
  session: RatchetSessionState,
  header: RatchetHeaderV2
): {
  updatedSession: RatchetSessionState;
  messageKey32: Uint8Array;
} {
  if (!isValidX25519PublicKeyBase64(header.dh)) {
    throw new Error('Invalid peer DH public key in ratchet header.');
  }

  const next: RatchetSessionState = {
    ...session,
    skippedMessageKeys: { ...session.skippedMessageKeys },
  };

  const isSelfInitiator = next.initiatorIdentityKeyB64
    ? next.initiatorIdentityKeyB64 === next.selfIdentityKeyB64
    : next.initiatorUserId === next.selfUserId;

  const skipKeyId = `${header.dh}:${header.n}`;
  const skipped = next.skippedMessageKeys[skipKeyId];
  if (skipped) {
    delete next.skippedMessageKeys[skipKeyId];
    if (isSelfInitiator && header.t === 1) {
      next.hasReceivedPeerReply = true;
    }
    next.updatedAt = new Date().toISOString();
    return {
      updatedSession: next,
      messageKey32: base64ToBytes(skipped.mkB64),
    };
  }

  if (header.dh !== next.dhPeerPubB64) {
    if (next.ckrB64 !== null) {
      skipMessageKeys(next, header.pn);
    }

    // Perform DH Ratchet Step
    next.pn = next.ns;
    next.ns = 0;
    next.nr = 0;
    next.dhPeerPubB64 = header.dh;

    const peerDh = base64ToBytes(header.dh);
    const rk0 = base64ToBytes(next.rkB64);
    const selfDhPriv0 = base64ToBytes(next.dhSelfPrivB64);

    // 1. Derive new receiving chain key CKr from current self DH priv and new peer DH pub
    const { nextRk: rk1, nextCk: ckrNew } = kdfRk(
      rk0,
      x25519Dh(selfDhPriv0, peerDh)
    );

    if (isSelfInitiator && !next.hasReceivedPeerReply && header.t === 3) {
      throw new Error(
        'Invalid message type: responder reply on existing session must be type 1.'
      );
    }

    // 2. Generate fresh self DH ratchet keypair and derive new sending chain key CKs
    const dhSelfNew = x25519.keygen();
    const { nextRk: rk2, nextCk: cksNew } = kdfRk(
      rk1,
      x25519Dh(dhSelfNew.secretKey, peerDh)
    );

    next.rkB64 = bytesToBase64(rk2);
    next.ckrB64 = bytesToBase64(ckrNew);
    next.cksB64 = bytesToBase64(cksNew);
    next.dhSelfPrivB64 = bytesToBase64(dhSelfNew.secretKey);
    next.dhSelfPubB64 = bytesToBase64(dhSelfNew.publicKey);
  }

  if (header.n < next.nr) {
    throw new Error('Replay detected: message key already consumed and destroyed.');
  }

  if (header.n > next.nr) {
    skipMessageKeys(next, header.n);
  }

  if (!next.ckrB64) {
    throw new Error('Missing receiving chain key.');
  }

  const ckr = base64ToBytes(next.ckrB64);
  const { mk, nextCk } = kdfCk(ckr);
  next.ckrB64 = bytesToBase64(nextCk);
  next.nr += 1;

  if (isSelfInitiator) {
    next.hasReceivedPeerReply = true;
  }
  next.updatedAt = new Date().toISOString();

  return {
    updatedSession: next,
    messageKey32: mk,
  };
}

/**
 * Deterministic Glare (Simultaneous Initiation) Winner Selection:
 * Compares the canonical 106-byte Safety Number party buffers of both participants.
 * If multiple sessions exist in `sessionsById` for the current `peerIdentityKey`,
 * the session initiated by the participant with the lexicographically smaller
 * party buffer (`HCSNv2 || userId || ik64`) wins and is selected as `activeSid`.
 */
export function selectCanonicalActiveSid(
  sessionsById: Record<string, RatchetSessionState>,
  fallbackSid: string
): string {
  const candidates = Object.values(sessionsById);
  if (candidates.length <= 1) {
    return candidates[0]?.sid || fallbackSid;
  }

  const sample = candidates[0];
  const selfBuf = buildSafetyNumberPartyBuffer(
    sample.selfUserId,
    sample.selfIdentityKeyB64
  );
  const peerBuf = buildSafetyNumberPartyBuffer(
    sample.peerUserId,
    sample.peerIdentityKeyB64
  );
  const selfWins = compareBytesLex(selfBuf, peerBuf) <= 0;
  const winningInitiatorId = selfWins ? sample.selfUserId : sample.peerUserId;
  const winningInitiatorIk = selfWins
    ? sample.selfIdentityKeyB64
    : sample.peerIdentityKeyB64;

  const winningSessions = candidates
    .filter((s) =>
      s.initiatorIdentityKeyB64
        ? s.initiatorIdentityKeyB64 === winningInitiatorIk
        : s.initiatorUserId === winningInitiatorId
    )
    .sort((a, b) => a.sid.localeCompare(b.sid));

  if (winningSessions.length > 0) {
    return winningSessions[0].sid;
  }
  return fallbackSid;
}

// ============================================================================
// Cross-Tab Lock Manager & IndexedDB Encrypted-At-Rest Store
// ============================================================================

const IDB_PREFIX = 'horizonchat_signal_v2_';
const IDB_VERSION = 1;
const CRYPTO_LOCK_TIMEOUT_MS = 12_000;
const IDB_OPEN_TIMEOUT_MS = 8_000;
const IDB_TX_TIMEOUT_MS = 8_000;

export type SignalStorageErrorCode =
  | 'idb_unavailable'
  | 'idb_open_blocked'
  | 'idb_open_timeout'
  | 'idb_open_error'
  | 'idb_tx_timeout'
  | 'idb_tx_error'
  | 'lock_timeout'
  | 'master_key_unreadable'
  | 'identity_decrypt_failed'
  | 'session_decrypt_failed'
  | 'aborted'
  | 'crypto_unavailable';

export class SignalStorageError extends Error {
  readonly code: SignalStorageErrorCode;
  readonly isStorageError = true;

  constructor(code: SignalStorageErrorCode, message: string) {
    super(message);
    this.name = 'SignalStorageError';
    this.code = code;
  }
}

export function isSignalStorageError(err: unknown): err is SignalStorageError {
  if (!err || typeof err !== 'object') return false;
  return (
    err instanceof SignalStorageError ||
    (err as { isStorageError?: boolean }).isStorageError === true
  );
}

const inProcessQueues = new Map<string, Promise<unknown>>();
const activeChannels = new Map<string, BroadcastChannel>();

export type CrossTabEvent =
  | {
      type: 'CACHE_UPDATED';
      userId: string;
      roomId: string;
      messageId?: string;
      clientMsgUid: string;
    }
  | {
      type: 'SESSION_RESET';
      userId: string;
      roomId: string;
    }
  | {
      type: 'MESSAGE_DELETED';
      userId: string;
      roomId: string;
      messageId: string;
      scope: 'me' | 'everyone';
      deletedAt?: string | null;
    }
  | {
      type: 'CONVERSATION_DELETED';
      userId: string;
      roomId: string;
    };

export function getCrossTabChannel(userId: string): BroadcastChannel | null {
  if (typeof BroadcastChannel === 'undefined') return null;
  let ch = activeChannels.get(userId);
  if (!ch) {
    try {
      ch = new BroadcastChannel(`horizonchat_e2ee_${userId}`);
      activeChannels.set(userId, ch);
    } catch {
      return null;
    }
  }
  return ch;
}

export function broadcastCrossTabEvent(event: CrossTabEvent): void {
  const ch = getCrossTabChannel(event.userId);
  if (ch) {
    try {
      ch.postMessage(event);
    } catch {
      // Ignore broadcast errors in closed contexts
    }
  }
}

/**
 * Serializes all cryptographic and IndexedDB state mutations for a userId:
 * 1. Always queues operations within the current JS realm via a FIFO Promise queue.
 * 2. Acquires an exclusive browser-wide Web Lock (`navigator.locks.request`) when supported.
 * Both queue waiting and Web Lock acquisition are bounded so a stalled holder never hangs forever.
 */
export async function withUserCryptoLock<T>(
  userId: string,
  task: () => Promise<T>,
  lockTimeoutMs = CRYPTO_LOCK_TIMEOUT_MS,
  options?: { signal?: AbortSignal }
): Promise<T> {
  const callerSignal = options?.signal;
  if (callerSignal?.aborted) {
    throw new SignalStorageError(
      'aborted',
      'Local E2EE storage operation was cancelled before acquiring lock.'
    );
  }

  const lockKey = `horizonchat_crypto_lock_${userId}`;
  const prev = inProcessQueues.get(lockKey) ?? Promise.resolve();
  const deadline = Date.now() + lockTimeoutMs;

  const waitForPrevious = async (): Promise<void> => {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new SignalStorageError(
        'lock_timeout',
        `Timed out waiting for local E2EE storage lock after ${lockTimeoutMs}ms.`
      );
    }
    let timer: ReturnType<typeof setTimeout> | null = null;
    let onAbort: (() => void) | null = null;
    try {
      await Promise.race([
        prev,
        new Promise<never>((_, reject) => {
          onAbort = () => {
            reject(
              new SignalStorageError(
                'aborted',
                'Local E2EE storage operation was cancelled while waiting for lock.'
              )
            );
          };
          if (callerSignal) {
            if (callerSignal.aborted) {
              onAbort();
              return;
            }
            callerSignal.addEventListener('abort', onAbort, { once: true });
          }
          timer = setTimeout(() => {
            reject(
              new SignalStorageError(
                'lock_timeout',
                `Timed out waiting for local E2EE storage lock after ${lockTimeoutMs}ms.`
              )
            );
          }, remainingMs);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
      if (callerSignal && onAbort) {
        callerSignal.removeEventListener('abort', onAbort);
      }
    }
  };

  const runWithBrowserLock = async (): Promise<T> => {
    if (callerSignal?.aborted) {
      throw new SignalStorageError(
        'aborted',
        'Local E2EE storage operation was cancelled before acquiring browser lock.'
      );
    }

    const nav =
      typeof navigator !== 'undefined'
        ? (navigator as unknown as {
            locks?: {
              request: <R>(
                name: string,
                options: { mode: 'exclusive'; signal?: AbortSignal },
                cb: () => Promise<R>
              ) => Promise<R>;
            };
          })
        : undefined;

    if (nav?.locks?.request) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new SignalStorageError(
          'lock_timeout',
          `Timed out acquiring browser E2EE storage lock after ${lockTimeoutMs}ms.`
        );
      }
      const controller =
        typeof AbortController !== 'undefined' ? new AbortController() : null;
      let acquired = false;
      let abandoned = false;
      let timedOut = false;
      let timer: ReturnType<typeof setTimeout> | null = null;
      let onCallerAbort: (() => void) | null = null;

      const acquireTimeoutPromise = new Promise<never>((_, reject) => {
        onCallerAbort = () => {
          if (acquired) return;
          abandoned = true;
          try {
            controller?.abort();
          } catch {
            // ignore abort errors
          }
          reject(
            new SignalStorageError(
              'aborted',
              'Local E2EE storage operation was cancelled while acquiring browser lock.'
            )
          );
        };
        if (callerSignal) {
          if (callerSignal.aborted) {
            onCallerAbort();
            return;
          }
          callerSignal.addEventListener('abort', onCallerAbort, { once: true });
        }
        timer = setTimeout(() => {
          if (acquired || abandoned) return;
          abandoned = true;
          timedOut = true;
          try {
            controller?.abort();
          } catch {
            // ignore abort errors
          }
          reject(
            new SignalStorageError(
              'lock_timeout',
              `Timed out acquiring browser E2EE storage lock after ${lockTimeoutMs}ms.`
            )
          );
        }, remainingMs);
      });

      const lockReq = nav.locks
        .request(
          lockKey,
          controller
            ? { mode: 'exclusive', signal: controller.signal }
            : { mode: 'exclusive' },
          async () => {
            if (abandoned || callerSignal?.aborted) {
              throw new SignalStorageError(
                timedOut ? 'lock_timeout' : 'aborted',
                timedOut
                  ? `Timed out acquiring browser E2EE storage lock after ${lockTimeoutMs}ms.`
                  : 'Local E2EE storage operation was cancelled before lock callback started.'
              );
            }
            acquired = true;
            if (timer !== null) {
              clearTimeout(timer);
              timer = null;
            }
            if (callerSignal && onCallerAbort) {
              callerSignal.removeEventListener('abort', onCallerAbort);
              onCallerAbort = null;
            }
            return task();
          }
        )
        .catch((err) => {
          if (
            !acquired &&
            err &&
            typeof err === 'object' &&
            (err as { name?: string }).name === 'AbortError'
          ) {
            throw new SignalStorageError(
              timedOut ? 'lock_timeout' : 'aborted',
              timedOut
                ? `Timed out acquiring browser E2EE storage lock after ${lockTimeoutMs}ms.`
                : 'Local E2EE storage operation was cancelled.'
            );
          }
          throw err;
        });

      lockReq.catch(() => {});
      try {
        return await Promise.race([lockReq, acquireTimeoutPromise]);
      } finally {
        if (timer !== null) clearTimeout(timer);
        if (callerSignal && onCallerAbort) {
          callerSignal.removeEventListener('abort', onCallerAbort);
        }
      }
    }
    return task();
  };

  const nextPromise = waitForPrevious().then(runWithBrowserLock);
  const settledNext = nextPromise.then(
    () => undefined,
    () => undefined
  );
  // Keep `prev` in the queue tail so a timed-out/aborted waiter can never allow a later task to bypass a still-running holder
  const tailPromise = prev.then(
    () => settledNext,
    () => settledNext
  );
  inProcessQueues.set(lockKey, tailPromise);
  tailPromise.finally(() => {
    if (inProcessQueues.get(lockKey) === tailPromise) {
      inProcessQueues.delete(lockKey);
    }
  });
  return nextPromise;
}

interface EncryptedBlobRecord {
  id: string;
  ivB64: string;
  ctB64: string;
}

const openDbConnections = new Map<string, IDBDatabase>();
const fallbackMemoryMasterKeys = new Map<string, CryptoKey>();
const activeDeviceIdByUser = new Map<string, number>();

export function setActiveUserDeviceId(userId: string, deviceId: number): void {
  const normalized = Math.max(1, Math.floor(deviceId));
  activeDeviceIdByUser.set(userId, normalized);
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(
        `horizonchat_active_device_id_${userId}`,
        String(normalized)
      );
    }
  } catch {
    // ignore storage errors
  }
}

export function getActiveUserDeviceId(
  userId: string,
  explicitDeviceId?: number
): number {
  if (typeof explicitDeviceId === 'number' && explicitDeviceId >= 1) {
    return Math.floor(explicitDeviceId);
  }
  const mem = activeDeviceIdByUser.get(userId);
  if (typeof mem === 'number' && mem >= 1) {
    return mem;
  }
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      const raw = window.localStorage.getItem(
        `horizonchat_active_device_id_${userId}`
      );
      const parsed = raw ? Number(raw) : NaN;
      if (Number.isInteger(parsed) && parsed >= 1) {
        activeDeviceIdByUser.set(userId, parsed);
        return parsed;
      }
    }
  } catch {
    // ignore storage errors
  }
  return 1;
}

export function resolveUserDeviceStorageKey(
  userId: string,
  deviceId?: number
): string {
  const resolved = getActiveUserDeviceId(userId, deviceId);
  return resolved <= 1 ? userId : `${userId}_d${resolved}`;
}

function openUserSignalDb(
  userId: string,
  timeoutMs = IDB_OPEN_TIMEOUT_MS
): Promise<IDBDatabase> {
  const existing = openDbConnections.get(userId);
  if (existing) {
    return Promise.resolve(existing);
  }
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(
      new SignalStorageError(
        'idb_unavailable',
        'Local E2EE key storage (IndexedDB) is unavailable in this WebView.'
      )
    );
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(
        new SignalStorageError(
          'idb_open_timeout',
          `Opening local E2EE key storage timed out after ${timeoutMs}ms. Existing keys were preserved.`
        )
      );
    }, timeoutMs);

    const finishResolve = (db: IDBDatabase) => {
      if (settled) {
        try {
          db.close();
        } catch {
          // ignore
        }
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve(db);
    };

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const dbName = `${IDB_PREFIX}${userId}`;
    let req: IDBOpenDBRequest;
    try {
      req = indexedDB.open(dbName, IDB_VERSION);
    } catch (err) {
      finishReject(
        new SignalStorageError(
          'idb_open_error',
          err instanceof Error
            ? `Failed to open local E2EE storage: ${err.message}`
            : 'Failed to open local E2EE storage.'
        )
      );
      return;
    }

    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('keystore')) {
        db.createObjectStore('keystore', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('identity')) {
        db.createObjectStore('identity', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('signedPreKeys')) {
        db.createObjectStore('signedPreKeys', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('oneTimePreKeys')) {
        db.createObjectStore('oneTimePreKeys', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('sessions')) {
        db.createObjectStore('sessions', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('decryptedMessages')) {
        db.createObjectStore('decryptedMessages', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('outbox')) {
        db.createObjectStore('outbox', { keyPath: 'id' });
      }
    };
    req.onblocked = () => {
      finishReject(
        new SignalStorageError(
          'idb_open_blocked',
          'Local E2EE key storage is blocked by another open database connection. Close other tabs or retry.'
        )
      );
    };
    req.onsuccess = () => {
      const db = req.result;
      const evictConnection = () => {
        if (openDbConnections.get(userId) === db) {
          openDbConnections.delete(userId);
        }
      };
      db.onversionchange = () => {
        db.close();
        evictConnection();
      };
      db.onclose = () => {
        evictConnection();
      };
      if (!settled) {
        openDbConnections.set(userId, db);
      }
      finishResolve(db);
    };
    req.onerror = () =>
      finishReject(
        new SignalStorageError(
          'idb_open_error',
          req.error?.message
            ? `Failed to open local E2EE storage: ${req.error.message}`
            : 'Failed to open local E2EE storage.'
        )
      );
  });
}

function idbGet<T>(store: IDBObjectStore, key: IDBValidKey): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const req = store.get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error);
  });
}

function idbGetAll<T>(store: IDBObjectStore): Promise<T[]> {
  return new Promise((resolve, reject) => {
    const req = store.getAll();
    req.onsuccess = () => resolve((req.result as T[]) || []);
    req.onerror = () => reject(req.error);
  });
}

function txDone(tx: IDBTransaction, timeoutMs = IDB_TX_TIMEOUT_MS): Promise<void> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      tx.oncomplete = null;
      tx.onerror = null;
      tx.onabort = null;
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        tx.abort();
      } catch {
        // Ignore if transaction already finished
      }
      reject(
        new SignalStorageError(
          'idb_tx_timeout',
          `Local E2EE storage transaction timed out after ${timeoutMs}ms.`
        )
      );
    }, timeoutMs);

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      fn();
    };

    tx.oncomplete = () => finish(resolve);
    tx.onerror = () =>
      finish(() =>
        reject(
          new SignalStorageError(
            'idb_tx_error',
            tx.error?.message
              ? `Local E2EE storage transaction error: ${tx.error.message}`
              : 'Local E2EE storage transaction error.'
          )
        )
      );
    tx.onabort = () =>
      finish(() =>
        reject(
          new SignalStorageError(
            'idb_tx_error',
            tx.error?.message
              ? `Local E2EE storage transaction aborted: ${tx.error.message}`
              : 'Local E2EE storage transaction aborted.'
          )
        )
      );
  });
}

/**
 * Executes a readonly IndexedDB transaction safely:
 * attaches tx.oncomplete/onerror/onabort SYNCHRONOUSLY BEFORE any request is awaited
 * so Chromium/Android WebView auto-commit can never fire oncomplete before listeners attach,
 * and races transaction timeout/abort against hung requests via Promise.all.
 */
async function runIdbRead<T>(
  db: IDBDatabase,
  storeNames: string[],
  reader: (tx: IDBTransaction) => Promise<T>
): Promise<T> {
  const tx = db.transaction(storeNames, 'readonly');
  const done = txDone(tx);
  let readerPromise: Promise<T>;
  try {
    readerPromise = reader(tx);
  } catch (syncErr) {
    done.catch(() => {});
    try {
      tx.abort();
    } catch {
      // ignore
    }
    throw syncErr;
  }
  const [result] = await Promise.all([readerPromise, done]);
  return result;
}

async function getOrCreateStorageMasterKey(
  db: IDBDatabase,
  userId: string,
  signal?: AbortSignal
): Promise<CryptoKey> {
  if (typeof window === 'undefined' || !window.crypto?.subtle) {
    throw new SignalStorageError(
      'crypto_unavailable',
      'WebCrypto API (crypto.subtle) is unavailable in this environment.'
    );
  }

  const existing = await runIdbRead(db, ['keystore'], (tx) =>
    idbGet<{ id: string; key?: CryptoKey; rawB64?: string }>(
      tx.objectStore('keystore'),
      'master'
    )
  );

  if (existing) {
    if (existing.key && typeof existing.key === 'object' && 'type' in existing.key) {
      fallbackMemoryMasterKeys.set(userId, existing.key);
      return existing.key;
    }
    if (typeof existing.rawB64 === 'string' && existing.rawB64.trim().length > 0) {
      try {
        const rawBytes = base64ToBytes(existing.rawB64);
        const imported = await window.crypto.subtle.importKey(
          'raw',
          rawBytes.buffer as ArrayBuffer,
          { name: 'AES-GCM' },
          false,
          ['encrypt', 'decrypt']
        );
        fallbackMemoryMasterKeys.set(userId, imported);
        return imported;
      } catch (err) {
        throw new SignalStorageError(
          'master_key_unreadable',
          err instanceof Error
            ? `Stored local E2EE master key could not be imported (${err.message}). Existing keys were preserved.`
            : 'Stored local E2EE master key could not be imported. Existing keys were preserved.'
        );
      }
    }
    // Never overwrite an existing master record in an unexpected/unreadable format
    throw new SignalStorageError(
      'master_key_unreadable',
      'Existing local E2EE master key record is unreadable in this WebView. Local keys were preserved untouched.'
    );
  }

  const memKey = fallbackMemoryMasterKeys.get(userId);
  if (memKey) return memKey;

  if (signal?.aborted) {
    throw new SignalStorageError(
      'aborted',
      'Local E2EE master key initialization was cancelled before writing.'
    );
  }

  // First-time initialization: generate non-extractable WebCrypto AES-256-GCM master key
  try {
    const masterKey = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    if (signal?.aborted) {
      throw new SignalStorageError(
        'aborted',
        'Local E2EE master key initialization was cancelled before writing.'
      );
    }
    const txW = db.transaction(['keystore'], 'readwrite');
    txW.objectStore('keystore').put({ id: 'master', key: masterKey });
    await txDone(txW);
    fallbackMemoryMasterKeys.set(userId, masterKey);
    return masterKey;
  } catch (err) {
    // Only fall back to rawB64 when structured clone of CryptoKey is unsupported (not on IDB timeouts or cancellation)
    if (
      isSignalStorageError(err) &&
      (err.code === 'idb_tx_timeout' || err.code === 'aborted')
    ) {
      throw err;
    }
    const rawKey = window.crypto.getRandomValues(new Uint8Array(32));
    const rawB64 = bytesToBase64(rawKey);
    const imported = await window.crypto.subtle.importKey(
      'raw',
      rawKey.buffer as ArrayBuffer,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    if (signal?.aborted) {
      throw new SignalStorageError(
        'aborted',
        'Local E2EE master key initialization was cancelled before writing.'
      );
    }
    const txW = db.transaction(['keystore'], 'readwrite');
    txW.objectStore('keystore').put({ id: 'master', rawB64 });
    await txDone(txW);
    fallbackMemoryMasterKeys.set(userId, imported);
    return imported;
  }
}

async function encryptStoreRecord<T>(
  masterKey: CryptoKey,
  storeName: string,
  id: string,
  value: T
): Promise<EncryptedBlobRecord> {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const aad = utf8ToBytes(`HC-IDB-v2:${storeName}:${id}`);
  const plaintext = utf8ToBytes(JSON.stringify(value));
  const ctBuf = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv.buffer as ArrayBuffer,
      additionalData: aad.buffer as ArrayBuffer,
    },
    masterKey,
    plaintext.buffer as ArrayBuffer
  );
  return {
    id,
    ivB64: bytesToBase64(iv),
    ctB64: bytesToBase64(new Uint8Array(ctBuf)),
  };
}

async function decryptStoreRecord<T>(
  masterKey: CryptoKey,
  storeName: string,
  blob: EncryptedBlobRecord | undefined
): Promise<T | null> {
  if (!blob || typeof blob.ivB64 !== 'string' || typeof blob.ctB64 !== 'string') {
    return null;
  }
  try {
    const iv = base64ToBytes(blob.ivB64);
    const ct = base64ToBytes(blob.ctB64);
    const aad = utf8ToBytes(`HC-IDB-v2:${storeName}:${blob.id}`);
    const ptBuf = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv.buffer as ArrayBuffer,
        additionalData: aad.buffer as ArrayBuffer,
      },
      masterKey,
      ct.buffer as ArrayBuffer
    );
    return JSON.parse(bytesToUtf8(new Uint8Array(ptBuf))) as T;
  } catch {
    return null;
  }
}

// ============================================================================
// High-Level PreKey Bundle Lifecycle & Session Operations
// ============================================================================

export async function initOrLoadSignalBundle(
  userId: string,
  options?: {
    deviceId?: number;
    serverIdentityKey?: string | null;
    serverDeviceIdentityKey?: string | null;
    deviceCertificate?: DeviceCertificateLinkV2[] | null;
    remainingServerOpks?: number;
    signal?: AbortSignal;
  }
): Promise<{
  identity: IdentityRecordV2;
  uploadPayload: PreKeyBundleUploadPayload | null;
  identityWasReset: boolean;
}> {
  if (typeof options?.deviceId === 'number' && options.deviceId >= 1) {
    setActiveUserDeviceId(userId, options.deviceId);
  }
  const resolvedDeviceId = getActiveUserDeviceId(userId, options?.deviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);

  return withUserCryptoLock(
    storageKey,
    async () => {
      if (options?.signal?.aborted) {
        throw new SignalStorageError(
          'aborted',
          'Signal bundle initialization was cancelled before opening local storage.'
        );
      }
      const db = await openUserSignalDb(storageKey);
      const masterKey = await getOrCreateStorageMasterKey(
        db,
        storageKey,
        options?.signal
      );

    // Phase A: Read current identity, SPKs, and OPKs in a single parallel readonly transaction
    const [rawIdentityBlob, rawSpkBlobs, rawOpkBlobs] = await runIdbRead(
      db,
      ['identity', 'signedPreKeys', 'oneTimePreKeys'],
      (txRead) =>
        Promise.all([
          idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self'),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('signedPreKeys')),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('oneTimePreKeys')),
        ])
    );

    // Phase B: Decrypt & compute in memory
    let identity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawIdentityBlob
    );
    if (rawIdentityBlob && !identity) {
      throw new SignalStorageError(
        'identity_decrypt_failed',
        'Existing local E2EE identity could not be decrypted with the stored key. Existing keys and chats were preserved untouched.'
      );
    }
    const spkRecords: SignedPreKeyRecordV2[] = [];
    for (const b of rawSpkBlobs) {
      const dec = await decryptStoreRecord<SignedPreKeyRecordV2>(
        masterKey,
        'signedPreKeys',
        b
      );
      if (dec) spkRecords.push(dec);
    }
    const opkRecords: OneTimePreKeyRecordV2[] = [];
    for (const b of rawOpkBlobs) {
      const dec = await decryptStoreRecord<OneTimePreKeyRecordV2>(
        masterKey,
        'oneTimePreKeys',
        b
      );
      if (dec) opkRecords.push(dec);
    }

    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    let needsUpload = false;
    let forceIdentityReset = false;
    const newSpkBlobsToWrite: EncryptedBlobRecord[] = [];
    const spkIdsToDelete: string[] = [];
    const newOpkBlobsToWrite: EncryptedBlobRecord[] = [];
    const newOpksPublic: OneTimePreKeyPublic[] = [];

    const expectedServerDeviceIk =
      resolvedDeviceId > 1
        ? options?.serverDeviceIdentityKey || null
        : options?.serverIdentityKey || null;

    if (!identity) {
      // Generate fresh Identity Key + SPK #1 + 50 OPKs
      if (expectedServerDeviceIk) {
        forceIdentityReset = true;
      }
      const ikDh = x25519.keygen();
      const ikSig = ed25519.keygen();
      const ikPub64 = concatBytes(ikDh.publicKey, ikSig.publicKey);
      const spkId = 1;
      const spkPair = x25519.keygen();
      const spkSigB64 = signSignedPreKey(
        userId,
        spkId,
        ikPub64,
        ikSig.secretKey,
        spkPair.publicKey
      );
      const randBytes = window.crypto.getRandomValues(new Uint8Array(2));
      const registrationId = (((randBytes[0] << 8) | randBytes[1]) & 0x3fff) || 1;

      const spkRec: SignedPreKeyRecordV2 = {
        spkId,
        privB64: bytesToBase64(spkPair.secretKey),
        pubB64: bytesToBase64(spkPair.publicKey),
        signatureB64: spkSigB64,
        createdAt: nowIso,
      };
      spkRecords.push(spkRec);
      newSpkBlobsToWrite.push(
        await encryptStoreRecord(masterKey, 'signedPreKeys', String(spkId), spkRec)
      );

      let nextOpkId = 1;
      for (let i = 0; i < OPK_BATCH_SIZE; i++) {
        const opkId = nextOpkId++;
        const opkPair = x25519.keygen();
        const pubB64 = bytesToBase64(opkPair.publicKey);
        const opkRec: OneTimePreKeyRecordV2 = {
          opkId,
          privB64: bytesToBase64(opkPair.secretKey),
          pubB64,
          createdAt: nowIso,
        };
        opkRecords.push(opkRec);
        newOpksPublic.push({ key_id: opkId, public_key: pubB64 });
        newOpkBlobsToWrite.push(
          await encryptStoreRecord(masterKey, 'oneTimePreKeys', String(opkId), opkRec)
        );
      }

      const selfIkB64 = bytesToBase64(ikPub64);
      identity = {
        userId,
        deviceId: resolvedDeviceId,
        registrationId,
        ikDhPrivB64: bytesToBase64(ikDh.secretKey),
        ikDhPubB64: bytesToBase64(ikDh.publicKey),
        ikSigPrivB64: bytesToBase64(ikSig.secretKey),
        ikSigPubB64: bytesToBase64(ikSig.publicKey),
        identityKeyB64: selfIkB64,
        accountIdentityKeyB64:
          resolvedDeviceId > 1 && options?.serverIdentityKey
            ? options.serverIdentityKey
            : selfIkB64,
        deviceCertificate: options?.deviceCertificate || null,
        currentSpkId: spkId,
        nextOpkId,
        createdAt: nowIso,
        spkUpdatedAt: nowIso,
      };
      needsUpload = true;
    } else {
      if (
        expectedServerDeviceIk &&
        expectedServerDeviceIk !== identity.identityKeyB64
      ) {
        forceIdentityReset = true;
        needsUpload = true;
      } else if (!expectedServerDeviceIk) {
        needsUpload = true;
      }
      if (options?.deviceCertificate && !identity.deviceCertificate) {
        identity = {
          ...identity,
          deviceCertificate: options.deviceCertificate,
        };
      }
      if (options?.serverIdentityKey && !identity.accountIdentityKeyB64) {
        identity = {
          ...identity,
          accountIdentityKeyB64: options.serverIdentityKey,
        };
      }

      // Check if Signed PreKey needs 7-day rotation
      const spkAgeMs = nowMs - Date.parse(identity.spkUpdatedAt || identity.createdAt);
      let currentSpk = spkRecords.find((s) => s.spkId === identity!.currentSpkId);
      if (!currentSpk || spkAgeMs >= SPK_ROTATION_INTERVAL_MS) {
        const newSpkId = identity.currentSpkId + 1;
        const spkPair = x25519.keygen();
        const ikPub64 = base64ToBytes(identity.identityKeyB64);
        const ikSigPriv32 = base64ToBytes(identity.ikSigPrivB64);
        const spkSigB64 = signSignedPreKey(
          userId,
          newSpkId,
          ikPub64,
          ikSigPriv32,
          spkPair.publicKey
        );
        currentSpk = {
          spkId: newSpkId,
          privB64: bytesToBase64(spkPair.secretKey),
          pubB64: bytesToBase64(spkPair.publicKey),
          signatureB64: spkSigB64,
          createdAt: nowIso,
        };
        spkRecords.push(currentSpk);
        newSpkBlobsToWrite.push(
          await encryptStoreRecord(
            masterKey,
            'signedPreKeys',
            String(newSpkId),
            currentSpk
          )
        );
        identity = {
          ...identity,
          currentSpkId: newSpkId,
          spkUpdatedAt: nowIso,
        };
        needsUpload = true;

        // Prune SPKs older than 30 days beyond the 5 most recent
        const sortedSpks = [...spkRecords].sort((a, b) => b.spkId - a.spkId);
        for (let idx = MAX_RETAINED_SIGNED_PREKEYS + 1; idx < sortedSpks.length; idx++) {
          const cand = sortedSpks[idx];
          const candAge = nowMs - Date.parse(cand.createdAt);
          if (candAge > SPK_GRACE_PERIOD_MS) {
            spkIdsToDelete.push(String(cand.spkId));
          }
        }
      }

      // Check if OPK replenishment is required
      const effectiveServerOpks =
        typeof options?.remainingServerOpks === 'number'
          ? options.remainingServerOpks
          : opkRecords.length;
      if (effectiveServerOpks < OPK_REPLENISH_THRESHOLD) {
        const countToGen = Math.max(
          OPK_BATCH_SIZE - effectiveServerOpks,
          OPK_REPLENISH_THRESHOLD
        );
        let nextOpkId = identity.nextOpkId;
        for (let i = 0; i < countToGen; i++) {
          const opkId = nextOpkId++;
          const opkPair = x25519.keygen();
          const pubB64 = bytesToBase64(opkPair.publicKey);
          const opkRec: OneTimePreKeyRecordV2 = {
            opkId,
            privB64: bytesToBase64(opkPair.secretKey),
            pubB64,
            createdAt: nowIso,
          };
          opkRecords.push(opkRec);
          newOpksPublic.push({ key_id: opkId, public_key: pubB64 });
          newOpkBlobsToWrite.push(
            await encryptStoreRecord(masterKey, 'oneTimePreKeys', String(opkId), opkRec)
          );
        }
        identity = {
          ...identity,
          nextOpkId,
        };
        needsUpload = true;
      } else if (needsUpload && newOpksPublic.length === 0) {
        for (const opk of opkRecords.slice(0, OPK_BATCH_SIZE)) {
          newOpksPublic.push({ key_id: opk.opkId, public_key: opk.pubB64 });
        }
      }
    }

    const activeSpk =
      spkRecords.find((s) => s.spkId === identity!.currentSpkId) || spkRecords[0];
    const identityBlob = await encryptStoreRecord(
      masterKey,
      'identity',
      'self',
      identity
    );

    // Phase C: Single synchronous IndexedDB write transaction
    if (
      needsUpload ||
      newSpkBlobsToWrite.length > 0 ||
      newOpkBlobsToWrite.length > 0 ||
      spkIdsToDelete.length > 0
    ) {
      if (options?.signal?.aborted) {
        throw new SignalStorageError(
          'aborted',
          'Signal bundle initialization was cancelled before writing local storage.'
        );
      }
      const txWrite = db.transaction(
        ['identity', 'signedPreKeys', 'oneTimePreKeys'],
        'readwrite'
      );
      txWrite.objectStore('identity').put(identityBlob);
      const spkStore = txWrite.objectStore('signedPreKeys');
      for (const b of newSpkBlobsToWrite) {
        spkStore.put(b);
      }
      for (const delId of spkIdsToDelete) {
        spkStore.delete(delId);
      }
      const opkStore = txWrite.objectStore('oneTimePreKeys');
      for (const b of newOpkBlobsToWrite) {
        opkStore.put(b);
      }
      await txDone(txWrite);
    }

    const uploadPayload: PreKeyBundleUploadPayload | null = needsUpload
      ? resolvedDeviceId > 1
        ? {
            registration_id: identity.registrationId,
            identity_key: identity.accountIdentityKeyB64 || identity.identityKeyB64,
            device_identity_key: identity.identityKeyB64,
            device_certificate: identity.deviceCertificate || null,
            signed_prekey_id: activeSpk.spkId,
            signed_prekey: activeSpk.pubB64,
            signed_prekey_signature: activeSpk.signatureB64,
            one_time_prekeys: newOpksPublic,
            force_identity_reset: forceIdentityReset,
          }
        : {
            registration_id: identity.registrationId,
            identity_key: identity.identityKeyB64,
            signed_prekey_id: activeSpk.spkId,
            signed_prekey: activeSpk.pubB64,
            signed_prekey_signature: activeSpk.signatureB64,
            one_time_prekeys: newOpksPublic,
            force_identity_reset: forceIdentityReset,
          }
      : null;

    return {
      identity,
      uploadPayload,
      identityWasReset: forceIdentityReset,
    };
  },
    CRYPTO_LOCK_TIMEOUT_MS,
    { signal: options?.signal }
  );
}

export async function signDeviceRevocation(params: {
  userId: string;
  deviceId?: number;
  targetDeviceId: number;
  targetDeviceIdentityKeyB64: string;
  revokedAt?: string;
}): Promise<{
  revocationSignature: string;
  revokedAt: string;
}> {
  const resolvedDeviceId = getActiveUserDeviceId(params.userId, params.deviceId);
  const storageKey = resolveUserDeviceStorageKey(params.userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const rawId = await runIdbRead(db, ['identity'], (txRead) =>
      idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self')
    );
    const identity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawId
    );
    if (!identity) {
      throw new Error('Local Signal identity not initialized.');
    }
    return signDeviceRevocationSignature({
      userId: params.userId,
      revokerDeviceId: resolvedDeviceId,
      revokerSigPrivB64: identity.ikSigPrivB64,
      targetDeviceId: params.targetDeviceId,
      targetDeviceIdentityKeyB64: params.targetDeviceIdentityKeyB64,
      revokedAt: params.revokedAt,
    });
  });
}

export function preparePendingDeviceLinkState(
  deviceName = 'Companion Device'
): PendingDeviceLinkBundleV2 {
  const cleanName = deviceName.trim().slice(0, 32) || 'Companion Device';
  const nowIso = new Date().toISOString();
  const linkEph = x25519.keygen();
  const ikDh = x25519.keygen();
  const ikSig = ed25519.keygen();
  const ikPub64 = concatBytes(ikDh.publicKey, ikSig.publicKey);
  const deviceIdentityKeyB64 = bytesToBase64(ikPub64);

  const randBytes = window.crypto.getRandomValues(new Uint8Array(2));
  const registrationId = (((randBytes[0] << 8) | randBytes[1]) & 0x3fff) || 1;

  const spkId = 1;
  const spkPair = x25519.keygen();
  const spkSigB64 = signSignedPreKey(
    'device-link',
    spkId,
    ikPub64,
    ikSig.secretKey,
    spkPair.publicKey
  );
  const spkRecord: SignedPreKeyRecordV2 = {
    spkId,
    privB64: bytesToBase64(spkPair.secretKey),
    pubB64: bytesToBase64(spkPair.publicKey),
    signatureB64: spkSigB64,
    createdAt: nowIso,
  };

  const opkRecords: OneTimePreKeyRecordV2[] = [];
  const opksPublic: OneTimePreKeyPublic[] = [];
  for (let i = 0; i < OPK_BATCH_SIZE; i++) {
    const opkId = i + 1;
    const opkPair = x25519.keygen();
    const pubB64 = bytesToBase64(opkPair.publicKey);
    opkRecords.push({
      opkId,
      privB64: bytesToBase64(opkPair.secretKey),
      pubB64,
      createdAt: nowIso,
    });
    opksPublic.push({ key_id: opkId, public_key: pubB64 });
  }

  const linkEphemeralPubB64 = bytesToBase64(linkEph.publicKey);
  return {
    deviceName: cleanName,
    registrationId,
    linkEphemeralPrivB64: bytesToBase64(linkEph.secretKey),
    linkEphemeralPubB64,
    ikDhPrivB64: bytesToBase64(ikDh.secretKey),
    ikDhPubB64: bytesToBase64(ikDh.publicKey),
    ikSigPrivB64: bytesToBase64(ikSig.secretKey),
    ikSigPubB64: bytesToBase64(ikSig.publicKey),
    deviceIdentityKeyB64,
    spkRecord,
    opkRecords,
    initPayload: {
      device_name: cleanName,
      link_ephemeral_pub: linkEphemeralPubB64,
      device_identity_key: deviceIdentityKeyB64,
      registration_id: registrationId,
      signed_prekey_id: spkId,
      signed_prekey: spkRecord.pubB64,
      signed_prekey_signature: spkSigB64,
      one_time_prekeys: opksPublic,
    },
  };
}

export function formatDeviceLinkPairingCode(
  linkId: string,
  linkEphemeralPubB64: string
): string {
  return `hc-link:v2:${linkId.trim()}:${linkEphemeralPubB64.trim()}`;
}

export function parseDeviceLinkPairingCode(rawCode: string): {
  linkId: string;
  linkEphemeralPubB64: string | null;
} | null {
  if (typeof rawCode !== 'string') return null;
  const trimmed = rawCode.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('hc-link:v2:')) {
    const rest = trimmed.slice('hc-link:v2:'.length);
    const parts = rest.split(':');
    if (parts.length >= 2 && parts[0].trim() && parts[1].trim()) {
      return {
        linkId: parts[0].trim(),
        linkEphemeralPubB64: parts[1].trim(),
      };
    }
    return null;
  }
  if (/^[0-9a-fA-F-]{8,64}$/.test(trimmed)) {
    return {
      linkId: trimmed,
      linkEphemeralPubB64: null,
    };
  }
  return null;
}

export interface EncryptedHistorySyncBundleV2 {
  v: 2;
  userId: string;
  exportedAt: string;
  messages: CachedDecryptedMessageV2[];
  peerTrustRecords: Record<string, string>;
}

function deriveHistorySyncKeyAndIv(
  sharedSecret32: Uint8Array,
  linkId: string,
  userId: string
): {
  aesKeyBytes: Uint8Array;
  ivBytes: Uint8Array;
} {
  const expanded = hkdf(
    sha256,
    sharedSecret32,
    utf8ToBytes(linkId),
    utf8ToBytes(`HorizonChat-HistorySync-v2|${userId}`),
    44
  );
  return {
    aesKeyBytes: expanded.slice(0, 32),
    ivBytes: expanded.slice(32, 44),
  };
}

function buildHistorySyncAad(
  linkId: string,
  userId: string,
  assignedDeviceId: number
): Uint8Array {
  return utf8ToBytes(
    `HorizonChat-HistorySync-AAD-v2|${linkId}|${userId}|${assignedDeviceId}`
  );
}

export async function buildDeviceLinkApprovalPayload(params: {
  userId: string;
  approverDeviceId?: number;
  accountIdentityKeyB64?: string | null;
  linkId: string;
  assignedDeviceId: number;
  newDeviceIdentityKeyB64: string;
  linkEphemeralPubB64: string;
  maxMessagesPerRoom?: number;
}): Promise<{
  assigned_device_id: number;
  device_certificate: DeviceCertificateLinkV2[];
  approver_ephemeral_pub: string;
  encrypted_sync_payload: string;
  syncedMessageCount: number;
}> {
  const resolvedApproverDeviceId = getActiveUserDeviceId(
    params.userId,
    params.approverDeviceId
  );
  const storageKey = resolveUserDeviceStorageKey(
    params.userId,
    resolvedApproverDeviceId
  );
  const maxPerRoom = Math.max(
    1,
    Math.min(
      params.maxMessagesPerRoom ?? MAX_HISTORY_SYNC_MESSAGES_PER_ROOM,
      MAX_HISTORY_SYNC_MESSAGES_PER_ROOM
    )
  );

  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const [rawId, allDecBlobs] = await runIdbRead(
      db,
      ['identity', 'decryptedMessages'],
      (txRead) =>
        Promise.all([
          idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self'),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('decryptedMessages')),
        ])
    );

    const identity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawId
    );
    if (!identity) {
      throw new Error('Approver device Signal identity is not initialized.');
    }

    const newLink = signDeviceCertificateLink({
      userId: params.userId,
      issuerDeviceId: resolvedApproverDeviceId,
      issuerIdentityKeyB64: identity.identityKeyB64,
      issuerSigPrivB64: identity.ikSigPrivB64,
      subjectDeviceId: params.assignedDeviceId,
      subjectIdentityKeyB64: params.newDeviceIdentityKeyB64,
    });

    const parentChain = Array.isArray(identity.deviceCertificate)
      ? identity.deviceCertificate
      : [];
    const deviceCertificate: DeviceCertificateLinkV2[] = [
      ...parentChain,
      newLink,
    ];

    const rootAccountIk =
      params.accountIdentityKeyB64 ||
      identity.accountIdentityKeyB64 ||
      identity.identityKeyB64;

    if (
      !verifyDeviceCertificateChain({
        userId: params.userId,
        accountIdentityKeyB64: rootAccountIk,
        targetDeviceId: params.assignedDeviceId,
        targetDeviceIdentityKeyB64: params.newDeviceIdentityKeyB64,
        certificate: deviceCertificate,
      })
    ) {
      throw new Error('Generated device certificate chain failed self-verification.');
    }

    // Collect and deduplicate decrypted messages per room, keeping up to the last maxPerRoom (100) per room
    const byRoom = new Map<string, Map<string, CachedDecryptedMessageV2>>();
    for (const blob of allDecBlobs) {
      const dec = await decryptStoreRecord<CachedDecryptedMessageV2>(
        masterKey,
        'decryptedMessages',
        blob
      );
      if (!dec || !dec.roomId) continue;
      let roomMap = byRoom.get(dec.roomId);
      if (!roomMap) {
        roomMap = new Map<string, CachedDecryptedMessageV2>();
        byRoom.set(dec.roomId, roomMap);
      }
      const dedupKey = dec.messageId || dec.clientMsgUid;
      const existing = roomMap.get(dedupKey);
      if (!existing || (!existing.messageId && dec.messageId)) {
        roomMap.set(dedupKey, dec);
      }
    }

    const exportedMessages: CachedDecryptedMessageV2[] = [];
    for (const [, roomMap] of byRoom.entries()) {
      const roomMsgs = Array.from(roomMap.values()).sort(
        (a, b) => Date.parse(a.decryptedAt) - Date.parse(b.decryptedAt)
      );
      const recentSlice = roomMsgs.slice(-maxPerRoom);
      exportedMessages.push(...recentSlice);
    }

    // Collect local peer trust records for this user
    const peerTrustRecords: Record<string, string> = {};
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const prefix = `horizonchat_peer_trust_${params.userId}:`;
        for (let i = 0; i < window.localStorage.length; i++) {
          const k = window.localStorage.key(i);
          if (k && k.startsWith(prefix)) {
            const val = window.localStorage.getItem(k);
            if (val) {
              peerTrustRecords[k] = val;
            }
          }
        }
      }
    } catch {
      // ignore storage errors
    }

    const syncBundle: EncryptedHistorySyncBundleV2 = {
      v: 2,
      userId: params.userId,
      exportedAt: new Date().toISOString(),
      messages: exportedMessages,
      peerTrustRecords,
    };

    const approverEph = x25519.keygen();
    const shared = x25519Dh(
      approverEph.secretKey,
      base64ToBytes(params.linkEphemeralPubB64)
    );
    const { aesKeyBytes, ivBytes } = deriveHistorySyncKeyAndIv(
      shared,
      params.linkId,
      params.userId
    );
    const aad = buildHistorySyncAad(
      params.linkId,
      params.userId,
      params.assignedDeviceId
    );
    const ctBytes = await aesGcmEncryptBytes(
      aesKeyBytes,
      ivBytes,
      utf8ToBytes(JSON.stringify(syncBundle)),
      aad
    );

    return {
      assigned_device_id: params.assignedDeviceId,
      device_certificate: deviceCertificate,
      approver_ephemeral_pub: bytesToBase64(approverEph.publicKey),
      encrypted_sync_payload: bytesToBase64(ctBytes),
      syncedMessageCount: exportedMessages.length,
    };
  });
}

export async function finalizeLinkedDeviceSession(params: {
  userId: string;
  deviceId: number;
  accountIdentityKeyB64: string;
  deviceCertificate: DeviceCertificateLinkV2[];
  pendingBundle: PendingDeviceLinkBundleV2;
  linkId: string;
  approverEphemeralPubB64?: string | null;
  encryptedSyncPayloadB64?: string | null;
}): Promise<{
  identity: IdentityRecordV2;
  importedMessageCount: number;
  uploadPayload: PreKeyBundleUploadPayload;
}> {
  const {
    userId,
    deviceId,
    accountIdentityKeyB64,
    deviceCertificate,
    pendingBundle,
    linkId,
    approverEphemeralPubB64,
    encryptedSyncPayloadB64,
  } = params;

  if (
    !verifyDeviceCertificateChain({
      userId,
      accountIdentityKeyB64,
      targetDeviceId: deviceId,
      targetDeviceIdentityKeyB64: pendingBundle.deviceIdentityKeyB64,
      certificate: deviceCertificate,
    })
  ) {
    throw new Error('Rejected invalid or untrusted device certificate chain.');
  }

  setActiveUserDeviceId(userId, deviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, deviceId);

  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const nowIso = new Date().toISOString();

    const ikPub64 = base64ToBytes(pendingBundle.deviceIdentityKeyB64);
    const ikSigPriv32 = base64ToBytes(pendingBundle.ikSigPrivB64);
    const spkPub32 = base64ToBytes(pendingBundle.spkRecord.pubB64);
    const userBoundSpkSigB64 = signSignedPreKey(
      userId,
      pendingBundle.spkRecord.spkId,
      ikPub64,
      ikSigPriv32,
      spkPub32
    );

    const updatedSpkRecord: SignedPreKeyRecordV2 = {
      ...pendingBundle.spkRecord,
      signatureB64: userBoundSpkSigB64,
    };

    const identity: IdentityRecordV2 = {
      userId,
      deviceId,
      registrationId: pendingBundle.registrationId,
      ikDhPrivB64: pendingBundle.ikDhPrivB64,
      ikDhPubB64: pendingBundle.ikDhPubB64,
      ikSigPrivB64: pendingBundle.ikSigPrivB64,
      ikSigPubB64: pendingBundle.ikSigPubB64,
      identityKeyB64: pendingBundle.deviceIdentityKeyB64,
      accountIdentityKeyB64,
      deviceCertificate,
      currentSpkId: updatedSpkRecord.spkId,
      nextOpkId: pendingBundle.opkRecords.length + 1,
      createdAt: nowIso,
      spkUpdatedAt: nowIso,
    };

    const identityBlob = await encryptStoreRecord(
      masterKey,
      'identity',
      'self',
      identity
    );
    const spkBlob = await encryptStoreRecord(
      masterKey,
      'signedPreKeys',
      String(updatedSpkRecord.spkId),
      updatedSpkRecord
    );
    const opkBlobs: EncryptedBlobRecord[] = [];
    for (const opk of pendingBundle.opkRecords) {
      opkBlobs.push(
        await encryptStoreRecord(
          masterKey,
          'oneTimePreKeys',
          String(opk.opkId),
          opk
        )
      );
    }

    const syncedMsgBlobs: EncryptedBlobRecord[] = [];
    let importedMessageCount = 0;

    if (approverEphemeralPubB64 && encryptedSyncPayloadB64) {
      const shared = x25519Dh(
        base64ToBytes(pendingBundle.linkEphemeralPrivB64),
        base64ToBytes(approverEphemeralPubB64)
      );
      const { aesKeyBytes, ivBytes } = deriveHistorySyncKeyAndIv(
        shared,
        linkId,
        userId
      );
      const aad = buildHistorySyncAad(linkId, userId, deviceId);
      const ptBytes = await aesGcmDecryptBytes(
        aesKeyBytes,
        ivBytes,
        base64ToBytes(encryptedSyncPayloadB64),
        aad
      );
      const syncBundle = JSON.parse(
        bytesToUtf8(ptBytes)
      ) as EncryptedHistorySyncBundleV2;

      if (syncBundle && syncBundle.v === 2 && syncBundle.userId === userId) {
        for (const msg of syncBundle.messages || []) {
          if (!msg || !msg.roomId || !msg.clientMsgUid) continue;
          const uidKey = `uid:${msg.roomId}:${msg.clientMsgUid}`;
          const uidEntry: CachedDecryptedMessageV2 = {
            ...msg,
            cacheKey: uidKey,
          };
          syncedMsgBlobs.push(
            await encryptStoreRecord(
              masterKey,
              'decryptedMessages',
              uidKey,
              uidEntry
            )
          );
          if (msg.messageId) {
            const idKey = `id:${msg.roomId}:${msg.messageId}`;
            const idEntry: CachedDecryptedMessageV2 = {
              ...msg,
              cacheKey: idKey,
            };
            syncedMsgBlobs.push(
              await encryptStoreRecord(
                masterKey,
                'decryptedMessages',
                idKey,
                idEntry
              )
            );
          }
          importedMessageCount += 1;
        }

        try {
          if (
            typeof window !== 'undefined' &&
            window.localStorage &&
            syncBundle.peerTrustRecords
          ) {
            const allowedPrefix = `horizonchat_peer_trust_${userId}:`;
            for (const [k, v] of Object.entries(syncBundle.peerTrustRecords)) {
              if (k.startsWith(allowedPrefix) && typeof v === 'string') {
                window.localStorage.setItem(k, v);
              }
            }
          }
        } catch {
          // ignore storage errors
        }
      }
    }

    const txWrite = db.transaction(
      ['identity', 'signedPreKeys', 'oneTimePreKeys', 'decryptedMessages'],
      'readwrite'
    );
    txWrite.objectStore('identity').put(identityBlob);
    txWrite.objectStore('signedPreKeys').put(spkBlob);
    const opkStore = txWrite.objectStore('oneTimePreKeys');
    for (const b of opkBlobs) {
      opkStore.put(b);
    }
    const decStore = txWrite.objectStore('decryptedMessages');
    for (const b of syncedMsgBlobs) {
      decStore.put(b);
    }
    await txDone(txWrite);

    return {
      identity,
      importedMessageCount,
      uploadPayload: {
        registration_id: identity.registrationId,
        identity_key: accountIdentityKeyB64,
        device_identity_key: identity.identityKeyB64,
        device_certificate: deviceCertificate,
        signed_prekey_id: updatedSpkRecord.spkId,
        signed_prekey: updatedSpkRecord.pubB64,
        signed_prekey_signature: updatedSpkRecord.signatureB64,
        one_time_prekeys: [],
      },
    };
  });
}

export async function rotateSignedPreKeyNow(
  userId: string,
  deviceId?: number
): Promise<PreKeyBundleUploadPayload> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, deviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const [rawId, rawSpks] = await runIdbRead(
      db,
      ['identity', 'signedPreKeys'],
      (txRead) =>
        Promise.all([
          idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self'),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('signedPreKeys')),
        ])
    );

    const identity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawId
    );
    if (!identity) {
      throw new Error('Identity not initialized.');
    }
    const spkRecords: SignedPreKeyRecordV2[] = [];
    for (const b of rawSpks) {
      const dec = await decryptStoreRecord<SignedPreKeyRecordV2>(
        masterKey,
        'signedPreKeys',
        b
      );
      if (dec) spkRecords.push(dec);
    }

    const nowIso = new Date().toISOString();
    const newSpkId = identity.currentSpkId + 1;
    const spkPair = x25519.keygen();
    const sigB64 = signSignedPreKey(
      userId,
      newSpkId,
      base64ToBytes(identity.identityKeyB64),
      base64ToBytes(identity.ikSigPrivB64),
      spkPair.publicKey
    );
    const newSpkRec: SignedPreKeyRecordV2 = {
      spkId: newSpkId,
      privB64: bytesToBase64(spkPair.secretKey),
      pubB64: bytesToBase64(spkPair.publicKey),
      signatureB64: sigB64,
      createdAt: nowIso,
    };
    const updatedIdentity: IdentityRecordV2 = {
      ...identity,
      currentSpkId: newSpkId,
      spkUpdatedAt: nowIso,
    };

    const idBlob = await encryptStoreRecord(
      masterKey,
      'identity',
      'self',
      updatedIdentity
    );
    const spkBlob = await encryptStoreRecord(
      masterKey,
      'signedPreKeys',
      String(newSpkId),
      newSpkRec
    );

    const txWrite = db.transaction(['identity', 'signedPreKeys'], 'readwrite');
    txWrite.objectStore('identity').put(idBlob);
    txWrite.objectStore('signedPreKeys').put(spkBlob);
    await txDone(txWrite);

    if (resolvedDeviceId > 1) {
      return {
        registration_id: updatedIdentity.registrationId,
        identity_key:
          updatedIdentity.accountIdentityKeyB64 || updatedIdentity.identityKeyB64,
        device_identity_key: updatedIdentity.identityKeyB64,
        device_certificate: updatedIdentity.deviceCertificate || null,
        signed_prekey_id: newSpkId,
        signed_prekey: newSpkRec.pubB64,
        signed_prekey_signature: newSpkRec.signatureB64,
        one_time_prekeys: [],
      };
    }

    return {
      registration_id: updatedIdentity.registrationId,
      identity_key: updatedIdentity.identityKeyB64,
      signed_prekey_id: newSpkId,
      signed_prekey: newSpkRec.pubB64,
      signed_prekey_signature: newSpkRec.signatureB64,
      one_time_prekeys: [],
    };
  });
}

// ============================================================================
// High-Level Encrypt & Decrypt Operations (Single-Device + Multi-Device Fanout)
// ============================================================================

export function getDeviceSessionStoreKey(
  roomId: string,
  selfUserId: string,
  targetUserId: string,
  targetDeviceId: number
): string {
  if (targetUserId !== selfUserId && targetDeviceId === 1) {
    return roomId;
  }
  return `${roomId}:${targetUserId}:${targetDeviceId}`;
}

export function parseMultiDeviceEnvelope(envelope: string): {
  multiHeaderB64: string;
  multi: MultiDeviceEnvelopeV2;
  attachmentCipherB64: string | null;
} | null {
  if (typeof envelope !== 'string' || !envelope.startsWith(E2EE_V2_MULTI_PREFIX)) {
    return null;
  }
  const body = envelope.slice(E2EE_V2_MULTI_PREFIX.length);
  const segments = body.split('.');
  if (segments.length !== 1 && segments.length !== 2) {
    return null;
  }
  try {
    const multiBytes = base64ToBytes(segments[0]);
    const multi = JSON.parse(bytesToUtf8(multiBytes)) as MultiDeviceEnvelopeV2;
    if (
      !multi ||
      multi.v !== 2 ||
      typeof multi.uid !== 'string' ||
      typeof multi.sd !== 'number' ||
      !multi.targets ||
      typeof multi.targets !== 'object'
    ) {
      return null;
    }
    return {
      multiHeaderB64: segments[0],
      multi,
      attachmentCipherB64: segments.length === 2 ? segments[1] : null,
    };
  } catch {
    return null;
  }
}

export function parseRatchetEnvelopeHeader(envelope: string): {
  headerB64: string;
  header: RatchetHeaderV2;
  segments: string[];
} | null {
  if (typeof envelope !== 'string' || !envelope.startsWith(E2EE_V2_PREFIX)) {
    return null;
  }
  if (envelope.startsWith(E2EE_V2_MULTI_PREFIX)) {
    const multiParsed = parseMultiDeviceEnvelope(envelope);
    if (!multiParsed) return null;
    const firstEntry = Object.values(multiParsed.multi.targets)[0];
    if (!firstEntry || typeof firstEntry.h !== 'string' || typeof firstEntry.c !== 'string') {
      return null;
    }
    try {
      const headerBytes = base64ToBytes(firstEntry.h);
      const header = JSON.parse(bytesToUtf8(headerBytes)) as RatchetHeaderV2;
      if (!header || header.v !== 2 || (header.t !== 1 && header.t !== 3)) {
        return null;
      }
      const segments = multiParsed.attachmentCipherB64
        ? [firstEntry.h, firstEntry.c, multiParsed.attachmentCipherB64]
        : [firstEntry.h, firstEntry.c];
      return {
        headerB64: firstEntry.h,
        header,
        segments,
      };
    } catch {
      return null;
    }
  }
  const body = envelope.slice(E2EE_V2_PREFIX.length);
  const segments = body.split('.');
  if (segments.length !== 2 && segments.length !== 3) {
    return null;
  }
  try {
    const headerBytes = base64ToBytes(segments[0]);
    const header = JSON.parse(bytesToUtf8(headerBytes)) as RatchetHeaderV2;
    if (!header || header.v !== 2 || (header.t !== 1 && header.t !== 3)) {
      return null;
    }
    return {
      headerB64: segments[0],
      header,
      segments,
    };
  } catch {
    return null;
  }
}

export async function hasActiveRoomSessionV2(
  userId: string,
  roomId: string,
  peerIdentityKey: string,
  selfDeviceId?: number
): Promise<boolean> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const raw = await runIdbRead(db, ['sessions'], (tx) =>
      idbGet<EncryptedBlobRecord>(tx.objectStore('sessions'), roomId)
    );
    const rec = await decryptStoreRecord<RoomSessionRecord>(
      masterKey,
      'sessions',
      raw
    );
    if (!rec || rec.peerIdentityKey !== peerIdentityKey) return false;
    return Boolean(rec.activeSid && rec.sessionsById[rec.activeSid]);
  });
}

export async function hasActiveMultiDeviceSessionsV2(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  peerId: string;
  peerIdentityKey: string;
  peerDevices?: UserDeviceInfo[] | null;
  selfDevices?: UserDeviceInfo[] | null;
}): Promise<boolean> {
  const {
    userId,
    selfDeviceId,
    roomId,
    peerId,
    peerIdentityKey,
    peerDevices,
    selfDevices,
  } = params;
  const resolvedSelfDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedSelfDeviceId);

  const requiredTargets: Array<{
    targetUserId: string;
    targetDeviceId: number;
    expectedDeviceIk: string;
  }> = [];

  if (peerDevices && peerDevices.length > 0) {
    for (const d of peerDevices) {
      const did = d.device_id || 1;
      const dik = d.device_identity_key || (did === 1 ? peerIdentityKey : '');
      if (!dik) return false;
      requiredTargets.push({
        targetUserId: peerId,
        targetDeviceId: did,
        expectedDeviceIk: dik,
      });
    }
  } else {
    requiredTargets.push({
      targetUserId: peerId,
      targetDeviceId: 1,
      expectedDeviceIk: peerIdentityKey,
    });
  }

  if (selfDevices && selfDevices.length > 0) {
    for (const d of selfDevices) {
      const did = d.device_id || 1;
      if (did === resolvedSelfDeviceId) continue;
      if (!d.device_identity_key) return false;
      requiredTargets.push({
        targetUserId: userId,
        targetDeviceId: did,
        expectedDeviceIk: d.device_identity_key,
      });
    }
  }

  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const rawBlobs = await runIdbRead(db, ['sessions'], (tx) => {
      const sessStore = tx.objectStore('sessions');
      return Promise.all(
        requiredTargets.map((t) =>
          idbGet<EncryptedBlobRecord>(
            sessStore,
            getDeviceSessionStoreKey(roomId, userId, t.targetUserId, t.targetDeviceId)
          )
        )
      );
    });

    for (let i = 0; i < requiredTargets.length; i++) {
      const target = requiredTargets[i];
      const rec = await decryptStoreRecord<RoomSessionRecord>(
        masterKey,
        'sessions',
        rawBlobs[i]
      );
      if (
        !rec ||
        rec.peerIdentityKey !== target.expectedDeviceIk ||
        !rec.activeSid ||
        !rec.sessionsById[rec.activeSid]
      ) {
        return false;
      }
    }
    return true;
  });
}

interface ResolvedTargetDeviceForSend {
  userId: string;
  deviceId: number;
  accountIdentityKey: string;
  deviceIdentityKey: string;
  deviceCertificate: DeviceCertificateLinkV2[] | null;
  sessionStoreKey: string;
}

export async function encryptRoomMessageV2(params: {
  userId: string;
  selfDeviceId?: number;
  selfAccountIdentityKey?: string | null;
  roomId: string;
  peerId: string;
  peerIdentityKey: string;
  peerDevices?: UserDeviceInfo[] | null;
  peerRevokedDevices?: RevokedDeviceInfo[] | null;
  selfDevices?: UserDeviceInfo[] | null;
  selfRevokedDevices?: RevokedDeviceInfo[] | null;
  peerBundleIfNoSession?: PeerPreKeyBundle | null;
  peerDeviceBundles?: PeerPreKeyBundle[] | null;
  selfCompanionBundles?: PeerPreKeyBundle[] | null;
  forceNewSessionFromBundle?: boolean;
  contentType: ContentTypeV2;
  replyToId?: string | null;
  clientMsgUid?: string;
  textBody?: string;
  rawAttachmentBytes?: Uint8Array | null;
  attachmentMime?: string;
  mediaMeta?: MediaMetaDescriptorV2;
  cachedDisplay?: {
    text: string;
    imageUrl?: string;
    voiceData?: CachedDecryptedMessageV2['voiceData'];
    gifData?: CachedDecryptedMessageV2['gifData'];
    stickerData?: CachedDecryptedMessageV2['stickerData'];
  };
}): Promise<{
  envelope: string;
  clientMsgUid: string;
  header: RatchetHeaderV2;
  cachedEntry: CachedDecryptedMessageV2;
}> {
  const {
    userId,
    selfDeviceId,
    selfAccountIdentityKey,
    roomId,
    peerId,
    peerIdentityKey,
    peerDevices,
    peerRevokedDevices,
    selfDevices,
    selfRevokedDevices,
    peerBundleIfNoSession,
    peerDeviceBundles,
    selfCompanionBundles,
    forceNewSessionFromBundle,
    contentType,
    replyToId = null,
    textBody = '',
    rawAttachmentBytes = null,
    attachmentMime = 'application/octet-stream',
    mediaMeta = {},
    cachedDisplay,
  } = params;

  const clientMsgUid = params.clientMsgUid || window.crypto.randomUUID();
  const resolvedSelfDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedSelfDeviceId);

  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const outboxKey = `${roomId}:${clientMsgUid}`;
    const uidCacheKey = `uid:${roomId}:${clientMsgUid}`;

    // Phase A1: Read identity, outbox, and cached decrypted message
    const [rawIdentity, rawOutbox, rawCached] = await runIdbRead(
      db,
      ['identity', 'outbox', 'decryptedMessages'],
      (txReadInit) =>
        Promise.all([
          idbGet<EncryptedBlobRecord>(txReadInit.objectStore('identity'), 'self'),
          idbGet<EncryptedBlobRecord>(txReadInit.objectStore('outbox'), outboxKey),
          idbGet<EncryptedBlobRecord>(
            txReadInit.objectStore('decryptedMessages'),
            uidCacheKey
          ),
        ])
    );

    const existingOutbox = await decryptStoreRecord<OutboxEntryV2>(
      masterKey,
      'outbox',
      rawOutbox
    );
    const existingCached = await decryptStoreRecord<CachedDecryptedMessageV2>(
      masterKey,
      'decryptedMessages',
      rawCached
    );
    if (existingOutbox && existingCached) {
      const parsed = parseRatchetEnvelopeHeader(existingOutbox.envelope);
      if (parsed) {
        return {
          envelope: existingOutbox.envelope,
          clientMsgUid,
          header: parsed.header,
          cachedEntry: existingCached,
        };
      }
    }

    const selfIdentity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawIdentity
    );
    if (!selfIdentity) {
      throw new Error('Local Signal identity is not initialized.');
    }

    const effectiveSelfAccountIk =
      selfAccountIdentityKey ||
      selfIdentity.accountIdentityKeyB64 ||
      selfIdentity.identityKeyB64;

    // Build list of target devices (all active peer devices + all active self companion devices)
    const targets: ResolvedTargetDeviceForSend[] = [];
    const seenTargets = new Set<string>();

    const addTarget = (t: {
      userId: string;
      deviceId: number;
      accountIdentityKey: string;
      deviceIdentityKey: string;
      deviceCertificate: DeviceCertificateLinkV2[] | null;
    }) => {
      const key = `${t.userId}:${t.deviceId}`;
      if (seenTargets.has(key)) return;
      if (t.userId === userId && t.deviceId === resolvedSelfDeviceId) return;
      seenTargets.add(key);
      targets.push({
        ...t,
        sessionStoreKey: getDeviceSessionStoreKey(
          roomId,
          userId,
          t.userId,
          t.deviceId
        ),
      });
    };

    if (peerDevices && peerDevices.length > 0) {
      for (const d of peerDevices) {
        const did = d.device_id || 1;
        const dik = d.device_identity_key || (did === 1 ? peerIdentityKey : '');
        if (!dik) continue;
        addTarget({
          userId: peerId,
          deviceId: did,
          accountIdentityKey: peerIdentityKey,
          deviceIdentityKey: dik,
          deviceCertificate: d.device_certificate ?? null,
        });
      }
    } else if (peerDeviceBundles && peerDeviceBundles.length > 0) {
      for (const b of peerDeviceBundles) {
        const did = b.device_id || 1;
        const dik = b.device_identity_key || b.identity_key;
        addTarget({
          userId: peerId,
          deviceId: did,
          accountIdentityKey: b.account_identity_key || peerIdentityKey,
          deviceIdentityKey: dik,
          deviceCertificate: b.device_certificate ?? null,
        });
      }
    } else {
      addTarget({
        userId: peerId,
        deviceId: 1,
        accountIdentityKey: peerIdentityKey,
        deviceIdentityKey: peerIdentityKey,
        deviceCertificate: null,
      });
    }

    if (selfDevices && selfDevices.length > 0) {
      for (const d of selfDevices) {
        const did = d.device_id || 1;
        if (did === resolvedSelfDeviceId) continue;
        const dik =
          d.device_identity_key || (did === 1 ? effectiveSelfAccountIk : '');
        if (!dik) continue;
        addTarget({
          userId,
          deviceId: did,
          accountIdentityKey: effectiveSelfAccountIk,
          deviceIdentityKey: dik,
          deviceCertificate: d.device_certificate ?? null,
        });
      }
    } else if (selfCompanionBundles && selfCompanionBundles.length > 0) {
      for (const b of selfCompanionBundles) {
        const did = b.device_id || 1;
        if (did === resolvedSelfDeviceId) continue;
        const dik = b.device_identity_key || b.identity_key;
        addTarget({
          userId,
          deviceId: did,
          accountIdentityKey: b.account_identity_key || effectiveSelfAccountIk,
          deviceIdentityKey: dik,
          deviceCertificate: b.device_certificate ?? null,
        });
      }
    }

    if (targets.length === 0) {
      throw new Error('No active target devices available for encryption.');
    }

    // Verify certificate chains for all target devices before encrypting
    for (const t of targets) {
      const revokedList =
        t.userId === peerId ? peerRevokedDevices : selfRevokedDevices;
      if (t.deviceId > 1 || t.deviceCertificate) {
        // Find certificate from bundle if not on device summary
        let certToVerify = t.deviceCertificate;
        if (!certToVerify) {
          const matchingBundle = (
            t.userId === peerId ? peerDeviceBundles : selfCompanionBundles
          )?.find((b) => (b.device_id || 1) === t.deviceId);
          certToVerify = matchingBundle?.device_certificate ?? null;
        }
        if (
          !verifyDeviceCertificateChain({
            userId: t.userId,
            accountIdentityKeyB64: t.accountIdentityKey,
            targetDeviceId: t.deviceId,
            targetDeviceIdentityKeyB64: t.deviceIdentityKey,
            certificate: certToVerify,
            revokedDevices: revokedList,
          })
        ) {
          throw new Error(
            `Untrusted or invalid device certificate for device #${t.deviceId} of user ${t.userId}.`
          );
        }
      } else {
        if (t.deviceIdentityKey !== t.accountIdentityKey) {
          throw new Error(
            'Peer bundle identity key does not match expected peer identity key.'
          );
        }
        if (
          revokedList?.some((rev) => Number(rev.device_id) === Number(t.deviceId))
        ) {
          throw new Error(`Target device #${t.deviceId} has been revoked.`);
        }
      }
    }

    // Read existing sessions for all target devices
    const rawSessBlobs = await runIdbRead(db, ['sessions'], (txReadSess) => {
      const sessStore = txReadSess.objectStore('sessions');
      return Promise.all(
        targets.map((t) =>
          idbGet<EncryptedBlobRecord>(sessStore, t.sessionStoreKey)
        )
      );
    });

    // Prepare shared media attachment ciphertext ONCE if this is a media message
    const nowIso = new Date().toISOString();
    let fileDescriptor: MediaFileDescriptorV2 | null = null;
    let attachmentCipherB64: string | null = null;

    if (
      contentType !== 'text' &&
      rawAttachmentBytes &&
      rawAttachmentBytes.byteLength > 0
    ) {
      const fileKey = window.crypto.getRandomValues(new Uint8Array(32));
      const fileIv = window.crypto.getRandomValues(new Uint8Array(12));
      const fileAad = utf8ToBytes(
        `HorizonChat-File-v2|${roomId}|${userId}|${clientMsgUid}|${contentType}`
      );
      const attachmentCipherBytes = await aesGcmEncryptBytes(
        fileKey,
        fileIv,
        rawAttachmentBytes,
        fileAad
      );
      const shaBytes = sha256(attachmentCipherBytes);
      fileDescriptor = {
        keyB64: bytesToBase64(fileKey),
        ivB64: bytesToBase64(fileIv),
        sha256B64: bytesToBase64(shaBytes),
        mime: attachmentMime,
        size: rawAttachmentBytes.byteLength,
      };
      attachmentCipherB64 = bytesToBase64(attachmentCipherBytes);
    }

    const innerPlaintextBytes =
      contentType === 'text'
        ? utf8ToBytes(
            JSON.stringify({
              v: 2,
              roomId,
              senderId: userId,
              contentType: 'text',
              replyToId,
              ts: nowIso,
              body: textBody,
            } satisfies InnerTextPayloadV2)
          )
        : utf8ToBytes(
            JSON.stringify({
              v: 2,
              roomId,
              senderId: userId,
              contentType,
              replyToId,
              ts: nowIso,
              file: fileDescriptor,
              meta: mediaMeta,
            } satisfies InnerMediaPayloadV2)
          );

    const isSingleLegacyFormat =
      resolvedSelfDeviceId === 1 &&
      targets.length === 1 &&
      targets[0].userId === peerId &&
      targets[0].deviceId === 1;

    const findBundleForTarget = (
      t: ResolvedTargetDeviceForSend
    ): PeerPreKeyBundle | null => {
      if (t.userId === peerId) {
        const fromList = peerDeviceBundles?.find(
          (b) => (b.device_id || 1) === t.deviceId
        );
        if (fromList) return fromList;
        if (
          peerBundleIfNoSession &&
          (peerBundleIfNoSession.device_id || 1) === t.deviceId
        ) {
          return peerBundleIfNoSession;
        }
        return null;
      }
      return (
        selfCompanionBundles?.find((b) => (b.device_id || 1) === t.deviceId) ||
        null
      );
    };

    const sessionBlobsToWrite: EncryptedBlobRecord[] = [];
    const multiTargets: Record<string, MultiDeviceTargetEntryV2> = {};
    let primaryHeader: RatchetHeaderV2 | null = null;
    let singleHeaderB64 = '';
    let singleCtB64 = '';

    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      let roomRecord = await decryptStoreRecord<RoomSessionRecord>(
        masterKey,
        'sessions',
        rawSessBlobs[i]
      );
      if (rawSessBlobs[i] && !roomRecord) {
        throw new SignalStorageError(
          'session_decrypt_failed',
          'Existing Double Ratchet session state could not be decrypted. Local ratchet state was preserved untouched.'
        );
      }

      if (
        !roomRecord ||
        roomRecord.peerIdentityKey !== target.deviceIdentityKey ||
        forceNewSessionFromBundle ||
        !roomRecord.activeSid ||
        !roomRecord.sessionsById[roomRecord.activeSid]
      ) {
        const targetBundle = findBundleForTarget(target);
        if (!targetBundle) {
          throw new Error('PEER_BUNDLE_REQUIRED');
        }
        const bundleDeviceIk =
          targetBundle.device_identity_key || targetBundle.identity_key;
        if (bundleDeviceIk !== target.deviceIdentityKey) {
          throw new Error(
            'Peer bundle identity key does not match expected peer identity key.'
          );
        }
        if (target.deviceId > 1) {
          const cert =
            targetBundle.device_certificate ?? target.deviceCertificate;
          const revokedList =
            target.userId === peerId ? peerRevokedDevices : selfRevokedDevices;
          if (
            !verifyDeviceCertificateChain({
              userId: target.userId,
              accountIdentityKeyB64: target.accountIdentityKey,
              targetDeviceId: target.deviceId,
              targetDeviceIdentityKeyB64: bundleDeviceIk,
              certificate: cert,
              revokedDevices: revokedList,
            })
          ) {
            throw new Error(
              `Untrusted or invalid device certificate in PreKey bundle for device #${target.deviceId}.`
            );
          }
        }

        const newSession = initInitiatorSessionFromBundle({
          roomId,
          selfIdentity,
          peerBundle: {
            ...targetBundle,
            user_id: target.userId,
            identity_key: bundleDeviceIk,
          },
        });

        const preservedSessions: Record<string, RatchetSessionState> =
          roomRecord && roomRecord.peerIdentityKey === target.deviceIdentityKey
            ? { ...roomRecord.sessionsById }
            : {};
        preservedSessions[newSession.sid] = newSession;

        roomRecord = {
          roomId,
          peerId: target.userId,
          peerIdentityKey: target.deviceIdentityKey,
          activeSid: newSession.sid,
          sessionsById: preservedSessions,
          updatedAt: newSession.updatedAt,
        };
      }

      const activeSession = roomRecord.sessionsById[roomRecord.activeSid];
      const { updatedSession, header, messageKey32 } = stepRatchetForSend(
        activeSession,
        clientMsgUid
      );

      const headerB64 = bytesToBase64(utf8ToBytes(JSON.stringify(header)));
      const aadBytes = buildMessageAadV2({
        roomId,
        senderId: userId,
        recipientId: target.userId,
        contentType,
        senderIkB64: selfIdentity.identityKeyB64,
        recipientIkB64: target.deviceIdentityKey,
        headerB64,
      });

      const { aesKeyBytes, ivBytes } = deriveMessageAesKeyAndIv(messageKey32);
      const ctBytes = await aesGcmEncryptBytes(
        aesKeyBytes,
        ivBytes,
        innerPlaintextBytes,
        aadBytes
      );
      const ctB64 = bytesToBase64(ctBytes);

      if (!primaryHeader) {
        primaryHeader = header;
      }
      singleHeaderB64 = headerB64;
      singleCtB64 = ctB64;
      multiTargets[`${target.userId}:${target.deviceId}`] = {
        h: headerB64,
        c: ctB64,
      };

      const updatedSessionsById: Record<string, RatchetSessionState> = {
        ...roomRecord.sessionsById,
        [updatedSession.sid]: updatedSession,
      };
      const updatedRoomRecord: RoomSessionRecord = {
        ...roomRecord,
        sessionsById: updatedSessionsById,
        updatedAt: nowIso,
      };

      sessionBlobsToWrite.push(
        await encryptStoreRecord(
          masterKey,
          'sessions',
          target.sessionStoreKey,
          updatedRoomRecord
        )
      );
    }

    let envelope: string;
    if (isSingleLegacyFormat) {
      envelope = attachmentCipherB64
        ? `${E2EE_V2_PREFIX}${singleHeaderB64}.${singleCtB64}.${attachmentCipherB64}`
        : `${E2EE_V2_PREFIX}${singleHeaderB64}.${singleCtB64}`;
    } else {
      const multiObj: MultiDeviceEnvelopeV2 = {
        v: 2,
        uid: clientMsgUid,
        sd: resolvedSelfDeviceId,
        targets: multiTargets,
      };
      const multiHeaderB64 = bytesToBase64(utf8ToBytes(JSON.stringify(multiObj)));
      envelope = attachmentCipherB64
        ? `${E2EE_V2_MULTI_PREFIX}${multiHeaderB64}.${attachmentCipherB64}`
        : `${E2EE_V2_MULTI_PREFIX}${multiHeaderB64}`;
    }

    const cachedEntry: CachedDecryptedMessageV2 = {
      cacheKey: uidCacheKey,
      roomId,
      clientMsgUid,
      senderId: userId,
      contentType,
      replyToId,
      text: cachedDisplay?.text ?? textBody,
      imageUrl: cachedDisplay?.imageUrl,
      voiceData: cachedDisplay?.voiceData,
      gifData: cachedDisplay?.gifData,
      stickerData: cachedDisplay?.stickerData,
      protocolVersion: 2,
      decryptedAt: nowIso,
    };

    const outboxEntry: OutboxEntryV2 = {
      outboxKey,
      clientMsgUid,
      roomId,
      peerId,
      envelope,
      contentType,
      mimeType: attachmentMime,
      sizeBytes: rawAttachmentBytes?.byteLength,
      replyToId,
      createdAt: nowIso,
    };

    const cacheBlob = await encryptStoreRecord(
      masterKey,
      'decryptedMessages',
      uidCacheKey,
      cachedEntry
    );
    const outboxBlob = await encryptStoreRecord(
      masterKey,
      'outbox',
      outboxKey,
      outboxEntry
    );

    const txWrite = db.transaction(
      ['sessions', 'decryptedMessages', 'outbox'],
      'readwrite'
    );
    const sessWriteStore = txWrite.objectStore('sessions');
    for (const sb of sessionBlobsToWrite) {
      sessWriteStore.put(sb);
    }
    txWrite.objectStore('decryptedMessages').put(cacheBlob);
    txWrite.objectStore('outbox').put(outboxBlob);
    await txDone(txWrite);

    broadcastCrossTabEvent({
      type: 'CACHE_UPDATED',
      userId,
      roomId,
      clientMsgUid,
    });

    return {
      envelope,
      clientMsgUid,
      header: primaryHeader!,
      cachedEntry,
    };
  });
}

export async function acknowledgeSentMessageV2(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  clientMsgUid: string;
  serverMessageId: string;
}): Promise<void> {
  const { userId, selfDeviceId, roomId, clientMsgUid, serverMessageId } = params;
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const uidCacheKey = `uid:${roomId}:${clientMsgUid}`;
    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    const outboxKey = `${roomId}:${clientMsgUid}`;

    const rawUidBlob = await runIdbRead(db, ['decryptedMessages'], (txRead) =>
      idbGet<EncryptedBlobRecord>(
        txRead.objectStore('decryptedMessages'),
        uidCacheKey
      )
    );

    const existing = await decryptStoreRecord<CachedDecryptedMessageV2>(
      masterKey,
      'decryptedMessages',
      rawUidBlob
    );

    let idBlob: EncryptedBlobRecord | null = null;
    let updatedUidBlob: EncryptedBlobRecord | null = null;
    if (existing) {
      const updatedUidEntry: CachedDecryptedMessageV2 = {
        ...existing,
        messageId: serverMessageId,
      };
      const idEntry: CachedDecryptedMessageV2 = {
        ...updatedUidEntry,
        cacheKey: idCacheKey,
      };
      updatedUidBlob = await encryptStoreRecord(
        masterKey,
        'decryptedMessages',
        uidCacheKey,
        updatedUidEntry
      );
      idBlob = await encryptStoreRecord(
        masterKey,
        'decryptedMessages',
        idCacheKey,
        idEntry
      );
    }

    const txWrite = db.transaction(['decryptedMessages', 'outbox'], 'readwrite');
    if (updatedUidBlob) {
      txWrite.objectStore('decryptedMessages').put(updatedUidBlob);
    }
    if (idBlob) {
      txWrite.objectStore('decryptedMessages').put(idBlob);
    }
    txWrite.objectStore('outbox').delete(outboxKey);
    await txDone(txWrite);
  });
}

export async function getCachedDecryptedMessageV2(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  serverMessageId?: string | null;
  clientMsgUid?: string | null;
}): Promise<CachedDecryptedMessageV2 | null> {
  const { userId, selfDeviceId, roomId, serverMessageId, clientMsgUid } = params;
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  const db = await openUserSignalDb(storageKey);
  const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

  const [rawById, rawByUid] = await runIdbRead(db, ['decryptedMessages'], (tx) => {
    const store = tx.objectStore('decryptedMessages');
    return Promise.all([
      serverMessageId
        ? idbGet<EncryptedBlobRecord>(store, `id:${roomId}:${serverMessageId}`)
        : Promise.resolve(undefined),
      clientMsgUid
        ? idbGet<EncryptedBlobRecord>(store, `uid:${roomId}:${clientMsgUid}`)
        : Promise.resolve(undefined),
    ]);
  });
  const rawBlob = rawById || rawByUid;
  return decryptStoreRecord<CachedDecryptedMessageV2>(
    masterKey,
    'decryptedMessages',
    rawBlob
  );
}

export async function cacheLegacyV1DecryptedMessage(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  serverMessageId: string;
  senderId: string;
  contentType: ContentTypeV2;
  replyToId?: string | null;
  text: string;
  imageUrl?: string;
  voiceData?: CachedDecryptedMessageV2['voiceData'];
  gifData?: CachedDecryptedMessageV2['gifData'];
  stickerData?: CachedDecryptedMessageV2['stickerData'];
}): Promise<CachedDecryptedMessageV2> {
  const resolvedDeviceId = getActiveUserDeviceId(
    params.userId,
    params.selfDeviceId
  );
  const storageKey = resolveUserDeviceStorageKey(params.userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const idCacheKey = `id:${params.roomId}:${params.serverMessageId}`;
    const entry: CachedDecryptedMessageV2 = {
      cacheKey: idCacheKey,
      roomId: params.roomId,
      messageId: params.serverMessageId,
      clientMsgUid: params.serverMessageId,
      senderId: params.senderId,
      contentType: params.contentType,
      replyToId: params.replyToId ?? null,
      text: params.text,
      imageUrl: params.imageUrl,
      voiceData: params.voiceData,
      gifData: params.gifData,
      stickerData: params.stickerData,
      protocolVersion: 1,
      decryptedAt: new Date().toISOString(),
    };
    const blob = await encryptStoreRecord(
      masterKey,
      'decryptedMessages',
      idCacheKey,
      entry
    );
    const tx = db.transaction(['decryptedMessages'], 'readwrite');
    tx.objectStore('decryptedMessages').put(blob);
    await txDone(tx);
    return entry;
  });
}

export async function decryptRoomMessageV2(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  serverMessageId: string;
  senderId: string;
  senderDeviceId?: number;
  expectedMessageType: ContentTypeV2;
  expectedReplyToId?: string | null;
  expectedPeerIdentityKey?: string | null;
  expectedSenderDeviceIdentityKey?: string | null;
  senderDevices?: UserDeviceInfo[] | null;
  senderRevokedDevices?: RevokedDeviceInfo[] | null;
  envelope: string;
}): Promise<{
  cachedEntry: CachedDecryptedMessageV2 | null;
  decryptionFailed: boolean;
  failureReason?: string;
  peerIdentityKeyFromHeader?: string;
}> {
  const {
    userId,
    selfDeviceId,
    roomId,
    serverMessageId,
    senderId,
    senderDeviceId,
    expectedMessageType,
    expectedReplyToId = null,
    expectedPeerIdentityKey,
    expectedSenderDeviceIdentityKey,
    senderDevices,
    senderRevokedDevices,
    envelope,
  } = params;

  const resolvedSelfDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedSelfDeviceId);

  const isMulti =
    typeof envelope === 'string' && envelope.startsWith(E2EE_V2_MULTI_PREFIX);
  let headerB64 = '';
  let header: RatchetHeaderV2 | null = null;
  let segments: string[] = [];
  let messageUid = '';
  let resolvedSenderDeviceId =
    typeof senderDeviceId === 'number' && senderDeviceId >= 1
      ? Math.floor(senderDeviceId)
      : 1;
  let missingTargetForSelf = false;

  if (isMulti) {
    const multiParsed = parseMultiDeviceEnvelope(envelope);
    if (!multiParsed) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Malformed E2EE v2 multi-device envelope.',
      };
    }
    messageUid = multiParsed.multi.uid;
    if (typeof senderDeviceId !== 'number') {
      resolvedSenderDeviceId = multiParsed.multi.sd || 1;
    }
    const targetEntry =
      multiParsed.multi.targets[`${userId}:${resolvedSelfDeviceId}`];
    if (!targetEntry) {
      missingTargetForSelf = true;
    } else {
      try {
        const hdrBytes = base64ToBytes(targetEntry.h);
        const parsedHdr = JSON.parse(bytesToUtf8(hdrBytes)) as RatchetHeaderV2;
        if (
          !parsedHdr ||
          parsedHdr.v !== 2 ||
          (parsedHdr.t !== 1 && parsedHdr.t !== 3) ||
          parsedHdr.uid !== messageUid
        ) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Invalid target header in E2EE v2 multi-device envelope.',
          };
        }
        headerB64 = targetEntry.h;
        header = parsedHdr;
        segments = multiParsed.attachmentCipherB64
          ? [targetEntry.h, targetEntry.c, multiParsed.attachmentCipherB64]
          : [targetEntry.h, targetEntry.c];
      } catch {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'Malformed target header in E2EE v2 multi-device envelope.',
        };
      }
    }
  } else {
    const parsed = parseRatchetEnvelopeHeader(envelope);
    if (!parsed) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Malformed E2EE v2 envelope.',
      };
    }
    headerB64 = parsed.headerB64;
    header = parsed.header;
    segments = parsed.segments;
    messageUid = parsed.header.uid;
  }

  const sessionStoreKey = getDeviceSessionStoreKey(
    roomId,
    userId,
    senderId,
    resolvedSenderDeviceId
  );

  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    const uidCacheKey = `uid:${roomId}:${messageUid}`;

    // Phase A: Read cache, identity, SPK, OPK, and pairwise session inside lock
    const [rawById, rawByUid, rawIdentity, rawRoomSess, rawSpk, rawOpk] =
      await runIdbRead(
        db,
        ['decryptedMessages', 'identity', 'signedPreKeys', 'oneTimePreKeys', 'sessions'],
        (txRead) => {
          const decStore = txRead.objectStore('decryptedMessages');
          return Promise.all([
            idbGet<EncryptedBlobRecord>(decStore, idCacheKey),
            messageUid
              ? idbGet<EncryptedBlobRecord>(decStore, uidCacheKey)
              : Promise.resolve(undefined),
            idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self'),
            idbGet<EncryptedBlobRecord>(txRead.objectStore('sessions'), sessionStoreKey),
            header && header.t === 3 && typeof header.spk === 'number'
              ? idbGet<EncryptedBlobRecord>(
                  txRead.objectStore('signedPreKeys'),
                  String(header.spk)
                )
              : Promise.resolve(undefined),
            header && header.t === 3 && typeof header.opk === 'number'
              ? idbGet<EncryptedBlobRecord>(
                  txRead.objectStore('oneTimePreKeys'),
                  String(header.opk)
                )
              : Promise.resolve(undefined),
          ]);
        }
      );

    // Check cache first (handles page reloads, own sent messages, synced history, and cross-tab already-decrypted messages)
    const cachedHit = await decryptStoreRecord<CachedDecryptedMessageV2>(
      masterKey,
      'decryptedMessages',
      rawById || rawByUid
    );
    if (cachedHit) {
      if (!rawById && serverMessageId) {
        const aliased: CachedDecryptedMessageV2 = {
          ...cachedHit,
          cacheKey: idCacheKey,
          messageId: serverMessageId,
        };
        const aliasBlob = await encryptStoreRecord(
          masterKey,
          'decryptedMessages',
          idCacheKey,
          aliased
        );
        const txAlias = db.transaction(['decryptedMessages', 'outbox'], 'readwrite');
        txAlias.objectStore('decryptedMessages').put(aliasBlob);
        if (messageUid) {
          txAlias.objectStore('outbox').delete(`${roomId}:${messageUid}`);
        }
        await txDone(txAlias);
        return {
          cachedEntry: aliased,
          decryptionFailed: false,
        };
      }
      return {
        cachedEntry: cachedHit,
        decryptionFailed: false,
      };
    }

    if (missingTargetForSelf || !header) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason:
          senderId === userId
            ? 'Sent from an earlier device state (local cache cleared).'
            : 'Message was not encrypted for this device (linked after message was sent).',
      };
    }

    // If sender is this exact (userId, resolvedSelfDeviceId) and not in local cache, we cannot decrypt our own outbound chain
    if (senderId === userId && resolvedSenderDeviceId === resolvedSelfDeviceId) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Sent from an earlier device state (local cache cleared).',
      };
    }

    const selfIdentity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawIdentity
    );
    if (!selfIdentity) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Local Signal identity missing.',
      };
    }

    let roomRecord = await decryptStoreRecord<RoomSessionRecord>(
      masterKey,
      'sessions',
      rawRoomSess
    );
    if (rawRoomSess && !roomRecord) {
      throw new SignalStorageError(
        'session_decrypt_failed',
        'Existing Double Ratchet session state could not be decrypted. Local ratchet state was preserved untouched.'
      );
    }

    let consumedOpkIdToDelete: string | null = null;
    let targetSession: RatchetSessionState | undefined =
      roomRecord?.sessionsById[header.sid];

    if (!targetSession) {
      if (header.t !== 3 || !header.ik || !header.ek || typeof header.spk !== 'number') {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'No active Double Ratchet session for incoming message.',
        };
      }

      if (
        expectedSenderDeviceIdentityKey &&
        header.ik !== expectedSenderDeviceIdentityKey
      ) {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'Peer identity key mismatch in PreKey message.',
          peerIdentityKeyFromHeader: header.ik,
        };
      }

      if (senderDevices && senderDevices.length > 0) {
        const senderDev = senderDevices.find(
          (d) => (d.device_id || 1) === resolvedSenderDeviceId
        );
        if (
          senderDev &&
          senderDev.device_identity_key &&
          senderDev.device_identity_key !== header.ik
        ) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Peer device identity key mismatch in PreKey message.',
            peerIdentityKeyFromHeader: header.ik,
          };
        }
        if (senderDev && resolvedSenderDeviceId > 1 && expectedPeerIdentityKey) {
          if (
            !verifyDeviceCertificateChain({
              userId: senderId,
              accountIdentityKeyB64: expectedPeerIdentityKey,
              targetDeviceId: resolvedSenderDeviceId,
              targetDeviceIdentityKeyB64: header.ik,
              certificate: senderDev.device_certificate,
              revokedDevices: senderRevokedDevices,
            })
          ) {
            return {
              cachedEntry: null,
              decryptionFailed: true,
              failureReason: 'Untrusted or revoked sender device certificate.',
              peerIdentityKeyFromHeader: header.ik,
            };
          }
        }
      } else if (
        !expectedSenderDeviceIdentityKey &&
        resolvedSenderDeviceId === 1 &&
        senderId !== userId &&
        expectedPeerIdentityKey &&
        header.ik !== expectedPeerIdentityKey
      ) {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'Peer identity key mismatch in PreKey message.',
          peerIdentityKeyFromHeader: header.ik,
        };
      }

      const spkRec = await decryptStoreRecord<SignedPreKeyRecordV2>(
        masterKey,
        'signedPreKeys',
        rawSpk
      );
      if (!spkRec) {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: `Signed PreKey #${header.spk} not found or expired.`,
        };
      }
      let opkRec: OneTimePreKeyRecordV2 | null = null;
      if (typeof header.opk === 'number') {
        opkRec = await decryptStoreRecord<OneTimePreKeyRecordV2>(
          masterKey,
          'oneTimePreKeys',
          rawOpk
        );
        if (!opkRec) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: `One-Time PreKey #${header.opk} already consumed or missing.`,
          };
        }
        consumedOpkIdToDelete = String(header.opk);
      }

      try {
        targetSession = initResponderSessionFromPreKeyHeader({
          roomId,
          selfIdentity,
          peerUserId: senderId,
          header,
          spkRecord: spkRec,
          opkRecord: opkRec,
        });
      } catch (err) {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason:
            err instanceof Error ? err.message : 'X3DH handshake initialization failed.',
        };
      }
    } else if (header.t === 3 && header.ik && header.ek) {
      const expectedSid = computeSessionIdV2(
        roomId,
        header.ik,
        selfIdentity.identityKeyB64,
        header.ek
      );
      if (header.sid !== expectedSid || header.ik !== targetSession.peerIdentityKeyB64) {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'Tampered PreKey header on existing session.',
        };
      }
    }

    let updatedSession: RatchetSessionState;
    let messageKey32: Uint8Array;
    try {
      const stepped = stepRatchetForReceive(targetSession, header);
      updatedSession = stepped.updatedSession;
      messageKey32 = stepped.messageKey32;
    } catch (err) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason:
          err instanceof Error ? err.message : 'Ratchet step failed (replay or out-of-window).',
      };
    }

    const { aesKeyBytes, ivBytes } = deriveMessageAesKeyAndIv(messageKey32);
    const aadBytes = buildMessageAadV2({
      roomId,
      senderId,
      recipientId: userId,
      contentType: expectedMessageType,
      senderIkB64: updatedSession.peerIdentityKeyB64,
      recipientIkB64: selfIdentity.identityKeyB64,
      headerB64,
    });

    let innerPayload: InnerPayloadV2;
    try {
      const ctBytes = base64ToBytes(segments[1]);
      const ptBytes = await aesGcmDecryptBytes(aesKeyBytes, ivBytes, ctBytes, aadBytes);
      innerPayload = JSON.parse(bytesToUtf8(ptBytes)) as InnerPayloadV2;
    } catch {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'AEAD authentication failed (Bad MAC or tampered metadata).',
      };
    }

    if (
      !innerPayload ||
      innerPayload.v !== 2 ||
      innerPayload.roomId !== roomId ||
      innerPayload.senderId !== senderId ||
      innerPayload.contentType !== expectedMessageType
    ) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Inner authenticated metadata mismatch (spoofing attempt blocked).',
      };
    }
    if (
      expectedReplyToId !== null &&
      expectedReplyToId !== undefined &&
      innerPayload.replyToId !== expectedReplyToId
    ) {
      return {
        cachedEntry: null,
        decryptionFailed: true,
        failureReason: 'Inner reply_to_id binding mismatch.',
      };
    }

    const nowIso = new Date().toISOString();
    let cachedEntry: CachedDecryptedMessageV2;

    if (innerPayload.contentType === 'text') {
      cachedEntry = {
        cacheKey: idCacheKey,
        roomId,
        messageId: serverMessageId,
        clientMsgUid: header.uid,
        senderId,
        contentType: 'text',
        replyToId: innerPayload.replyToId,
        text: innerPayload.body,
        protocolVersion: 2,
        decryptedAt: nowIso,
      };
    } else {
      const mediaInner = innerPayload as InnerMediaPayloadV2;
      let rawAttachmentBytes: Uint8Array | null = null;
      if (mediaInner.file) {
        if (segments.length !== 3) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Missing encrypted attachment segment in media envelope.',
          };
        }
        try {
          const attachmentCipherBytes = base64ToBytes(segments[2]);
          const actualShaB64 = bytesToBase64(sha256(attachmentCipherBytes));
          if (actualShaB64 !== mediaInner.file.sha256B64) {
            return {
              cachedEntry: null,
              decryptionFailed: true,
              failureReason: 'Attachment SHA-256 hash mismatch.',
            };
          }
          const fileKey = base64ToBytes(mediaInner.file.keyB64);
          const fileIv = base64ToBytes(mediaInner.file.ivB64);
          const fileAad = utf8ToBytes(
            `HorizonChat-File-v2|${roomId}|${senderId}|${header.uid}|${mediaInner.contentType}`
          );
          rawAttachmentBytes = await aesGcmDecryptBytes(
            fileKey,
            fileIv,
            attachmentCipherBytes,
            fileAad
          );
        } catch {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Attachment AES-GCM decryption failed.',
          };
        }
      }

      if (mediaInner.contentType === 'image') {
        if (!rawAttachmentBytes || !mediaInner.file) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Missing binary image data.',
          };
        }
        const dataUrl = `data:${mediaInner.file.mime};base64,${bytesToBase64(
          rawAttachmentBytes
        )}`;
        if (!SAFE_V2_IMAGE_DATA_URL_RE.test(dataUrl)) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Rejected unsafe image MIME or data URL.',
          };
        }
        cachedEntry = {
          cacheKey: idCacheKey,
          roomId,
          messageId: serverMessageId,
          clientMsgUid: header.uid,
          senderId,
          contentType: 'image',
          replyToId: mediaInner.replyToId,
          text: String(mediaInner.meta.caption || '').slice(0, 2000),
          imageUrl: dataUrl,
          protocolVersion: 2,
          decryptedAt: nowIso,
        };
      } else if (mediaInner.contentType === 'voice') {
        if (!rawAttachmentBytes || !mediaInner.file) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Missing binary voice data.',
          };
        }
        const audioUrl = `data:${mediaInner.file.mime};base64,${bytesToBase64(
          rawAttachmentBytes
        )}`;
        if (!SAFE_V2_AUDIO_DATA_URL_RE.test(audioUrl)) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Rejected unsafe audio MIME or data URL.',
          };
        }
        const rawDur = Number(mediaInner.meta.duration || 1);
        const duration =
          Number.isFinite(rawDur) && rawDur > 0 ? Math.min(rawDur, 600) : 1;
        const waveform = Array.isArray(mediaInner.meta.waveform)
          ? mediaInner.meta.waveform.slice(0, 36).map((n) => {
              const v = Number(n);
              return Number.isFinite(v) ? Math.max(0.12, Math.min(1, v)) : 0.3;
            })
          : [0.4, 0.6, 0.5, 0.8];
        cachedEntry = {
          cacheKey: idCacheKey,
          roomId,
          messageId: serverMessageId,
          clientMsgUid: header.uid,
          senderId,
          contentType: 'voice',
          replyToId: mediaInner.replyToId,
          text: `🎤 Voice message`,
          voiceData: {
            audioUrl,
            duration,
            waveform,
            mimeType: mediaInner.file.mime,
          },
          protocolVersion: 2,
          decryptedAt: nowIso,
        };
      } else if (mediaInner.contentType === 'gif') {
        let gifUrl = mediaInner.meta.gifUrl || '';
        if (rawAttachmentBytes && mediaInner.file) {
          gifUrl = `data:${mediaInner.file.mime};base64,${bytesToBase64(
            rawAttachmentBytes
          )}`;
        }
        if (!gifUrl || !SAFE_V2_GIF_URL_RE.test(gifUrl)) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Rejected unsafe or non-allowlisted GIF URL.',
          };
        }
        const title = String(mediaInner.meta.title || 'GIF').slice(0, 80);
        cachedEntry = {
          cacheKey: idCacheKey,
          roomId,
          messageId: serverMessageId,
          clientMsgUid: header.uid,
          senderId,
          contentType: 'gif',
          replyToId: mediaInner.replyToId,
          text: `🎬 GIF: ${title}`,
          gifData: {
            gifUrl,
            title,
          },
          protocolVersion: 2,
          decryptedAt: nowIso,
        };
      } else {
        let svgDataUrl = mediaInner.meta.svgDataUrl || '';
        if (rawAttachmentBytes && mediaInner.file) {
          svgDataUrl = `data:${mediaInner.file.mime};base64,${bytesToBase64(
            rawAttachmentBytes
          )}`;
        }
        if (!svgDataUrl || !SAFE_V2_STICKER_URL_RE.test(svgDataUrl)) {
          return {
            cachedEntry: null,
            decryptionFailed: true,
            failureReason: 'Rejected unsafe sticker data URL.',
          };
        }
        const label = String(mediaInner.meta.label || 'Sticker').slice(0, 64);
        cachedEntry = {
          cacheKey: idCacheKey,
          roomId,
          messageId: serverMessageId,
          clientMsgUid: header.uid,
          senderId,
          contentType: 'sticker',
          replyToId: mediaInner.replyToId,
          text: `✨ Sticker: ${label}`,
          stickerData: {
            stickerId: String(mediaInner.meta.stickerId || 'custom').slice(
              0,
              48
            ),
            packId: String(mediaInner.meta.packId || 'cosmic').slice(0, 48),
            label,
            svgDataUrl,
            animated: Boolean(mediaInner.meta.animated),
          },
          protocolVersion: 2,
          decryptedAt: nowIso,
        };
      }
    }

    const existingSessionsForPeer: Record<string, RatchetSessionState> =
      roomRecord &&
      roomRecord.peerIdentityKey === updatedSession.peerIdentityKeyB64
        ? { ...roomRecord.sessionsById }
        : {};
    existingSessionsForPeer[updatedSession.sid] = updatedSession;

    const canonicalActiveSid = selectCanonicalActiveSid(
      existingSessionsForPeer,
      updatedSession.sid
    );
    const allSids = Object.keys(existingSessionsForPeer);
    if (allSids.length > MAX_ARCHIVED_SESSIONS + 1) {
      const sortedSids = allSids
        .filter((s) => s !== canonicalActiveSid)
        .sort(
          (a, b) =>
            Date.parse(existingSessionsForPeer[a].updatedAt) -
            Date.parse(existingSessionsForPeer[b].updatedAt)
        );
      while (
        Object.keys(existingSessionsForPeer).length >
          MAX_ARCHIVED_SESSIONS + 1 &&
        sortedSids.length > 0
      ) {
        const evictSid = sortedSids.shift()!;
        delete existingSessionsForPeer[evictSid];
      }
    }

    const updatedRoomRecord: RoomSessionRecord = {
      roomId,
      peerId: senderId,
      peerIdentityKey: updatedSession.peerIdentityKeyB64,
      activeSid: canonicalActiveSid,
      sessionsById: existingSessionsForPeer,
      updatedAt: nowIso,
    };

    const uidEntry: CachedDecryptedMessageV2 = {
      ...cachedEntry,
      cacheKey: uidCacheKey,
    };

    const sessBlob = await encryptStoreRecord(
      masterKey,
      'sessions',
      sessionStoreKey,
      updatedRoomRecord
    );
    const idCacheBlob = await encryptStoreRecord(
      masterKey,
      'decryptedMessages',
      idCacheKey,
      cachedEntry
    );
    const uidCacheBlob = await encryptStoreRecord(
      masterKey,
      'decryptedMessages',
      uidCacheKey,
      uidEntry
    );

    const txWrite = db.transaction(
      ['sessions', 'oneTimePreKeys', 'decryptedMessages'],
      'readwrite'
    );
    txWrite.objectStore('sessions').put(sessBlob);
    if (consumedOpkIdToDelete !== null) {
      txWrite.objectStore('oneTimePreKeys').delete(consumedOpkIdToDelete);
    }
    txWrite.objectStore('decryptedMessages').put(idCacheBlob);
    txWrite.objectStore('decryptedMessages').put(uidCacheBlob);
    await txDone(txWrite);

    broadcastCrossTabEvent({
      type: 'CACHE_UPDATED',
      userId,
      roomId,
      messageId: serverMessageId,
      clientMsgUid: header.uid,
    });

    return {
      cachedEntry,
      decryptionFailed: false,
      peerIdentityKeyFromHeader: updatedSession.peerIdentityKeyB64,
    };
  });
}

// ============================================================================
// Cache Purging (Message Delete, Room Leave, Logout) & Outbox Inspection
// ============================================================================

export async function purgeDeletedMessageFromCacheV2(params: {
  userId: string;
  selfDeviceId?: number;
  roomId: string;
  serverMessageId: string;
  clientMsgUid?: string | null;
}): Promise<void> {
  const { userId, selfDeviceId, roomId, serverMessageId, clientMsgUid } = params;
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);

    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    let resolvedUid = clientMsgUid || null;

    if (!resolvedUid) {
      const raw = await runIdbRead(db, ['decryptedMessages'], (txRead) =>
        idbGet<EncryptedBlobRecord>(
          txRead.objectStore('decryptedMessages'),
          idCacheKey
        )
      );
      const dec = await decryptStoreRecord<CachedDecryptedMessageV2>(
        masterKey,
        'decryptedMessages',
        raw
      );
      if (dec?.clientMsgUid) {
        resolvedUid = dec.clientMsgUid;
      }
    }

    const txWrite = db.transaction(['decryptedMessages', 'outbox'], 'readwrite');
    txWrite.objectStore('decryptedMessages').delete(idCacheKey);
    if (resolvedUid) {
      txWrite
        .objectStore('decryptedMessages')
        .delete(`uid:${roomId}:${resolvedUid}`);
      txWrite.objectStore('outbox').delete(`${roomId}:${resolvedUid}`);
    }
    await txDone(txWrite);
  });
}

/**
 * Purge cached decrypted messages and pending outbox entries for a room
 * while preserving the user's E2EE identity and Double Ratchet session keys.
 */
export async function purgeRoomMessagesCacheV2(
  userId: string,
  roomId: string,
  selfDeviceId?: number
): Promise<void> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const [allDec, allOut] = await runIdbRead(
      db,
      ['decryptedMessages', 'outbox'],
      (txRead) =>
        Promise.all([
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('decryptedMessages')),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('outbox')),
        ])
    );

    const decPrefixId = `id:${roomId}:`;
    const decPrefixUid = `uid:${roomId}:`;
    const outPrefix = `${roomId}:`;

    const txWrite = db.transaction(
      ['decryptedMessages', 'outbox'],
      'readwrite'
    );
    const decStore = txWrite.objectStore('decryptedMessages');
    for (const item of allDec) {
      if (item.id.startsWith(decPrefixId) || item.id.startsWith(decPrefixUid)) {
        decStore.delete(item.id);
      }
    }
    const outStore = txWrite.objectStore('outbox');
    for (const item of allOut) {
      if (item.id.startsWith(outPrefix)) {
        outStore.delete(item.id);
      }
    }
    await txDone(txWrite);
  });
}

export async function purgeRoomStateFromCacheV2(
  userId: string,
  roomId: string,
  selfDeviceId?: number
): Promise<void> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const [allSess, allDec, allOut] = await runIdbRead(
      db,
      ['sessions', 'decryptedMessages', 'outbox'],
      (txRead) =>
        Promise.all([
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('sessions')),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('decryptedMessages')),
          idbGetAll<EncryptedBlobRecord>(txRead.objectStore('outbox')),
        ])
    );

    const decPrefixId = `id:${roomId}:`;
    const decPrefixUid = `uid:${roomId}:`;
    const outPrefix = `${roomId}:`;
    const sessPrefix = `${roomId}:`;

    const txWrite = db.transaction(
      ['sessions', 'decryptedMessages', 'outbox'],
      'readwrite'
    );
    const sessStore = txWrite.objectStore('sessions');
    sessStore.delete(roomId);
    for (const sItem of allSess) {
      if (sItem.id.startsWith(sessPrefix)) {
        sessStore.delete(sItem.id);
      }
    }
    const decStore = txWrite.objectStore('decryptedMessages');
    for (const item of allDec) {
      if (item.id.startsWith(decPrefixId) || item.id.startsWith(decPrefixUid)) {
        decStore.delete(item.id);
      }
    }
    const outStore = txWrite.objectStore('outbox');
    for (const item of allOut) {
      if (item.id.startsWith(outPrefix)) {
        outStore.delete(item.id);
      }
    }
    await txDone(txWrite);
  });
}

export async function purgeAllUserSignalStateV2(
  userId: string,
  selfDeviceId?: number
): Promise<void> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  activeDeviceIdByUser.delete(userId);
  return withUserCryptoLock(storageKey, async () => {
    const existingDb = openDbConnections.get(storageKey);
    if (existingDb) {
      existingDb.close();
      openDbConnections.delete(storageKey);
    }
    fallbackMemoryMasterKeys.delete(storageKey);
    const ch = activeChannels.get(userId);
    if (ch) {
      try {
        ch.close();
      } catch {
        // ignore
      }
      activeChannels.delete(userId);
    }

    await new Promise<void>((resolve) => {
      const req = indexedDB.deleteDatabase(`${IDB_PREFIX}${storageKey}`);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    });

    try {
      const keysToRemove: string[] = [];
      for (let i = 0; i < window.localStorage.length; i++) {
        const k = window.localStorage.key(i);
        if (k && k.startsWith('horizonchat_') && k.includes(userId)) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        window.localStorage.removeItem(k);
      }
    } catch {
      // Ignore storage errors
    }
  });
}

export async function getPendingOutboxEntriesV2(
  userId: string,
  roomId?: string,
  selfDeviceId?: number
): Promise<OutboxEntryV2[]> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const allBlobs = await runIdbRead(db, ['outbox'], (tx) =>
      idbGetAll<EncryptedBlobRecord>(tx.objectStore('outbox'))
    );

    const entries: OutboxEntryV2[] = [];
    for (const b of allBlobs) {
      if (roomId && !b.id.startsWith(`${roomId}:`)) continue;
      const dec = await decryptStoreRecord<OutboxEntryV2>(masterKey, 'outbox', b);
      if (dec) entries.push(dec);
    }
    return entries.sort(
      (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt)
    );
  });
}

export async function getRoomSessionInspectionV2(
  userId: string,
  roomId: string,
  options?: {
    selfDeviceId?: number;
    targetUserId?: string;
    targetDeviceId?: number;
  }
): Promise<RoomSessionRecord | null> {
  const resolvedDeviceId = getActiveUserDeviceId(userId, options?.selfDeviceId);
  const storageKey = resolveUserDeviceStorageKey(userId, resolvedDeviceId);
  const sessionKey =
    options?.targetUserId && options?.targetDeviceId
      ? getDeviceSessionStoreKey(
          roomId,
          userId,
          options.targetUserId,
          options.targetDeviceId
        )
      : roomId;
  return withUserCryptoLock(storageKey, async () => {
    const db = await openUserSignalDb(storageKey);
    const masterKey = await getOrCreateStorageMasterKey(db, storageKey);
    const raw = await runIdbRead(db, ['sessions'], (tx) =>
      idbGet<EncryptedBlobRecord>(tx.objectStore('sessions'), sessionKey)
    );
    return decryptStoreRecord<RoomSessionRecord>(masterKey, 'sessions', raw);
  });
}
