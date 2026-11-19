import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

export const E2EE_V2_PREFIX = 'e2ee:v2:';

const SAFE_V2_IMAGE_DATA_URL_RE =
  /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

const SAFE_V2_AUDIO_DATA_URL_RE =
  /^data:audio\/(webm|ogg|wav|mp4|mpeg);base64,[A-Za-z0-9+/=]+$/;

const SAFE_V2_GIF_URL_RE =
  /^(data:image\/gif;base64,[A-Za-z0-9+/=]+|https:\/\/(media|media1|c)\.tenor\.com\/[A-Za-z0-9/_.-]+)$/;

const SAFE_V2_STICKER_URL_RE =
  /^data:image\/(svg\+xml|png|webp|gif);base64,[A-Za-z0-9+/=]+$/;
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
  signed_prekey_id: number;
  signed_prekey: string;
  signed_prekey_signature: string;
  one_time_prekeys: OneTimePreKeyPublic[];
  force_identity_reset?: boolean;
}

export interface PeerPreKeyBundle {
  user_id: string;
  registration_id: number;
  identity_key: string;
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
  registrationId: number;
  ikDhPrivB64: string;
  ikDhPubB64: string;
  ikSigPrivB64: string;
  ikSigPubB64: string;
  identityKeyB64: string; // 64B (ikDhPub || ikSigPub)
  currentSpkId: number;
  nextOpkId: number;
  createdAt: string;
  spkUpdatedAt: string;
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
    const transcript = buildSpkSignatureTranscript(userId, spkId, ikBytes, spkBytes);
    const sigPub = ikBytes.slice(32, 64);
    return ed25519.verify(sigBytes, transcript, sigPub);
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

  const isPreKeyMsg =
    next.initiatorUserId === next.selfUserId && !next.hasReceivedPeerReply;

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

  const skipKeyId = `${header.dh}:${header.n}`;
  const skipped = next.skippedMessageKeys[skipKeyId];
  if (skipped) {
    delete next.skippedMessageKeys[skipKeyId];
    if (next.initiatorUserId === next.selfUserId && header.t === 1) {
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

    if (
      next.initiatorUserId === next.selfUserId &&
      !next.hasReceivedPeerReply &&
      header.t === 3
    ) {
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

  if (next.initiatorUserId === next.selfUserId) {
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
  const winningInitiatorId =
    compareBytesLex(selfBuf, peerBuf) <= 0
      ? sample.selfUserId
      : sample.peerUserId;

  const winningSessions = candidates
    .filter((s) => s.initiatorUserId === winningInitiatorId)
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
 */
export async function withUserCryptoLock<T>(
  userId: string,
  task: () => Promise<T>
): Promise<T> {
  const lockKey = `horizonchat_crypto_lock_${userId}`;
  const prev = inProcessQueues.get(lockKey) ?? Promise.resolve();

  const runWithBrowserLock = async (): Promise<T> => {
    const nav =
      typeof navigator !== 'undefined'
        ? (navigator as unknown as {
            locks?: {
              request: <R>(
                name: string,
                options: { mode: 'exclusive' },
                cb: () => Promise<R>
              ) => Promise<R>;
            };
          })
        : undefined;

    if (nav?.locks?.request) {
      return nav.locks.request(lockKey, { mode: 'exclusive' }, task);
    }
    return task();
  };

  const nextPromise = prev.then(runWithBrowserLock, runWithBrowserLock);
  inProcessQueues.set(
    lockKey,
    nextPromise.then(
      () => undefined,
      () => undefined
    )
  );
  return nextPromise;
}

interface EncryptedBlobRecord {
  id: string;
  ivB64: string;
  ctB64: string;
}

const openDbConnections = new Map<string, IDBDatabase>();
const fallbackMemoryMasterKeys = new Map<string, CryptoKey>();

function openUserSignalDb(userId: string): Promise<IDBDatabase> {
  const existing = openDbConnections.get(userId);
  if (existing) {
    return Promise.resolve(existing);
  }
  return new Promise((resolve, reject) => {
    const dbName = `${IDB_PREFIX}${userId}`;
    const req = indexedDB.open(dbName, IDB_VERSION);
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
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => {
        db.close();
        openDbConnections.delete(userId);
      };
      openDbConnections.set(userId, db);
      resolve(db);
    };
    req.onerror = () => reject(req.error || new Error('Failed to open Signal IndexedDB.'));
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

function txDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('IndexedDB transaction error'));
    tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
  });
}

async function getOrCreateStorageMasterKey(
  db: IDBDatabase,
  userId: string
): Promise<CryptoKey> {
  try {
    const tx = db.transaction(['keystore'], 'readonly');
    const existing = await idbGet<{ id: string; key?: CryptoKey; rawB64?: string }>(
      tx.objectStore('keystore'),
      'master'
    );
    await txDone(tx);
    if (existing?.key && typeof existing.key === 'object' && 'type' in existing.key) {
      return existing.key;
    }
    if (existing?.rawB64) {
      const rawBytes = base64ToBytes(existing.rawB64);
      return window.crypto.subtle.importKey(
        'raw',
        rawBytes.buffer as ArrayBuffer,
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );
    }
  } catch {
    // Proceed to generate
  }

  const memKey = fallbackMemoryMasterKeys.get(userId);
  if (memKey) return memKey;

  // Generate non-extractable WebCrypto AES-256-GCM master key
  try {
    const masterKey = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const txW = db.transaction(['keystore'], 'readwrite');
    txW.objectStore('keystore').put({ id: 'master', key: masterKey });
    await txDone(txW);
    fallbackMemoryMasterKeys.set(userId, masterKey);
    return masterKey;
  } catch {
    // Fallback for test environments whose structured clone rejects CryptoKey objects
    const rawKey = window.crypto.getRandomValues(new Uint8Array(32));
    const rawB64 = bytesToBase64(rawKey);
    const imported = await window.crypto.subtle.importKey(
      'raw',
      rawKey.buffer as ArrayBuffer,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    try {
      const txW = db.transaction(['keystore'], 'readwrite');
      txW.objectStore('keystore').put({ id: 'master', rawB64 });
      await txDone(txW);
    } catch {
      // Keep in memory if IDB write fails
    }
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
    serverIdentityKey?: string | null;
    remainingServerOpks?: number;
  }
): Promise<{
  identity: IdentityRecordV2;
  uploadPayload: PreKeyBundleUploadPayload | null;
  identityWasReset: boolean;
}> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    // Phase A: Read current identity, SPKs, and OPKs
    const txRead = db.transaction(
      ['identity', 'signedPreKeys', 'oneTimePreKeys'],
      'readonly'
    );
    const rawIdentityBlob = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('identity'),
      'self'
    );
    const rawSpkBlobs = await idbGetAll<EncryptedBlobRecord>(
      txRead.objectStore('signedPreKeys')
    );
    const rawOpkBlobs = await idbGetAll<EncryptedBlobRecord>(
      txRead.objectStore('oneTimePreKeys')
    );
    await txDone(txRead);

    // Phase B: Decrypt & compute in memory
    let identity = await decryptStoreRecord<IdentityRecordV2>(
      masterKey,
      'identity',
      rawIdentityBlob
    );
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

    if (!identity) {
      // Generate fresh Identity Key + SPK #1 + 50 OPKs
      if (options?.serverIdentityKey) {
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

      identity = {
        userId,
        registrationId,
        ikDhPrivB64: bytesToBase64(ikDh.secretKey),
        ikDhPubB64: bytesToBase64(ikDh.publicKey),
        ikSigPrivB64: bytesToBase64(ikSig.secretKey),
        ikSigPubB64: bytesToBase64(ikSig.publicKey),
        identityKeyB64: bytesToBase64(ikPub64),
        currentSpkId: spkId,
        nextOpkId,
        createdAt: nowIso,
        spkUpdatedAt: nowIso,
      };
      needsUpload = true;
    } else {
      if (
        options?.serverIdentityKey &&
        options.serverIdentityKey !== identity.identityKeyB64
      ) {
        forceIdentityReset = true;
        needsUpload = true;
      } else if (!options?.serverIdentityKey) {
        needsUpload = true;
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
      ? {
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
  });
}

export async function rotateSignedPreKeyNow(
  userId: string
): Promise<PreKeyBundleUploadPayload> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    const txRead = db.transaction(['identity', 'signedPreKeys'], 'readonly');
    const rawId = await idbGet<EncryptedBlobRecord>(txRead.objectStore('identity'), 'self');
    const rawSpks = await idbGetAll<EncryptedBlobRecord>(
      txRead.objectStore('signedPreKeys')
    );
    await txDone(txRead);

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
// High-Level Encrypt & Decrypt Operations (Text + Binary Media + Outbox + Cache)
// ============================================================================

export function parseRatchetEnvelopeHeader(envelope: string): {
  headerB64: string;
  header: RatchetHeaderV2;
  segments: string[];
} | null {
  if (typeof envelope !== 'string' || !envelope.startsWith(E2EE_V2_PREFIX)) {
    return null;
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
  peerIdentityKey: string
): Promise<boolean> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);
    const tx = db.transaction(['sessions'], 'readonly');
    const raw = await idbGet<EncryptedBlobRecord>(tx.objectStore('sessions'), roomId);
    await txDone(tx);
    const rec = await decryptStoreRecord<RoomSessionRecord>(
      masterKey,
      'sessions',
      raw
    );
    if (!rec || rec.peerIdentityKey !== peerIdentityKey) return false;
    return Boolean(rec.activeSid && rec.sessionsById[rec.activeSid]);
  });
}

export async function encryptRoomMessageV2(params: {
  userId: string;
  roomId: string;
  peerId: string;
  peerIdentityKey: string;
  peerBundleIfNoSession?: PeerPreKeyBundle | null;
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
    roomId,
    peerId,
    peerIdentityKey,
    peerBundleIfNoSession,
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

  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    // Phase A: Read identity, room session, and existing outbox entry
    const outboxKey = `${roomId}:${clientMsgUid}`;
    const uidCacheKey = `uid:${roomId}:${clientMsgUid}`;
    const txRead = db.transaction(
      ['identity', 'sessions', 'outbox', 'decryptedMessages'],
      'readonly'
    );
    const rawIdentity = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('identity'),
      'self'
    );
    const rawRoomSess = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('sessions'),
      roomId
    );
    const rawOutbox = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('outbox'),
      outboxKey
    );
    const rawCached = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('decryptedMessages'),
      uidCacheKey
    );
    await txDone(txRead);

    // Check if this clientMsgUid was already encrypted in the outbox (crash-safe retry!)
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

    let roomRecord = await decryptStoreRecord<RoomSessionRecord>(
      masterKey,
      'sessions',
      rawRoomSess
    );

    if (
      !roomRecord ||
      roomRecord.peerIdentityKey !== peerIdentityKey ||
      forceNewSessionFromBundle ||
      !roomRecord.activeSid ||
      !roomRecord.sessionsById[roomRecord.activeSid]
    ) {
      if (!peerBundleIfNoSession) {
        throw new Error('PEER_BUNDLE_REQUIRED');
      }
      if (peerBundleIfNoSession.identity_key !== peerIdentityKey) {
        throw new Error('Peer bundle identity key does not match expected peer identity key.');
      }
      const newSession = initInitiatorSessionFromBundle({
        roomId,
        selfIdentity,
        peerBundle: peerBundleIfNoSession,
      });

      const preservedSessions: Record<string, RatchetSessionState> =
        roomRecord && roomRecord.peerIdentityKey === peerIdentityKey
          ? { ...roomRecord.sessionsById }
          : {};
      preservedSessions[newSession.sid] = newSession;

      roomRecord = {
        roomId,
        peerId,
        peerIdentityKey,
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
      recipientId: peerId,
      contentType,
      senderIkB64: selfIdentity.identityKeyB64,
      recipientIkB64: peerIdentityKey,
      headerB64,
    });

    const { aesKeyBytes, ivBytes } = deriveMessageAesKeyAndIv(messageKey32);
    const nowIso = new Date().toISOString();

    let envelope: string;
    if (contentType === 'text') {
      const innerText: InnerTextPayloadV2 = {
        v: 2,
        roomId,
        senderId: userId,
        contentType: 'text',
        replyToId,
        ts: nowIso,
        body: textBody,
      };
      const ctBytes = await aesGcmEncryptBytes(
        aesKeyBytes,
        ivBytes,
        utf8ToBytes(JSON.stringify(innerText)),
        aadBytes
      );
      envelope = `${E2EE_V2_PREFIX}${headerB64}.${bytesToBase64(ctBytes)}`;
    } else {
      let fileDescriptor: MediaFileDescriptorV2 | null = null;
      let attachmentCipherB64: string | null = null;

      if (rawAttachmentBytes && rawAttachmentBytes.byteLength > 0) {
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

      const innerMedia: InnerMediaPayloadV2 = {
        v: 2,
        roomId,
        senderId: userId,
        contentType,
        replyToId,
        ts: nowIso,
        file: fileDescriptor,
        meta: mediaMeta,
      };
      const wrappedDescBytes = await aesGcmEncryptBytes(
        aesKeyBytes,
        ivBytes,
        utf8ToBytes(JSON.stringify(innerMedia)),
        aadBytes
      );
      if (attachmentCipherB64) {
        envelope = `${E2EE_V2_PREFIX}${headerB64}.${bytesToBase64(
          wrappedDescBytes
        )}.${attachmentCipherB64}`;
      } else {
        envelope = `${E2EE_V2_PREFIX}${headerB64}.${bytesToBase64(
          wrappedDescBytes
        )}`;
      }
    }

    const updatedSessionsById: Record<string, RatchetSessionState> = {
      ...roomRecord.sessionsById,
      [updatedSession.sid]: updatedSession,
    };
    const updatedRoomRecord: RoomSessionRecord = {
      ...roomRecord,
      sessionsById: updatedSessionsById,
      updatedAt: nowIso,
    };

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

    const roomSessBlob = await encryptStoreRecord(
      masterKey,
      'sessions',
      roomId,
      updatedRoomRecord
    );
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

    // Phase C: Synchronous single-tick IndexedDB write transaction
    const txWrite = db.transaction(
      ['sessions', 'decryptedMessages', 'outbox'],
      'readwrite'
    );
    txWrite.objectStore('sessions').put(roomSessBlob);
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
      header,
      cachedEntry,
    };
  });
}

export async function acknowledgeSentMessageV2(params: {
  userId: string;
  roomId: string;
  clientMsgUid: string;
  serverMessageId: string;
}): Promise<void> {
  const { userId, roomId, clientMsgUid, serverMessageId } = params;
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    const uidCacheKey = `uid:${roomId}:${clientMsgUid}`;
    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    const outboxKey = `${roomId}:${clientMsgUid}`;

    const txRead = db.transaction(['decryptedMessages'], 'readonly');
    const rawUidBlob = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('decryptedMessages'),
      uidCacheKey
    );
    await txDone(txRead);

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
  roomId: string;
  serverMessageId?: string | null;
  clientMsgUid?: string | null;
}): Promise<CachedDecryptedMessageV2 | null> {
  const { userId, roomId, serverMessageId, clientMsgUid } = params;
  const db = await openUserSignalDb(userId);
  const masterKey = await getOrCreateStorageMasterKey(db, userId);

  const tx = db.transaction(['decryptedMessages'], 'readonly');
  const store = tx.objectStore('decryptedMessages');
  let rawBlob: EncryptedBlobRecord | undefined;
  if (serverMessageId) {
    rawBlob = await idbGet<EncryptedBlobRecord>(
      store,
      `id:${roomId}:${serverMessageId}`
    );
  }
  if (!rawBlob && clientMsgUid) {
    rawBlob = await idbGet<EncryptedBlobRecord>(
      store,
      `uid:${roomId}:${clientMsgUid}`
    );
  }
  await txDone(tx);
  return decryptStoreRecord<CachedDecryptedMessageV2>(
    masterKey,
    'decryptedMessages',
    rawBlob
  );
}

export async function cacheLegacyV1DecryptedMessage(params: {
  userId: string;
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
  return withUserCryptoLock(params.userId, async () => {
    const db = await openUserSignalDb(params.userId);
    const masterKey = await getOrCreateStorageMasterKey(db, params.userId);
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
  roomId: string;
  serverMessageId: string;
  senderId: string;
  expectedMessageType: ContentTypeV2;
  expectedReplyToId?: string | null;
  expectedPeerIdentityKey?: string | null;
  envelope: string;
}): Promise<{
  cachedEntry: CachedDecryptedMessageV2 | null;
  decryptionFailed: boolean;
  failureReason?: string;
  peerIdentityKeyFromHeader?: string;
}> {
  const {
    userId,
    roomId,
    serverMessageId,
    senderId,
    expectedMessageType,
    expectedReplyToId = null,
    expectedPeerIdentityKey,
    envelope,
  } = params;

  const parsed = parseRatchetEnvelopeHeader(envelope);
  if (!parsed) {
    return {
      cachedEntry: null,
      decryptionFailed: true,
      failureReason: 'Malformed E2EE v2 envelope.',
    };
  }
  const { headerB64, header, segments } = parsed;

  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    const uidCacheKey = `uid:${roomId}:${header.uid}`;

    // Phase A: Read cache, identity, SPK, OPK, and room session inside lock
    const txRead = db.transaction(
      ['decryptedMessages', 'identity', 'signedPreKeys', 'oneTimePreKeys', 'sessions'],
      'readonly'
    );
    const decStore = txRead.objectStore('decryptedMessages');
    const rawById = await idbGet<EncryptedBlobRecord>(decStore, idCacheKey);
    const rawByUid = !rawById
      ? await idbGet<EncryptedBlobRecord>(decStore, uidCacheKey)
      : undefined;
    const rawIdentity = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('identity'),
      'self'
    );
    const rawRoomSess = await idbGet<EncryptedBlobRecord>(
      txRead.objectStore('sessions'),
      roomId
    );
    const rawSpk =
      header.t === 3 && typeof header.spk === 'number'
        ? await idbGet<EncryptedBlobRecord>(
            txRead.objectStore('signedPreKeys'),
            String(header.spk)
          )
        : undefined;
    const rawOpk =
      header.t === 3 && typeof header.opk === 'number'
        ? await idbGet<EncryptedBlobRecord>(
            txRead.objectStore('oneTimePreKeys'),
            String(header.opk)
          )
        : undefined;
    await txDone(txRead);

    // Check cache first (handles page reloads, own sent messages, and cross-tab already-decrypted messages)
    const cachedHit = await decryptStoreRecord<CachedDecryptedMessageV2>(
      masterKey,
      'decryptedMessages',
      rawById || rawByUid
    );
    if (cachedHit) {
      // If matched by uid (e.g. own sent message on history load), alias to serverMessageId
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
        txAlias.objectStore('outbox').delete(`${roomId}:${header.uid}`);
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

    // If sender is currentUserId and message was not in local cache, we cannot decrypt outbound ciphertext with our receiving chain
    if (senderId === userId) {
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

    let consumedOpkIdToDelete: string | null = null;
    let targetSession: RatchetSessionState | undefined =
      roomRecord?.sessionsById[header.sid];

    // CRITICAL REQUIREMENT #4:
    // Only initialize X3DH responder session if `sessionsById[header.sid]` does NOT already exist!
    // Repeated `t: 3` messages on the same `header.sid` reuse `targetSession` directly.
    if (!targetSession) {
      if (header.t !== 3 || !header.ik || !header.ek || typeof header.spk !== 'number') {
        return {
          cachedEntry: null,
          decryptionFailed: true,
          failureReason: 'No active Double Ratchet session for incoming message.',
        };
      }
      if (expectedPeerIdentityKey && header.ik !== expectedPeerIdentityKey) {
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
      // Verify header.sid consistency on repeated t:3 messages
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

    // Advance receiving ratchet for this message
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

    // Verify inner authenticated metadata bindings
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

    // Update RoomSessionRecord and run deterministic Glare convergence (`selectCanonicalActiveSid`)
    const existingSessionsForPeer: Record<string, RatchetSessionState> =
      roomRecord &&
      roomRecord.peerIdentityKey === updatedSession.peerIdentityKeyB64
        ? { ...roomRecord.sessionsById }
        : {};
    existingSessionsForPeer[updatedSession.sid] = updatedSession;

    // Prune oldest archived sessions if > MAX_ARCHIVED_SESSIONS + 1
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
      roomId,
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

    // Phase C: Single synchronous IndexedDB write transaction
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
  roomId: string;
  serverMessageId: string;
  clientMsgUid?: string | null;
}): Promise<void> {
  const { userId, roomId, serverMessageId, clientMsgUid } = params;
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);

    const idCacheKey = `id:${roomId}:${serverMessageId}`;
    let resolvedUid = clientMsgUid || null;

    if (!resolvedUid) {
      const txRead = db.transaction(['decryptedMessages'], 'readonly');
      const raw = await idbGet<EncryptedBlobRecord>(
        txRead.objectStore('decryptedMessages'),
        idCacheKey
      );
      await txDone(txRead);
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

export async function purgeRoomStateFromCacheV2(
  userId: string,
  roomId: string
): Promise<void> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const txRead = db.transaction(['decryptedMessages', 'outbox'], 'readonly');
    const allDec = await idbGetAll<EncryptedBlobRecord>(
      txRead.objectStore('decryptedMessages')
    );
    const allOut = await idbGetAll<EncryptedBlobRecord>(
      txRead.objectStore('outbox')
    );
    await txDone(txRead);

    const decPrefixId = `id:${roomId}:`;
    const decPrefixUid = `uid:${roomId}:`;
    const outPrefix = `${roomId}:`;

    const txWrite = db.transaction(
      ['sessions', 'decryptedMessages', 'outbox'],
      'readwrite'
    );
    txWrite.objectStore('sessions').delete(roomId);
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

export async function purgeAllUserSignalStateV2(userId: string): Promise<void> {
  return withUserCryptoLock(userId, async () => {
    const existingDb = openDbConnections.get(userId);
    if (existingDb) {
      existingDb.close();
      openDbConnections.delete(userId);
    }
    fallbackMemoryMasterKeys.delete(userId);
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
      const req = indexedDB.deleteDatabase(`${IDB_PREFIX}${userId}`);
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
  roomId?: string
): Promise<OutboxEntryV2[]> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);
    const tx = db.transaction(['outbox'], 'readonly');
    const allBlobs = await idbGetAll<EncryptedBlobRecord>(tx.objectStore('outbox'));
    await txDone(tx);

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
  roomId: string
): Promise<RoomSessionRecord | null> {
  return withUserCryptoLock(userId, async () => {
    const db = await openUserSignalDb(userId);
    const masterKey = await getOrCreateStorageMasterKey(db, userId);
    const tx = db.transaction(['sessions'], 'readonly');
    const raw = await idbGet<EncryptedBlobRecord>(tx.objectStore('sessions'), roomId);
    await txDone(tx);
    return decryptStoreRecord<RoomSessionRecord>(masterKey, 'sessions', raw);
  });
}
