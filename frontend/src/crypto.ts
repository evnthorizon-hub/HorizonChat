import {
  E2EE_V2_PREFIX,
  computeSafetyNumberV2,
  isValidV2IdentityKeyBase64,
} from './signalProtocol';

export * from './signalProtocol';

const E2EE_STORAGE_PREFIX = 'horizonchat_e2ee_keypair_';
const PEER_TRUST_STORAGE_PREFIX = 'horizonchat_peer_trust_';
const E2EE_ENVELOPE_PREFIX = 'e2ee:v1:';
const HKDF_SALT = new TextEncoder().encode('HorizonChat-E2EE-v1');

export interface DeviceIdentityKeys {
  privateKey: CryptoKey;
  publicKeyBase64: string;
}

export interface DecryptedMessageResult {
  text: string;
  imageUrl?: string;
  isEncrypted: boolean;
  decryptionFailed: boolean;
}

const SAFE_IMAGE_DATA_URL_RE =
  /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

const SAFE_AUDIO_DATA_URL_RE =
  /^data:audio\/(webm|ogg|wav|mp4|mpeg);base64,[A-Za-z0-9+/=]+$/;

// Restrict GIF URLs strictly to inline base64 data URLs or official Tenor CDN media hosts
// to prevent arbitrary third-party tracking pixels from deanonymizing user IPs.
const SAFE_GIF_URL_RE =
  /^(data:image\/gif;base64,[A-Za-z0-9+/=]+|https:\/\/(media|media1|c)\.tenor\.com\/[A-Za-z0-9/_.-]+)$/;

// Standard 27-byte ASN.1 DER SubjectPublicKeyInfo header for uncompressed P-256 (prime256v1) ECDH public key
const ECDH_P256_SPKI_PREFIX = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  0x04,
]);

export function isValidEcdhP256PublicKeySpki(publicKeyBase64: string): boolean {
  if (typeof publicKeyBase64 !== 'string') return false;
  const cleaned = publicKeyBase64.trim();
  if (cleaned.length < 120 || cleaned.length > 132) return false;
  try {
    const raw = base64ToBytes(cleaned);
    if (raw.byteLength !== 91) return false;
    for (let i = 0; i < ECDH_P256_SPKI_PREFIX.byteLength; i++) {
      if (raw[i] !== ECDH_P256_SPKI_PREFIX[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function isValidImageMagicBytes(
  bytes: Uint8Array,
  mimeType: string
): boolean {
  if (bytes.byteLength < 12) return false;
  const mime = mimeType.toLowerCase();
  if (mime === 'image/png') {
    return (
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47
    );
  }
  if (mime === 'image/jpeg') {
    return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  }
  if (mime === 'image/gif') {
    return (
      bytes[0] === 0x47 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x38
    );
  }
  if (mime === 'image/webp') {
    return (
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50
    );
  }
  return false;
}

export function isValidAudioMagicBytes(
  bytes: Uint8Array,
  mimeType: string
): boolean {
  if (bytes.byteLength < 12) return false;
  const mime = mimeType.toLowerCase().split(';')[0].trim();
  if (mime === 'audio/wav') {
    return (
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x41 &&
      bytes[10] === 0x56 &&
      bytes[11] === 0x45
    );
  }
  if (mime === 'audio/webm') {
    return (
      bytes[0] === 0x1a &&
      bytes[1] === 0x45 &&
      bytes[2] === 0xdf &&
      bytes[3] === 0xa3
    );
  }
  if (mime === 'audio/ogg') {
    return (
      bytes[0] === 0x4f &&
      bytes[1] === 0x67 &&
      bytes[2] === 0x67 &&
      bytes[3] === 0x53
    );
  }
  if (mime === 'audio/mp4' || mime === 'audio/mpeg') {
    return bytes.byteLength >= 16;
  }
  return false;
}

export function generateSynthesizedWavBytes(durationSec: number): {
  bytes: Uint8Array;
  waveform: number[];
  duration: number;
} {
  const clampedDuration = Math.max(0.5, Math.min(durationSec, 30));
  const sampleRate = 8000;
  const numSamples = Math.floor(sampleRate * clampedDuration);
  const dataSize = numSamples * 2;
  const buffer = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buffer);

  const writeStr = (offset: number, str: string) => {
    for (let i = 0; i < str.length; i++) {
      view.setUint8(offset + i, str.charCodeAt(i));
    }
  };

  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + dataSize, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true); // PCM chunk size
  view.setUint16(20, 1, true); // PCM format
  view.setUint16(22, 1, true); // Mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, 'data');
  view.setUint32(40, dataSize, true);

  const bars = 24;
  const waveform: number[] = [];
  for (let b = 0; b < bars; b++) {
    const val = 0.25 + 0.65 * Math.abs(Math.sin((b / bars) * Math.PI * 2.5));
    waveform.push(Number(val.toFixed(2)));
  }

  for (let i = 0; i < numSamples; i++) {
    const t = i / sampleRate;
    const envelope = Math.sin((Math.PI * i) / numSamples);
    const sample =
      Math.sin(2 * Math.PI * 440 * t) * 0.35 * envelope +
      Math.sin(2 * Math.PI * 554.37 * t) * 0.2 * envelope;
    const pcm = Math.max(-1, Math.min(1, sample));
    view.setInt16(44 + i * 2, Math.floor(pcm * 32767), true);
  }

  return {
    bytes: new Uint8Array(buffer),
    waveform,
    duration: Number(clampedDuration.toFixed(1)),
  };
}

export function parseDecryptedImagePayload(decryptedText: string): {
  imageUrl: string | null;
  caption: string;
} {
  try {
    const parsed = JSON.parse(decryptedText) as {
      type?: string;
      dataUrl?: string;
      caption?: string;
    };
    if (
      parsed &&
      parsed.type === 'image' &&
      typeof parsed.dataUrl === 'string' &&
      SAFE_IMAGE_DATA_URL_RE.test(parsed.dataUrl)
    ) {
      return {
        imageUrl: parsed.dataUrl,
        caption:
          typeof parsed.caption === 'string'
            ? parsed.caption.slice(0, 2000)
            : '',
      };
    }
  } catch {
    // Not a JSON image payload
  }
  if (SAFE_IMAGE_DATA_URL_RE.test(decryptedText.trim())) {
    return { imageUrl: decryptedText.trim(), caption: '' };
  }
  return { imageUrl: null, caption: '' };
}

export function parseDecryptedVoicePayload(decryptedText: string): {
  audioUrl: string;
  duration: number;
  waveform: number[];
} | null {
  try {
    const parsed = JSON.parse(decryptedText) as {
      type?: string;
      dataUrl?: string;
      duration?: number;
      waveform?: unknown[];
    };
    if (
      parsed &&
      parsed.type === 'voice' &&
      typeof parsed.dataUrl === 'string' &&
      SAFE_AUDIO_DATA_URL_RE.test(parsed.dataUrl)
    ) {
      const duration =
        typeof parsed.duration === 'number' &&
        Number.isFinite(parsed.duration) &&
        parsed.duration > 0
          ? Math.min(parsed.duration, 600)
          : 1;
      const rawWave = Array.isArray(parsed.waveform) ? parsed.waveform : [];
      const waveform =
        rawWave.length > 0
          ? rawWave.slice(0, 36).map((n) => {
              const v = Number(n);
              return Number.isFinite(v) ? Math.max(0.12, Math.min(1, v)) : 0.3;
            })
          : Array.from({ length: 24 }, (_, i) =>
              Number((0.25 + 0.5 * Math.abs(Math.sin(i * 0.5))).toFixed(2))
            );
      return {
        audioUrl: parsed.dataUrl,
        duration,
        waveform,
      };
    }
  } catch {
    // Invalid JSON
  }
  return null;
}

export function parseDecryptedGifPayload(decryptedText: string): {
  gifUrl: string;
  title: string;
} | null {
  try {
    const parsed = JSON.parse(decryptedText) as {
      type?: string;
      gifUrl?: string;
      title?: string;
    };
    if (
      parsed &&
      parsed.type === 'gif' &&
      typeof parsed.gifUrl === 'string' &&
      SAFE_GIF_URL_RE.test(parsed.gifUrl)
    ) {
      return {
        gifUrl: parsed.gifUrl,
        title:
          typeof parsed.title === 'string'
            ? parsed.title.slice(0, 80)
            : 'Animated GIF',
      };
    }
  } catch {
    // Invalid JSON
  }
  return null;
}

export interface StickerDefinition {
  id: string;
  packId: 'cosmic' | 'cyber' | 'vibes';
  packName: string;
  label: string;
  animated: boolean;
  svgDataUrl: string;
}

function makeSvgDataUrl(svg: string): string {
  return `data:image/svg+xml;base64,${btoa(svg)}`;
}

export const STICKER_CATALOG: StickerDefinition[] = [
  {
    id: 'cosmic-rocket',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    label: 'Warp Rocket',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><defs><linearGradient id="g1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#c084fc"/><stop offset="100%" stop-color="#ec4899"/></linearGradient></defs><circle cx="60" cy="60" r="52" fill="#1b1035" stroke="#a855f7" stroke-width="3"/><g><animateTransform attributeName="transform" type="translate" values="0,2;0,-4;0,2" dur="1.4s" repeatCount="indefinite"/><path d="M60 22 C75 40 78 65 72 80 L48 80 C42 65 45 40 60 22 Z" fill="url(#g1)"/><circle cx="60" cy="52" r="9" fill="#0b0714" stroke="#f3e8ff" stroke-width="2"/><polygon points="52,80 60,102 68,80" fill="#f59e0b"><animate attributeName="opacity" values="1;0.4;1" dur="0.4s" repeatCount="indefinite"/></polygon></g></svg>`
    ),
  },
  {
    id: 'cosmic-planet',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    label: 'Ringed Saturn',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#170e2e" stroke="#8b5cf6" stroke-width="3"/><circle cx="60" cy="60" r="24" fill="#9333ea"/><ellipse cx="60" cy="60" rx="44" ry="12" fill="none" stroke="#e879f9" stroke-width="4" transform="rotate(-18 60 60)"><animateTransform attributeName="transform" type="rotate" values="-18 60 60;-12 60 60;-18 60 60" dur="2.2s" repeatCount="indefinite"/></ellipse></svg>`
    ),
  },
  {
    id: 'cosmic-nebula',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    label: 'Pulsar Star',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#140c28" stroke="#c084fc" stroke-width="3"/><g><animateTransform attributeName="transform" type="rotate" from="0 60 60" to="360 60 60" dur="6s" repeatCount="indefinite"/><polygon points="60,16 71,46 102,46 76,65 86,96 60,77 34,96 44,65 18,46 49,46" fill="#d946ef" stroke="#f5d0fe" stroke-width="2"/></g></svg>`
    ),
  },
  {
    id: 'cyber-shield',
    packId: 'cyber',
    packName: 'Cyber Signals',
    label: 'E2EE Verified Shield',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#0f172a" stroke="#34d399" stroke-width="3"/><path d="M60 22 L90 34 V58 C90 79 76 94 60 100 C44 94 30 79 30 58 V34 Z" fill="#065f46" stroke="#6ee7b7" stroke-width="3"><animate attributeName="opacity" values="0.85;1;0.85" dur="1.5s" repeatCount="indefinite"/></path><path d="M46 60 L56 70 L76 48" fill="none" stroke="#ffffff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>`
    ),
  },
  {
    id: 'cyber-heart',
    packId: 'cyber',
    packName: 'Cyber Signals',
    label: 'Neon Heart',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1e0b28" stroke="#f43f5e" stroke-width="3"/><g><animateTransform attributeName="transform" type="scale" values="1;1.08;1" additive="sum" dur="1s" repeatCount="indefinite"/><path d="M60 92 C60 92 26 70 26 45 C26 32 37 24 48 28 C54 30 58 35 60 40 C62 35 66 30 72 28 C83 24 94 32 94 45 C94 70 60 92 60 92 Z" fill="#f43f5e" stroke="#fda4af" stroke-width="3"/></g></svg>`
    ),
  },
  {
    id: 'cyber-zap',
    packId: 'cyber',
    packName: 'Cyber Signals',
    label: 'Hyper Zap',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#17102e" stroke="#facc15" stroke-width="3"/><polygon points="66,18 34,66 58,66 52,102 86,52 62,52" fill="#facc15" stroke="#fef08a" stroke-width="2"><animate attributeName="opacity" values="1;0.55;1" dur="0.7s" repeatCount="indefinite"/></polygon></svg>`
    ),
  },
  {
    id: 'vibes-party',
    packId: 'vibes',
    packName: 'Night Vibes',
    label: 'Supernova Party',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1b0f2e" stroke="#ec4899" stroke-width="3"/><circle cx="60" cy="60" r="22" fill="#a855f7"><animate attributeName="r" values="18;26;18" dur="1.3s" repeatCount="indefinite"/></circle><circle cx="34" cy="36" r="5" fill="#f472b6"/><circle cx="86" cy="34" r="6" fill="#38bdf8"/><circle cx="32" cy="84" r="6" fill="#facc15"/><circle cx="88" cy="82" r="5" fill="#4ade80"/></svg>`
    ),
  },
  {
    id: 'vibes-fire',
    packId: 'vibes',
    packName: 'Night Vibes',
    label: 'Plasma Flame',
    animated: true,
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1c0d26" stroke="#f97316" stroke-width="3"/><path d="M60 20 C78 42 90 58 84 78 C80 92 68 100 60 100 C52 100 40 92 36 78 C30 58 42 42 60 20 Z" fill="#f97316"><animate attributeName="opacity" values="0.85;1;0.85" dur="0.9s" repeatCount="indefinite"/></path><path d="M60 46 C70 60 74 70 70 84 C68 92 64 96 60 96 C56 96 52 92 50 84 C46 70 50 60 60 46 Z" fill="#fde047"/></svg>`
    ),
  },
];

export function getStickerById(stickerId: string): StickerDefinition | null {
  return STICKER_CATALOG.find((s) => s.id === stickerId) || null;
}

export interface EmojiCatalogItem {
  emoji: string;
  name: string;
  category: 'smileys' | 'hearts' | 'cosmic' | 'objects';
  keywords: string[];
}

export const RECENT_EMOJIS_STORAGE_KEY = 'horizonchat_recent_emojis';

export const EMOJI_CATALOG: EmojiCatalogItem[] = [
  { emoji: '😀', name: 'grinning face', category: 'smileys', keywords: ['smile', 'happy', 'joy'] },
  { emoji: '😂', name: 'tears of joy', category: 'smileys', keywords: ['laugh', 'lol', 'funny'] },
  { emoji: '😍', name: 'heart eyes', category: 'smileys', keywords: ['love', 'crush', 'adore'] },
  { emoji: '😎', name: 'sunglasses cool', category: 'smileys', keywords: ['cool', 'chill', ' shades'] },
  { emoji: '🥳', name: 'partying face', category: 'smileys', keywords: ['party', 'celebrate', 'birthday'] },
  { emoji: '🤔', name: 'thinking face', category: 'smileys', keywords: ['think', 'hmm', 'wonder'] },
  { emoji: '🤯', name: 'exploding head', category: 'smileys', keywords: ['mind blown', 'shock', 'wow'] },
  { emoji: '👍', name: 'thumbs up', category: 'smileys', keywords: ['like', 'approve', 'yes', 'ok'] },
  { emoji: '🙌', name: 'raising hands', category: 'smileys', keywords: ['praise', 'hooray', 'celebrate'] },
  { emoji: '👏', name: 'clapping hands', category: 'smileys', keywords: ['applause', 'bravo', 'clap'] },
  { emoji: '❤️', name: 'red heart', category: 'hearts', keywords: ['love', 'heart', 'romance'] },
  { emoji: '💜', name: 'purple heart', category: 'hearts', keywords: ['love', 'purple', 'horizon'] },
  { emoji: '🔥', name: 'fire flame', category: 'hearts', keywords: ['hot', 'lit', 'burn', 'fire'] },
  { emoji: '✨', name: 'sparkles', category: 'hearts', keywords: ['magic', 'shine', 'stars'] },
  { emoji: '⚡', name: 'high voltage zap', category: 'hearts', keywords: ['lightning', 'bolt', 'energy'] },
  { emoji: '🎉', name: 'party popper', category: 'hearts', keywords: ['celebrate', 'confetti', 'tada'] },
  { emoji: '💯', name: 'hundred points', category: 'hearts', keywords: ['100', 'perfect', 'score'] },
  { emoji: '🚀', name: 'rocket launch', category: 'cosmic', keywords: ['space', 'ship', 'launch', 'fast'] },
  { emoji: '🛸', name: 'flying saucer ufo', category: 'cosmic', keywords: ['alien', 'space', 'ufo'] },
  { emoji: '🪐', name: 'ringed planet saturn', category: 'cosmic', keywords: ['planet', 'space', 'cosmos'] },
  { emoji: '🌌', name: 'milky way galaxy', category: 'cosmic', keywords: ['galaxy', 'nebula', 'stars'] },
  { emoji: '🌙', name: 'crescent moon', category: 'cosmic', keywords: ['night', 'moon', 'sleep'] },
  { emoji: '🌟', name: 'glowing star', category: 'cosmic', keywords: ['star', 'bright', 'shine'] },
  { emoji: '👽', name: 'alien monster', category: 'cosmic', keywords: ['et', 'ufo', 'extraterrestrial'] },
  { emoji: '🔒', name: 'locked padlock', category: 'objects', keywords: ['security', 'e2ee', 'encrypt', 'lock'] },
  { emoji: '🛡️', name: 'shield', category: 'objects', keywords: ['protect', 'security', 'verify'] },
  { emoji: '🔑', name: 'key', category: 'objects', keywords: ['crypto', 'secret', 'unlock'] },
  { emoji: '📡', name: 'satellite antenna', category: 'objects', keywords: ['signal', 'radio', 'broadcast'] },
  { emoji: '🎧', name: 'headphone', category: 'objects', keywords: ['music', 'audio', 'voice'] },
  { emoji: '📷', name: 'camera', category: 'objects', keywords: ['photo', 'image', 'picture'] },
  { emoji: '🏆', name: 'trophy', category: 'objects', keywords: ['win', 'champion', 'award'] },
];

export interface GifSearchResultItem {
  id: string;
  title: string;
  gifUrl: string;
  previewUrl: string;
  tags: string[];
}

// Valid compact animated/colorful GIF binary data URLs for offline/fallback & instant preview
const BUILTIN_GIF_LIBRARY: GifSearchResultItem[] = [
  {
    id: 'gif-cosmic-warp',
    title: 'Cosmic Warp Speed',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///8zMzJmZmWZmZjMzMwAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM2GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyWw6nwkAOw==',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///8zMzJmZmWZmZjMzMwAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM2GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyWw6nwkAOw==',
    tags: ['cosmic', 'warp', 'space', 'rocket', 'stars', 'trending'],
  },
  {
    id: 'gif-neon-pulse',
    title: 'Neon Purple Pulse',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP8A/8wA/5kA/2YA/zMA/wAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP8A/8wA/5kA/2YA/zMA/wAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    tags: ['neon', 'purple', 'pulse', 'vibe', 'party', 'trending'],
  },
  {
    id: 'gif-star-celebrate',
    title: 'Supernova Celebration',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP//AP/MAP+ZAP9mAP8zAP8AAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM0GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyUwAADs=',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP//AP/MAP+ZAP9mAP8zAP8AAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM0GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyUwAADs=',
    tags: ['celebrate', 'party', 'star', 'happy', 'yes', 'trending'],
  },
  {
    id: 'gif-cyber-wave',
    title: 'Cyber Signal Wave',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///wD//wDM/wCZ/wBm/wAz/wAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///wD//wDM/wCZ/wBm/wAz/wAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    tags: ['wave', 'hello', 'hi', 'cyber', 'signal', 'trending'],
  },
];

/**
 * Search GIFs using Tenor API (when VITE_TENOR_API_KEY is configured) or curated library fallback.
 * PRIVACY GUARANTEE: Only the sanitized search query string is sent to the provider.
 * No session token, user identity, room metadata, or encryption keys are ever transmitted.
 */
export async function searchGifsFromProvider(
  query: string
): Promise<GifSearchResultItem[]> {
  const cleanQuery = query.trim().toLowerCase().slice(0, 48);
  const tenorKey = (
    (import.meta as unknown as { env?: Record<string, string> }).env
      ?.VITE_TENOR_API_KEY || ''
  ).trim();

  if (tenorKey) {
    try {
      const endpoint = cleanQuery
        ? `https://tenor.googleapis.com/v2/search?q=${encodeURIComponent(
            cleanQuery
          )}&key=${encodeURIComponent(tenorKey)}&limit=8&media_filter=gif,tinygif`
        : `https://tenor.googleapis.com/v2/featured?key=${encodeURIComponent(
            tenorKey
          )}&limit=8&media_filter=gif,tinygif`;
      const res = await fetch(endpoint, {
        method: 'GET',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      });
      if (res.ok) {
        const data = (await res.json()) as {
          results?: Array<{
            id: string;
            content_description?: string;
            media_formats?: {
              gif?: { url?: string };
              tinygif?: { url?: string };
            };
          }>;
        };
        const items: GifSearchResultItem[] = [];
        for (const r of data.results || []) {
          const gifUrl =
            r.media_formats?.tinygif?.url || r.media_formats?.gif?.url;
          if (gifUrl && SAFE_GIF_URL_RE.test(gifUrl)) {
            items.push({
              id: r.id,
              title: r.content_description || 'Tenor GIF',
              gifUrl,
              previewUrl: gifUrl,
              tags: [],
            });
          }
        }
        if (items.length > 0) return items;
      }
    } catch {
      // Fall back to built-in curated GIF library if offline or provider unreachable
    }
  }

  if (!cleanQuery) {
    return BUILTIN_GIF_LIBRARY;
  }

  const matched = BUILTIN_GIF_LIBRARY.filter(
    (item) =>
      item.title.toLowerCase().includes(cleanQuery) ||
      item.tags.some((t) => t.includes(cleanQuery))
  );
  return matched.length > 0 ? matched : BUILTIN_GIF_LIBRARY;
}

export function parseDecryptedStickerPayload(decryptedText: string): {
  stickerId: string;
  packId: string;
  label: string;
  svgDataUrl: string;
  animated: boolean;
} | null {
  try {
    const parsed = JSON.parse(decryptedText) as {
      type?: string;
      stickerId?: string;
      packId?: string;
      label?: string;
      svgDataUrl?: string;
      animated?: boolean;
    };
    if (
      parsed &&
      parsed.type === 'sticker' &&
      typeof parsed.stickerId === 'string'
    ) {
      const catalogSticker = getStickerById(parsed.stickerId);
      if (catalogSticker) {
        return {
          stickerId: catalogSticker.id,
          packId: catalogSticker.packId,
          label: catalogSticker.label,
          svgDataUrl: catalogSticker.svgDataUrl,
          animated: catalogSticker.animated,
        };
      }
      if (
        typeof parsed.svgDataUrl === 'string' &&
        SAFE_IMAGE_DATA_URL_RE.test(parsed.svgDataUrl)
      ) {
        return {
          stickerId: parsed.stickerId.slice(0, 48),
          packId: String(parsed.packId || 'custom').slice(0, 48),
          label: String(parsed.label || 'Sticker').slice(0, 64),
          svgDataUrl: parsed.svgDataUrl,
          animated: Boolean(parsed.animated),
        };
      }
    }
  } catch {
    // Invalid JSON
  }
  return null;
}

export interface StoredPeerTrustRecord {
  peerId: string;
  publicKeyBase64: string;
  fingerprint: string;
  verified: boolean;
  updatedAt: string;
  minProtocolVersion?: 1 | 2;
  identityKeyV2?: string | null;
  safetyNumber60?: string | null;
  v2UpgradedAt?: string | null;
  upgradedFromV1Verified?: boolean;
}

export interface PeerTrustEvaluation {
  status: 'unverified' | 'verified' | 'key_changed';
  verified: boolean;
  keyChanged: boolean;
  previouslyVerified: boolean;
  currentFingerprint: string;
  previousFingerprint: string | null;
  minProtocolVersion?: 1 | 2;
  safetyNumber60?: string | null;
  upgradedFromV1Verified?: boolean;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function dataUrlToRawBytes(dataUrl: string): {
  mimeType: string;
  bytes: Uint8Array;
} | null {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:')) {
    return null;
  }
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx < 0) return null;
  const header = dataUrl.slice(5, commaIdx);
  const b64Part = dataUrl.slice(commaIdx + 1);
  const semiIdx = header.indexOf(';');
  const mimeType = (semiIdx >= 0 ? header.slice(0, semiIdx) : header).trim();
  if (!header.includes('base64')) return null;
  try {
    return {
      mimeType: mimeType || 'application/octet-stream',
      bytes: base64ToBytes(b64Part),
    };
  } catch {
    return null;
  }
}

export function isEncryptedEnvelope(content: string): boolean {
  return (
    typeof content === 'string' &&
    (content.startsWith(E2EE_ENVELOPE_PREFIX) ||
      content.startsWith(E2EE_V2_PREFIX))
  );
}

export function isEncryptedEnvelopeV2(content: string): boolean {
  return typeof content === 'string' && content.startsWith(E2EE_V2_PREFIX);
}

export function isEncryptedEnvelopeV1(content: string): boolean {
  return typeof content === 'string' && content.startsWith(E2EE_ENVELOPE_PREFIX);
}

export function getE2eeStorageKey(userId: string): string {
  return `${E2EE_STORAGE_PREFIX}${userId}`;
}

export function getPeerTrustStorageKey(
  currentUserId: string,
  roomId: string,
  peerId: string
): string {
  return `${PEER_TRUST_STORAGE_PREFIX}${currentUserId}:${roomId}:${peerId}`;
}

/**
 * Generate a stable, human-readable SHA-256 fingerprint from a base64 SPKI ECDH public key
 * or 64-byte E2EE v2 Identity Key.
 * Formats the 32-byte SHA-256 digest as 16 uppercase 4-hex-character blocks separated by spaces.
 */
export async function computePublicKeyFingerprint(
  publicKeyBase64: string
): Promise<string> {
  const spkiBytes = base64ToBytes(publicKeyBase64.trim());
  const digestBuffer = await window.crypto.subtle.digest(
    'SHA-256',
    spkiBytes.buffer as ArrayBuffer
  );
  const hashBytes = new Uint8Array(digestBuffer);
  const hex = Array.from(hashBytes)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
  const blocks: string[] = [];
  for (let i = 0; i < hex.length; i += 4) {
    blocks.push(hex.slice(i, i + 4));
  }
  return blocks.join(' ');
}

/**
 * Evaluate a peer's public key (v1 ECDH P-256 SPKI or v2 64-byte Signal Identity Key)
 * against locally stored trust records, enforcing monotonic v1 -> v2 downgrade protection.
 */
export async function evaluatePeerKeyTrust(
  currentUserId: string,
  roomId: string,
  peerId: string,
  peerPublicKeyBase64: string,
  options?: {
    selfIdentityKeyV2?: string | null;
    peerIdentityKeyV2?: string | null;
  }
): Promise<PeerTrustEvaluation> {
  const peerIkV2 = options?.peerIdentityKeyV2?.trim() || null;
  const selfIkV2 = options?.selfIdentityKeyV2?.trim() || null;
  const normalizedPeerKey = (peerIkV2 || peerPublicKeyBase64 || '').trim();

  const isV2Key = isValidV2IdentityKeyBase64(normalizedPeerKey);
  const isV1Key = !isV2Key && isValidEcdhP256PublicKeySpki(normalizedPeerKey);
  if (!isV2Key && !isV1Key) {
    throw new Error('Invalid peer public key.');
  }

  let currentFingerprint: string;
  let safetyNumber60: string | null = null;
  if (isV2Key && selfIkV2 && isValidV2IdentityKeyBase64(selfIkV2)) {
    const sn = computeSafetyNumberV2(
      currentUserId,
      selfIkV2,
      peerId,
      normalizedPeerKey
    );
    currentFingerprint = sn.hexFingerprint;
    safetyNumber60 = sn.numeric60;
  } else {
    currentFingerprint = await computePublicKeyFingerprint(normalizedPeerKey);
  }

  const storageKey = getPeerTrustStorageKey(currentUserId, roomId, peerId);
  let raw: string | null = null;
  try {
    raw = window.localStorage.getItem(storageKey);
  } catch {
    raw = null;
  }

  const nowIso = new Date().toISOString();

  if (raw !== null) {
    try {
      const record = JSON.parse(raw) as StoredPeerTrustRecord;
      if (
        !record ||
        typeof record.publicKeyBase64 !== 'string' ||
        !record.publicKeyBase64.trim()
      ) {
        return {
          status: 'key_changed',
          verified: false,
          keyChanged: true,
          previouslyVerified: false,
          currentFingerprint,
          previousFingerprint: null,
          minProtocolVersion: isV2Key ? 2 : 1,
          safetyNumber60,
        };
      }

      const prevMinVer = record.minProtocolVersion || (record.identityKeyV2 ? 2 : 1);

      // Downgrade check: if peer was previously pinned at v2, reject fallback to v1
      if (prevMinVer === 2 && !isV2Key) {
        return {
          status: 'key_changed',
          verified: false,
          keyChanged: true,
          previouslyVerified: Boolean(record.verified),
          currentFingerprint,
          previousFingerprint: record.fingerprint || null,
          minProtocolVersion: 2,
          safetyNumber60: null,
        };
      }

      // Seamless v1 -> v2 upgrade: peer previously only had a v1 key and now publishes their first v2 Identity Key
      if (
        prevMinVer === 1 &&
        !record.identityKeyV2 &&
        isV2Key
      ) {
        const wasV1Verified = Boolean(record.verified);
        const upgradedRecord: StoredPeerTrustRecord = {
          peerId,
          publicKeyBase64: normalizedPeerKey,
          fingerprint: currentFingerprint,
          verified: false, // Reset verification on v1->v2 upgrade with explicit notice
          updatedAt: nowIso,
          minProtocolVersion: 2,
          identityKeyV2: normalizedPeerKey,
          safetyNumber60,
          v2UpgradedAt: nowIso,
          upgradedFromV1Verified: wasV1Verified,
        };
        try {
          window.localStorage.setItem(storageKey, JSON.stringify(upgradedRecord));
        } catch {
          // ignore
        }
        return {
          status: 'unverified',
          verified: false,
          keyChanged: false,
          previouslyVerified: wasV1Verified,
          currentFingerprint,
          previousFingerprint: null,
          minProtocolVersion: 2,
          safetyNumber60,
          upgradedFromV1Verified: wasV1Verified,
        };
      }

      const expectedStoredKey =
        isV2Key && record.identityKeyV2
          ? record.identityKeyV2.trim()
          : record.publicKeyBase64.trim();

      if (expectedStoredKey === normalizedPeerKey) {
        // Refresh safetyNumber60 / fingerprint if selfIkV2 became available
        if (safetyNumber60 && record.safetyNumber60 !== safetyNumber60) {
          const refreshed: StoredPeerTrustRecord = {
            ...record,
            fingerprint: currentFingerprint,
            safetyNumber60,
          };
          try {
            window.localStorage.setItem(storageKey, JSON.stringify(refreshed));
          } catch {
            // ignore
          }
        }
        return {
          status: record.verified ? 'verified' : 'unverified',
          verified: Boolean(record.verified),
          keyChanged: false,
          previouslyVerified: Boolean(record.verified),
          currentFingerprint,
          previousFingerprint: null,
          minProtocolVersion: isV2Key ? 2 : prevMinVer,
          safetyNumber60: safetyNumber60 || record.safetyNumber60 || null,
          upgradedFromV1Verified: Boolean(record.upgradedFromV1Verified),
        };
      }

      // Key changed! Do NOT overwrite record automatically.
      return {
        status: 'key_changed',
        verified: false,
        keyChanged: true,
        previouslyVerified: Boolean(record.verified),
        currentFingerprint,
        previousFingerprint: record.fingerprint || null,
        minProtocolVersion: isV2Key ? 2 : prevMinVer,
        safetyNumber60,
      };
    } catch {
      return {
        status: 'key_changed',
        verified: false,
        keyChanged: true,
        previouslyVerified: false,
        currentFingerprint,
        previousFingerprint: null,
        minProtocolVersion: isV2Key ? 2 : 1,
        safetyNumber60,
      };
    }
  }

  // First time seeing this peer's key in this room: store initial unverified pin
  const initialRecord: StoredPeerTrustRecord = {
    peerId,
    publicKeyBase64: normalizedPeerKey,
    fingerprint: currentFingerprint,
    verified: false,
    updatedAt: nowIso,
    minProtocolVersion: isV2Key ? 2 : 1,
    identityKeyV2: isV2Key ? normalizedPeerKey : null,
    safetyNumber60,
    v2UpgradedAt: isV2Key ? nowIso : null,
  };
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(initialRecord));
  } catch {
    // Ignore storage quota errors
  }

  return {
    status: 'unverified',
    verified: false,
    keyChanged: false,
    previouslyVerified: false,
    currentFingerprint,
    previousFingerprint: null,
    minProtocolVersion: isV2Key ? 2 : 1,
    safetyNumber60,
  };
}

/**
 * Explicitly mark a peer's current public key as verified (or unverified),
 * or accept a changed public key after user confirmation.
 */
export async function setPeerKeyTrustDecision(
  currentUserId: string,
  roomId: string,
  peerId: string,
  peerPublicKeyBase64: string,
  verified: boolean,
  options?: {
    selfIdentityKeyV2?: string | null;
    peerIdentityKeyV2?: string | null;
  }
): Promise<PeerTrustEvaluation> {
  const peerIkV2 = options?.peerIdentityKeyV2?.trim() || null;
  const selfIkV2 = options?.selfIdentityKeyV2?.trim() || null;
  const normalizedPeerKey = (peerIkV2 || peerPublicKeyBase64 || '').trim();

  const isV2Key = isValidV2IdentityKeyBase64(normalizedPeerKey);
  const isV1Key = !isV2Key && isValidEcdhP256PublicKeySpki(normalizedPeerKey);
  if (!isV2Key && !isV1Key) {
    throw new Error('Invalid peer public key.');
  }

  let currentFingerprint: string;
  let safetyNumber60: string | null = null;
  if (isV2Key && selfIkV2 && isValidV2IdentityKeyBase64(selfIkV2)) {
    const sn = computeSafetyNumberV2(
      currentUserId,
      selfIkV2,
      peerId,
      normalizedPeerKey
    );
    currentFingerprint = sn.hexFingerprint;
    safetyNumber60 = sn.numeric60;
  } else {
    currentFingerprint = await computePublicKeyFingerprint(normalizedPeerKey);
  }

  const storageKey = getPeerTrustStorageKey(currentUserId, roomId, peerId);
  let prevMinVer: 1 | 2 = isV2Key ? 2 : 1;
  let v2UpgradedAt: string | null = isV2Key ? new Date().toISOString() : null;
  try {
    const existingRaw = window.localStorage.getItem(storageKey);
    if (existingRaw) {
      const parsed = JSON.parse(existingRaw) as StoredPeerTrustRecord;
      if (parsed.minProtocolVersion === 2) {
        prevMinVer = 2;
      }
      if (parsed.v2UpgradedAt) {
        v2UpgradedAt = parsed.v2UpgradedAt;
      }
    }
  } catch {
    // ignore
  }

  const updatedRecord: StoredPeerTrustRecord = {
    peerId,
    publicKeyBase64: normalizedPeerKey,
    fingerprint: currentFingerprint,
    verified,
    updatedAt: new Date().toISOString(),
    minProtocolVersion: isV2Key ? 2 : prevMinVer,
    identityKeyV2: isV2Key ? normalizedPeerKey : null,
    safetyNumber60,
    v2UpgradedAt,
    upgradedFromV1Verified: false,
  };

  try {
    window.localStorage.setItem(storageKey, JSON.stringify(updatedRecord));
  } catch {
    // Ignore storage errors
  }

  return {
    status: verified ? 'verified' : 'unverified',
    verified,
    keyChanged: false,
    previouslyVerified: verified,
    currentFingerprint,
    previousFingerprint: null,
    minProtocolVersion: updatedRecord.minProtocolVersion,
    safetyNumber60,
  };
}

export function getPeerMinProtocolVersion(
  currentUserId: string,
  roomId: string,
  peerId: string
): 1 | 2 {
  const storageKey = getPeerTrustStorageKey(currentUserId, roomId, peerId);
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return 1;
    const record = JSON.parse(raw) as StoredPeerTrustRecord;
    return record?.minProtocolVersion === 2 || Boolean(record?.identityKeyV2)
      ? 2
      : 1;
  } catch {
    return 1;
  }
}

export function getPeerV2UpgradeTimestamp(
  currentUserId: string,
  roomId: string,
  peerId: string
): string | null {
  const storageKey = getPeerTrustStorageKey(currentUserId, roomId, peerId);
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return null;
    const record = JSON.parse(raw) as StoredPeerTrustRecord;
    return record?.v2UpgradedAt || null;
  } catch {
    return null;
  }
}

export async function getOrCreateDeviceKeyPair(
  userId: string
): Promise<DeviceIdentityKeys> {
  const storageKey = getE2eeStorageKey(userId);
  try {
    const rawStored = window.localStorage.getItem(storageKey);
    if (rawStored) {
      const parsed = JSON.parse(rawStored) as {
        privateJwk?: JsonWebKey;
        publicKeyBase64?: string;
      };
      if (parsed.privateJwk && parsed.publicKeyBase64) {
        const privateKey = await window.crypto.subtle.importKey(
          'jwk',
          parsed.privateJwk,
          { name: 'ECDH', namedCurve: 'P-256' },
          false,
          ['deriveKey', 'deriveBits']
        );
        return {
          privateKey,
          publicKeyBase64: parsed.publicKeyBase64,
        };
      }
    }
  } catch {
    // Regenerate if local storage entry was corrupted
  }

  const keyPair = await window.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveKey', 'deriveBits']
  );

  const privateJwk = await window.crypto.subtle.exportKey(
    'jwk',
    keyPair.privateKey
  );
  const spkiBuffer = await window.crypto.subtle.exportKey(
    'spki',
    keyPair.publicKey
  );
  const publicKeyBase64 = bytesToBase64(new Uint8Array(spkiBuffer));

  try {
    window.localStorage.setItem(
      storageKey,
      JSON.stringify({ privateJwk, publicKeyBase64 })
    );
  } catch {
    // Ignore quota errors in restricted environments
  }

  // Re-import private key as non-extractable in memory
  const nonExtractablePrivate = await window.crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveKey', 'deriveBits']
  );

  return {
    privateKey: nonExtractablePrivate,
    publicKeyBase64,
  };
}

export async function deriveSharedRoomKey(
  privateKey: CryptoKey,
  peerPublicKeyBase64: string,
  roomId: string
): Promise<CryptoKey> {
  const normalizedPeerKey = peerPublicKeyBase64.trim();
  if (!isValidEcdhP256PublicKeySpki(normalizedPeerKey)) {
    throw new Error('Invalid peer ECDH P-256 SPKI public key.');
  }
  const peerSpkiBytes = base64ToBytes(normalizedPeerKey);
  const peerPublicKey = await window.crypto.subtle.importKey(
    'spki',
    peerSpkiBytes.buffer as ArrayBuffer,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await window.crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256
  );

  const hkdfBaseKey = await window.crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: HKDF_SALT,
      info: new TextEncoder().encode(roomId),
    },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptMessageContent(
  roomKey: CryptoKey,
  plaintext: string,
  roomId: string
): Promise<string> {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encodedPlaintext = new TextEncoder().encode(plaintext);
  const aad = new TextEncoder().encode(roomId);

  const cipherBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as unknown as BufferSource,
      additionalData: aad as unknown as BufferSource,
    },
    roomKey,
    encodedPlaintext as unknown as BufferSource
  );

  const ivB64 = bytesToBase64(iv);
  const cipherB64 = bytesToBase64(new Uint8Array(cipherBuffer));
  return `${E2EE_ENVELOPE_PREFIX}${ivB64}:${cipherB64}`;
}

export async function decryptMessageContent(
  roomKey: CryptoKey | null,
  rawContent: string,
  roomId: string
): Promise<DecryptedMessageResult> {
  if (!isEncryptedEnvelope(rawContent)) {
    return {
      text: rawContent,
      isEncrypted: false,
      decryptionFailed: false,
    };
  }

  if (!roomKey) {
    return {
      text: '🔒 Encrypted message (missing encryption key)',
      isEncrypted: true,
      decryptionFailed: true,
    };
  }

  const body = rawContent.slice(E2EE_ENVELOPE_PREFIX.length);
  const sepIndex = body.indexOf(':');
  if (sepIndex <= 0 || sepIndex === body.length - 1) {
    return {
      text: '🔒 Encrypted message (malformed payload)',
      isEncrypted: true,
      decryptionFailed: true,
    };
  }

  const ivB64 = body.slice(0, sepIndex);
  const cipherB64 = body.slice(sepIndex + 1);

  try {
    const iv = base64ToBytes(ivB64);
    const cipherBytes = base64ToBytes(cipherB64);
    const aad = new TextEncoder().encode(roomId);

    const decryptedBuffer = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as unknown as BufferSource,
        additionalData: aad as unknown as BufferSource,
      },
      roomKey,
      cipherBytes as unknown as BufferSource
    );

    const decoded = new TextDecoder().decode(decryptedBuffer);
    return {
      text: decoded,
      isEncrypted: true,
      decryptionFailed: false,
    };
  } catch {
    return {
      text: '🔒 Encrypted message (decryption failed — invalid or mismatched key)',
      isEncrypted: true,
      decryptionFailed: true,
    };
  }
}
