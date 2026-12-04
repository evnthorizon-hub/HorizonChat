export type StickerCategoryId =
  | 'reactions'
  | 'emotions'
  | 'greetings'
  | 'celebrations'
  | 'love'
  | 'animals'
  | 'memes'
  | 'everyday';

export type StickerPackId =
  | 'noto-animated'
  | 'fluent-3d'
  | 'cosmic'
  | 'cyber'
  | 'vibes';

export interface StickerPackManifest {
  id: StickerPackId;
  name: string;
  shortLabel: string;
  description: string;
  license: string;
  sourceUrl: string;
  animated: boolean;
}

export interface StickerDefinition {
  id: string;
  packId: StickerPackId;
  packName: string;
  category: StickerCategoryId;
  label: string;
  tags: string[];
  animated: boolean;
  mimeType: 'image/webp' | 'image/png' | 'image/svg+xml';
  /**
   * Primary visual URL (local bundled `/stickers/...` path or inline `data:image/svg+xml;base64,...`).
   * Named `svgDataUrl` for full backward compatibility with existing E2EE sticker payloads.
   */
  svgDataUrl: string;
  license: string;
}

export const RECENT_STICKERS_STORAGE_KEY = 'horizonchat_recent_stickers_v1';
export const FAVORITE_STICKERS_STORAGE_KEY = 'horizonchat_favorite_stickers_v1';

export const STICKER_CATEGORIES: Array<{
  id: StickerCategoryId;
  label: string;
  icon: string;
}> = [
  { id: 'reactions', label: 'Reactions', icon: '🔥' },
  { id: 'emotions', label: 'Emotions', icon: '😂' },
  { id: 'greetings', label: 'Greetings', icon: '👋' },
  { id: 'celebrations', label: 'Celebrations', icon: '🎉' },
  { id: 'love', label: 'Love', icon: '💜' },
  { id: 'animals', label: 'Animals', icon: '🦊' },
  { id: 'memes', label: 'Memes', icon: '🍿' },
  { id: 'everyday', label: 'Everyday', icon: '☕' },
];

export const STICKER_PACKS: StickerPackManifest[] = [
  {
    id: 'noto-animated',
    name: 'Noto Animated',
    shortLabel: 'Animated',
    description: 'Smooth looping animated WebP stickers by Google Noto Emoji',
    license: 'CC BY 4.0',
    sourceUrl: 'https://github.com/googlefonts/noto-emoji-animation',
    animated: true,
  },
  {
    id: 'fluent-3d',
    name: 'Fluent 3D',
    shortLabel: 'Fluent 3D',
    description: 'Expressive 3D transparent stickers from Microsoft Fluent Emoji',
    license: 'MIT',
    sourceUrl: 'https://github.com/microsoft/fluentui-emoji',
    animated: false,
  },
  {
    id: 'cosmic',
    name: 'Cosmic Voyagers',
    shortLabel: 'Cosmic',
    description: 'Original animated HorizonChat space emblems',
    license: 'MIT',
    sourceUrl: 'https://github.com/horizonchat',
    animated: true,
  },
  {
    id: 'cyber',
    name: 'Cyber Signals',
    shortLabel: 'Cyber',
    description: 'Original E2EE security & neon signal badges',
    license: 'MIT',
    sourceUrl: 'https://github.com/horizonchat',
    animated: true,
  },
  {
    id: 'vibes',
    name: 'Night Vibes',
    shortLabel: 'Vibes',
    description: 'Original neon party & plasma stickers',
    license: 'MIT',
    sourceUrl: 'https://github.com/horizonchat',
    animated: true,
  },
];

function makeSvgDataUrl(svg: string): string {
  return `data:image/svg+xml;base64,${btoa(svg)}`;
}

function notoWebp(
  id: string,
  fileSlug: string,
  category: StickerCategoryId,
  label: string,
  tags: string[]
): StickerDefinition {
  return {
    id,
    packId: 'noto-animated',
    packName: 'Noto Animated',
    category,
    label,
    tags,
    animated: true,
    mimeType: 'image/webp',
    svgDataUrl: `/stickers/noto-animated/${fileSlug}.webp`,
    license: 'CC BY 4.0 (Google Noto)',
  };
}

function fluent3d(
  id: string,
  fileSlug: string,
  category: StickerCategoryId,
  label: string,
  tags: string[]
): StickerDefinition {
  return {
    id,
    packId: 'fluent-3d',
    packName: 'Fluent 3D',
    category,
    label,
    tags,
    animated: false,
    mimeType: 'image/png',
    svgDataUrl: `/stickers/fluent-3d/${fileSlug}.png`,
    license: 'MIT (Microsoft Fluent Emoji)',
  };
}

export const STICKER_CATALOG: StickerDefinition[] = [
  // =========================================================================
  // Pack 1: Google Noto Animated WebP Stickers (CC BY 4.0 — Offline Bundled)
  // =========================================================================
  notoWebp('noto-fire', 'fire', 'reactions', 'Lit Fire', [
    'fire',
    'lit',
    'hot',
    'flame',
    'awesome',
    'burn',
  ]),
  notoWebp('noto-clap', 'clap', 'reactions', 'Bravo Applause', [
    'clap',
    'applause',
    'bravo',
    'congrats',
    'praise',
  ]),
  notoWebp('noto-thumbs-up', 'thumbs-up', 'reactions', 'Thumbs Up', [
    'thumbs',
    'up',
    'yes',
    'approve',
    'ok',
    'good',
  ]),
  notoWebp('noto-eyes', 'eyes', 'reactions', 'Side Eyes', [
    'eyes',
    'look',
    'watching',
    'tea',
    'curious',
    'meme',
  ]),
  notoWebp('noto-rofl', 'rofl', 'emotions', 'Rolling Laugh', [
    'rofl',
    'lol',
    'laugh',
    'funny',
    'hilarious',
    'haha',
  ]),
  notoWebp('noto-sparkles', 'sparkles', 'celebrations', 'Magic Sparkles', [
    'sparkles',
    'magic',
    'shine',
    'glitter',
    'stars',
  ]),
  notoWebp('noto-tada', 'tada', 'celebrations', 'Party Popper', [
    'party',
    'tada',
    'celebrate',
    'congrats',
    'confetti',
    'woohoo',
  ]),
  notoWebp('noto-rocket', 'rocket', 'celebrations', 'Launchtoff Rocket', [
    'rocket',
    'launch',
    'space',
    'ship',
    'moon',
    'fast',
  ]),
  notoWebp('noto-glowing-star', 'glowing-star', 'celebrations', 'Shining Star', [
    'star',
    'glow',
    'awesome',
    'gold',
    'superstar',
  ]),
  notoWebp('noto-red-heart', 'red-heart', 'love', 'Beating Heart', [
    'heart',
    'love',
    'red',
    'adore',
    'romance',
  ]),
  notoWebp('noto-sparkling-heart', 'sparkling-heart', 'love', 'Sparkle Heart', [
    'heart',
    'love',
    'sparkle',
    'cute',
    'sweet',
  ]),
  notoWebp('noto-folded-hands', 'folded-hands', 'greetings', 'Thank You', [
    'thanks',
    'thank you',
    'please',
    'namaste',
    'pray',
    'grateful',
  ]),
  notoWebp('noto-light-bulb', 'light-bulb', 'everyday', 'Bright Idea', [
    'idea',
    'bulb',
    'smart',
    'eureka',
    'think',
  ]),
  notoWebp('noto-music-notes', 'music-notes', 'everyday', 'Vibing Music', [
    'music',
    'song',
    'vibe',
    'dance',
    'notes',
  ]),

  // =========================================================================
  // Pack 2: Microsoft Fluent 3D Transparent Stickers (MIT — Offline Bundled)
  // =========================================================================
  fluent3d('fluent-thumbs-up', 'thumbs-up', 'reactions', '3D Thumbs Up', [
    'ok',
    'yes',
    'like',
    'great',
    'approve',
  ]),
  fluent3d('fluent-raised-hands', 'raised-hands', 'reactions', 'Hands Up Hooray', [
    'hooray',
    'yay',
    'praise',
    'hands',
    'win',
  ]),
  fluent3d('fluent-sparkles', 'sparkles', 'reactions', '3D Sparkles', [
    'sparkle',
    'clean',
    'new',
    'shine',
  ]),
  fluent3d('fluent-star-struck', 'star-struck', 'emotions', 'Star Struck', [
    'wow',
    'amazed',
    'excited',
    'stars',
    'happy',
  ]),
  fluent3d('fluent-melting-face', 'melting-face', 'emotions', 'Melting Away', [
    'melt',
    'hot',
    'awkward',
    'tired',
    'mood',
  ]),
  fluent3d('fluent-sleeping-face', 'sleeping-face', 'emotions', 'Deep Sleep', [
    'sleep',
    'zzz',
    'tired',
    'goodnight',
    'nap',
  ]),
  fluent3d('fluent-handshake', 'handshake', 'greetings', 'Deal Handshake', [
    'hello',
    'welcome',
    'deal',
    'agree',
    'meet',
    'shake',
  ]),
  fluent3d('fluent-victory-hand', 'victory-hand', 'greetings', 'Peace Sign', [
    'peace',
    'hi',
    'hey',
    'bye',
    'victory',
    'chill',
  ]),
  fluent3d('fluent-folded-hands', 'folded-hands', 'greetings', 'Grateful Bow', [
    'namaste',
    'hello',
    'thanks',
    'appreciate',
  ]),
  fluent3d('fluent-trophy', 'trophy', 'celebrations', 'Champion Trophy', [
    'trophy',
    'winner',
    'first',
    'award',
    'gg',
  ]),
  fluent3d('fluent-birthday-cake', 'birthday-cake', 'celebrations', 'Birthday Cake', [
    'birthday',
    'cake',
    'party',
    'happy birthday',
    'sweet',
  ]),
  fluent3d('fluent-confetti-ball', 'confetti-ball', 'celebrations', 'Confetti Blast', [
    'confetti',
    'celebrate',
    'festive',
    'cheer',
  ]),
  fluent3d('fluent-heart-hands', 'heart-hands', 'love', 'Heart Hands', [
    'love',
    'heart',
    'care',
    'hug',
    'support',
  ]),
  fluent3d('fluent-purple-heart', 'purple-heart', 'love', 'Violet Heart', [
    'purple',
    'violet',
    'love',
    'horizon',
    'heart',
  ]),
  fluent3d('fluent-rose', 'rose', 'love', 'Red Rose', [
    'rose',
    'flower',
    'romance',
    'gift',
    'love',
  ]),
  fluent3d('fluent-fox', 'fox', 'animals', 'Clever Fox', [
    'fox',
    'cute',
    'animal',
    'kitsune',
    'pet',
  ]),
  fluent3d('fluent-panda', 'panda', 'animals', 'Cozy Panda', [
    'panda',
    'bear',
    'cute',
    'bamboo',
    'animal',
  ]),
  fluent3d('fluent-dog-face', 'dog-face', 'animals', 'Happy Pup', [
    'dog',
    'puppy',
    'woof',
    'pet',
    'good boy',
  ]),
  fluent3d('fluent-owl', 'owl', 'animals', 'Wise Owl', [
    'owl',
    'night',
    'bird',
    'wise',
    'animal',
  ]),
  fluent3d('fluent-frog', 'frog', 'animals', 'Chill Frog', [
    'frog',
    'toad',
    'pepe',
    'ribbit',
    'cute',
  ]),
  fluent3d('fluent-penguin', 'penguin', 'animals', 'Cool Penguin', [
    'penguin',
    'ice',
    'bird',
    'cute',
    'waddle',
  ]),
  fluent3d('fluent-skull', 'skull', 'memes', 'I Am Dead 💀', [
    'skull',
    'dead',
    'lmao',
    'funny',
    'meme',
  ]),
  fluent3d('fluent-clown-face', 'clown-face', 'memes', 'Clown Moment', [
    'clown',
    'joke',
    'meme',
    'circus',
    'silly',
  ]),
  fluent3d('fluent-popcorn', 'popcorn', 'memes', 'Grabbing Popcorn', [
    'popcorn',
    'drama',
    'movie',
    'watching',
    'meme',
  ]),
  fluent3d('fluent-brain', 'brain', 'memes', 'Big Brain', [
    'brain',
    'genius',
    'smart',
    'iq',
    'meme',
  ]),
  fluent3d('fluent-hot-beverage', 'hot-beverage', 'everyday', 'Coffee Break', [
    'coffee',
    'tea',
    'morning',
    'sip',
    'cafe',
  ]),
  fluent3d('fluent-check-mark', 'check-mark', 'everyday', 'Done & Verified', [
    'done',
    'check',
    'ok',
    'complete',
    'yes',
  ]),
  fluent3d('fluent-light-bulb', 'light-bulb', 'everyday', '3D Idea Bulb', [
    'idea',
    'light',
    'tip',
    'work',
  ]),
  fluent3d('fluent-headphone', 'headphone', 'everyday', 'Headphones On', [
    'headphones',
    'music',
    'focus',
    'podcast',
    'audio',
  ]),
  fluent3d('fluent-video-game', 'video-game', 'everyday', 'Game On', [
    'game',
    'gaming',
    'controller',
    'play',
    'gg',
  ]),

  // =========================================================================
  // Packs 3–5: HorizonChat Originals (MIT — Preserves Legacy Sticker IDs)
  // =========================================================================
  {
    id: 'cosmic-rocket',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    category: 'celebrations',
    label: 'Warp Rocket',
    tags: ['cosmic', 'rocket', 'warp', 'space', 'launch'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><defs><linearGradient id="g1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#c084fc"/><stop offset="100%" stop-color="#ec4899"/></linearGradient></defs><circle cx="60" cy="60" r="52" fill="#1b1035" stroke="#a855f7" stroke-width="3"/><g><animateTransform attributeName="transform" type="translate" values="0,2;0,-4;0,2" dur="1.4s" repeatCount="indefinite"/><path d="M60 22 C75 40 78 65 72 80 L48 80 C42 65 45 40 60 22 Z" fill="url(#g1)"/><circle cx="60" cy="52" r="9" fill="#0b0714" stroke="#f3e8ff" stroke-width="2"/><polygon points="52,80 60,102 68,80" fill="#f59e0b"><animate attributeName="opacity" values="1;0.4;1" dur="0.4s" repeatCount="indefinite"/></polygon></g></svg>`
    ),
  },
  {
    id: 'cosmic-planet',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    category: 'everyday',
    label: 'Ringed Saturn',
    tags: ['cosmic', 'planet', 'saturn', 'space'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#170e2e" stroke="#8b5cf6" stroke-width="3"/><circle cx="60" cy="60" r="24" fill="#9333ea"/><ellipse cx="60" cy="60" rx="44" ry="12" fill="none" stroke="#e879f9" stroke-width="4" transform="rotate(-18 60 60)"><animateTransform attributeName="transform" type="rotate" values="-18 60 60;-12 60 60;-18 60 60" dur="2.2s" repeatCount="indefinite"/></ellipse></svg>`
    ),
  },
  {
    id: 'cosmic-nebula',
    packId: 'cosmic',
    packName: 'Cosmic Voyagers',
    category: 'celebrations',
    label: 'Pulsar Star',
    tags: ['cosmic', 'pulsar', 'star', 'nebula'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#140c28" stroke="#c084fc" stroke-width="3"/><g><animateTransform attributeName="transform" type="rotate" from="0 60 60" to="360 60 60" dur="6s" repeatCount="indefinite"/><polygon points="60,16 71,46 102,46 76,65 86,96 60,77 34,96 44,65 18,46 49,46" fill="#d946ef" stroke="#f5d0fe" stroke-width="2"/></g></svg>`
    ),
  },
  {
    id: 'cyber-shield',
    packId: 'cyber',
    packName: 'Cyber Signals',
    category: 'everyday',
    label: 'E2EE Verified Shield',
    tags: ['e2ee', 'security', 'verified', 'shield', 'cyber', 'safe'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#0f172a" stroke="#34d399" stroke-width="3"/><path d="M60 22 L90 34 V58 C90 79 76 94 60 100 C44 94 30 79 30 58 V34 Z" fill="#065f46" stroke="#6ee7b7" stroke-width="3"><animate attributeName="opacity" values="0.85;1;0.85" dur="1.5s" repeatCount="indefinite"/></path><path d="M46 60 L56 70 L76 48" fill="none" stroke="#ffffff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>`
    ),
  },
  {
    id: 'cyber-heart',
    packId: 'cyber',
    packName: 'Cyber Signals',
    category: 'love',
    label: 'Neon Heart',
    tags: ['neon', 'heart', 'love', 'cyber'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1e0b28" stroke="#f43f5e" stroke-width="3"/><g><animateTransform attributeName="transform" type="scale" values="1;1.08;1" additive="sum" dur="1s" repeatCount="indefinite"/><path d="M60 92 C60 92 26 70 26 45 C26 32 37 24 48 28 C54 30 58 35 60 40 C62 35 66 30 72 28 C83 24 94 32 94 45 C94 70 60 92 60 92 Z" fill="#f43f5e" stroke="#fda4af" stroke-width="3"/></g></svg>`
    ),
  },
  {
    id: 'cyber-zap',
    packId: 'cyber',
    packName: 'Cyber Signals',
    category: 'reactions',
    label: 'Hyper Zap',
    tags: ['zap', 'bolt', 'energy', 'fast', 'cyber'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#17102e" stroke="#facc15" stroke-width="3"/><polygon points="66,18 34,66 58,66 52,102 86,52 62,52" fill="#facc15" stroke="#fef08a" stroke-width="2"><animate attributeName="opacity" values="1;0.55;1" dur="0.7s" repeatCount="indefinite"/></polygon></svg>`
    ),
  },
  {
    id: 'vibes-party',
    packId: 'vibes',
    packName: 'Night Vibes',
    category: 'celebrations',
    label: 'Supernova Party',
    tags: ['party', 'vibes', 'dance', 'night'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1b0f2e" stroke="#ec4899" stroke-width="3"/><circle cx="60" cy="60" r="22" fill="#a855f7"><animate attributeName="r" values="18;26;18" dur="1.3s" repeatCount="indefinite"/></circle><circle cx="34" cy="36" r="5" fill="#f472b6"/><circle cx="86" cy="34" r="6" fill="#38bdf8"/><circle cx="32" cy="84" r="6" fill="#facc15"/><circle cx="88" cy="82" r="5" fill="#4ade80"/></svg>`
    ),
  },
  {
    id: 'vibes-fire',
    packId: 'vibes',
    packName: 'Night Vibes',
    category: 'reactions',
    label: 'Plasma Flame',
    tags: ['fire', 'plasma', 'flame', 'vibes'],
    animated: true,
    mimeType: 'image/svg+xml',
    license: 'MIT (HorizonChat)',
    svgDataUrl: makeSvgDataUrl(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="#1c0d26" stroke="#f97316" stroke-width="3"/><path d="M60 20 C78 42 90 58 84 78 C80 92 68 100 60 100 C52 100 40 92 36 78 C30 58 42 42 60 20 Z" fill="#f97316"><animate attributeName="opacity" values="0.85;1;0.85" dur="0.9s" repeatCount="indefinite"/></path><path d="M60 46 C70 60 74 70 70 84 C68 92 64 96 60 96 C56 96 52 92 50 84 C46 70 50 60 60 46 Z" fill="#fde047"/></svg>`
    ),
  },
];

const stickerByIdMap = new Map<string, StickerDefinition>(
  STICKER_CATALOG.map((s) => [s.id, s])
);

export function getStickerById(stickerId: string): StickerDefinition | null {
  return stickerByIdMap.get(stickerId) || null;
}

export function loadStoredStickerIds(storageKey: string): string[] {
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((id): id is string => typeof id === 'string' && stickerByIdMap.has(id))
      .slice(0, 24);
  } catch {
    return [];
  }
}

export function saveStoredStickerIds(storageKey: string, ids: string[]): void {
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(ids.slice(0, 24)));
  } catch {
    // ignore storage quota errors
  }
}
