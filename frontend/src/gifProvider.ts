export type GifCategoryId =
  | 'trending'
  | 'reactions'
  | 'happy'
  | 'love'
  | 'celebrate'
  | 'funny'
  | 'greetings'
  | 'cosmic'
  | 'animals';

export interface GifCategoryDef {
  id: GifCategoryId;
  label: string;
  icon: string;
  searchQuery: string;
}

export interface GifSearchResultItem {
  id: string;
  title: string;
  gifUrl: string;
  previewUrl: string;
  tags: string[];
  source?: 'bundled' | 'wikimedia' | 'custom';
  sourceLabel?: string;
  license?: string;
  attribution?: string;
  sizeBytes?: number;
}

export interface GifSearchPageResult {
  items: GifSearchResultItem[];
  nextOffset: number | null;
  hasMore: boolean;
  providerWarning?: string | null;
}

export interface GifProviderAdapter {
  readonly id: string;
  readonly name: string;
  search(params: {
    query: string;
    offset?: number;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<GifSearchPageResult>;
}

export const RECENT_GIFS_STORAGE_KEY = 'horizonchat_recent_gifs_v1';
const MAX_GIF_BYTES_LIMIT = 3 * 1024 * 1024; // Matches backend MAX_GIF_BYTES (3 MB)

// Strict allowlist for GIF URLs: inline base64 data URLs, same-origin bundled /gifs/*,
// Wikimedia Commons public media CDN, or historical Tenor CDN (for already-sent messages only).
export const SAFE_GIF_URL_ALLOWLIST_RE =
  /^(data:image\/gif;base64,[A-Za-z0-9+/=]+|\/gifs\/[A-Za-z0-9/_.-]+\.gif|https:\/\/(upload|thumb)\.wikimedia\.org\/wikipedia\/commons\/[A-Za-z0-9/%_.,~()-]+|https:\/\/(media|media1|c)\.tenor\.com\/[A-Za-z0-9/_.-]+)$/;

export const GIF_CATEGORIES: GifCategoryDef[] = [
  {
    id: 'trending',
    label: 'Trending',
    icon: '🔥',
    searchQuery: 'animation reaction celebration',
  },
  {
    id: 'reactions',
    label: 'Reactions',
    icon: '👏',
    searchQuery: 'applause clapping reaction',
  },
  {
    id: 'happy',
    label: 'Happy',
    icon: '😄',
    searchQuery: 'happy smile excited',
  },
  {
    id: 'love',
    label: 'Love',
    icon: '💜',
    searchQuery: 'heart love animation',
  },
  {
    id: 'celebrate',
    label: 'Celebrate',
    icon: '🎉',
    searchQuery: 'fireworks party celebration',
  },
  {
    id: 'funny',
    label: 'Funny',
    icon: '😂',
    searchQuery: 'funny cartoon dance',
  },
  {
    id: 'greetings',
    label: 'Greetings',
    icon: '👋',
    searchQuery: 'wave hello greeting',
  },
  {
    id: 'cosmic',
    label: 'Cosmic',
    icon: '🚀',
    searchQuery: 'galaxy planet space animation',
  },
  {
    id: 'animals',
    label: 'Animals',
    icon: '🐱',
    searchQuery: 'cat dog cute animal',
  },
];

// Bundled open-source GIF collection (works 100% offline with zero network calls)
export const BUNDLED_OPEN_SOURCE_GIFS: GifSearchResultItem[] = [
  // Preserves original 4 built-in IDs first for full backward & test compatibility
  {
    id: 'gif-cosmic-warp',
    title: 'Cosmic Warp Speed',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///8zMzJmZmWZmZjMzMwAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM2GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyWw6nwkAOw==',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///8zMzJmZmWZmZjMzMwAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM2GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyWw6nwkAOw==',
    tags: ['cosmic', 'warp', 'space', 'rocket', 'stars', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'MIT',
  },
  {
    id: 'gif-rocket-launch',
    title: 'Rocket Launchtoff',
    gifUrl: '/gifs/noto/rocket-launch.gif',
    previewUrl: '/gifs/noto/rocket-launch.gif',
    tags: ['rocket', 'launch', 'cosmic', 'space', 'celebrate', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-party-celebrate',
    title: 'Party Popper Blast',
    gifUrl: '/gifs/noto/party-celebrate.gif',
    previewUrl: '/gifs/noto/party-celebrate.gif',
    tags: ['celebrate', 'party', 'tada', 'happy', 'congrats', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-fire-lit',
    title: 'Blazing Fire',
    gifUrl: '/gifs/noto/fire-lit.gif',
    previewUrl: '/gifs/noto/fire-lit.gif',
    tags: ['fire', 'lit', 'hot', 'reactions', 'awesome', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-applause-clap',
    title: 'Standing Applause',
    gifUrl: '/gifs/noto/applause-clap.gif',
    previewUrl: '/gifs/noto/applause-clap.gif',
    tags: ['applause', 'clap', 'bravo', 'reactions', 'happy', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-hello-wave',
    title: 'Friendly Wave Hello',
    gifUrl: '/gifs/noto/hello-wave.gif',
    previewUrl: '/gifs/noto/hello-wave.gif',
    tags: ['hello', 'hi', 'hey', 'wave', 'greetings', 'bye', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-red-heart-beat',
    title: 'Beating Red Heart',
    gifUrl: '/gifs/noto/red-heart-beat.gif',
    previewUrl: '/gifs/noto/red-heart-beat.gif',
    tags: ['love', 'heart', 'romance', 'sweet', 'trending'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-sparkling-heart',
    title: 'Sparkling Love Heart',
    gifUrl: '/gifs/noto/sparkling-heart.gif',
    previewUrl: '/gifs/noto/sparkling-heart.gif',
    tags: ['love', 'heart', 'sparkle', 'happy', 'cute'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-thumbs-up-ok',
    title: 'Thumbs Up Approved',
    gifUrl: '/gifs/noto/thumbs-up-ok.gif',
    previewUrl: '/gifs/noto/thumbs-up-ok.gif',
    tags: ['thumbs', 'ok', 'yes', 'approve', 'reactions', 'happy'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-hundred-perfect',
    title: '100% Certified',
    gifUrl: '/gifs/noto/hundred-perfect.gif',
    previewUrl: '/gifs/noto/hundred-perfect.gif',
    tags: ['100', 'perfect', 'reactions', 'funny', 'yes'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-confetti-ball',
    title: 'Confetti Celebration',
    gifUrl: '/gifs/noto/confetti-ball.gif',
    previewUrl: '/gifs/noto/confetti-ball.gif',
    tags: ['confetti', 'celebrate', 'party', 'happy', 'woohoo'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-sparkles-magic',
    title: 'Magic Sparkles',
    gifUrl: '/gifs/noto/sparkles-magic.gif',
    previewUrl: '/gifs/noto/sparkles-magic.gif',
    tags: ['sparkles', 'magic', 'cosmic', 'stars', 'happy'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-glowing-star',
    title: 'Superstar Glow',
    gifUrl: '/gifs/noto/glowing-star.gif',
    previewUrl: '/gifs/noto/glowing-star.gif',
    tags: ['star', 'cosmic', 'glow', 'celebrate'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'CC BY 4.0 (Google Noto)',
  },
  {
    id: 'gif-neon-pulse',
    title: 'Neon Purple Pulse',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP8A/8wA/5kA/2YA/zMA/wAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP8A/8wA/5kA/2YA/zMA/wAAAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    tags: ['neon', 'purple', 'pulse', 'vibe', 'party', 'cosmic'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'MIT',
  },
  {
    id: 'gif-star-celebrate',
    title: 'Supernova Celebration',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP//AP/MAP+ZAP9mAP8zAP8AAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM0GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyUwAADs=',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP//AP/MAP+ZAP9mAP8zAP8AAAAAAAAAACH5BAEAAAEALAAAAAAQABAAAAM0GLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRyyUwAADs=',
    tags: ['celebrate', 'party', 'star', 'happy', 'yes'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'MIT',
  },
  {
    id: 'gif-cyber-wave',
    title: 'Cyber Signal Wave',
    gifUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///wD//wDM/wCZ/wBm/wAz/wAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    previewUrl:
      'data:image/gif;base64,R0lGODlhEAAQAPIAAP///wD//wDM/wCZ/wBm/wAz/wAAAAAAACH5BAEAAAEALAAAAAAQABAAAAMyGLrc/jDKSau9OOvNu/9gKI5kaZ5oqq5s675wLM90bd94ru987//AoHBILBqPyKRSAAA7',
    tags: ['wave', 'hello', 'hi', 'cyber', 'signal', 'greetings'],
    source: 'bundled',
    sourceLabel: 'Open Source',
    license: 'MIT',
  },
];

function stripHtmlTags(raw: string): string {
  return raw
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function cleanCommonsUrl(rawUrl?: string): string {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  const noQuery = rawUrl.split('?')[0].split('#')[0].trim();
  return SAFE_GIF_URL_ALLOWLIST_RE.test(noQuery) ? noQuery : '';
}

function cleanFileTitle(rawTitle?: string): string {
  if (!rawTitle) return 'Animated GIF';
  return rawTitle
    .replace(/^File:/i, '')
    .replace(/\.gif$/i, '')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64) || 'Animated GIF';
}

export function filterBundledGifs(query: string): GifSearchResultItem[] {
  const q = query.trim().toLowerCase();
  if (!q || q === 'trending') {
    return BUNDLED_OPEN_SOURCE_GIFS;
  }
  const tokens = q.split(/\s+/).filter(Boolean);
  return BUNDLED_OPEN_SOURCE_GIFS.filter((item) => {
    const titleLower = item.title.toLowerCase();
    return tokens.some(
      (tok) =>
        titleLower.includes(tok) || item.tags.some((t) => t.includes(tok))
    );
  });
}

/**
 * Keyless, open-licensed GIF discovery adapter backed by the public Wikimedia Commons
 * MediaWiki Action API (`origin=*`, `filemime:image/gif`, 220px thumbnail previews).
 * Replaces the discontinued Tenor API without requiring API keys or paid subscriptions.
 *
 * PRIVACY GUARANTEE: Sends only the sanitized search query with `credentials: 'omit'`
 * and `referrerPolicy: 'no-referrer'`. Never transmits session tokens or user metadata.
 */
export const wikimediaCommonsGifAdapter: GifProviderAdapter = {
  id: 'wikimedia',
  name: 'Wikimedia Commons',
  async search({ query, offset = 0, limit = 12, signal }) {
    const cleanQ = query
      .replace(/[^\p{L}\p{N}\s-]/gu, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 48);
    const effectiveTerm = cleanQ || 'animation reaction';
    const searchExpr = `${effectiveTerm} filemime:image/gif`;

    const params = new URLSearchParams({
      action: 'query',
      generator: 'search',
      gsrsearch: searchExpr,
      gsrnamespace: '6',
      gsrlimit: String(Math.min(24, Math.max(4, limit))),
      gsroffset: String(Math.max(0, offset)),
      prop: 'imageinfo',
      iiprop: 'url|size|mime|extmetadata',
      iiurlwidth: '220',
      format: 'json',
      origin: '*',
    });

    const endpoint = `https://commons.wikimedia.org/w/api.php?${params.toString()}`;
    const res = await fetch(endpoint, {
      method: 'GET',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal,
    });

    if (!res.ok) {
      throw new Error(
        res.status === 429
          ? 'GIF provider rate limit reached. Showing open-source offline GIFs.'
          : `GIF provider unavailable (HTTP ${res.status}).`
      );
    }

    const payload = (await res.json()) as {
      continue?: { gsroffset?: number };
      query?: {
        pages?: Record<
          string,
          {
            pageid?: number;
            title?: string;
            imageinfo?: Array<{
              url?: string;
              thumburl?: string;
              size?: number;
              mime?: string;
              extmetadata?: {
                LicenseShortName?: { value?: string };
                Artist?: { value?: string };
                ObjectName?: { value?: string };
              };
            }>;
          }
        >;
      };
    };

    const pages = payload.query?.pages ? Object.values(payload.query.pages) : [];
    const items: GifSearchResultItem[] = [];

    for (const page of pages) {
      const info = page.imageinfo?.[0];
      if (!info || info.mime !== 'image/gif') continue;

      const fullClean = cleanCommonsUrl(info.url);
      const thumbClean = cleanCommonsUrl(info.thumburl);
      const sizeBytes = typeof info.size === 'number' ? info.size : 0;

      // Prefer original GIF when within 3 MB E2EE limit; otherwise use scaled GIF thumbnail if available
      let sendUrl = '';
      if (fullClean && (sizeBytes === 0 || sizeBytes <= MAX_GIF_BYTES_LIMIT)) {
        sendUrl = fullClean;
      } else if (thumbClean && thumbClean.toLowerCase().endsWith('.gif')) {
        sendUrl = thumbClean;
      }
      if (!sendUrl) continue;

      const previewUrl = thumbClean || sendUrl;
      const license =
        stripHtmlTags(info.extmetadata?.LicenseShortName?.value || '') ||
        'CC / Public Domain';
      const artist = stripHtmlTags(info.extmetadata?.Artist?.value || '').slice(
        0,
        48
      );
      const objTitle = stripHtmlTags(info.extmetadata?.ObjectName?.value || '');

      items.push({
        id: `wm-${page.pageid || items.length}-${offset}`,
        title: (objTitle || cleanFileTitle(page.title)).slice(0, 64),
        gifUrl: sendUrl,
        previewUrl,
        tags: [],
        source: 'wikimedia',
        sourceLabel: 'Wikimedia',
        license,
        attribution: artist || undefined,
        sizeBytes: sizeBytes || undefined,
      });
    }

    const nextOffset =
      typeof payload.continue?.gsroffset === 'number'
        ? payload.continue.gsroffset
        : null;

    return {
      items,
      nextOffset,
      hasMore: nextOffset !== null && items.length > 0,
    };
  },
};

let activeGifProvider: GifProviderAdapter = wikimediaCommonsGifAdapter;

export function setGifProviderAdapter(adapter: GifProviderAdapter): void {
  activeGifProvider = adapter;
}

export function getGifProviderAdapter(): GifProviderAdapter {
  return activeGifProvider;
}

export async function searchGifsPaginated(params: {
  query: string;
  category?: GifCategoryId;
  offset?: number;
  limit?: number;
  signal?: AbortSignal;
}): Promise<GifSearchPageResult> {
  const offset = params.offset || 0;
  const rawQuery = params.query.trim();
  const catDef = GIF_CATEGORIES.find((c) => c.id === params.category);

  // Include matching bundled open-source GIFs on the first page so offline & instant picks always work
  const bundledMatches =
    offset === 0
      ? filterBundledGifs(rawQuery || params.category || 'trending')
      : [];

  const providerQuery =
    rawQuery || catDef?.searchQuery || 'animation celebration';

  try {
    const remote = await activeGifProvider.search({
      query: providerQuery,
      offset,
      limit: params.limit || 12,
      signal: params.signal,
    });

    const seenUrls = new Set<string>();
    const combined: GifSearchResultItem[] = [];
    for (const item of [...bundledMatches, ...remote.items]) {
      if (seenUrls.has(item.gifUrl)) continue;
      seenUrls.add(item.gifUrl);
      combined.push(item);
    }

    return {
      items: combined.length > 0 ? combined : BUNDLED_OPEN_SOURCE_GIFS,
      nextOffset: remote.nextOffset,
      hasMore: remote.hasMore,
      providerWarning: null,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    const fallback =
      bundledMatches.length > 0
        ? bundledMatches
        : offset === 0
          ? BUNDLED_OPEN_SOURCE_GIFS
          : [];
    return {
      items: fallback,
      nextOffset: null,
      hasMore: false,
      providerWarning:
        err instanceof Error
          ? err.message
          : 'Online GIF catalog unreachable — showing bundled open-source GIFs.',
    };
  }
}

/**
 * Backward-compatible helper returning a single array of GIF results.
 */
export async function searchGifsFromProvider(
  query: string
): Promise<GifSearchResultItem[]> {
  const page = await searchGifsPaginated({ query, offset: 0, limit: 12 });
  return page.items;
}

export function loadRecentGifs(): GifSearchResultItem[] {
  try {
    const raw = window.localStorage.getItem(RECENT_GIFS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is GifSearchResultItem =>
          Boolean(
            item &&
              typeof item.id === 'string' &&
              typeof item.title === 'string' &&
              typeof item.gifUrl === 'string' &&
              SAFE_GIF_URL_ALLOWLIST_RE.test(item.gifUrl)
          )
      )
      .slice(0, 20);
  } catch {
    return [];
  }
}

export function saveRecentGif(item: GifSearchResultItem): GifSearchResultItem[] {
  const prev = loadRecentGifs();
  const next = [item, ...prev.filter((g) => g.id !== item.id && g.gifUrl !== item.gifUrl)].slice(
    0,
    20
  );
  try {
    window.localStorage.setItem(RECENT_GIFS_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage quota errors
  }
  return next;
}
