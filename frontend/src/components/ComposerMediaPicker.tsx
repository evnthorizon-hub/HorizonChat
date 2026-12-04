import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { searchEmojis } from 'emoji-picker-react/data';
import enEmojiData from 'emoji-picker-react/data/emojis-en';
import {
  AlertCircle,
  Clock,
  Flame,
  RefreshCw,
  Search,
  Sparkles,
  Star,
  X,
} from 'lucide-react';
import {
  FREQUENT_EMOJIS_STORAGE_KEY,
  RECENT_EMOJIS_STORAGE_KEY,
  SKIN_TONE_STORAGE_KEY,
} from '../crypto';
import {
  GIF_CATEGORIES,
  GifCategoryId,
  GifSearchResultItem,
  loadRecentGifs,
  saveRecentGif,
  searchGifsPaginated,
} from '../gifProvider';
import {
  FAVORITE_STICKERS_STORAGE_KEY,
  RECENT_STICKERS_STORAGE_KEY,
  STICKER_CATALOG,
  STICKER_CATEGORIES,
  STICKER_PACKS,
  StickerCategoryId,
  StickerDefinition,
  StickerPackId,
  loadStoredStickerIds,
  saveStoredStickerIds,
} from '../stickers';

export type MediaPickerTab = 'emoji' | 'gif' | 'sticker';

export type SkinToneCode =
  | 'neutral'
  | '1f3fb'
  | '1f3fc'
  | '1f3fd'
  | '1f3fe'
  | '1f3ff';

export type UnicodeEmojiCategoryId =
  | 'smileys_emotion'
  | 'people_body'
  | 'animals_nature'
  | 'food_drink'
  | 'travel_places'
  | 'activities'
  | 'objects'
  | 'symbols'
  | 'flags';

interface NormalizedEmojiEntry {
  unified: string;
  baseEmoji: string;
  name: string;
  variations: readonly string[];
}

export const SKIN_TONE_OPTIONS: Array<{
  code: SkinToneCode;
  label: string;
  swatch: string;
  handGlyph: string;
}> = [
  { code: 'neutral', label: 'Default', swatch: '#facc15', handGlyph: '✋' },
  { code: '1f3fb', label: 'Light', swatch: '#fae0c8', handGlyph: '✋🏻' },
  { code: '1f3fc', label: 'Medium-Light', swatch: '#e2bb95', handGlyph: '✋🏼' },
  { code: '1f3fd', label: 'Medium', swatch: '#bf8f68', handGlyph: '✋🏽' },
  { code: '1f3fe', label: 'Medium-Dark', swatch: '#9b643d', handGlyph: '✋🏾' },
  { code: '1f3ff', label: 'Dark', swatch: '#593b2b', handGlyph: '✋🏿' },
];

const TONE_INDEX_BY_CODE: Record<SkinToneCode, number> = {
  neutral: -1,
  '1f3fb': 0,
  '1f3fc': 1,
  '1f3fd': 2,
  '1f3fe': 3,
  '1f3ff': 4,
};

export const UNICODE_EMOJI_CATEGORIES: Array<{
  id: UnicodeEmojiCategoryId;
  label: string;
  icon: string;
}> = [
  { id: 'smileys_emotion', label: 'Smileys & Emotion', icon: '😀' },
  { id: 'people_body', label: 'People & Body', icon: '👋' },
  { id: 'animals_nature', label: 'Animals & Nature', icon: '🐾' },
  { id: 'food_drink', label: 'Food & Drink', icon: '🍔' },
  { id: 'travel_places', label: 'Travel & Places', icon: '✈️' },
  { id: 'activities', label: 'Activities', icon: '⚽' },
  { id: 'objects', label: 'Objects', icon: '💡' },
  { id: 'symbols', label: 'Symbols', icon: '🔣' },
  { id: 'flags', label: 'Flags', icon: '🏁' },
];

export function unifiedToNativeEmoji(unified: string): string {
  try {
    return unified
      .split('-')
      .map((hex) => String.fromCodePoint(parseInt(hex, 16)))
      .join('');
  } catch {
    return '';
  }
}

interface RawDataEmoji {
  u: string;
  n: string[];
  v?: string[];
  a: string;
}

function mapRawEmojis(list: RawDataEmoji[] | undefined): NormalizedEmojiEntry[] {
  if (!Array.isArray(list)) return [];
  const out: NormalizedEmojiEntry[] = [];
  for (const item of list) {
    const baseEmoji = unifiedToNativeEmoji(item.u);
    if (!baseEmoji) continue;
    out.push({
      unified: item.u,
      baseEmoji,
      name: item.n[item.n.length - 1] || item.n[0] || 'emoji',
      variations: item.v || [],
    });
  }
  return out;
}

// Build complete 9-category Unicode emoji catalog once at module initialization from emoji-picker-react
const EMOJI_SECTIONS_BY_CATEGORY: Record<
  UnicodeEmojiCategoryId,
  NormalizedEmojiEntry[]
> = (() => {
  const rawEmojis = (
    enEmojiData as unknown as { emojis: Record<string, RawDataEmoji[]> }
  ).emojis;
  const smileysAndPeople = rawEmojis.smileys_people || [];
  // 1f44b (Waving Hand) is the exact Unicode CLDR boundary between Smileys & Emotion and People & Body
  const peopleStartIdx = smileysAndPeople.findIndex((e) => e.u === '1f44b');
  const splitAt = peopleStartIdx >= 0 ? peopleStartIdx : 169;

  return {
    smileys_emotion: mapRawEmojis(smileysAndPeople.slice(0, splitAt)),
    people_body: mapRawEmojis(smileysAndPeople.slice(splitAt)),
    animals_nature: mapRawEmojis(rawEmojis.animals_nature),
    food_drink: mapRawEmojis(rawEmojis.food_drink),
    travel_places: mapRawEmojis(rawEmojis.travel_places),
    activities: mapRawEmojis(rawEmojis.activities),
    objects: mapRawEmojis(rawEmojis.objects),
    symbols: mapRawEmojis(rawEmojis.symbols),
    flags: mapRawEmojis(rawEmojis.flags),
  };
})();

export const TOTAL_UNICODE_EMOJI_COUNT = Object.values(
  EMOJI_SECTIONS_BY_CATEGORY
).reduce((acc, arr) => acc + arr.length, 0);

function resolveTonedEmoji(
  entry: { baseEmoji: string; variations: readonly string[] },
  skinTone: SkinToneCode
): string {
  const idx = TONE_INDEX_BY_CODE[skinTone];
  if (idx >= 0 && entry.variations && entry.variations[idx]) {
    const toned = unifiedToNativeEmoji(entry.variations[idx]);
    if (toned) return toned;
  }
  return entry.baseEmoji;
}

function loadFrequentEmojiMap(): Record<string, number> {
  try {
    const raw = window.localStorage.getItem(FREQUENT_EMOJIS_STORAGE_KEY);
    if (!raw) return { '🚀': 3, '💜': 2, '🔥': 2, '✨': 1 };
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, number>;
    }
  } catch {
    // ignore
  }
  return { '🚀': 3, '💜': 2, '🔥': 2, '✨': 1 };
}

function loadSavedSkinTone(): SkinToneCode {
  try {
    const raw = window.localStorage.getItem(SKIN_TONE_STORAGE_KEY);
    if (
      raw &&
      SKIN_TONE_OPTIONS.some((opt) => opt.code === (raw as SkinToneCode))
    ) {
      return raw as SkinToneCode;
    }
  } catch {
    // ignore
  }
  return 'neutral';
}

/**
 * Accessible 2D spatial arrow-key navigation inside composite grids
 * per modern-web-guidance `spatial-navigation` (edge-based geometry check,
 * preserves native boundary scrolling when no candidate exists).
 */
function handleSpatialGridKeyDown(
  e: React.KeyboardEvent<HTMLElement>,
  container: HTMLElement | null
) {
  if (!container) return;
  if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) {
    return;
  }
  const dirMap: Record<string, 'left' | 'right' | 'up' | 'down'> = {
    ArrowLeft: 'left',
    ArrowRight: 'right',
    ArrowUp: 'up',
    ArrowDown: 'down',
  };
  const dir = dirMap[e.key];
  if (!dir) return;

  const pathTarget = (e.nativeEvent.composedPath?.()[0] ||
    e.target) as HTMLElement | null;
  if (!pathTarget || pathTarget.matches('input, textarea, select')) return;

  const candidates = Array.from(
    container.querySelectorAll<HTMLButtonElement>('button[data-grid-cell="true"]')
  ).filter((el) =>
    typeof el.checkVisibility === 'function' ? el.checkVisibility() : true
  );
  if (!candidates.includes(pathTarget as HTMLButtonElement)) return;

  const cur = pathTarget.getBoundingClientRect();
  if (cur.width === 0 && cur.height === 0) {
    // Fallback in non-layout test environments (e.g. jsdom)
    const idx = candidates.indexOf(pathTarget as HTMLButtonElement);
    const nextIdx =
      dir === 'right' || dir === 'down' ? idx + 1 : idx - 1;
    if (nextIdx >= 0 && nextIdx < candidates.length) {
      e.preventDefault();
      candidates[nextIdx].focus();
    }
    return;
  }

  const tol = 2;
  const directional = candidates.filter((el) => {
    if (el === pathTarget) return false;
    const r = el.getBoundingClientRect();
    if (dir === 'right') return r.left >= cur.right - tol;
    if (dir === 'left') return r.right <= cur.left + tol;
    if (dir === 'down') return r.top >= cur.bottom - tol;
    return r.bottom <= cur.top + tol;
  });

  if (directional.length === 0) {
    // Preserve native boundary scrolling — do NOT preventDefault()
    return;
  }

  const curCx = (cur.left + cur.right) / 2;
  const curCy = (cur.top + cur.bottom) / 2;

  const aligned: Array<{ el: HTMLButtonElement; gap: number; perp: number }> = [];
  const unaligned: Array<{ el: HTMLButtonElement; score: number }> = [];

  for (const el of directional) {
    const r = el.getBoundingClientRect();
    const cx = (r.left + r.right) / 2;
    const cy = (r.top + r.bottom) / 2;
    const isHoriz = dir === 'left' || dir === 'right';
    const overlaps = isHoriz
      ? Math.min(cur.bottom, r.bottom) > Math.max(cur.top, r.top)
      : Math.min(cur.right, r.right) > Math.max(cur.left, r.left);
    const gap =
      dir === 'right'
        ? Math.max(0, r.left - cur.right)
        : dir === 'left'
          ? Math.max(0, cur.left - r.right)
          : dir === 'down'
            ? Math.max(0, r.top - cur.bottom)
            : Math.max(0, cur.top - r.bottom);
    const perp = isHoriz ? Math.abs(cy - curCy) : Math.abs(cx - curCx);

    if (overlaps) {
      aligned.push({ el, gap, perp });
    } else {
      unaligned.push({ el, score: gap + 2.5 * perp });
    }
  }

  let winner: HTMLButtonElement | null = null;
  if (aligned.length > 0) {
    aligned.sort((a, b) => a.gap - b.gap || a.perp - b.perp);
    winner = aligned[0].el;
  } else if (unaligned.length > 0) {
    unaligned.sort((a, b) => a.score - b.score);
    winner = unaligned[0].el;
  }

  if (winner) {
    e.preventDefault();
    winner.focus();
    winner.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
  }
}

interface ComposerMediaPickerProps {
  activeTab: MediaPickerTab;
  onTabChange: (tab: MediaPickerTab) => void;
  onClose: () => void;
  onInsertEmoji: (emoji: string) => void;
  onSendGif: (gif: GifSearchResultItem) => Promise<void>;
  onSendSticker: (sticker: StickerDefinition) => Promise<void>;
}

export const ComposerMediaPicker: React.FC<ComposerMediaPickerProps> = ({
  activeTab,
  onTabChange,
  onClose,
  onInsertEmoji,
  onSendGif,
  onSendSticker,
}) => {
  // =========================================================================
  // 1. Complete Emoji Keyboard State
  // =========================================================================
  const [emojiSearch, setEmojiSearch] = useState('');
  const [activeEmojiNav, setActiveEmojiNav] = useState<
    'recent' | UnicodeEmojiCategoryId
  >('smileys_emotion');
  const [suggestedMode, setSuggestedMode] = useState<'recent' | 'frequent'>(
    'recent'
  );
  const [skinTone, setSkinTone] = useState<SkinToneCode>(loadSavedSkinTone);
  const [skinToneMenuOpen, setSkinToneMenuOpen] = useState(false);
  const [variationTarget, setVariationTarget] =
    useState<NormalizedEmojiEntry | null>(null);
  const [hoveredEmojiInfo, setHoveredEmojiInfo] = useState<{
    glyph: string;
    name: string;
  } | null>(null);

  const [recentEmojis, setRecentEmojis] = useState<string[]>(() => {
    try {
      const stored = window.localStorage.getItem(RECENT_EMOJIS_STORAGE_KEY);
      return stored ? (JSON.parse(stored) as string[]) : ['🚀', '💜', '🔥', '✨'];
    } catch {
      return ['🚀', '💜', '🔥', '✨'];
    }
  });
  const [frequentMap, setFrequentMap] =
    useState<Record<string, number>>(loadFrequentEmojiMap);

  const emojiViewportRef = useRef<HTMLDivElement | null>(null);
  const emojiCategoryRefs = useRef<
    Partial<Record<'recent' | UnicodeEmojiCategoryId, HTMLElement | null>>
  >({});
  const emojiLongPressTimerRef = useRef<number | null>(null);
  const emojiLongPressTriggeredRef = useRef<boolean>(false);

  useEffect(() => {
    return () => {
      if (emojiLongPressTimerRef.current) {
        clearTimeout(emojiLongPressTimerRef.current);
        emojiLongPressTimerRef.current = null;
      }
    };
  }, []);

  const frequentEmojis = useMemo(() => {
    return Object.entries(frequentMap)
      .sort((a, b) => b[1] - a[1])
      .map(([em]) => em)
      .slice(0, 16);
  }, [frequentMap]);

  const emojiSearchResults = useMemo(() => {
    const q = emojiSearch.trim();
    if (!q) return null;
    const hits = searchEmojis(q);
    return hits.map((info) => ({
      unified: info.unified,
      baseEmoji: info.emoji,
      name: info.name,
      variations: info.variations,
    }));
  }, [emojiSearch]);

  const handlePickEmoji = useCallback(
    (glyph: string) => {
      onInsertEmoji(glyph);
      setVariationTarget(null);
      setRecentEmojis((prev) => {
        const next = [glyph, ...prev.filter((e) => e !== glyph)].slice(0, 18);
        try {
          window.localStorage.setItem(
            RECENT_EMOJIS_STORAGE_KEY,
            JSON.stringify(next)
          );
        } catch {
          // ignore
        }
        return next;
      });
      setFrequentMap((prev) => {
        const next = { ...prev, [glyph]: (prev[glyph] || 0) + 1 };
        try {
          window.localStorage.setItem(
            FREQUENT_EMOJIS_STORAGE_KEY,
            JSON.stringify(next)
          );
        } catch {
          // ignore
        }
        return next;
      });
    },
    [onInsertEmoji]
  );

  const handleSelectSkinTone = (code: SkinToneCode) => {
    setSkinTone(code);
    setSkinToneMenuOpen(false);
    try {
      window.localStorage.setItem(SKIN_TONE_STORAGE_KEY, code);
    } catch {
      // ignore
    }
  };

  const jumpToEmojiSection = (target: 'recent' | UnicodeEmojiCategoryId) => {
    setActiveEmojiNav(target);
    setEmojiSearch('');
    const el = emojiCategoryRefs.current[target];
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleEmojiViewportScroll = useCallback(() => {
    const vp = emojiViewportRef.current;
    if (!vp || emojiSearch.trim()) return;
    const vpTop = vp.getBoundingClientRect().top;
    let current: 'recent' | UnicodeEmojiCategoryId =
      recentEmojis.length > 0 && vp.scrollTop < 36
        ? 'recent'
        : 'smileys_emotion';
    for (const cat of UNICODE_EMOJI_CATEGORIES) {
      const sec = emojiCategoryRefs.current[cat.id];
      if (!sec) continue;
      const offset = sec.getBoundingClientRect().top - vpTop;
      if (offset <= 48) {
        current = cat.id;
      }
    }
    setActiveEmojiNav(current);
  }, [emojiSearch, recentEmojis.length]);

  // =========================================================================
  // 2. Modern GIF Discovery State (Debounced Search + Infinite Pagination)
  // =========================================================================
  const [gifInput, setGifInput] = useState('');
  const [debouncedGifQuery, setDebouncedGifQuery] = useState('');
  const [gifCategory, setGifCategory] = useState<'recent' | GifCategoryId>(
    'trending'
  );
  const [gifResults, setGifResults] = useState<GifSearchResultItem[]>([]);
  const [recentGifs, setRecentGifs] =
    useState<GifSearchResultItem[]>(loadRecentGifs);
  const [gifNextOffset, setGifNextOffset] = useState<number | null>(null);
  const [gifHasMore, setGifHasMore] = useState(false);
  const [gifLoading, setGifLoading] = useState(false);
  const [gifLoadingMore, setGifLoadingMore] = useState(false);
  const [gifWarning, setGifWarning] = useState<string | null>(null);
  const [gifRetryTick, setGifRetryTick] = useState(0);
  const [selectedGifPreview, setSelectedGifPreview] =
    useState<GifSearchResultItem | null>(null);
  const [sendingGif, setSendingGif] = useState(false);

  const gifGridRef = useRef<HTMLDivElement | null>(null);
  const gifLoadMoreSentinelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!gifInput.trim()) {
      setDebouncedGifQuery('');
      return;
    }
    const timer = window.setTimeout(() => {
      setDebouncedGifQuery(gifInput.trim());
    }, 260);
    return () => clearTimeout(timer);
  }, [gifInput]);

  useEffect(() => {
    if (activeTab !== 'gif') return;
    if (gifCategory === 'recent' && !debouncedGifQuery) {
      setGifResults(recentGifs);
      setGifHasMore(false);
      setGifNextOffset(null);
      setGifWarning(null);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    setGifLoading(true);

    searchGifsPaginated({
      query: debouncedGifQuery,
      category: gifCategory === 'recent' ? 'trending' : gifCategory,
      offset: 0,
      limit: 12,
      signal: controller.signal,
    })
      .then((page) => {
        if (cancelled) return;
        setGifResults(page.items);
        setGifNextOffset(page.nextOffset);
        setGifHasMore(page.hasMore);
        setGifWarning(page.providerWarning || null);
        setGifLoading(false);
      })
      .catch(() => {
        if (!cancelled) {
          setGifLoading(false);
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [activeTab, debouncedGifQuery, gifCategory, gifRetryTick, recentGifs]);

  const handleLoadMoreGifs = useCallback(async () => {
    if (
      gifLoading ||
      gifLoadingMore ||
      !gifHasMore ||
      gifNextOffset === null ||
      (gifCategory === 'recent' && !debouncedGifQuery)
    ) {
      return;
    }
    setGifLoadingMore(true);
    try {
      const page = await searchGifsPaginated({
        query: debouncedGifQuery,
        category: gifCategory === 'recent' ? 'trending' : gifCategory,
        offset: gifNextOffset,
        limit: 12,
      });
      setGifResults((prev) => {
        const seen = new Set(prev.map((g) => g.gifUrl));
        const extra = page.items.filter((g) => !seen.has(g.gifUrl));
        return [...prev, ...extra];
      });
      setGifNextOffset(page.nextOffset);
      setGifHasMore(page.hasMore);
    } finally {
      setGifLoadingMore(false);
    }
  }, [
    gifLoading,
    gifLoadingMore,
    gifHasMore,
    gifNextOffset,
    gifCategory,
    debouncedGifQuery,
  ]);

  // Infinite scroll IntersectionObserver on bottom sentinel
  useEffect(() => {
    if (
      activeTab !== 'gif' ||
      !gifHasMore ||
      typeof IntersectionObserver === 'undefined'
    ) {
      return;
    }
    const sentinel = gifLoadMoreSentinelRef.current;
    const root = gifGridRef.current;
    if (!sentinel || !root) return;

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          handleLoadMoreGifs().catch(() => {});
        }
      },
      { root, rootMargin: '80px' }
    );
    observer.observe(sentinel);
    return () => observer.disconnect();
  }, [activeTab, gifHasMore, handleLoadMoreGifs]);

  const handleConfirmSendGif = async (gif: GifSearchResultItem) => {
    if (sendingGif) return;
    setSendingGif(true);
    try {
      setRecentGifs(saveRecentGif(gif));
      await onSendGif(gif);
      setSelectedGifPreview(null);
    } finally {
      setSendingGif(false);
    }
  };

  // =========================================================================
  // 3. Modern Sticker Picker State (Packs, Categories, Search, Recents, Favs)
  // =========================================================================
  const [stickerSearch, setStickerSearch] = useState('');
  const [stickerCatFilter, setStickerCatFilter] = useState<
    'all' | 'recent' | 'favorites' | StickerCategoryId
  >('all');
  const [stickerPackFilter, setStickerPackFilter] = useState<
    'all' | StickerPackId
  >('all');
  const [recentStickerIds, setRecentStickerIds] = useState<string[]>(() =>
    loadStoredStickerIds(RECENT_STICKERS_STORAGE_KEY)
  );
  const [favoriteStickerIds, setFavoriteStickerIds] = useState<string[]>(() =>
    loadStoredStickerIds(FAVORITE_STICKERS_STORAGE_KEY)
  );
  const [selectedStickerPreview, setSelectedStickerPreview] =
    useState<StickerDefinition | null>(null);
  const [sendingSticker, setSendingSticker] = useState(false);

  const stickerGridRef = useRef<HTMLDivElement | null>(null);

  const toggleFavoriteSticker = (stickerId: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    setFavoriteStickerIds((prev) => {
      const exists = prev.includes(stickerId);
      const next = exists
        ? prev.filter((id) => id !== stickerId)
        : [stickerId, ...prev].slice(0, 24);
      saveStoredStickerIds(FAVORITE_STICKERS_STORAGE_KEY, next);
      return next;
    });
  };

  const filteredStickers = useMemo(() => {
    const q = stickerSearch.trim().toLowerCase();
    let baseList: StickerDefinition[] = STICKER_CATALOG;

    if (!q) {
      if (stickerCatFilter === 'recent') {
        baseList = recentStickerIds
          .map((id) => STICKER_CATALOG.find((s) => s.id === id))
          .filter((s): s is StickerDefinition => Boolean(s));
      } else if (stickerCatFilter === 'favorites') {
        baseList = favoriteStickerIds
          .map((id) => STICKER_CATALOG.find((s) => s.id === id))
          .filter((s): s is StickerDefinition => Boolean(s));
      } else if (stickerCatFilter !== 'all') {
        baseList = baseList.filter((s) => s.category === stickerCatFilter);
      }
    }

    if (stickerPackFilter !== 'all') {
      baseList = baseList.filter((s) => s.packId === stickerPackFilter);
    }

    if (q) {
      baseList = baseList.filter(
        (s) =>
          s.label.toLowerCase().includes(q) ||
          s.packName.toLowerCase().includes(q) ||
          s.category.includes(q) ||
          s.tags.some((t) => t.includes(q))
      );
    }

    return baseList;
  }, [
    stickerSearch,
    stickerCatFilter,
    stickerPackFilter,
    recentStickerIds,
    favoriteStickerIds,
  ]);

  const handleConfirmSendSticker = async (sticker: StickerDefinition) => {
    if (sendingSticker) return;
    setSendingSticker(true);
    try {
      setRecentStickerIds((prev) => {
        const next = [sticker.id, ...prev.filter((id) => id !== sticker.id)].slice(
          0,
          24
        );
        saveStoredStickerIds(RECENT_STICKERS_STORAGE_KEY, next);
        return next;
      });
      await onSendSticker(sticker);
      setSelectedStickerPreview(null);
    } finally {
      setSendingSticker(false);
    }
  };

  const activeToneMeta =
    SKIN_TONE_OPTIONS.find((t) => t.code === skinTone) || SKIN_TONE_OPTIONS[0];
  const suggestedList =
    suggestedMode === 'frequent' ? frequentEmojis : recentEmojis;

  return (
    <div
      data-testid="composer-media-popover"
      className="mb-2.5 w-full max-w-full min-w-0 overflow-hidden rounded-2xl border border-white/[0.09] bg-[#12121f]/98 shadow-[0_20px_50px_rgba(0,0,0,0.65)] backdrop-blur-xl"
    >
      {/* Unified Gboard-Style Top Tab Bar */}
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] bg-[#0e0e18] px-2.5 pt-1.5 sm:px-3.5">
        <div
          role="tablist"
          aria-label="Expression picker mode"
          className="hc-tab-scroller flex min-w-0 flex-1 items-center gap-1 overflow-x-auto"
        >
          {(
            [
              { id: 'emoji', label: 'Emoji', icon: '😀', testId: 'tab-emoji-picker' },
              { id: 'gif', label: 'GIF', icon: '🎬', testId: 'tab-gif-picker' },
              {
                id: 'sticker',
                label: 'Stickers',
                icon: '✨',
                testId: 'tab-sticker-picker',
              },
            ] as const
          ).map((tab) => {
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                data-testid={tab.testId}
                onClick={(e) => {
                  onTabChange(tab.id);
                  e.currentTarget.scrollIntoView?.({
                    block: 'nearest',
                    inline: 'nearest',
                  });
                }}
                className="hc-underline-tab inline-flex touch-manipulation items-center gap-1.5 px-3 py-2 text-xs font-medium text-zinc-400 transition hover:text-zinc-100 aria-selected:text-violet-200"
              >
                <span aria-hidden="true">{tab.icon}</span>
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Close media picker"
          className="mb-1 inline-flex h-7 w-7 shrink-0 touch-manipulation items-center justify-center rounded-lg text-zinc-400 transition hover:bg-white/[0.07] hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* ================================================================= */}
      {/* TAB 1: COMPLETE UNICODE EMOJI KEYBOARD (emoji-picker-react data)  */}
      {/* ================================================================= */}
      {activeTab === 'emoji' && (
        <div
          role="tabpanel"
          aria-label="Emoji keyboard"
          data-testid="emoji-picker-panel"
          className="p-2.5 sm:p-3"
        >
          {/* Search + Skin Tone Trigger Row */}
          <div className="relative flex items-center gap-1.5">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={emojiSearch}
                onChange={(e) => setEmojiSearch(e.target.value)}
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="Search 1,900+ emojis (e.g. rocket, smile, flag)…"
                aria-label="Search emojis"
                data-testid="emoji-search-input"
                className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-1.5 pl-8 pr-7 text-base text-white placeholder-zinc-500 outline-none transition focus:border-violet-500 sm:text-xs"
              />
              {emojiSearch && (
                <button
                  type="button"
                  onClick={() => setEmojiSearch('')}
                  aria-label="Clear emoji search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-zinc-400 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {/* Skin Tone Selector Trigger */}
            <div className="relative shrink-0">
              <button
                type="button"
                data-testid="emoji-skin-tone-trigger"
                aria-label={`Select emoji skin tone (${activeToneMeta.label})`}
                aria-expanded={skinToneMenuOpen}
                onClick={() => setSkinToneMenuOpen((prev) => !prev)}
                className="inline-flex h-8 touch-manipulation items-center gap-1 rounded-xl border border-white/[0.08] bg-[#09090f] px-2 text-sm transition hover:border-violet-500/40 hover:bg-white/[0.04]"
                title={`Skin tone: ${activeToneMeta.label}`}
              >
                <span>{activeToneMeta.handGlyph}</span>
                <span
                  aria-hidden="true"
                  style={{ backgroundColor: activeToneMeta.swatch }}
                  className="h-2.5 w-2.5 rounded-full ring-1 ring-white/25"
                />
              </button>

              {skinToneMenuOpen && (
                <div
                  data-testid="emoji-skin-tone-menu"
                  role="listbox"
                  aria-label="Skin tone options"
                  className="absolute right-0 top-full z-30 mt-1.5 flex max-w-[calc(100dvw-2rem)] flex-wrap items-center justify-end gap-1 rounded-xl border border-white/[0.12] bg-[#161626] p-1.5 shadow-2xl"
                >
                  {SKIN_TONE_OPTIONS.map((opt) => (
                    <button
                      key={opt.code}
                      type="button"
                      role="option"
                      aria-selected={skinTone === opt.code}
                      data-testid={`skin-tone-option-${opt.code}`}
                      onClick={() => handleSelectSkinTone(opt.code)}
                      title={opt.label}
                      className={`flex h-8 w-8 items-center justify-center rounded-lg text-base transition ${
                        skinTone === opt.code
                          ? 'bg-violet-500/30 ring-1 ring-violet-400'
                          : 'hover:bg-white/[0.08]'
                      }`}
                    >
                      {opt.handGlyph}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Gboard 10-Icon Category Rail (Recent + All 9 Standard Unicode Categories) */}
          <div
            role="tablist"
            aria-label="Emoji categories"
            className="hc-tab-scroller mt-2 flex items-center gap-0.5 overflow-x-auto border-b border-white/[0.06] pb-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={!emojiSearch && activeEmojiNav === 'recent'}
              aria-label="Recently and frequently used"
              title="Recently & Frequently Used"
              data-testid="emoji-cat-recent"
              onClick={() => jumpToEmojiSection('recent')}
              className="hc-underline-tab flex h-7 w-7 shrink-0 touch-manipulation items-center justify-center rounded-lg text-sm text-zinc-400 transition hover:bg-white/[0.05] hover:text-white aria-selected:text-violet-300"
            >
              <Clock className="h-3.5 w-3.5" />
            </button>
            {UNICODE_EMOJI_CATEGORIES.map((cat) => (
              <button
                key={cat.id}
                type="button"
                role="tab"
                aria-selected={!emojiSearch && activeEmojiNav === cat.id}
                aria-label={cat.label}
                title={cat.label}
                data-testid={`emoji-cat-${cat.id}`}
                onClick={() => jumpToEmojiSection(cat.id)}
                className="hc-underline-tab flex h-7 min-w-7 shrink-0 touch-manipulation items-center justify-center rounded-lg px-1.5 text-sm transition hover:bg-white/[0.05] aria-selected:bg-violet-500/12"
              >
                <span aria-hidden="true">{cat.icon}</span>
              </button>
            ))}
          </div>

          {/* Per-Emoji 6-Tone Variation Strip (on right-click or long-press) */}
          {variationTarget && variationTarget.variations.length > 0 && (
            <div
              data-testid="emoji-variation-popover"
              className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-violet-500/35 bg-[#171729] px-2.5 py-1.5"
            >
              <div className="flex flex-wrap items-center gap-1">
                {[
                  variationTarget.baseEmoji,
                  ...variationTarget.variations.map(unifiedToNativeEmoji),
                ]
                  .filter(Boolean)
                  .map((variantGlyph) => (
                    <button
                      key={variantGlyph}
                      type="button"
                      data-testid={`emoji-variant-${variantGlyph}`}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => handlePickEmoji(variantGlyph)}
                      className="flex h-8 w-8 items-center justify-center rounded-lg text-lg transition hover:scale-110 hover:bg-violet-500/25"
                    >
                      {variantGlyph}
                    </button>
                  ))}
              </div>
              <button
                type="button"
                onClick={() => setVariationTarget(null)}
                aria-label="Close skin tone variants"
                className="rounded p-1 text-zinc-400 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Continuous Smooth-Scrolling Emoji Viewport */}
          <div
            ref={emojiViewportRef}
            data-testid="emoji-grid"
            onScroll={handleEmojiViewportScroll}
            onKeyDown={(e) => handleSpatialGridKeyDown(e, emojiViewportRef.current)}
            className="mt-2 max-h-56 overflow-y-auto pr-0.5 scroll-smooth sm:max-h-64"
          >
            {emojiSearchResults ? (
              emojiSearchResults.length === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-400">
                  No emojis match &ldquo;{emojiSearch.trim()}&rdquo;
                </div>
              ) : (
                <div>
                  <div className="mb-1.5 flex items-center justify-between px-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                    <span>Search Results ({emojiSearchResults.length})</span>
                  </div>
                  <div className="grid grid-cols-[repeat(auto-fill,minmax(36px,1fr))] gap-0.5">
                    {emojiSearchResults.map((entry) => {
                      const glyph = resolveTonedEmoji(entry, skinTone);
                      const hasVars = entry.variations.length > 0;
                      return (
                        <button
                          key={entry.unified}
                          type="button"
                          data-grid-cell="true"
                          data-testid={`emoji-item-${glyph}`}
                          title={entry.name}
                          aria-label={entry.name}
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => handlePickEmoji(glyph)}
                          onContextMenu={(e) => {
                            if (hasVars) {
                              e.preventDefault();
                              setVariationTarget(entry);
                            }
                          }}
                          onMouseEnter={() =>
                            setHoveredEmojiInfo({ glyph, name: entry.name })
                          }
                          className="relative flex h-9 w-full touch-manipulation items-center justify-center rounded-lg text-xl transition hover:scale-110 hover:bg-violet-500/20 focus-visible:outline-2 focus-visible:outline-violet-400"
                        >
                          <span>{glyph}</span>
                          {hasVars && (
                            <span
                              aria-hidden="true"
                              className="absolute bottom-1 right-1 h-1 w-1 rounded-full bg-violet-400/70"
                            />
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )
            ) : (
              <div className="space-y-3">
                {/* Recently Used / Frequently Used Section */}
                {suggestedList.length > 0 && (
                  <section
                    ref={(el) => {
                      emojiCategoryRefs.current.recent = el;
                    }}
                    data-testid="recent-emojis-section"
                  >
                    <div className="sticky top-0 z-10 flex items-center justify-between bg-[#12121f]/95 px-1 py-1 backdrop-blur">
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                        {suggestedMode === 'frequent'
                          ? 'Frequently Used'
                          : 'Recently Used'}
                      </span>
                      <div className="flex flex-wrap items-center gap-1">
                        <button
                          type="button"
                          data-testid="emoji-suggested-mode-recent"
                          onClick={() => setSuggestedMode('recent')}
                          className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium transition ${
                            suggestedMode === 'recent'
                              ? 'bg-violet-500/25 text-violet-200'
                              : 'text-zinc-500 hover:text-zinc-300'
                          }`}
                        >
                          Recent
                        </button>
                        <button
                          type="button"
                          data-testid="emoji-suggested-mode-frequent"
                          onClick={() => setSuggestedMode('frequent')}
                          className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium transition ${
                            suggestedMode === 'frequent'
                              ? 'bg-violet-500/25 text-violet-200'
                              : 'text-zinc-500 hover:text-zinc-300'
                          }`}
                        >
                          Top Used
                        </button>
                      </div>
                    </div>
                    <div className="grid grid-cols-[repeat(auto-fill,minmax(36px,1fr))] gap-0.5">
                      {suggestedList.map((em) => (
                        <button
                          key={`suggested-${em}`}
                          type="button"
                          data-grid-cell="true"
                          data-testid={`recent-emoji-${em}`}
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => handlePickEmoji(em)}
                          className="flex h-9 w-full touch-manipulation items-center justify-center rounded-lg bg-white/[0.02] text-xl transition hover:scale-110 hover:bg-violet-500/20 focus-visible:outline-2 focus-visible:outline-violet-400"
                        >
                          {em}
                        </button>
                      ))}
                    </div>
                  </section>
                )}

                {/* All 9 Standard Unicode Emoji Categories */}
                {UNICODE_EMOJI_CATEGORIES.map((cat, catIdx) => {
                  const items = EMOJI_SECTIONS_BY_CATEGORY[cat.id];
                  return (
                    <section
                      key={cat.id}
                      ref={(el) => {
                        emojiCategoryRefs.current[cat.id] = el;
                      }}
                      data-testid={`emoji-section-${cat.id}`}
                      className={catIdx >= 2 ? 'hc-deferred-media-card' : undefined}
                    >
                      <h3 className="sticky top-0 z-10 bg-[#12121f]/95 px-1 py-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-400 backdrop-blur">
                        {cat.label}
                      </h3>
                      <div className="grid grid-cols-[repeat(auto-fill,minmax(36px,1fr))] gap-0.5">
                        {items.map((entry) => {
                          const glyph = resolveTonedEmoji(entry, skinTone);
                          const hasVars = entry.variations.length > 0;
                          return (
                            <button
                              key={entry.unified}
                              type="button"
                              data-grid-cell="true"
                              data-testid={`emoji-item-${glyph}`}
                              title={entry.name}
                              aria-label={entry.name}
                              onMouseDown={(e) => e.preventDefault()}
                              onClick={() => {
                                if (emojiLongPressTriggeredRef.current) {
                                  emojiLongPressTriggeredRef.current = false;
                                  return;
                                }
                                handlePickEmoji(glyph);
                              }}
                              onContextMenu={(e) => {
                                if (hasVars) {
                                  e.preventDefault();
                                  setVariationTarget(entry);
                                }
                              }}
                              onPointerDown={() => {
                                emojiLongPressTriggeredRef.current = false;
                                if (!hasVars) return;
                                if (emojiLongPressTimerRef.current) {
                                  clearTimeout(emojiLongPressTimerRef.current);
                                }
                                emojiLongPressTimerRef.current = window.setTimeout(
                                  () => {
                                    emojiLongPressTriggeredRef.current = true;
                                    setVariationTarget(entry);
                                  },
                                  480
                                );
                              }}
                              onPointerMove={() => {
                                if (emojiLongPressTimerRef.current) {
                                  clearTimeout(emojiLongPressTimerRef.current);
                                  emojiLongPressTimerRef.current = null;
                                }
                              }}
                              onPointerUp={() => {
                                if (emojiLongPressTimerRef.current) {
                                  clearTimeout(emojiLongPressTimerRef.current);
                                  emojiLongPressTimerRef.current = null;
                                }
                              }}
                              onPointerCancel={() => {
                                emojiLongPressTriggeredRef.current = false;
                                if (emojiLongPressTimerRef.current) {
                                  clearTimeout(emojiLongPressTimerRef.current);
                                  emojiLongPressTimerRef.current = null;
                                }
                              }}
                              onMouseEnter={() =>
                                setHoveredEmojiInfo({ glyph, name: entry.name })
                              }
                              className="relative flex h-9 w-full touch-manipulation items-center justify-center rounded-lg text-xl transition hover:scale-110 hover:bg-violet-500/20 focus-visible:outline-2 focus-visible:outline-violet-400"
                            >
                              <span>{glyph}</span>
                              {hasVars && (
                                <span
                                  aria-hidden="true"
                                  className="absolute bottom-1 right-1 h-1 w-1 rounded-full bg-violet-400/65"
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </section>
                  );
                })}
              </div>
            )}
          </div>

          {/* Subtle Gboard Preview & Info Footer */}
          <div className="mt-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 border-t border-white/[0.06] pt-1.5 text-[11px] text-zinc-400">
            <div className="flex min-w-0 flex-1 items-center gap-2 truncate">
              <span className="text-base leading-none">
                {hoveredEmojiInfo ? hoveredEmojiInfo.glyph : '✨'}
              </span>
              <span className="truncate capitalize text-zinc-300">
                {hoveredEmojiInfo
                  ? hoveredEmojiInfo.name
                  : `${TOTAL_UNICODE_EMOJI_COUNT.toLocaleString()} Unicode emojis • Hold or right-click for skin tones`}
              </span>
            </div>
            <span className="shrink-0 text-[10px] text-zinc-500">Offline Ready</span>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: MODERN GIF DISCOVERY PICKER                                */}
      {/* ================================================================= */}
      {activeTab === 'gif' && (
        <div
          role="tabpanel"
          aria-label="GIF discovery"
          data-testid="gif-picker-panel"
          className="space-y-2.5 p-2.5 sm:p-3"
        >
          {/* Debounced Search Input */}
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={gifInput}
              onChange={(e) => setGifInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  setDebouncedGifQuery(gifInput.trim());
                }
              }}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="Search GIFs (e.g. celebrate, rocket, applause, cat)…"
              aria-label="Search GIFs"
              data-testid="gif-search-input"
              className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-1.5 pl-8 pr-7 text-base text-white placeholder-zinc-500 outline-none transition focus:border-violet-500 sm:text-xs"
            />
            {gifInput && (
              <button
                type="button"
                onClick={() => {
                  setGifInput('');
                  setDebouncedGifQuery('');
                }}
                aria-label="Clear GIF search"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-zinc-400 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {/* Recent + Trending + Discovery Category Chips */}
          <div className="hc-tab-scroller flex items-center gap-1 overflow-x-auto pb-0.5">
            {recentGifs.length > 0 && (
              <button
                type="button"
                data-testid="gif-cat-recent"
                onClick={() => {
                  setGifInput('');
                  setDebouncedGifQuery('');
                  setGifCategory('recent');
                }}
                className={`inline-flex shrink-0 touch-manipulation items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                  !debouncedGifQuery && gifCategory === 'recent'
                    ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                    : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <Clock className="h-3 w-3" />
                <span>Recent ({recentGifs.length})</span>
              </button>
            )}
            {GIF_CATEGORIES.map((cat) => {
              const active = !debouncedGifQuery && gifCategory === cat.id;
              return (
                <button
                  key={cat.id}
                  type="button"
                  data-testid={`gif-cat-${cat.id}`}
                  onClick={(e) => {
                    setGifInput('');
                    setDebouncedGifQuery('');
                    setGifCategory(cat.id);
                    e.currentTarget.scrollIntoView?.({
                      block: 'nearest',
                      inline: 'nearest',
                    });
                  }}
                  className={`inline-flex shrink-0 touch-manipulation items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                    active
                      ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                      : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  <span aria-hidden="true">{cat.icon}</span>
                  <span>{cat.label}</span>
                </button>
              );
            })}
          </div>

          {/* Non-Destructive Provider Warning + Retry */}
          {gifWarning && (
            <div
              data-testid="gif-provider-warning"
              className="flex items-center justify-between gap-2 rounded-xl border border-amber-500/25 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200"
            >
              <span className="flex min-w-0 flex-1 items-center gap-1.5 truncate">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{gifWarning}</span>
              </span>
              <button
                type="button"
                data-testid="gif-retry-btn"
                onClick={() => setGifRetryTick((n) => n + 1)}
                className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-amber-400/30 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-100 hover:bg-amber-500/25"
              >
                <RefreshCw className="h-3 w-3" />
                Retry
              </button>
            </div>
          )}

          {/* Selected GIF Preview & E2EE Send Bar */}
          {selectedGifPreview && (
            <div
              data-testid="gif-preview-card"
              className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-violet-500/35 bg-[#09090f] p-2.5"
            >
              <div className="flex min-w-0 flex-1 items-center gap-2.5">
                <img
                  src={selectedGifPreview.previewUrl}
                  alt={selectedGifPreview.title}
                  referrerPolicy="no-referrer"
                  crossOrigin="anonymous"
                  className="h-12 w-12 shrink-0 rounded-lg border border-white/10 object-cover"
                />
                <div className="min-w-0">
                  <div className="truncate text-xs font-semibold text-white">
                    {selectedGifPreview.title}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-zinc-400">
                    <span
                      className={`rounded px-1.5 py-0.2 font-medium ${
                        selectedGifPreview.source === 'wikimedia'
                          ? 'bg-sky-500/15 text-sky-300'
                          : 'bg-emerald-500/15 text-emerald-300'
                      }`}
                    >
                      {selectedGifPreview.sourceLabel || 'Open Source'}
                    </span>
                    {selectedGifPreview.license && (
                      <span>• {selectedGifPreview.license}</span>
                    )}
                    <span>• Encrypted E2EE</span>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setSelectedGifPreview(null)}
                  className="rounded-lg border border-white/[0.08] px-2.5 py-1.5 text-[11px] text-zinc-300 hover:bg-white/[0.05]"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={sendingGif}
                  onClick={() => handleConfirmSendGif(selectedGifPreview)}
                  data-testid="send-gif-btn"
                  className="rounded-xl bg-violet-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                >
                  {sendingGif ? 'Sending…' : 'Send GIF'}
                </button>
              </div>
            </div>
          )}

          {/* GIF Grid with Skeletons & Infinite Pagination */}
          <div
            ref={gifGridRef}
            onKeyDown={(e) => handleSpatialGridKeyDown(e, gifGridRef.current)}
            className="max-h-52 overflow-y-auto pr-0.5 sm:max-h-60"
          >
            {gifLoading && gifResults.length === 0 ? (
              <div
                data-testid="gif-loading-skeletons"
                className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:grid-cols-4"
              >
                {Array.from({ length: 8 }).map((_, idx) => (
                  <div
                    key={idx}
                    className="h-24 animate-pulse rounded-xl border border-white/[0.05] bg-white/[0.04]"
                  />
                ))}
              </div>
            ) : gifResults.length === 0 ? (
              <div className="py-8 text-center text-xs text-zinc-400">
                No GIFs found. Try another keyword or browse Trending.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:grid-cols-4">
                  {gifResults.map((gif, idx) => {
                    const isSelected = selectedGifPreview?.id === gif.id;
                    const isProvider = gif.source === 'wikimedia';
                    return (
                      <button
                        key={gif.id}
                        type="button"
                        data-grid-cell="true"
                        onClick={() => setSelectedGifPreview(gif)}
                        data-testid={`gif-item-${gif.id}`}
                        className={`${
                          idx >= 8 ? 'hc-deferred-media-card ' : ''
                        }group relative flex min-w-0 touch-manipulation flex-col overflow-hidden rounded-xl border p-1.5 text-left transition ${
                          isSelected
                            ? 'border-violet-500 bg-violet-500/15 shadow-[0_0_0_1px_rgba(139,92,246,0.3)]'
                            : 'border-white/[0.07] bg-[#09090f] hover:border-violet-500/40 hover:bg-white/[0.03]'
                        }`}
                      >
                        <div className="relative h-20 w-full overflow-hidden rounded-lg bg-[#141424]">
                          <img
                            src={gif.previewUrl}
                            alt={gif.title}
                            loading="lazy"
                            decoding="async"
                            referrerPolicy="no-referrer"
                            crossOrigin="anonymous"
                            className="h-full w-full object-cover transition duration-200 group-hover:scale-105"
                          />
                          <span
                            className={`absolute left-1 top-1 rounded px-1 py-0.5 text-[9px] font-semibold backdrop-blur-sm ${
                              isProvider
                                ? 'bg-sky-950/80 text-sky-200'
                                : 'bg-violet-950/80 text-violet-200'
                            }`}
                          >
                            {isProvider ? 'Wikimedia' : 'OSS'}
                          </span>
                        </div>
                        <span className="mt-1 w-full truncate text-[10px] font-medium text-zinc-300">
                          {gif.title}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {gifHasMore && (
                  <div
                    ref={gifLoadMoreSentinelRef}
                    className="mt-2.5 flex justify-center pb-1"
                  >
                    <button
                      type="button"
                      disabled={gifLoadingMore}
                      onClick={() => handleLoadMoreGifs()}
                      data-testid="gif-load-more-btn"
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.09] bg-white/[0.04] px-3 py-1.5 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.08] disabled:opacity-50"
                    >
                      <Flame className="h-3.5 w-3.5 text-violet-400" />
                      {gifLoadingMore ? 'Loading more GIFs…' : 'Load more GIFs'}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 border-t border-white/[0.06] pt-1.5 text-[10px] text-zinc-500">
            <span className="min-w-0">
              Bundled Open-Source GIFs (CC BY 4.0 / MIT) &amp; Wikimedia Commons (CC / PD)
            </span>
            <span className="shrink-0">No tracking keys</span>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 3: MODERN STICKER PICKER                                      */}
      {/* ================================================================= */}
      {activeTab === 'sticker' && (
        <div
          role="tabpanel"
          aria-label="Sticker packs"
          data-testid="sticker-picker-panel"
          className="space-y-2.5 p-2.5 sm:p-3"
        >
          {/* Sticker Search Input */}
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={stickerSearch}
              onChange={(e) => setStickerSearch(e.target.value)}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="Search stickers (e.g. fire, fox, love, coffee, meme, rocket)…"
              aria-label="Search stickers"
              data-testid="sticker-search-input"
              className="w-full rounded-xl border border-white/[0.08] bg-[#09090f] py-1.5 pl-8 pr-7 text-base text-white placeholder-zinc-500 outline-none transition focus:border-violet-500 sm:text-xs"
            />
            {stickerSearch && (
              <button
                type="button"
                onClick={() => setStickerSearch('')}
                aria-label="Clear sticker search"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-zinc-400 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {/* Expressive Category Bar (All + Recent + Favorites + 8 Categories) */}
          <div className="hc-tab-scroller flex items-center gap-1 overflow-x-auto pb-0.5">
            <button
              type="button"
              data-testid="sticker-cat-all"
              onClick={() => setStickerCatFilter('all')}
              className={`shrink-0 touch-manipulation rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                stickerCatFilter === 'all'
                  ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                  : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              All ({STICKER_CATALOG.length})
            </button>
            <button
              type="button"
              data-testid="sticker-cat-recent"
              onClick={() => setStickerCatFilter('recent')}
              className={`inline-flex shrink-0 touch-manipulation items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                stickerCatFilter === 'recent'
                  ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                  : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Clock className="h-3 w-3" />
              <span>Recent</span>
            </button>
            <button
              type="button"
              data-testid="sticker-cat-favorites"
              onClick={() => setStickerCatFilter('favorites')}
              className={`inline-flex shrink-0 touch-manipulation items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                stickerCatFilter === 'favorites'
                  ? 'border-amber-500/50 bg-amber-500/15 text-amber-200'
                  : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Star className="h-3 w-3" />
              <span>Favorites ({favoriteStickerIds.length})</span>
            </button>
            {STICKER_CATEGORIES.map((cat) => (
              <button
                key={cat.id}
                type="button"
                data-testid={`sticker-cat-${cat.id}`}
                onClick={(e) => {
                  setStickerCatFilter(cat.id);
                  e.currentTarget.scrollIntoView?.({
                    block: 'nearest',
                    inline: 'nearest',
                  });
                }}
                className={`inline-flex shrink-0 touch-manipulation items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                  stickerCatFilter === cat.id
                    ? 'border-violet-500/50 bg-violet-500/20 text-violet-100'
                    : 'border-white/[0.07] bg-[#09090f] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <span aria-hidden="true">{cat.icon}</span>
                <span>{cat.label}</span>
              </button>
            ))}
          </div>

          {/* Modular Licensed Pack Filter Strip */}
          <div className="hc-tab-scroller flex items-center gap-1 overflow-x-auto border-b border-white/[0.06] pb-1.5">
            <button
              type="button"
              data-testid="sticker-pack-all"
              onClick={() => setStickerPackFilter('all')}
              className={`shrink-0 rounded-lg px-2 py-0.5 text-[10px] font-medium transition ${
                stickerPackFilter === 'all'
                  ? 'bg-violet-500/25 text-violet-200'
                  : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
              }`}
            >
              All Packs
            </button>
            {STICKER_PACKS.map((pack) => (
              <button
                key={pack.id}
                type="button"
                data-testid={`sticker-pack-${pack.id}`}
                onClick={() => setStickerPackFilter(pack.id)}
                className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2 py-0.5 text-[10px] font-medium transition ${
                  stickerPackFilter === pack.id
                    ? 'bg-violet-500/25 text-violet-200'
                    : 'text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200'
                }`}
              >
                {pack.animated && (
                  <Sparkles className="h-2.5 w-2.5 text-violet-400" />
                )}
                <span>{pack.name}</span>
              </button>
            ))}
          </div>

          {/* Selected Sticker Preview Card */}
          {selectedStickerPreview && (
            <div
              data-testid="sticker-preview-card"
              className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-violet-500/35 bg-[#09090f] p-2.5"
            >
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <img
                  src={selectedStickerPreview.svgDataUrl}
                  alt={selectedStickerPreview.label}
                  className="h-14 w-14 shrink-0 object-contain drop-shadow-[0_4px_12px_rgba(139,92,246,0.3)]"
                />
                <div className="min-w-0">
                  <div className="truncate text-xs font-semibold text-white">
                    {selectedStickerPreview.label}
                  </div>
                  <div className="text-[10px] text-zinc-400">
                    {selectedStickerPreview.packName} •{' '}
                    {selectedStickerPreview.animated ? 'Animated' : '3D Static'} •{' '}
                    {selectedStickerPreview.license}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  aria-label={
                    favoriteStickerIds.includes(selectedStickerPreview.id)
                      ? 'Remove sticker from favorites'
                      : 'Add sticker to favorites'
                  }
                  onClick={() => toggleFavoriteSticker(selectedStickerPreview.id)}
                  className={`rounded-xl border p-2 transition ${
                    favoriteStickerIds.includes(selectedStickerPreview.id)
                      ? 'border-amber-400/40 bg-amber-500/15 text-amber-300'
                      : 'border-white/[0.08] text-zinc-400 hover:text-white'
                  }`}
                >
                  <Star
                    className="h-3.5 w-3.5"
                    fill={
                      favoriteStickerIds.includes(selectedStickerPreview.id)
                        ? 'currentColor'
                        : 'none'
                    }
                  />
                </button>
                <button
                  type="button"
                  disabled={sendingSticker}
                  onClick={() => handleConfirmSendSticker(selectedStickerPreview)}
                  data-testid="send-sticker-btn"
                  className="rounded-xl bg-violet-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                >
                  {sendingSticker ? 'Sending…' : 'Send Sticker'}
                </button>
              </div>
            </div>
          )}

          {/* Responsive Offline-Bundled Sticker Grid */}
          <div
            ref={stickerGridRef}
            onKeyDown={(e) => handleSpatialGridKeyDown(e, stickerGridRef.current)}
            className="max-h-52 overflow-y-auto pr-0.5 sm:max-h-60"
          >
            {filteredStickers.length === 0 ? (
              <div className="py-8 text-center text-xs text-zinc-400">
                {stickerCatFilter === 'favorites'
                  ? 'No favorite stickers yet — tap the ★ icon on any sticker to save it.'
                  : stickerCatFilter === 'recent'
                    ? 'No recently sent stickers yet.'
                    : 'No stickers match your filter.'}
              </div>
            ) : (
              <div className="grid grid-cols-3 gap-2 min-[380px]:grid-cols-4 sm:grid-cols-5">
                {filteredStickers.map((st, idx) => {
                  const isSelected = selectedStickerPreview?.id === st.id;
                  const isFav = favoriteStickerIds.includes(st.id);
                  return (
                    <div
                      key={st.id}
                      className={`${
                        idx >= 10 ? 'hc-deferred-media-card ' : ''
                      }group relative min-w-0`}
                    >
                      <button
                        type="button"
                        data-grid-cell="true"
                        onClick={() => setSelectedStickerPreview(st)}
                        onDoubleClick={() => handleConfirmSendSticker(st)}
                        data-testid={`sticker-item-${st.id}`}
                        className={`flex w-full touch-manipulation flex-col items-center rounded-xl border p-2 transition ${
                          isSelected
                            ? 'border-violet-500 bg-violet-500/15 shadow-[0_0_0_1px_rgba(139,92,246,0.3)]'
                            : 'border-white/[0.06] bg-[#09090f] hover:border-violet-500/35 hover:bg-white/[0.04]'
                        }`}
                      >
                        <img
                          src={st.svgDataUrl}
                          alt={st.label}
                          loading="lazy"
                          decoding="async"
                          className="h-12 w-12 object-contain transition duration-150 group-hover:scale-110"
                        />
                        <span className="mt-1 w-full truncate text-center text-[10px] font-medium text-zinc-300">
                          {st.label}
                        </span>
                        {st.animated && (
                          <span className="absolute left-1.5 top-1.5 rounded bg-violet-500/20 px-1 py-0.2 text-[8px] font-semibold uppercase text-violet-200">
                            Anim
                          </span>
                        )}
                      </button>

                      <button
                        type="button"
                        data-testid={`favorite-sticker-btn-${st.id}`}
                        aria-label={
                          isFav
                            ? `Unfavorite ${st.label}`
                            : `Favorite ${st.label}`
                        }
                        onClick={(e) => toggleFavoriteSticker(st.id, e)}
                        className={`absolute right-1.5 top-1.5 rounded-md p-1 transition ${
                          isFav
                            ? 'text-amber-300 opacity-100'
                            : 'text-zinc-500 opacity-70 hover:text-amber-200 group-hover:opacity-100'
                        }`}
                      >
                        <Star
                          className="h-3 w-3"
                          fill={isFav ? 'currentColor' : 'none'}
                        />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 border-t border-white/[0.06] pt-1.5 text-[10px] text-zinc-500">
            <span className="min-w-0">
              Offline Packs • Google Noto Animated (CC BY 4.0) &amp; Microsoft Fluent 3D (MIT)
            </span>
            <span className="shrink-0">Double-click to quick send</span>
          </div>
        </div>
      )}
    </div>
  );
};
