import React from 'react';
import { createAvatar } from '@dicebear/core';
import * as adventurerNeutral from '@dicebear/adventurer-neutral';
import * as bottts from '@dicebear/bottts';
import * as funEmoji from '@dicebear/fun-emoji';
import * as pixelArtNeutral from '@dicebear/pixel-art-neutral';
import * as shapes from '@dicebear/shapes';
import * as thumbs from '@dicebear/thumbs';
import { AvatarPresetId } from './types';

export type AvatarThemeId =
  | 'cosmic'
  | 'bots'
  | 'characters'
  | 'critters'
  | 'retro';

export type AvatarShape = 'circle' | 'squircle' | 'hexagon' | 'shield';

export interface AvatarPresetMeta {
  id: AvatarPresetId;
  label: string;
  theme: AvatarThemeId;
  themeLabel: string;
  shape: AvatarShape;
  accentRing: string;
  license: string;
  buildSvgDataUri: () => string;
}

export const AVATAR_THEME_TABS: Array<{
  id: 'all' | AvatarThemeId;
  label: string;
}> = [
  { id: 'all', label: 'All' },
  { id: 'cosmic', label: 'Cosmic' },
  { id: 'bots', label: 'Bots' },
  { id: 'characters', label: 'Characters' },
  { id: 'critters', label: 'Critters' },
  { id: 'retro', label: 'Retro & Geo' },
];

function svgToDataUri(svg: string): string {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

// ============================================================================
// Handcrafted Multi-Layered SVG Illustrations (MIT License — HorizonChat)
// ============================================================================

const SVG_NEBULA = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <radialGradient id="nbBg" cx="35%" cy="28%" r="75%">
      <stop offset="0%" stop-color="#7c3aed"/>
      <stop offset="55%" stop-color="#311068"/>
      <stop offset="100%" stop-color="#120926"/>
    </radialGradient>
    <linearGradient id="nbRing" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#f0abfc"/>
      <stop offset="50%" stop-color="#a78bfa"/>
      <stop offset="100%" stop-color="#38bdf8"/>
    </linearGradient>
    <linearGradient id="nbPlanet" x1="20%" y1="15%" x2="85%" y2="90%">
      <stop offset="0%" stop-color="#e879f9"/>
      <stop offset="55%" stop-color="#8b5cf6"/>
      <stop offset="100%" stop-color="#312e81"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#nbBg)"/>
  <circle cx="20" cy="22" r="1.8" fill="#fae8ff" opacity="0.9"/>
  <circle cx="76" cy="20" r="2.2" fill="#bae6fd" opacity="0.85"/>
  <circle cx="78" cy="70" r="1.6" fill="#f5d0fe" opacity="0.8"/>
  <circle cx="22" cy="74" r="1.4" fill="#c4b5fd" opacity="0.7"/>
  <path d="M14 62 Q48 34 84 40" stroke="#e879f9" stroke-width="5" stroke-linecap="round" fill="none" opacity="0.22"/>
  <circle cx="48" cy="49" r="21" fill="url(#nbPlanet)"/>
  <path d="M31 42 Q48 36 66 44" stroke="#f5d0fe" stroke-width="2.5" fill="none" opacity="0.45"/>
  <ellipse cx="48" cy="50" rx="35" ry="10.5" transform="rotate(-22 48 50)" fill="none" stroke="url(#nbRing)" stroke-width="4.2"/>
  <path d="M68 18 L70 23 L75 25 L70 27 L68 32 L66 27 L61 25 L66 23 Z" fill="#fef08a"/>
</svg>`;

const SVG_SUPERNOVA = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <radialGradient id="snBg" cx="50%" cy="50%" r="70%">
      <stop offset="0%" stop-color="#fb7185"/>
      <stop offset="45%" stop-color="#9d174d"/>
      <stop offset="100%" stop-color="#1e0924"/>
    </radialGradient>
    <linearGradient id="snCore" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#fef9c3"/>
      <stop offset="55%" stop-color="#fb923c"/>
      <stop offset="100%" stop-color="#f43f5e"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#snBg)"/>
  <circle cx="48" cy="48" r="34" fill="none" stroke="#fda4af" stroke-width="1.6" stroke-dasharray="5 5" opacity="0.5"/>
  <circle cx="48" cy="48" r="25" fill="#f43f5e" opacity="0.3"/>
  <polygon points="48,10 55,36 82,28 61,48 82,68 55,60 48,86 41,60 14,68 35,48 14,28 41,36" fill="url(#snCore)"/>
  <polygon points="48,22 53,41 72,48 53,55 48,74 43,55 24,48 43,41" fill="#fffbeb"/>
  <circle cx="48" cy="48" r="8" fill="#ffffff"/>
</svg>`;

const SVG_PULSAR = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="plBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="50%" stop-color="#1e1b4b"/>
      <stop offset="100%" stop-color="#0369a1"/>
    </linearGradient>
    <linearGradient id="plBeam" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#67e8f9"/>
      <stop offset="50%" stop-color="#ffffff"/>
      <stop offset="100%" stop-color="#818cf8"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#plBg)"/>
  <path d="M12 12 L44 44 L36 52 Z" fill="url(#plBeam)" opacity="0.8"/>
  <path d="M84 84 L52 52 L60 44 Z" fill="url(#plBeam)" opacity="0.8"/>
  <ellipse cx="48" cy="48" rx="31" ry="13" transform="rotate(42 48 48)" fill="none" stroke="#38bdf8" stroke-width="3"/>
  <ellipse cx="48" cy="48" rx="23" ry="9" transform="rotate(42 48 48)" fill="none" stroke="#a5b4fc" stroke-width="2" opacity="0.85"/>
  <circle cx="48" cy="48" r="12" fill="#38bdf8"/>
  <circle cx="48" cy="48" r="7" fill="#e0f2fe"/>
  <circle cx="72" cy="24" r="2.2" fill="#bae6fd"/>
  <circle cx="24" cy="70" r="2" fill="#c7d2fe"/>
</svg>`;

const SVG_QUASAR = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <radialGradient id="qsBg" cx="50%" cy="50%" r="72%">
      <stop offset="0%" stop-color="#701a75"/>
      <stop offset="60%" stop-color="#2e1065"/>
      <stop offset="100%" stop-color="#090614"/>
    </radialGradient>
    <linearGradient id="qsDisc" x1="0%" y1="50%" x2="100%" y2="50%">
      <stop offset="0%" stop-color="#f472b6"/>
      <stop offset="50%" stop-color="#fde047"/>
      <stop offset="100%" stop-color="#c084fc"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#qsBg)"/>
  <path d="M48 8 L53 42 L43 42 Z" fill="#f5d0fe" opacity="0.85"/>
  <path d="M48 88 L53 54 L43 54 Z" fill="#f5d0fe" opacity="0.85"/>
  <ellipse cx="48" cy="48" rx="36" ry="12" fill="none" stroke="url(#qsDisc)" stroke-width="6"/>
  <circle cx="48" cy="48" r="13" fill="#090614" stroke="#f0abfc" stroke-width="3"/>
  <path d="M18 48 A30 10 0 0 0 78 48" fill="none" stroke="#fef08a" stroke-width="3"/>
</svg>`;

const SVG_ECLIPSE = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <radialGradient id="ecGlow" cx="54%" cy="46%" r="55%">
      <stop offset="45%" stop-color="#fde68a"/>
      <stop offset="72%" stop-color="#a855f7"/>
      <stop offset="100%" stop-color="#0c0a1a"/>
    </radialGradient>
  </defs>
  <rect width="96" height="96" fill="#0c0a1a"/>
  <circle cx="48" cy="48" r="34" fill="url(#ecGlow)" opacity="0.95"/>
  <circle cx="45" cy="49" r="24" fill="#131026"/>
  <path d="M63 29 A25 25 0 0 1 65 66" fill="none" stroke="#fef9c3" stroke-width="3.2" stroke-linecap="round"/>
  <circle cx="72" cy="30" r="3.5" fill="#ffffff"/>
  <circle cx="20" cy="24" r="1.6" fill="#e9d5ff"/>
  <circle cx="24" cy="76" r="1.5" fill="#fde68a"/>
  <circle cx="78" cy="74" r="1.8" fill="#d8b4fe"/>
</svg>`;

const SVG_COSMOS = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="csBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#1e1b4b"/>
      <stop offset="55%" stop-color="#3b0764"/>
      <stop offset="100%" stop-color="#0f766e"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#csBg)"/>
  <path d="M48 48 m-28 0 a28 18 -25 1 0 56 0 a28 18 -25 1 0 -56 0" fill="none" stroke="#5eead4" stroke-width="3.2" stroke-dasharray="18 8" opacity="0.8"/>
  <path d="M48 48 m-19 0 a19 12 35 1 0 38 0 a19 12 35 1 0 -38 0" fill="none" stroke="#c4b5fd" stroke-width="3.2" opacity="0.9"/>
  <circle cx="48" cy="48" r="10" fill="#f0fdfa"/>
  <circle cx="48" cy="48" r="5.5" fill="#8b5cf6"/>
  <circle cx="22" cy="26" r="2.5" fill="#99f6e4"/>
  <circle cx="74" cy="26" r="2" fill="#ddd6fe"/>
  <circle cx="70" cy="72" r="2.6" fill="#5eead4"/>
</svg>`;

const SVG_AURORA = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="auSky" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#090d1f"/>
      <stop offset="65%" stop-color="#1e1b4b"/>
      <stop offset="100%" stop-color="#111827"/>
    </linearGradient>
    <linearGradient id="auWave1" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="50%" stop-color="#2dd4bf"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#auSky)"/>
  <path d="M6 42 Q28 16 50 34 T90 24 L90 50 Q66 58 46 44 T6 56 Z" fill="url(#auWave1)" opacity="0.82"/>
  <path d="M10 28 Q36 10 58 26 T88 18" fill="none" stroke="#a7f3d0" stroke-width="3" stroke-linecap="round" opacity="0.9"/>
  <polygon points="8,96 34,54 58,96" fill="#1e1b4b"/>
  <polygon points="34,54 42,67 28,67" fill="#a5f3fc" opacity="0.65"/>
  <polygon points="38,96 66,48 94,96" fill="#312e81"/>
  <polygon points="66,48 75,64 59,64" fill="#c4b5fd" opacity="0.7"/>
  <circle cx="22" cy="18" r="1.8" fill="#ffffff"/>
</svg>`;

const SVG_VORTEX = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <radialGradient id="vxBg" cx="50%" cy="50%" r="68%">
      <stop offset="0%" stop-color="#090514"/>
      <stop offset="50%" stop-color="#6b21a8"/>
      <stop offset="100%" stop-color="#be123c"/>
    </radialGradient>
  </defs>
  <rect width="96" height="96" fill="url(#vxBg)"/>
  <path d="M48 16 A32 32 0 0 1 80 48" fill="none" stroke="#fda4af" stroke-width="5" stroke-linecap="round"/>
  <path d="M80 48 A32 32 0 0 1 48 80" fill="none" stroke="#c084fc" stroke-width="5" stroke-linecap="round"/>
  <path d="M48 80 A24 24 0 0 1 24 48" fill="none" stroke="#f472b6" stroke-width="4.5" stroke-linecap="round"/>
  <path d="M24 48 A18 18 0 0 1 48 30" fill="none" stroke="#e9d5ff" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="48" r="11" fill="#090514" stroke="#fbcfe8" stroke-width="2.5"/>
  <circle cx="48" cy="48" r="4" fill="#f43f5e"/>
</svg>`;

const SVG_FOX_KITSUNE = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="fxBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#2e1065"/>
      <stop offset="100%" stop-color="#4c1d95"/>
    </linearGradient>
    <linearGradient id="fxFur" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#fb923c"/>
      <stop offset="100%" stop-color="#ea580c"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#fxBg)"/>
  <polygon points="20,16 38,38 18,48" fill="url(#fxFur)"/>
  <polygon points="24,23 34,37 22,43" fill="#fde68a"/>
  <polygon points="76,16 58,38 78,48" fill="url(#fxFur)"/>
  <polygon points="72,23 62,37 74,43" fill="#fde68a"/>
  <polygon points="18,44 48,28 78,44 68,74 48,84 28,74" fill="url(#fxFur)"/>
  <polygon points="24,54 48,66 48,84 28,74" fill="#fff7ed"/>
  <polygon points="72,54 48,66 48,84 68,74" fill="#fff7ed"/>
  <ellipse cx="36" cy="52" rx="4.2" ry="5" fill="#1e1b4b"/>
  <circle cx="37.5" cy="50.5" r="1.5" fill="#ffffff"/>
  <ellipse cx="60" cy="52" rx="4.2" ry="5" fill="#1e1b4b"/>
  <circle cx="61.5" cy="50.5" r="1.5" fill="#ffffff"/>
  <polygon points="44,66 52,66 48,72" fill="#1e1b4b"/>
  <polygon points="48,34 51,40 48,45 45,40" fill="#e879f9"/>
</svg>`;

const SVG_OWL_ATHENA = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="owBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#172554"/>
      <stop offset="100%" stop-color="#3b0764"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#owBg)"/>
  <ellipse cx="48" cy="56" rx="28" ry="27" fill="#6366f1"/>
  <polygon points="22,36 34,20 40,36" fill="#818cf8"/>
  <polygon points="74,36 62,20 56,36" fill="#818cf8"/>
  <ellipse cx="48" cy="64" rx="18" ry="16" fill="#e0e7ff"/>
  <circle cx="36" cy="46" r="11" fill="#fef3c7" stroke="#312e81" stroke-width="2.5"/>
  <circle cx="60" cy="46" r="11" fill="#fef3c7" stroke="#312e81" stroke-width="2.5"/>
  <circle cx="36" cy="46" r="5.5" fill="#1e1b4b"/>
  <circle cx="38" cy="44" r="2" fill="#ffffff"/>
  <circle cx="60" cy="46" r="5.5" fill="#1e1b4b"/>
  <circle cx="62" cy="44" r="2" fill="#ffffff"/>
  <polygon points="44,53 52,53 48,62" fill="#f59e0b"/>
  <path d="M41 68 Q48 72 55 68" stroke="#818cf8" stroke-width="2.5" fill="none" stroke-linecap="round"/>
</svg>`;

const SVG_CAT_NEKO = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="nkBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#3b0764"/>
      <stop offset="100%" stop-color="#831843"/>
    </linearGradient>
  </defs>
  <rect width="96" height="96" fill="url(#nkBg)"/>
  <polygon points="22,20 40,36 20,48" fill="#1f1635" stroke="#c084fc" stroke-width="2"/>
  <polygon points="25,26 36,36 24,43" fill="#f472b6"/>
  <polygon points="74,20 56,36 76,48" fill="#1f1635" stroke="#c084fc" stroke-width="2"/>
  <polygon points="71,26 60,36 72,43" fill="#f472b6"/>
  <ellipse cx="48" cy="54" rx="28" ry="24" fill="#1f1635" stroke="#a855f7" stroke-width="2.2"/>
  <ellipse cx="37" cy="51" rx="5" ry="5.5" fill="#2dd4bf"/>
  <ellipse cx="37" cy="51" rx="2" ry="4.5" fill="#090614"/>
  <ellipse cx="59" cy="51" rx="5" ry="5.5" fill="#2dd4bf"/>
  <ellipse cx="59" cy="51" rx="2" ry="4.5" fill="#090614"/>
  <polygon points="45,59 51,59 48,63" fill="#f472b6"/>
  <path d="M42 66 Q48 70 54 66" stroke="#f5d0fe" stroke-width="2.2" fill="none" stroke-linecap="round"/>
  <path d="M16 54 L28 56 M16 61 L28 60 M80 54 L68 56 M80 61 L68 60" stroke="#e9d5ff" stroke-width="2" stroke-linecap="round"/>
  <path d="M44 37 A4 4 0 1 1 52 37 A3 3 0 1 0 44 37 Z" fill="#fde047"/>
</svg>`;

export const AVATAR_PRESET_LIST: AvatarPresetMeta[] = [
  // 1. Cosmic & Celestial Crests (Preserves original 8 IDs)
  {
    id: 'nebula',
    label: 'Nebula',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'circle',
    accentRing: 'ring-violet-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_NEBULA),
  },
  {
    id: 'supernova',
    label: 'Supernova',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'squircle',
    accentRing: 'ring-rose-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_SUPERNOVA),
  },
  {
    id: 'pulsar',
    label: 'Pulsar',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'hexagon',
    accentRing: 'ring-sky-400/40',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_PULSAR),
  },
  {
    id: 'quasar',
    label: 'Quasar',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'shield',
    accentRing: 'ring-fuchsia-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_QUASAR),
  },
  {
    id: 'eclipse',
    label: 'Eclipse',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'circle',
    accentRing: 'ring-amber-300/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_ECLIPSE),
  },
  {
    id: 'cosmos',
    label: 'Cosmos',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'squircle',
    accentRing: 'ring-teal-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_COSMOS),
  },
  {
    id: 'aurora',
    label: 'Aurora',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'shield',
    accentRing: 'ring-emerald-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_AURORA),
  },
  {
    id: 'vortex',
    label: 'Vortex',
    theme: 'cosmic',
    themeLabel: 'Cosmic Crest',
    shape: 'hexagon',
    accentRing: 'ring-pink-400/35',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_VORTEX),
  },

  // 2. Cyber Bots (@dicebear/bottts — Pablo Stanley Free Commercial + MIT)
  {
    id: 'bot-atlas',
    label: 'Atlas Bot',
    theme: 'bots',
    themeLabel: 'Cyber Bot',
    shape: 'squircle',
    accentRing: 'ring-violet-400/35',
    license: 'MIT / Bottts Free License',
    buildSvgDataUri: () =>
      createAvatar(bottts, {
        seed: 'HorizonAtlasUnit7',
        size: 96,
        backgroundColor: ['2e1065', '4c1d95'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'bot-nova',
    label: 'Nova Droid',
    theme: 'bots',
    themeLabel: 'Cyber Bot',
    shape: 'hexagon',
    accentRing: 'ring-fuchsia-400/35',
    license: 'MIT / Bottts Free License',
    buildSvgDataUri: () =>
      createAvatar(bottts, {
        seed: 'HorizonNovaDroid9',
        size: 96,
        backgroundColor: ['4a044e', '701a75'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'bot-cipher',
    label: 'Cipher Bot',
    theme: 'bots',
    themeLabel: 'Cyber Bot',
    shape: 'shield',
    accentRing: 'ring-emerald-400/35',
    license: 'MIT / Bottts Free License',
    buildSvgDataUri: () =>
      createAvatar(bottts, {
        seed: 'HorizonCipherGuard3',
        size: 96,
        backgroundColor: ['064e3b', '1e1b4b'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'bot-echo',
    label: 'Echo Rover',
    theme: 'bots',
    themeLabel: 'Cyber Bot',
    shape: 'circle',
    accentRing: 'ring-sky-400/35',
    license: 'MIT / Bottts Free License',
    buildSvgDataUri: () =>
      createAvatar(bottts, {
        seed: 'HorizonEchoRover12',
        size: 96,
        backgroundColor: ['0c4a6e', '312e81'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'bot-volt',
    label: 'Volt Mech',
    theme: 'bots',
    themeLabel: 'Cyber Bot',
    shape: 'squircle',
    accentRing: 'ring-amber-400/35',
    license: 'MIT / Bottts Free License',
    buildSvgDataUri: () =>
      createAvatar(bottts, {
        seed: 'HorizonVoltSpark5',
        size: 96,
        backgroundColor: ['3b0764', '78350f'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },

  // 3. Explorers & Buddies (@dicebear/adventurer-neutral CC BY 4.0 & @dicebear/thumbs MIT)
  {
    id: 'adv-astra',
    label: 'Astra',
    theme: 'characters',
    themeLabel: 'Explorer',
    shape: 'circle',
    accentRing: 'ring-violet-400/35',
    license: 'CC BY 4.0 / MIT (DiceBear Adventurer)',
    buildSvgDataUri: () =>
      createAvatar(adventurerNeutral, {
        seed: 'AstraVoyager',
        size: 96,
        backgroundColor: ['5b21b6', '312e81'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'adv-orion',
    label: 'Orion',
    theme: 'characters',
    themeLabel: 'Explorer',
    shape: 'squircle',
    accentRing: 'ring-indigo-400/35',
    license: 'CC BY 4.0 / MIT (DiceBear Adventurer)',
    buildSvgDataUri: () =>
      createAvatar(adventurerNeutral, {
        seed: 'OrionPilot',
        size: 96,
        backgroundColor: ['1e3a8a', '4c1d95'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'adv-lyra',
    label: 'Lyra',
    theme: 'characters',
    themeLabel: 'Explorer',
    shape: 'circle',
    accentRing: 'ring-pink-400/35',
    license: 'CC BY 4.0 / MIT (DiceBear Adventurer)',
    buildSvgDataUri: () =>
      createAvatar(adventurerNeutral, {
        seed: 'LyraStarweaver',
        size: 96,
        backgroundColor: ['831843', '581c87'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'thumb-zen',
    label: 'Zen Buddy',
    theme: 'characters',
    themeLabel: 'Buddy',
    shape: 'squircle',
    accentRing: 'ring-violet-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Thumbs)',
    buildSvgDataUri: () =>
      createAvatar(thumbs, {
        seed: 'ZenHorizon',
        size: 96,
        backgroundColor: ['4c1d95', '1e1b4b'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'thumb-spark',
    label: 'Spark Buddy',
    theme: 'characters',
    themeLabel: 'Buddy',
    shape: 'circle',
    accentRing: 'ring-rose-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Thumbs)',
    buildSvgDataUri: () =>
      createAvatar(thumbs, {
        seed: 'SparkHorizon',
        size: 96,
        backgroundColor: ['701a75', '9f1239'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },

  // 4. Critters & Expressive Mascots (MIT SVGs & @dicebear/fun-emoji CC BY 4.0)
  {
    id: 'fox-kitsune',
    label: 'Kitsune Fox',
    theme: 'critters',
    themeLabel: 'Mythic Critter',
    shape: 'shield',
    accentRing: 'ring-orange-400/40',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_FOX_KITSUNE),
  },
  {
    id: 'owl-athena',
    label: 'Night Owl',
    theme: 'critters',
    themeLabel: 'Mythic Critter',
    shape: 'hexagon',
    accentRing: 'ring-indigo-400/40',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_OWL_ATHENA),
  },
  {
    id: 'cat-neko',
    label: 'Cyber Neko',
    theme: 'critters',
    themeLabel: 'Mythic Critter',
    shape: 'squircle',
    accentRing: 'ring-fuchsia-400/40',
    license: 'MIT (HorizonChat SVG)',
    buildSvgDataUri: () => svgToDataUri(SVG_CAT_NEKO),
  },
  {
    id: 'fun-blaze',
    label: 'Blaze Vibe',
    theme: 'critters',
    themeLabel: 'Mascot',
    shape: 'circle',
    accentRing: 'ring-amber-400/35',
    license: 'CC BY 4.0 / MIT (DiceBear Fun Emoji)',
    buildSvgDataUri: () =>
      createAvatar(funEmoji, {
        seed: 'BlazeVibe99',
        size: 96,
        backgroundColor: ['6d28d9', 'b45309'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'fun-starlight',
    label: 'Starlight',
    theme: 'critters',
    themeLabel: 'Mascot',
    shape: 'squircle',
    accentRing: 'ring-pink-400/35',
    license: 'CC BY 4.0 / MIT (DiceBear Fun Emoji)',
    buildSvgDataUri: () =>
      createAvatar(funEmoji, {
        seed: 'StarlightJoy7',
        size: 96,
        backgroundColor: ['86198f', '4338ca'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },

  // 5. Retro & Geometric Art (@dicebear/pixel-art-neutral & @dicebear/shapes — MIT/CC0)
  {
    id: 'pix-glitch',
    label: 'Glitch 8-Bit',
    theme: 'retro',
    themeLabel: 'Pixel Arcade',
    shape: 'squircle',
    accentRing: 'ring-cyan-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Pixel Art)',
    buildSvgDataUri: () =>
      createAvatar(pixelArtNeutral, {
        seed: 'GlitchRunner88',
        size: 96,
        backgroundColor: ['312e81', '0f766e'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'pix-knight',
    label: 'Void Pixel',
    theme: 'retro',
    themeLabel: 'Pixel Arcade',
    shape: 'shield',
    accentRing: 'ring-purple-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Pixel Art)',
    buildSvgDataUri: () =>
      createAvatar(pixelArtNeutral, {
        seed: 'VoidKnight42',
        size: 96,
        backgroundColor: ['3b0764', '581c87'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'geo-prism',
    label: 'Prism Shard',
    theme: 'retro',
    themeLabel: 'Geometric Art',
    shape: 'hexagon',
    accentRing: 'ring-violet-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Shapes)',
    buildSvgDataUri: () =>
      createAvatar(shapes, {
        seed: 'PrismShardHorizon',
        size: 96,
        backgroundColor: ['1e1b4b', '581c87'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'geo-mirage',
    label: 'Mirage Wave',
    theme: 'retro',
    themeLabel: 'Geometric Art',
    shape: 'circle',
    accentRing: 'ring-teal-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Shapes)',
    buildSvgDataUri: () =>
      createAvatar(shapes, {
        seed: 'MirageWaveHorizon',
        size: 96,
        backgroundColor: ['134e4a', '312e81'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
  {
    id: 'geo-zenith',
    label: 'Zenith Crest',
    theme: 'retro',
    themeLabel: 'Geometric Art',
    shape: 'squircle',
    accentRing: 'ring-rose-400/35',
    license: 'CC0 1.0 / MIT (DiceBear Shapes)',
    buildSvgDataUri: () =>
      createAvatar(shapes, {
        seed: 'ZenithCrestHorizon',
        size: 96,
        backgroundColor: ['4c0519', '3b0764'],
        backgroundType: ['gradientLinear'],
      }).toDataUri(),
  },
];

const avatarDataUriCache = new Map<string, string>();

export function getAvatarMeta(avatarId?: string): AvatarPresetMeta {
  return (
    AVATAR_PRESET_LIST.find((a) => a.id === avatarId) || AVATAR_PRESET_LIST[0]
  );
}

export function getAvatarSvgDataUri(avatarId?: string, fallbackSeed?: string): string {
  const exact = AVATAR_PRESET_LIST.find((a) => a.id === avatarId);
  const cacheKey = exact
    ? exact.id
    : `fallback:${avatarId || ''}:${fallbackSeed || 'voyager'}`;
  const cached = avatarDataUriCache.get(cacheKey);
  if (cached) return cached;

  const uri = exact
    ? exact.buildSvgDataUri()
    : createAvatar(bottts, {
        seed: fallbackSeed || avatarId || 'HorizonVoyager',
        size: 96,
        backgroundColor: ['2e1065', '4c1d95'],
        backgroundType: ['gradientLinear'],
      }).toDataUri();
  avatarDataUriCache.set(cacheKey, uri);
  return uri;
}

const SHAPE_CLIP_STYLE: Record<AvatarShape, React.CSSProperties | undefined> = {
  circle: undefined,
  squircle: undefined,
  hexagon: {
    clipPath: 'polygon(25% 4%, 75% 4%, 98% 50%, 75% 96%, 25% 96%, 2% 50%)',
  },
  shield: {
    clipPath:
      'polygon(50% 2%, 93% 16%, 93% 56%, 50% 98%, 7% 56%, 7% 16%)',
  },
};

interface AvatarBadgeProps {
  avatar: string;
  name?: string;
  size?: 'sm' | 'md' | 'lg' | 'xl';
  online?: boolean;
  showStatus?: boolean;
}

export const AvatarBadge: React.FC<AvatarBadgeProps> = ({
  avatar,
  name,
  size = 'md',
  online = false,
  showStatus = false,
}) => {
  const meta = getAvatarMeta(avatar);
  const src = getAvatarSvgDataUri(avatar, name);

  const sizeClasses = {
    sm: 'w-7 h-7',
    md: 'w-9 h-9',
    lg: 'w-11 h-11',
    xl: 'w-14 h-14',
  }[size];

  const radiusClasses = {
    circle: 'rounded-full',
    squircle:
      size === 'sm'
        ? 'rounded-[9px]'
        : size === 'md'
          ? 'rounded-[11px]'
          : size === 'lg'
            ? 'rounded-[14px]'
            : 'rounded-2xl',
    hexagon: 'rounded-lg',
    shield: 'rounded-lg',
  }[meta.shape];

  const dotClasses = {
    sm: 'w-2 h-2 -bottom-0.5 -right-0.5',
    md: 'w-2.5 h-2.5 -bottom-0.5 -right-0.5',
    lg: 'w-3 h-3 -bottom-0.5 -right-0.5',
    xl: 'w-3.5 h-3.5 bottom-0 right-0',
  }[size];

  const isClippedShape = meta.shape === 'hexagon' || meta.shape === 'shield';

  return (
    <div
      data-testid="avatar-badge"
      data-avatar-id={meta.id}
      data-avatar-shape={meta.shape}
      className="relative inline-flex shrink-0 select-none"
      title={name ? `${name} (${meta.label})` : meta.label}
    >
      <div
        className={`${sizeClasses} ${radiusClasses} ${
          isClippedShape
            ? 'bg-violet-500/25 p-[1.5px] drop-shadow-[0_2px_6px_rgba(124,58,237,0.25)]'
            : `overflow-hidden bg-[#151525] ring-1 ${meta.accentRing} shadow-sm`
        } flex items-center justify-center`}
        style={SHAPE_CLIP_STYLE[meta.shape]}
        aria-hidden="true"
      >
        <img
          src={src}
          alt=""
          draggable={false}
          style={isClippedShape ? SHAPE_CLIP_STYLE[meta.shape] : undefined}
          className="h-full w-full object-cover"
        />
      </div>
      {showStatus && (
        <span
          data-testid="presence-dot"
          data-online={online ? 'true' : 'false'}
          className={`absolute ${dotClasses} rounded-full border-2 border-[#0e0e17] transition-colors duration-200 ${
            online ? 'bg-emerald-400' : 'bg-zinc-600'
          }`}
          aria-label={online ? 'Online' : 'Offline'}
        />
      )}
    </div>
  );
};
