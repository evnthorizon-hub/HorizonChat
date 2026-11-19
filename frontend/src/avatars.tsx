import React from 'react';
import { AvatarPresetId } from './types';

export interface AvatarPresetMeta {
  id: AvatarPresetId;
  label: string;
  gradient: string;
  ring: string;
  glyph: string;
}

export const AVATAR_PRESET_LIST: AvatarPresetMeta[] = [
  {
    id: 'nebula',
    label: 'Nebula',
    gradient: 'from-violet-600 to-indigo-600',
    ring: 'ring-white/10',
    glyph: '✦',
  },
  {
    id: 'supernova',
    label: 'Supernova',
    gradient: 'from-purple-600 to-rose-500',
    ring: 'ring-white/10',
    glyph: '✹',
  },
  {
    id: 'pulsar',
    label: 'Pulsar',
    gradient: 'from-indigo-500 to-blue-600',
    ring: 'ring-white/10',
    glyph: '◈',
  },
  {
    id: 'quasar',
    label: 'Quasar',
    gradient: 'from-fuchsia-600 to-violet-700',
    ring: 'ring-white/10',
    glyph: '❂',
  },
  {
    id: 'eclipse',
    label: 'Eclipse',
    gradient: 'from-zinc-700 to-violet-900',
    ring: 'ring-white/10',
    glyph: '◐',
  },
  {
    id: 'cosmos',
    label: 'Cosmos',
    gradient: 'from-violet-600 to-teal-600',
    ring: 'ring-white/10',
    glyph: '✧',
  },
  {
    id: 'aurora',
    label: 'Aurora',
    gradient: 'from-emerald-600 to-indigo-700',
    ring: 'ring-white/10',
    glyph: '✺',
  },
  {
    id: 'vortex',
    label: 'Vortex',
    gradient: 'from-rose-600 to-purple-800',
    ring: 'ring-white/10',
    glyph: '◎',
  },
];

export function getAvatarMeta(avatarId?: string): AvatarPresetMeta {
  return (
    AVATAR_PRESET_LIST.find((a) => a.id === avatarId) || AVATAR_PRESET_LIST[0]
  );
}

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
  const sizeClasses = {
    sm: 'w-7 h-7 text-xs',
    md: 'w-9 h-9 text-sm',
    lg: 'w-11 h-11 text-base',
    xl: 'w-14 h-14 text-xl',
  }[size];

  const dotClasses = {
    sm: 'w-2 h-2 -bottom-0.5 -right-0.5',
    md: 'w-2.5 h-2.5 -bottom-0.5 -right-0.5',
    lg: 'w-3 h-3 bottom-0 right-0',
    xl: 'w-3.5 h-3.5 bottom-0 right-0',
  }[size];

  return (
    <div
      className="relative inline-flex shrink-0 select-none"
      title={name ? `${name} (${meta.label})` : meta.label}
    >
      <div
        className={`${sizeClasses} rounded-full bg-gradient-to-br ${meta.gradient} ring-1 ${meta.ring} flex items-center justify-center font-medium text-white shadow-sm`}
        aria-hidden="true"
      >
        <span>{meta.glyph}</span>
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
