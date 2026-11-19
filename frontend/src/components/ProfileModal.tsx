import React, { useEffect, useRef, useState } from 'react';
import { Check, Sparkles, X } from 'lucide-react';
import { AVATAR_PRESET_LIST, AvatarBadge } from '../avatars';
import { UserProfile } from '../types';

interface ProfileModalProps {
  open: boolean;
  user: UserProfile;
  onClose: () => void;
  onSave: (displayName: string, avatar: string) => Promise<void>;
}

export const ProfileModal: React.FC<ProfileModalProps> = ({
  open,
  user,
  onClose,
  onSave,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [displayName, setDisplayName] = useState(user.display_name);
  const [selectedAvatar, setSelectedAvatar] = useState<string>(user.avatar);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDisplayName(user.display_name);
    setSelectedAvatar(user.avatar);
    setError(null);
  }, [user, open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if (!open && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [open]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = displayName.trim();
    if (!trimmed) {
      setError('Display name cannot be empty.');
      return;
    }
    if (trimmed.length > 32) {
      setError('Display name cannot exceed 32 characters.');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSave(trimmed, selectedAvatar);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update profile');
    } finally {
      setSaving(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="profile-modal-title"
      onClose={onClose}
      className="m-auto w-[calc(100%-2rem)] max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl"
    >
      <div className="p-5 sm:p-6">
        <div className="flex items-center justify-between border-b border-white/[0.07] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
              <Sparkles className="h-4 w-4" />
            </div>
            <div>
              <h2
                id="profile-modal-title"
                className="text-base font-semibold tracking-tight text-white"
              >
                Anonymous Identity
              </h2>
              <p className="text-xs text-zinc-400">
                Customize how your peer sees you in rooms
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close identity settings"
            className="rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div className="flex items-center gap-3.5 rounded-xl border border-white/[0.06] bg-[#161623] p-3">
            <AvatarBadge
              avatar={selectedAvatar}
              name={displayName}
              size="lg"
            />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium text-white">
                {displayName.trim() || 'Anonymous Voyager'}
              </div>
              <div className="font-mono text-[11px] text-zinc-400">
                Device ID • {user.id.slice(0, 8)}
              </div>
            </div>
          </div>

          <div>
            <label
              htmlFor="display-name-input"
              className="mb-1.5 block text-xs font-medium text-zinc-300"
            >
              Display Name
            </label>
            <input
              id="display-name-input"
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              maxLength={32}
              autoFocus
              placeholder="Enter display name..."
              className="w-full rounded-xl border border-white/[0.09] bg-[#09090f] px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 outline-none transition focus:border-violet-500"
            />
          </div>

          <div>
            <span className="mb-2 block text-xs font-medium text-zinc-300">
              Avatar Badge
            </span>
            <div className="grid grid-cols-4 gap-2">
              {AVATAR_PRESET_LIST.map((preset) => {
                const isSelected = selectedAvatar === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setSelectedAvatar(preset.id)}
                    aria-label={`Select ${preset.label} avatar`}
                    aria-pressed={isSelected}
                    className={`relative flex flex-col items-center gap-1.5 rounded-xl border p-2.5 transition ${
                      isSelected
                        ? 'border-violet-500/60 bg-violet-500/15'
                        : 'border-white/[0.06] bg-[#0b0b12] hover:border-white/[0.14] hover:bg-white/[0.03]'
                    }`}
                  >
                    <AvatarBadge avatar={preset.id} size="sm" />
                    <span className="text-[11px] font-medium text-zinc-300">
                      {preset.label}
                    </span>
                    {isSelected && (
                      <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-violet-600 text-white">
                        <Check className="h-2.5 w-2.5" />
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-200"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-white/[0.08] px-4 py-2 text-xs font-medium text-zinc-300 transition hover:bg-white/[0.05] hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-xl bg-violet-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Identity'}
            </button>
          </div>
        </form>
      </div>
    </dialog>
  );
};
