import React, { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  Bell,
  BellOff,
  Check,
  Copy,
  Dices,
  Laptop,
  Link2,
  Lock,
  Plus,
  QrCode,
  ShieldOff,
  Smartphone,
  Sparkles,
  X,
} from 'lucide-react';
import {
  AVATAR_PRESET_LIST,
  AVATAR_THEME_TABS,
  AvatarBadge,
  AvatarThemeId,
  getAvatarMeta,
} from '../avatars';
import { UserDeviceInfo, UserProfile } from '../types';

export interface ActiveLinkSessionView {
  linkId: string;
  pairingCode: string;
  qrDataUrl: string;
  expiresAt: string;
}

interface ProfileModalProps {
  open: boolean;
  user: UserProfile;
  onClose: () => void;
  onSave: (displayName: string, avatar: string) => Promise<void>;
  devices?: UserDeviceInfo[];
  onRefreshDevices?: () => Promise<void>;
  onRevokeDevice?: (deviceId: number) => Promise<void>;
  onApproveDeviceLink?: (
    pairingCode: string
  ) => Promise<{ assignedDeviceId: number; syncedMessageCount: number }>;
  onStartLinkThisDevice?: (
    deviceName: string
  ) => Promise<ActiveLinkSessionView>;
  onPollCompleteLinkThisDevice?: () => Promise<boolean>;
  webPushStatus?: 'unsupported' | 'unconfigured' | 'prompt' | 'enabled' | 'blocked';
  webPushBusy?: boolean;
  onToggleWebPush?: () => Promise<void>;
}

export const ProfileModal: React.FC<ProfileModalProps> = ({
  open,
  user,
  onClose,
  onSave,
  devices,
  onRefreshDevices,
  onRevokeDevice,
  onApproveDeviceLink,
  onStartLinkThisDevice,
  onPollCompleteLinkThisDevice,
  webPushStatus,
  webPushBusy = false,
  onToggleWebPush,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [displayName, setDisplayName] = useState(user.display_name);
  const [selectedAvatar, setSelectedAvatar] = useState<string>(user.avatar);
  const [hoveredAvatar, setHoveredAvatar] = useState<string | null>(null);
  const [avatarThemeFilter, setAvatarThemeFilter] = useState<
    'all' | AvatarThemeId
  >('all');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Multi-device linking & management state
  const [showApprovePanel, setShowApprovePanel] = useState(false);
  const [approveCodeInput, setApproveCodeInput] = useState('');
  const [approvingLink, setApprovingLink] = useState(false);
  const [newDeviceNameInput, setNewDeviceNameInput] = useState('Companion Device');
  const [activeLinkSession, setActiveLinkSession] =
    useState<ActiveLinkSessionView | null>(null);
  const [startingLink, setStartingLink] = useState(false);
  const [checkingLink, setCheckingLink] = useState(false);
  const [revokingDeviceId, setRevokingDeviceId] = useState<number | null>(null);
  const [deviceStatusMsg, setDeviceStatusMsg] = useState<string | null>(null);
  const [copiedPairingCode, setCopiedPairingCode] = useState(false);

  const currentDeviceId = user.device_id || 1;
  const activeDevices: UserDeviceInfo[] =
    devices && devices.length > 0
      ? devices
      : user.devices && user.devices.length > 0
        ? user.devices
        : [
            {
              device_id: currentDeviceId,
              device_name: user.device_name || 'Primary Device',
              registration_id: user.registration_id || 1,
              device_identity_key:
                user.device_identity_key || user.identity_key || null,
              signed_prekey_id: user.signed_prekey_id || null,
              signed_prekey: user.signed_prekey || null,
              signed_prekey_signature: user.signed_prekey_signature || null,
              is_current: true,
            },
          ];

  const onRefreshDevicesRef = useRef(onRefreshDevices);
  onRefreshDevicesRef.current = onRefreshDevices;

  useEffect(() => {
    setDisplayName(user.display_name);
    setSelectedAvatar(user.avatar);
    setHoveredAvatar(null);
    setAvatarThemeFilter('all');
    setError(null);
  }, [user.id, user.display_name, user.avatar, open]);

  useEffect(() => {
    if (open) {
      onRefreshDevicesRef.current?.().catch(() => {});
    } else {
      setShowApprovePanel(false);
      setApproveCodeInput('');
      setActiveLinkSession(null);
      setDeviceStatusMsg(null);
    }
  }, [open]);

  useEffect(() => {
    if (!open || !activeLinkSession || !onPollCompleteLinkThisDevice) return;
    let active = true;
    const timer = window.setInterval(async () => {
      if (!active) return;
      try {
        const done = await onPollCompleteLinkThisDevice();
        if (done && active) {
          setActiveLinkSession(null);
          setDeviceStatusMsg('Device linked and encrypted history synchronized!');
        }
      } catch {
        // continue polling until expired
      }
    }, 2000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [open, activeLinkSession, onPollCompleteLinkThisDevice]);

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

  const handleApproveDeviceSubmit = async () => {
    if (!onApproveDeviceLink) return;
    const trimmed = approveCodeInput.trim();
    if (!trimmed) {
      setError('Please enter or paste the pairing code from your new device.');
      return;
    }
    setApprovingLink(true);
    setError(null);
    setDeviceStatusMsg(null);
    try {
      const res = await onApproveDeviceLink(trimmed);
      setApproveCodeInput('');
      setShowApprovePanel(false);
      setDeviceStatusMsg(
        `Approved Device #${res.assignedDeviceId} and synced ${res.syncedMessageCount} encrypted messages.`
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to approve device link.'
      );
    } finally {
      setApprovingLink(false);
    }
  };

  const handleStartLinkThisDevice = async () => {
    if (!onStartLinkThisDevice) return;
    setStartingLink(true);
    setError(null);
    setDeviceStatusMsg(null);
    try {
      const sessionView = await onStartLinkThisDevice(
        newDeviceNameInput.trim() || 'Companion Device'
      );
      let qrUrl = sessionView.qrDataUrl;
      if (!qrUrl) {
        try {
          qrUrl = await QRCode.toDataURL(sessionView.pairingCode, {
            width: 160,
            margin: 2,
            color: { dark: '#f4f4f6', light: '#09090f' },
          });
        } catch {
          qrUrl = '';
        }
      }
      setActiveLinkSession({
        ...sessionView,
        qrDataUrl: qrUrl,
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to initiate device link.'
      );
    } finally {
      setStartingLink(false);
    }
  };

  const handleCheckLinkCompletionNow = async () => {
    if (!onPollCompleteLinkThisDevice) return;
    setCheckingLink(true);
    setError(null);
    try {
      const completed = await onPollCompleteLinkThisDevice();
      if (completed) {
        setActiveLinkSession(null);
        setDeviceStatusMsg(
          'Device linked and encrypted recent history synchronized!'
        );
      } else {
        setDeviceStatusMsg(
          'Still waiting for approval from an active trusted device…'
        );
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to complete device link.'
      );
    } finally {
      setCheckingLink(false);
    }
  };

  const handleRevokeDeviceClick = async (targetDeviceId: number) => {
    if (!onRevokeDevice) return;
    setRevokingDeviceId(targetDeviceId);
    setError(null);
    setDeviceStatusMsg(null);
    try {
      await onRevokeDevice(targetDeviceId);
      setDeviceStatusMsg(`Revoked Device #${targetDeviceId}.`);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to revoke device.'
      );
    } finally {
      setRevokingDeviceId(null);
    }
  };

  const handleCopyPairingCode = async (code: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedPairingCode(true);
      setTimeout(() => setCopiedPairingCode(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="profile-modal-title"
      onClose={onClose}
      className="m-auto w-[calc(100%-1.5rem)] max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
    >
      <div className="p-4 sm:p-6">
        <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
              <Sparkles className="h-4 w-4" />
            </div>
            <div className="min-w-0">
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
            className="shrink-0 rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {(() => {
            const activePreviewId = hoveredAvatar || selectedAvatar;
            const activeMeta = getAvatarMeta(activePreviewId);
            const resolvedName = displayName.trim() || 'Anonymous Voyager';
            return (
              <div
                data-testid="avatar-live-preview"
                className="space-y-2.5 rounded-2xl border border-violet-500/20 bg-gradient-to-br from-[#161627] via-[#131320] to-[#0e0e18] p-3.5 shadow-inner"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[10px] font-semibold uppercase tracking-wider text-violet-300/90">
                    Live Identity Preview
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded-md border border-white/[0.08] bg-white/[0.04] px-1.5 py-0.5 text-[10px] font-medium text-zinc-300">
                      {activeMeta.themeLabel}
                    </span>
                    <span className="rounded-md border border-violet-500/25 bg-violet-500/10 px-1.5 py-0.5 text-[10px] font-medium capitalize text-violet-200">
                      {activeMeta.shape}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-3.5">
                  <AvatarBadge
                    avatar={activePreviewId}
                    name={resolvedName}
                    size="xl"
                    online={true}
                    showStatus={true}
                  />
                  <div className="min-w-0 flex-1">
                    <div
                      data-testid="avatar-preview-name"
                      className="truncate text-sm font-semibold text-white"
                    >
                      {resolvedName}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-zinc-400">
                      <span className="font-medium text-violet-300">
                        {activeMeta.label}
                      </span>
                      <span>•</span>
                      <span className="font-mono text-[10px]">
                        {user.id.slice(0, 8)} #{currentDeviceId}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Miniature Chat Bubble Preview */}
                <div className="flex items-end gap-2 rounded-xl border border-white/[0.06] bg-[#0b0b13]/90 px-2.5 py-2">
                  <AvatarBadge
                    avatar={activePreviewId}
                    name={resolvedName}
                    size="sm"
                  />
                  <div className="min-w-0 flex-1 rounded-2xl rounded-bl-sm border border-white/[0.07] bg-[#171728] px-2.5 py-1.5 text-[11px] text-zinc-200">
                    <span className="mr-1.5 font-semibold text-violet-300">
                      {resolvedName}:
                    </span>
                    <span className="text-zinc-300">
                      Encrypted channel ready
                    </span>
                    <Lock
                      className="ml-1 inline h-2.5 w-2.5 text-violet-400/80"
                      aria-hidden="true"
                    />
                  </div>
                </div>
              </div>
            );
          })()}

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
              className="w-full rounded-xl border border-white/[0.09] bg-[#09090f] px-3.5 py-2.5 text-base text-white placeholder-zinc-500 outline-none transition focus:border-violet-500 sm:text-sm"
            />
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-300">
                Avatar Collection ({AVATAR_PRESET_LIST.length})
              </span>
              <button
                type="button"
                data-testid="randomize-avatar-btn"
                onClick={() => {
                  const pool = AVATAR_PRESET_LIST.filter(
                    (p) => p.id !== selectedAvatar
                  );
                  const pick =
                    pool[Math.floor(Math.random() * pool.length)] ||
                    AVATAR_PRESET_LIST[0];
                  setSelectedAvatar(pick.id);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-violet-500/30 bg-violet-500/10 px-2.5 py-1 text-[11px] font-medium text-violet-200 transition hover:bg-violet-500/20"
              >
                <Dices className="h-3 w-3" aria-hidden="true" />
                Surprise Me
              </button>
            </div>

            {/* Accessible Non-Wrapping Theme Tab Bar */}
            <div
              role="tablist"
              aria-label="Avatar style themes"
              className="hc-tab-scroller flex items-center gap-1 overflow-x-auto border-b border-white/[0.07] pb-1"
            >
              {AVATAR_THEME_TABS.map((tab) => {
                const active = avatarThemeFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    data-testid={`avatar-theme-tab-${tab.id}`}
                    onClick={(e) => {
                      setAvatarThemeFilter(tab.id);
                      e.currentTarget.scrollIntoView?.({
                        block: 'nearest',
                        inline: 'nearest',
                      });
                    }}
                    className="hc-underline-tab relative shrink-0 rounded-t-lg px-2.5 py-1.5 text-[11px] font-medium text-zinc-400 transition hover:text-zinc-200 aria-selected:text-violet-200"
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div
              data-testid="avatar-preset-grid"
              className="grid max-h-56 grid-cols-3 gap-2 overflow-y-auto pr-0.5 min-[380px]:grid-cols-4"
            >
              {AVATAR_PRESET_LIST.filter(
                (preset) =>
                  avatarThemeFilter === 'all' ||
                  preset.theme === avatarThemeFilter
              ).map((preset) => {
                const isSelected = selectedAvatar === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    data-testid={`avatar-option-${preset.id}`}
                    onClick={() => setSelectedAvatar(preset.id)}
                    onMouseEnter={() => setHoveredAvatar(preset.id)}
                    onMouseLeave={() => setHoveredAvatar(null)}
                    onFocus={() => setHoveredAvatar(preset.id)}
                    onBlur={() => setHoveredAvatar(null)}
                    aria-label={`Select ${preset.label} avatar`}
                    aria-pressed={isSelected}
                    className={`relative flex min-w-0 touch-manipulation flex-col items-center gap-1.5 rounded-xl border p-2 transition ${
                      isSelected
                        ? 'border-violet-500/70 bg-violet-500/15 shadow-[0_0_0_1px_rgba(139,92,246,0.25)]'
                        : 'border-white/[0.06] bg-[#0b0b12] hover:border-white/[0.16] hover:bg-white/[0.04]'
                    }`}
                  >
                    <AvatarBadge avatar={preset.id} size="md" />
                    <span className="w-full truncate text-center text-[10px] font-medium text-zinc-200">
                      {preset.label}
                    </span>
                    {isSelected && (
                      <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-violet-600 text-white shadow">
                        <Check className="h-2.5 w-2.5" />
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
            <p className="text-[10px] text-zinc-500">
              Open-source SVG avatars • HorizonChat Crests (MIT) &amp; DiceBear Collections (MIT / CC0 / CC BY 4.0)
            </p>
          </div>

          {/* Multi-Device Management & Linking Section */}
          <div
            data-testid="linked-devices-section"
            className="space-y-3 border-t border-white/[0.07] pt-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-1.5">
                <Smartphone className="h-3.5 w-3.5 shrink-0 text-violet-300" />
                <span className="text-xs font-semibold text-zinc-200">
                  Linked E2EE Devices ({activeDevices.length}/4)
                </span>
              </div>
              {activeDevices.length < 4 && onApproveDeviceLink && (
                <button
                  type="button"
                  onClick={() => setShowApprovePanel((prev) => !prev)}
                  data-testid="toggle-approve-device-btn"
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-violet-500/35 bg-violet-500/10 px-2.5 py-1 text-[11px] font-medium text-violet-200 transition hover:bg-violet-500/20"
                >
                  <Plus className="h-3 w-3" />
                  Approve New Device
                </button>
              )}
            </div>

            <div className="space-y-1.5">
              {activeDevices.map((dev) => {
                const isCurrent =
                  dev.is_current || dev.device_id === currentDeviceId;
                return (
                  <div
                    key={dev.device_id}
                    data-testid={`device-item-${dev.device_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-[#141420] px-3 py-2 text-xs"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <Laptop className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate font-medium text-zinc-100">
                            {dev.device_name || `Device #${dev.device_id}`}
                          </span>
                          <span className="font-mono text-[10px] text-zinc-400">
                            #{dev.device_id}
                          </span>
                          {isCurrent && (
                            <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                              Current
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    {!isCurrent && onRevokeDevice && (
                      <button
                        type="button"
                        disabled={revokingDeviceId === dev.device_id}
                        onClick={() => handleRevokeDeviceClick(dev.device_id)}
                        data-testid={`revoke-device-btn-${dev.device_id}`}
                        className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-200 transition hover:bg-rose-500/20 disabled:opacity-50"
                      >
                        <ShieldOff className="h-3 w-3" />
                        {revokingDeviceId === dev.device_id
                          ? 'Revoking…'
                          : 'Revoke'}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>

            {showApprovePanel && onApproveDeviceLink && (
              <div
                data-testid="approve-device-panel"
                className="space-y-2 rounded-xl border border-violet-500/25 bg-[#0d0d16] p-3"
              >
                <label
                  htmlFor="approve-link-code-input"
                  className="block text-[11px] font-medium text-zinc-300"
                >
                  Paste Pairing Code from New Device (syncs last 100 messages/room)
                </label>
                <div className="flex flex-col gap-2 min-[380px]:flex-row">
                  <input
                    id="approve-link-code-input"
                    data-testid="approve-link-code-input"
                    type="text"
                    value={approveCodeInput}
                    onChange={(e) => setApproveCodeInput(e.target.value)}
                    placeholder="hc-link:v2:..."
                    className="min-w-0 flex-1 rounded-lg border border-white/[0.09] bg-[#09090f] px-2.5 py-1.5 font-mono text-base text-white placeholder-zinc-500 outline-none focus:border-violet-500 sm:text-xs"
                  />
                  <button
                    type="button"
                    disabled={approvingLink}
                    onClick={handleApproveDeviceSubmit}
                    data-testid="confirm-approve-device-btn"
                    className="shrink-0 rounded-lg bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                  >
                    {approvingLink ? 'Approving…' : 'Approve'}
                  </button>
                </div>
              </div>
            )}

            {onStartLinkThisDevice && !activeLinkSession && (
              <div className="flex flex-col gap-2 rounded-xl border border-white/[0.06] bg-[#13131f] p-2.5 min-[400px]:flex-row min-[400px]:items-center">
                <input
                  type="text"
                  value={newDeviceNameInput}
                  onChange={(e) => setNewDeviceNameInput(e.target.value)}
                  maxLength={32}
                  aria-label="This device name for linking"
                  data-testid="new-device-name-input"
                  placeholder="Device label (e.g. Mobile Phone)"
                  className="min-w-0 flex-1 rounded-lg border border-white/[0.08] bg-[#09090f] px-2.5 py-1.5 text-base text-zinc-200 placeholder-zinc-500 outline-none focus:border-violet-500 sm:text-xs"
                />
                <button
                  type="button"
                  disabled={startingLink}
                  onClick={handleStartLinkThisDevice}
                  data-testid="start-link-this-device-btn"
                  className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.05] px-2.5 py-1.5 text-[11px] font-medium text-zinc-200 transition hover:bg-white/[0.1] disabled:opacity-50"
                >
                  <Link2 className="h-3.5 w-3.5 text-violet-300" />
                  {startingLink ? 'Starting…' : 'Link This Device'}
                </button>
              </div>
            )}

            {activeLinkSession && (
              <div
                data-testid="active-link-session-box"
                className="space-y-2.5 rounded-xl border border-violet-500/30 bg-[#0d0d16] p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-violet-200">
                    Approve on Your Existing Trusted Device
                  </span>
                  <QrCode className="h-4 w-4 text-violet-300" />
                </div>
                {activeLinkSession.qrDataUrl && (
                  <div className="flex justify-center py-1">
                    <img
                      src={activeLinkSession.qrDataUrl}
                      alt="Device Link Pairing QR"
                      className="h-36 w-36 rounded-xl border border-white/[0.08]"
                    />
                  </div>
                )}
                <div className="flex items-center gap-1.5">
                  <code
                    data-testid="device-link-pairing-code"
                    className="min-w-0 flex-1 truncate rounded-lg border border-white/[0.08] bg-[#09090f] px-2.5 py-1.5 font-mono text-[11px] text-violet-200"
                  >
                    {activeLinkSession.pairingCode}
                  </code>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyPairingCode(activeLinkSession.pairingCode)
                    }
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.08] bg-white/[0.05] px-2.5 py-1.5 text-[11px] text-zinc-200 hover:bg-white/[0.1]"
                  >
                    {copiedPairingCode ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
                <div className="flex items-center justify-between pt-1">
                  <span className="text-[11px] text-zinc-400">
                    Waiting for approval…
                  </span>
                  <button
                    type="button"
                    disabled={checkingLink}
                    onClick={handleCheckLinkCompletionNow}
                    data-testid="complete-device-link-btn"
                    className="rounded-lg bg-violet-600 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                  >
                    {checkingLink ? 'Checking…' : 'Complete Link'}
                  </button>
                </div>
              </div>
            )}

            {deviceStatusMsg && (
              <div
                data-testid="device-link-status"
                className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
              >
                {deviceStatusMsg}
              </div>
            )}
          </div>

          {onToggleWebPush && webPushStatus && webPushStatus !== 'unsupported' && (
            <div
              data-testid="web-push-settings-section"
              className="space-y-2 border-t border-white/[0.07] pt-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Bell className="h-3.5 w-3.5 text-violet-300" />
                    <span className="text-xs font-semibold text-zinc-200">
                      PWA Web Push Alerts
                    </span>
                    <span
                      data-testid="web-push-status-badge"
                      className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium ${
                        webPushStatus === 'enabled'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : webPushStatus === 'blocked'
                            ? 'bg-rose-500/15 text-rose-300'
                            : 'bg-zinc-500/15 text-zinc-400'
                      }`}
                    >
                      {webPushStatus === 'enabled'
                        ? 'Enabled'
                        : webPushStatus === 'blocked'
                          ? 'Blocked'
                          : webPushStatus === 'unconfigured'
                            ? 'Not Configured'
                            : 'Off'}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-zinc-400">
                    Content-free &ldquo;New message&rdquo; alerts when offline (on iOS 16.4+, add to Home Screen first).
                  </p>
                </div>

                {webPushStatus !== 'unconfigured' && (
                  <button
                    type="button"
                    disabled={webPushBusy || webPushStatus === 'blocked'}
                    onClick={async () => {
                      setError(null);
                      try {
                        await onToggleWebPush();
                      } catch (err) {
                        setError(
                          err instanceof Error
                            ? err.message
                            : 'Could not update Web Push subscription.'
                        );
                      }
                    }}
                    data-testid="toggle-web-push-btn"
                    className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition disabled:opacity-50 ${
                      webPushStatus === 'enabled'
                        ? 'border-rose-500/30 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20'
                        : 'border-violet-500/35 bg-violet-500/15 text-violet-200 hover:bg-violet-500/25'
                    }`}
                  >
                    {webPushStatus === 'enabled' ? (
                      <>
                        <BellOff className="h-3.5 w-3.5" />
                        {webPushBusy ? 'Updating…' : 'Disable'}
                      </>
                    ) : (
                      <>
                        <Bell className="h-3.5 w-3.5" />
                        {webPushBusy ? 'Enabling…' : 'Enable Alerts'}
                      </>
                    )}
                  </button>
                )}
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-200"
            >
              {error}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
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
