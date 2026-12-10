import React, { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { Check, Copy, Link2, QrCode, X } from 'lucide-react';
import { API_BASE_URL } from '../api';
import { Room } from '../types';

interface InviteModalProps {
  open: boolean;
  room: Room | null;
  onClose: () => void;
}

export const InviteModal: React.FC<InviteModalProps> = ({
  open,
  room,
  onClose,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const inviteOrigin = API_BASE_URL || window.location.origin;
  const inviteUrl = room
    ? `${inviteOrigin}/?join=${encodeURIComponent(room.invite_code)}`
    : '';

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && room && !dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    } else if ((!open || !room) && dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    }
  }, [open, room]);

  useEffect(() => {
    if (!room || !open) return;
    let active = true;
    QRCode.toDataURL(inviteUrl, {
      width: 220,
      margin: 2,
      color: {
        dark: '#f4f4f6',
        light: '#09090f',
      },
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl('');
      });

    return () => {
      active = false;
    };
  }, [room, open, inviteUrl]);

  if (!room) return null;

  const copyText = async (text: string, type: 'code' | 'link') => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Fallback copy
    }
    if (type === 'code') {
      setCopiedCode(true);
      setTimeout(() => setCopiedCode(false), 2000);
    } else {
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2000);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="invite-modal-title"
      onClose={onClose}
      className="m-auto w-[calc(100%-1.5rem)] max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
    >
      <div className="p-4 sm:p-6">
        <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
              <QrCode className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h2
                id="invite-modal-title"
                className="text-base font-semibold tracking-tight text-white"
              >
                Invite Peer to Room
              </h2>
              <p className="text-xs text-zinc-400">
                1-to-1 encrypted channel • Max 2 participants
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close invite dialog"
            className="shrink-0 rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5 flex flex-col items-center">
          <div className="rounded-2xl border border-white/[0.08] bg-[#09090f] p-3">
            {qrDataUrl ? (
              <img
                src={qrDataUrl}
                alt={`QR Code for room invite ${room.invite_code}`}
                className="h-40 w-40 rounded-lg sm:h-44 sm:w-44"
              />
            ) : (
              <div className="flex h-40 w-40 items-center justify-center text-xs text-zinc-500 sm:h-44 sm:w-44">
                Generating QR…
              </div>
            )}
          </div>
          <p className="mt-2.5 text-center text-xs text-zinc-400">
            Scan with another device or share the room code below
          </p>
        </div>

        <div className="mt-5 space-y-3">
          <div>
            <span className="mb-1 block text-xs font-medium text-zinc-300">
              Room Invite Code
            </span>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#09090f] px-3 py-2.5 sm:px-3.5">
              <code
                data-testid="modal-invite-code"
                className="min-w-0 break-all font-mono text-sm font-semibold tracking-widest text-zinc-100"
              >
                {room.invite_code}
              </code>
              <button
                type="button"
                onClick={() => copyText(room.invite_code, 'code')}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-violet-600/20 px-3 py-1.5 text-xs font-medium text-violet-200 transition hover:bg-violet-600/30"
              >
                {copiedCode ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy Code
                  </>
                )}
              </button>
            </div>
          </div>

          <div>
            <span className="mb-1 block text-xs font-medium text-zinc-300">
              Direct Join Link
            </span>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-[#09090f] px-3 py-2 sm:px-3.5">
              <span className="min-w-0 flex-1 truncate text-xs text-zinc-400">
                {inviteUrl}
              </span>
              <button
                type="button"
                onClick={() => copyText(inviteUrl, 'link')}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
              >
                {copiedLink ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Link2 className="h-3.5 w-3.5" />
                    Copy Link
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        <div className="mt-6 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            autoFocus
            className="rounded-xl bg-white/[0.08] px-5 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.14]"
          >
            Done
          </button>
        </div>
      </div>
    </dialog>
  );
};
