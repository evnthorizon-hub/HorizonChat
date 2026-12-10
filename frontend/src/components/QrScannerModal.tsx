import React, { useCallback, useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { AlertCircle, Camera, Keyboard, QrCode, RefreshCw, X } from 'lucide-react';

const MAX_QR_PAYLOAD_LENGTH = 512;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const RAW_INVITE_CODE_RE = /^[A-Z0-9]{10}$/;

/**
 * Validate and extract a canonical HorizonChat room invite code (`XXXX-XXXX-XX`)
 * from a scanned QR payload.
 *
 * Accepts:
 * - Existing HorizonChat invite URLs: `https://<host>/?join=XXXX-XXXX-XX` (or `http://`)
 * - Raw 10-character alphanumeric invite codes (with or without hyphens/spaces)
 *
 * Rejects arbitrary URLs without a valid `join` invite code, unsafe schemes (`javascript:`,
 * `data:`, etc.), control characters, and malformed codes.
 */
export function extractRoomInviteCodeFromQr(rawPayload: string): string | null {
  if (typeof rawPayload !== 'string') return null;
  const trimmed = rawPayload.trim();
  if (!trimmed || trimmed.length > MAX_QR_PAYLOAD_LENGTH) return null;
  if (CONTROL_CHARS_RE.test(trimmed)) return null;

  const normalizeCandidate = (candidate: string): string | null => {
    const cleaned = candidate.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!RAW_INVITE_CODE_RE.test(cleaned)) return null;
    // Reject if the candidate contained unexpected punctuation beyond hyphens/spaces
    if (/[^A-Za-z0-9\s-]/.test(candidate.trim())) return null;
    return `${cleaned.slice(0, 4)}-${cleaned.slice(4, 8)}-${cleaned.slice(8)}`;
  };

  // First check URL format (`https://.../?join=XXXX-XXXX-XX`)
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return null;
      }
      const joinParam = parsed.searchParams.get('join');
      if (!joinParam) return null;
      return normalizeCandidate(joinParam);
    } catch {
      return null;
    }
  }

  // Otherwise check raw invite code format
  return normalizeCandidate(trimmed);
}

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

interface BarcodeDetectorConstructor {
  new (options?: { formats?: string[] }): BarcodeDetectorLike;
  getSupportedFormats?: () => Promise<string[]>;
}

interface QrScannerModalProps {
  open: boolean;
  busy?: boolean;
  onClose: () => void;
  onManualFallback: () => void;
  onCodeScanned: (inviteCode: string) => void;
}

type CameraStatus = 'idle' | 'starting' | 'scanning' | 'denied' | 'error';

export const QrScannerModal: React.FC<QrScannerModalProps> = ({
  open,
  busy = false,
  onClose,
  onManualFallback,
  onCodeScanned,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const scanActiveRef = useRef(false);
  const handledScanRef = useRef(false);

  const [cameraStatus, setCameraStatus] = useState<CameraStatus>('idle');
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [invalidQrNotice, setInvalidQrNotice] = useState<string | null>(null);
  const [retryToken, setRetryToken] = useState(0);

  const stopCamera = useCallback(() => {
    scanActiveRef.current = false;
    if (scanTimerRef.current !== null) {
      window.clearTimeout(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    const stream = streamRef.current;
    streamRef.current = null;
    if (stream) {
      stream.getTracks().forEach((track) => {
        try {
          track.stop();
        } catch {
          // ignore
        }
      });
    }
    const videoEl = videoRef.current;
    if (videoEl && videoEl.srcObject !== null) {
      try {
        videoEl.srcObject = null;
      } catch {
        // ignore
      }
    }
  }, []);

  // Manage native modal <dialog> open/close via showModal()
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

  // Mandatory light-dismiss fallback for browsers without native `closedby="any"` support
  useEffect(() => {
    if (
      typeof HTMLDialogElement === 'undefined' ||
      'closedBy' in HTMLDialogElement.prototype
    ) {
      return;
    }
    const dialog = dialogRef.current;
    if (!dialog) return;

    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };
    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
    };
    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, []);

  // Acquire camera and run QR decoding loop while modal is open
  useEffect(() => {
    if (!open) {
      stopCamera();
      setCameraStatus('idle');
      setCameraError(null);
      setInvalidQrNotice(null);
      handledScanRef.current = false;
      return;
    }

    let cancelled = false;
    handledScanRef.current = false;
    setInvalidQrNotice(null);
    setCameraError(null);
    setCameraStatus('starting');

    const startScanning = async () => {
      const mediaDevices = navigator.mediaDevices;
      if (!mediaDevices || typeof mediaDevices.getUserMedia !== 'function') {
        if (!cancelled) {
          setCameraStatus('error');
          setCameraError(
            'Camera QR scanning is unavailable in this browser. Enter the invite code manually instead.'
          );
        }
        return;
      }

      let stream: MediaStream;
      try {
        // Prefer rear camera on phones; fall back to any available webcam on laptops
        try {
          stream = await mediaDevices.getUserMedia({
            video: {
              facingMode: { ideal: 'environment' },
              width: { ideal: 1280 },
              height: { ideal: 720 },
            },
            audio: false,
          });
        } catch (primaryErr) {
          const name = primaryErr instanceof Error ? primaryErr.name : '';
          if (
            name === 'NotAllowedError' ||
            name === 'PermissionDeniedError' ||
            name === 'SecurityError'
          ) {
            throw primaryErr;
          }
          stream = await mediaDevices.getUserMedia({
            video: true,
            audio: false,
          });
        }
      } catch (err) {
        if (cancelled) return;
        const errName = err instanceof Error ? err.name : '';
        if (
          errName === 'NotAllowedError' ||
          errName === 'PermissionDeniedError' ||
          errName === 'SecurityError'
        ) {
          setCameraStatus('denied');
          setCameraError(
            'Camera permission was denied. Allow camera access in your device or browser settings, or enter the invite code manually.'
          );
        } else if (
          errName === 'NotFoundError' ||
          errName === 'DevicesNotFoundError'
        ) {
          setCameraStatus('error');
          setCameraError(
            'No camera was detected on this device. Enter the invite code manually instead.'
          );
        } else if (
          errName === 'NotReadableError' ||
          errName === 'TrackStartError'
        ) {
          setCameraStatus('error');
          setCameraError(
            'Camera is currently busy in another app. Close the other app and retry, or enter the invite code manually.'
          );
        } else {
          setCameraStatus('error');
          setCameraError(
            err instanceof Error
              ? err.message
              : 'Unable to access the camera for QR scanning.'
          );
        }
        return;
      }

      if (cancelled) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }

      streamRef.current = stream;
      const videoEl = videoRef.current;
      if (videoEl) {
        videoEl.srcObject = stream;
        if (typeof videoEl.play === 'function') {
          try {
            await videoEl.play();
          } catch {
            // Autoplay may resolve asynchronously once metadata arrives
          }
        }
      }

      if (cancelled) {
        stopCamera();
        return;
      }

      // Detect native hardware-accelerated BarcodeDetector when supported (Android WebView / Chrome)
      let nativeDetector: BarcodeDetectorLike | null = null;
      const DetectorCtor = (
        window as unknown as { BarcodeDetector?: BarcodeDetectorConstructor }
      ).BarcodeDetector;
      if (typeof DetectorCtor === 'function') {
        try {
          const formats =
            typeof DetectorCtor.getSupportedFormats === 'function'
              ? await DetectorCtor.getSupportedFormats()
              : ['qr_code'];
          if (!Array.isArray(formats) || formats.includes('qr_code')) {
            nativeDetector = new DetectorCtor({ formats: ['qr_code'] });
          }
        } catch {
          nativeDetector = null;
        }
      }

      if (cancelled) {
        stopCamera();
        return;
      }

      setCameraStatus('scanning');
      scanActiveRef.current = true;

      const handleDecodedText = (rawText: string) => {
        if (handledScanRef.current || cancelled) return;
        const inviteCode = extractRoomInviteCodeFromQr(rawText);
        if (!inviteCode) {
          setInvalidQrNotice(
            'Not a valid HorizonChat room QR code. Scan a HorizonChat room invite QR or enter the code manually.'
          );
          return;
        }
        handledScanRef.current = true;
        setInvalidQrNotice(null);
        stopCamera();
        onCodeScanned(inviteCode);
      };

      const scanFrame = async () => {
        if (!scanActiveRef.current || cancelled || handledScanRef.current) {
          return;
        }
        const vid = videoRef.current;
        if (
          vid &&
          vid.readyState >= 2 &&
          vid.videoWidth > 0 &&
          vid.videoHeight > 0
        ) {
          try {
            let rawValue: string | null = null;
            if (nativeDetector) {
              const results = await nativeDetector.detect(vid);
              if (results && results.length > 0 && results[0]?.rawValue) {
                rawValue = results[0].rawValue;
              }
            }
            if (!rawValue) {
              const canvas = canvasRef.current;
              if (canvas) {
                const maxSide = 640;
                const scale = Math.min(
                  1,
                  maxSide / Math.max(vid.videoWidth, vid.videoHeight)
                );
                const w = Math.max(1, Math.round(vid.videoWidth * scale));
                const h = Math.max(1, Math.round(vid.videoHeight * scale));
                if (canvas.width !== w || canvas.height !== h) {
                  canvas.width = w;
                  canvas.height = h;
                }
                const ctx = canvas.getContext('2d', {
                  willReadFrequently: true,
                });
                if (ctx) {
                  ctx.drawImage(vid, 0, 0, w, h);
                  const imageData = ctx.getImageData(0, 0, w, h);
                  const decoded = jsQR(
                    imageData.data,
                    imageData.width,
                    imageData.height,
                    { inversionAttempts: 'attemptBoth' }
                  );
                  if (decoded?.data) {
                    rawValue = decoded.data;
                  }
                }
              }
            }
            if (rawValue) {
              handleDecodedText(rawValue);
            }
          } catch {
            // Continue scanning on transient frame decode hiccup
          }
        }
        if (scanActiveRef.current && !cancelled && !handledScanRef.current) {
          scanTimerRef.current = window.setTimeout(() => {
            scanTimerRef.current = null;
            void scanFrame();
          }, 180);
        }
      };

      scanTimerRef.current = window.setTimeout(() => {
        scanTimerRef.current = null;
        void scanFrame();
      }, 150);
    };

    void startScanning();

    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [open, retryToken, stopCamera, onCodeScanned]);

  const handleClose = () => {
    stopCamera();
    onClose();
  };

  const handleManualEntry = () => {
    stopCamera();
    onManualFallback();
  };

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: 'any' } as Record<string, unknown>)}
      aria-labelledby="qr-scanner-title"
      data-testid="qr-scanner-dialog"
      onClose={handleClose}
      className="m-auto w-[calc(100%-1.5rem)] max-w-md rounded-2xl border border-white/[0.08] bg-[#11111b] p-0 text-zinc-100 shadow-2xl sm:w-[calc(100%-2rem)]"
    >
      <div className="p-4 sm:p-5">
        <div className="flex items-center justify-between gap-2 border-b border-white/[0.07] pb-3.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/15 text-violet-300">
              <QrCode className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1
                id="qr-scanner-title"
                className="text-base font-semibold tracking-tight text-white"
              >
                Scan Room QR Code
              </h1>
              <p className="text-xs text-zinc-400">
                Point your camera at a HorizonChat invite QR
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close QR scanner"
            data-testid="qr-scanner-close-btn"
            className="shrink-0 rounded-lg p-1.5 text-zinc-400 transition hover:bg-white/[0.06] hover:text-white"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Camera Preview Viewport (aspect-square prevents layout shift) */}
        <div className="relative mt-4 aspect-square w-full overflow-hidden rounded-2xl border border-white/[0.09] bg-[#07070f]">
          <video
            ref={videoRef}
            autoPlay
            playsInline
            muted
            data-testid="qr-scanner-video"
            className={`h-full w-full object-cover ${
              cameraStatus === 'scanning' ? 'opacity-100' : 'opacity-0'
            }`}
          />
          <canvas ref={canvasRef} className="hidden" aria-hidden="true" />

          {cameraStatus === 'scanning' && (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 flex items-center justify-center"
            >
              <div className="h-52 w-52 rounded-2xl border-2 border-violet-400/80 shadow-[0_0_0_9999px_rgba(7,7,15,0.45)]" />
            </div>
          )}

          {cameraStatus === 'starting' && (
            <div
              data-testid="qr-scanner-loading"
              className="absolute inset-0 flex flex-col items-center justify-center gap-2.5 p-6 text-center text-xs text-zinc-300"
            >
              <Camera className="h-7 w-7 animate-pulse text-violet-400" aria-hidden="true" />
              <span>Requesting camera access…</span>
            </div>
          )}

          {(cameraStatus === 'denied' || cameraStatus === 'error') && (
            <div
              role="alert"
              data-testid="qr-scanner-error"
              className="absolute inset-0 flex flex-col items-center justify-center gap-3 p-6 text-center"
            >
              <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-rose-500/15 text-rose-300">
                <AlertCircle className="h-5 w-5" aria-hidden="true" />
              </div>
              <p className="text-xs leading-relaxed text-zinc-200">
                {cameraError}
              </p>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setRetryToken((n) => n + 1)}
                  data-testid="qr-scanner-retry-btn"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.1] bg-white/[0.06] px-3 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.12]"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry Camera
                </button>
                <button
                  type="button"
                  onClick={handleManualEntry}
                  data-testid="qr-scanner-manual-fallback-btn"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-violet-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-violet-500"
                >
                  <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />
                  Enter Code Manually
                </button>
              </div>
            </div>
          )}
        </div>

        {invalidQrNotice && (
          <div
            role="alert"
            data-testid="qr-scanner-invalid-notice"
            className="mt-3 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
          >
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{invalidQrNotice}</span>
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleManualEntry}
            data-testid="qr-scanner-manual-btn"
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.1] disabled:opacity-50"
          >
            <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />
            Enter code manually
          </button>
          <button
            type="button"
            autoFocus
            onClick={handleClose}
            className="rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.14]"
          >
            Cancel
          </button>
        </div>
      </div>
    </dialog>
  );
};
