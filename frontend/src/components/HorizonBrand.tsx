import React, { useId } from 'react';

interface HorizonLogoMarkProps {
  className?: string;
  decorative?: boolean;
}

/**
 * Approved Relativistic Black Hole Emblem (Event Horizon & Accretion Disk).
 * Uses React useId() so gradient IDs remain unique across multiple mounts.
 */
export const HorizonLogoMark: React.FC<HorizonLogoMarkProps> = ({
  className = 'h-8 w-8',
  decorative = true,
}) => {
  const uid = useId().replace(/:/g, '');

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 120 120"
      className={`block shrink-0 ${className}`}
      aria-hidden={decorative ? 'true' : undefined}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : 'HorizonChat logo'}
    >
      <defs>
        <radialGradient id={`bhBg-${uid}`} cx="46%" cy="40%" r="82%">
          <stop offset="0%" stopColor="#14122b" />
          <stop offset="46%" stopColor="#080814" />
          <stop offset="100%" stopColor="#030308" />
        </radialGradient>
        <radialGradient id={`bhHalo-${uid}`} cx="50%" cy="50%" r="50%">
          <stop offset="30%" stopColor="#000000" stopOpacity="0" />
          <stop offset="52%" stopColor="#8b5cf6" stopOpacity="0.48" />
          <stop offset="72%" stopColor="#4f46e5" stopOpacity="0.18" />
          <stop offset="100%" stopColor="#1e1b4b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`bhArchTop-${uid}`} x1="12%" y1="75%" x2="90%" y2="25%">
          <stop offset="0%" stopColor="#faf5ff" />
          <stop offset="28%" stopColor="#ddd6fe" />
          <stop offset="62%" stopColor="#8b5cf6" />
          <stop offset="100%" stopColor="#4338ca" stopOpacity="0.72" />
        </linearGradient>
        <linearGradient id={`bhArchBot-${uid}`} x1="15%" y1="30%" x2="88%" y2="75%">
          <stop offset="0%" stopColor="#c4b5fd" stopOpacity="0.9" />
          <stop offset="48%" stopColor="#7c3aed" stopOpacity="0.75" />
          <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.4" />
        </linearGradient>
        <linearGradient id={`bhDiskMain-${uid}`} x1="0%" y1="50%" x2="100%" y2="50%">
          <stop offset="0%" stopColor="#93c5fd" stopOpacity="0.22" />
          <stop offset="18%" stopColor="#f5f3ff" />
          <stop offset="38%" stopColor="#ffffff" />
          <stop offset="62%" stopColor="#a78bfa" />
          <stop offset="84%" stopColor="#6366f1" stopOpacity="0.88" />
          <stop offset="100%" stopColor="#312e81" stopOpacity="0.15" />
        </linearGradient>
        <linearGradient id={`bhPhoton-${uid}`} x1="15%" y1="20%" x2="85%" y2="85%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.95" />
          <stop offset="38%" stopColor="#c4b5fd" stopOpacity="0.78" />
          <stop offset="75%" stopColor="#6366f1" stopOpacity="0.45" />
          <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.6" />
        </linearGradient>
        <linearGradient id={`bhDiskGlow-${uid}`} x1="0%" y1="50%" x2="100%" y2="50%">
          <stop offset="0%" stopColor="#60a5fa" stopOpacity="0" />
          <stop offset="30%" stopColor="#a78bfa" stopOpacity="0.58" />
          <stop offset="62%" stopColor="#7c3aed" stopOpacity="0.4" />
          <stop offset="100%" stopColor="#4338ca" stopOpacity="0" />
        </linearGradient>
      </defs>

      <rect width="120" height="120" fill={`url(#bhBg-${uid})`} />

      <circle cx="22" cy="26" r="0.95" fill="#e2e8f0" opacity="0.68" />
      <circle cx="96" cy="24" r="1.1" fill="#bfdbfe" opacity="0.72" />
      <circle cx="100" cy="86" r="0.85" fill="#ddd6fe" opacity="0.55" />
      <circle cx="24" cy="94" r="0.9" fill="#cbd5e1" opacity="0.58" />
      <circle cx="38" cy="20" r="0.65" fill="#c4b5fd" opacity="0.45" />
      <circle cx="84" cy="98" r="0.7" fill="#93c5fd" opacity="0.45" />

      <circle cx="60" cy="60" r="42" fill={`url(#bhHalo-${uid})`} />

      <g transform="rotate(-14 60 60)">
        <ellipse cx="60" cy="60" rx="37" ry="9.2" fill={`url(#bhDiskGlow-${uid})`} />

        <path
          d="M36 59 C36 42 46.5 34.5 60 34.5 C73.5 34.5 84 42 84 59"
          fill="none"
          stroke="#8b5cf6"
          strokeWidth="8.2"
          strokeLinecap="round"
          opacity="0.28"
        />
        <path
          d="M37.5 59 C37.5 43.2 47.4 36.2 60 36.2 C72.6 36.2 82.5 43.2 82.5 59"
          fill="none"
          stroke={`url(#bhArchTop-${uid})`}
          strokeWidth="4.2"
          strokeLinecap="round"
        />

        <path
          d="M40.5 63.5 C42.5 76.2 50 81.2 60 81.2 C70 81.2 77.5 76.2 79.5 63.5"
          fill="none"
          stroke="#6366f1"
          strokeWidth="5.6"
          strokeLinecap="round"
          opacity="0.24"
        />
        <path
          d="M41.8 63.8 C43.8 74.8 50.8 79.2 60 79.2 C69.2 79.2 76.2 74.8 78.2 63.8"
          fill="none"
          stroke={`url(#bhArchBot-${uid})`}
          strokeWidth="2.6"
          strokeLinecap="round"
        />

        <circle
          cx="60"
          cy="60"
          r="17.2"
          fill="#020206"
          stroke={`url(#bhPhoton-${uid})`}
          strokeWidth="1.45"
        />
        <circle cx="60" cy="60" r="15.8" fill="#010104" />

        <path
          d="M22.5 58.2 C33.5 69.5 86.5 69.5 97.5 58.2"
          fill="none"
          stroke={`url(#bhDiskGlow-${uid})`}
          strokeWidth="9.5"
          strokeLinecap="round"
        />
        <path
          d="M25.5 60.4 C37 68.8 83 68.8 94.5 60.4"
          fill="none"
          stroke="#6366f1"
          strokeWidth="1.6"
          strokeLinecap="round"
          opacity="0.65"
        />
        <path
          d="M23.5 58 C34.5 68.4 85.5 68.4 96.5 58"
          fill="none"
          stroke={`url(#bhDiskMain-${uid})`}
          strokeWidth="4.4"
          strokeLinecap="round"
        />
        <path
          d="M33 62.6 C42 66.2 55 67 66 66.3"
          fill="none"
          stroke="#ffffff"
          strokeWidth="1.6"
          strokeLinecap="round"
          opacity="0.92"
        />
      </g>
    </svg>
  );
};

interface HorizonStartupSplashProps {
  statusLabel: string;
  exiting: boolean;
}

/**
 * Approved "Singularity Ignition" startup animation overlay.
 * GPU-composited pure CSS + inline SVG; transitions out immediately when real app
 * initialization completes (zero artificial startup delay) and respects prefers-reduced-motion.
 */
export const HorizonStartupSplash: React.FC<HorizonStartupSplashProps> = ({
  statusLabel,
  exiting,
}) => {
  const uid = useId().replace(/:/g, '');

  return (
    <div
      data-testid="startup-splash"
      data-exiting={exiting ? 'true' : 'false'}
      aria-hidden={exiting ? 'true' : undefined}
      className={`hc-splash-screen safe-viewport-pad fixed inset-0 z-50 flex min-h-dvh w-full max-w-full flex-col items-center justify-center overflow-hidden bg-[#030308] text-zinc-200 ${
        exiting ? 'hc-splash-exiting pointer-events-none' : ''
      }`}
    >
      {/* Deep-Space Vacuum, Starlight & Gravitational Lensing Backdrop */}
      <svg
        className="pointer-events-none absolute inset-0 h-full w-full"
        viewBox="0 0 360 640"
        preserveAspectRatio="xMidYMid slice"
        aria-hidden="true"
      >
        <defs>
          <radialGradient id={`spHalo-${uid}`} cx="50%" cy="50%" r="50%">
            <stop offset="16%" stopColor="#000000" stopOpacity="0" />
            <stop offset="44%" stopColor="#7c3aed" stopOpacity="0.34" />
            <stop offset="70%" stopColor="#4338ca" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#030308" stopOpacity="0" />
          </radialGradient>
        </defs>

        <circle className="hc-bh-halo" cx="180" cy="285" r="155" fill={`url(#spHalo-${uid})`} />

        <circle className="hc-bh-star-1" cx="46" cy="96" r="1.25" fill="#e2e8f0" />
        <circle className="hc-bh-star-2" cx="308" cy="122" r="1.4" fill="#bfdbfe" />
        <circle className="hc-bh-star-3" cx="76" cy="196" r="0.9" fill="#ddd6fe" />
        <circle className="hc-bh-star-1" cx="320" cy="310" r="1.1" fill="#e2e8f0" />
        <circle className="hc-bh-star-2" cx="54" cy="412" r="1.25" fill="#c4b5fd" />
        <circle className="hc-bh-star-3" cx="286" cy="496" r="1.15" fill="#bae6fd" />
        <circle className="hc-bh-star-1" cx="102" cy="548" r="1.0" fill="#e2e8f0" />
        <circle className="hc-bh-star-2" cx="246" cy="84" r="0.85" fill="#ddd6fe" />
        <circle className="hc-bh-star-3" cx="32" cy="290" r="0.85" fill="#93c5fd" />
      </svg>

      {/* Central Animated Relativistic Black Hole */}
      <div className="relative z-10 flex flex-col items-center text-center">
        <div className="relative flex h-32 w-32 items-center justify-center sm:h-36 sm:w-36">
          <svg
            xmlns="http://www.w3.org/2000/svg"
            viewBox="0 0 120 120"
            className="block h-full w-full overflow-visible"
            role="img"
            aria-label="HorizonChat logo"
          >
            <defs>
              <linearGradient id={`spArchTop-${uid}`} x1="12%" y1="75%" x2="90%" y2="25%">
                <stop offset="0%" stopColor="#faf5ff" />
                <stop offset="28%" stopColor="#ddd6fe" />
                <stop offset="62%" stopColor="#8b5cf6" />
                <stop offset="100%" stopColor="#4338ca" stopOpacity="0.72" />
              </linearGradient>
              <linearGradient id={`spArchBot-${uid}`} x1="15%" y1="30%" x2="88%" y2="75%">
                <stop offset="0%" stopColor="#c4b5fd" stopOpacity="0.9" />
                <stop offset="48%" stopColor="#7c3aed" stopOpacity="0.75" />
                <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.4" />
              </linearGradient>
              <linearGradient id={`spDiskMain-${uid}`} x1="0%" y1="50%" x2="100%" y2="50%">
                <stop offset="0%" stopColor="#93c5fd" stopOpacity="0.22" />
                <stop offset="18%" stopColor="#f5f3ff" />
                <stop offset="38%" stopColor="#ffffff" />
                <stop offset="62%" stopColor="#a78bfa" />
                <stop offset="84%" stopColor="#6366f1" stopOpacity="0.88" />
                <stop offset="100%" stopColor="#312e81" stopOpacity="0.15" />
              </linearGradient>
              <linearGradient id={`spPhoton-${uid}`} x1="15%" y1="20%" x2="85%" y2="85%">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.95" />
                <stop offset="38%" stopColor="#c4b5fd" stopOpacity="0.78" />
                <stop offset="75%" stopColor="#6366f1" stopOpacity="0.45" />
                <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.6" />
              </linearGradient>
              <linearGradient id={`spDiskGlow-${uid}`} x1="0%" y1="50%" x2="100%" y2="50%">
                <stop offset="0%" stopColor="#60a5fa" stopOpacity="0" />
                <stop offset="30%" stopColor="#a78bfa" stopOpacity="0.6" />
                <stop offset="62%" stopColor="#7c3aed" stopOpacity="0.42" />
                <stop offset="100%" stopColor="#4338ca" stopOpacity="0" />
              </linearGradient>
            </defs>

            <g className="hc-bh-assembly">
              <g transform="rotate(-14 60 60)">
                <ellipse cx="60" cy="60" rx="38" ry="9.5" fill={`url(#spDiskGlow-${uid})`} />

                <path
                  className="hc-bh-arch-top"
                  d="M36 59 C36 42 46.5 34.5 60 34.5 C73.5 34.5 84 42 84 59"
                  fill="none"
                  stroke="#8b5cf6"
                  strokeWidth="8.2"
                  strokeLinecap="round"
                  opacity="0.28"
                />
                <path
                  className="hc-bh-arch-top"
                  d="M37.5 59 C37.5 43.2 47.4 36.2 60 36.2 C72.6 36.2 82.5 43.2 82.5 59"
                  fill="none"
                  stroke={`url(#spArchTop-${uid})`}
                  strokeWidth="4.2"
                  strokeLinecap="round"
                />

                <path
                  className="hc-bh-arch-bot"
                  d="M41.8 63.8 C43.8 74.8 50.8 79.2 60 79.2 C69.2 79.2 76.2 74.8 78.2 63.8"
                  fill="none"
                  stroke={`url(#spArchBot-${uid})`}
                  strokeWidth="2.6"
                  strokeLinecap="round"
                />

                <circle
                  cx="60"
                  cy="60"
                  r="17.2"
                  fill="#020206"
                  stroke={`url(#spPhoton-${uid})`}
                  strokeWidth="1.5"
                />
                <circle cx="60" cy="60" r="15.8" fill="#010104" />

                <g className="hc-bh-disk-group">
                  <path
                    d="M22.5 58.2 C33.5 69.5 86.5 69.5 97.5 58.2"
                    fill="none"
                    stroke={`url(#spDiskGlow-${uid})`}
                    strokeWidth="9.5"
                    strokeLinecap="round"
                  />
                  <path
                    d="M25.5 60.4 C37 68.8 83 68.8 94.5 60.4"
                    fill="none"
                    stroke="#6366f1"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                    opacity="0.65"
                  />
                  <path
                    d="M23.5 58 C34.5 68.4 85.5 68.4 96.5 58"
                    fill="none"
                    stroke={`url(#spDiskMain-${uid})`}
                    strokeWidth="4.4"
                    strokeLinecap="round"
                  />
                  <path
                    className="hc-bh-specular"
                    d="M33 62.6 C42 66.2 55 67 66 66.3"
                    fill="none"
                    stroke="#ffffff"
                    strokeWidth="1.65"
                    strokeLinecap="round"
                  />
                </g>
              </g>
            </g>
          </svg>
        </div>

        <div className="hc-bh-title mt-3 text-lg font-semibold tracking-tight text-white">
          Horizon<span className="text-violet-300">Chat</span>
        </div>
        <p
          data-testid="startup-status-label"
          className="hc-bh-sub mt-1.5 max-w-xs text-xs font-medium text-zinc-400"
        >
          {statusLabel}
        </p>
      </div>
    </div>
  );
};
