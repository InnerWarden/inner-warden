/**
 * The Warden's mark alone, the rounded square of the logo without its words,
 * for a place that has room for a sign and not for a name.
 */
export function WardenMark({ className = "h-12 w-12" }: { className?: string }) {
  return (
    <svg viewBox="22 24 120 120" className={className} aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="warden-mark-bg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#17191d" />
          <stop offset="1" stopColor="#050608" />
        </linearGradient>
      </defs>
      <rect x="22" y="24" width="120" height="120" rx="34" fill="url(#warden-mark-bg)" stroke="#3b3f47" strokeWidth="1.5" />
      <g transform="translate(43.00,61.33) scale(0.48750)">
        <path d="M 6 7 L 43 88 L 61 54 L 80 43 L 99 54 L 117 88 L 154 7 L 132 27 L 113 62 L 98 53 L 80 20 L 62 53 L 47 62 L 28 27 Z" fill="#D6DBE3" />
      </g>
    </svg>
  );
}
