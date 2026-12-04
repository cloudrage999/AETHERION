export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden>
      <defs>
        <linearGradient id="aeth-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#a78bfa" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill="#0a0f1a" stroke="rgba(255,255,255,0.08)" />
      <path d="M32 10 L52 50 H42 L32 29 L22 50 H12 Z" fill="none" stroke="url(#aeth-g)" strokeWidth="5" strokeLinejoin="round" />
      <circle cx="32" cy="42" r="4" fill="url(#aeth-g)" />
    </svg>
  );
}
