import { cn } from '../lib/cn';

/** PhishLab mark: a shield holding an envelope, rendered with theme tokens. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex h-8 w-8 shrink-0 items-center justify-center text-accent', className)} aria-hidden="true">
      <svg viewBox="0 0 32 32" fill="none" className="h-full w-full">
        <path
          d="M16 2.8 27 7.1v8.2c0 6.7-4.5 11.8-11 14.6C9.5 27.1 5 22 5 15.3V7.1L16 2.8Z"
          fill="currentColor"
        />
        <rect x="10.2" y="10.9" width="11.6" height="8.6" rx="1.6" stroke="rgb(var(--pl-accent-fg))" strokeWidth="1.6" />
        <path
          d="m10.7 11.7 5.3 4.1 5.3-4.1"
          stroke="rgb(var(--pl-accent-fg))"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}
