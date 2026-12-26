import type { Config } from 'tailwindcss';

/** Resolve a semantic CSS-variable token to a Tailwind color with alpha support. */
const token = (name: string) => `rgb(var(--pl-${name}) / <alpha-value>)`;

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: token('bg-canvas'),
        sidebar: token('shell-sidebar'),
        topbar: token('shell-topbar'),
        panel: {
          DEFAULT: token('bg-panel'),
          raised: token('bg-panel-raised'),
          hover: token('bg-panel-hover'),
        },
        inset: token('bg-inset'),
        overlay: token('bg-overlay'),
        scrim: token('bg-scrim'),
        line: {
          DEFAULT: token('border'),
          strong: token('border-strong'),
        },
        control: {
          DEFAULT: token('border-control'),
          hover: token('border-control-hover'),
        },
        fg: {
          DEFAULT: token('fg'),
          secondary: token('fg-secondary'),
          muted: token('fg-muted'),
        },
        accent: {
          DEFAULT: token('accent'),
          hover: token('accent-hover'),
          fg: token('accent-fg'),
        },
        critical: token('critical'),
        high: token('high'),
        medium: token('medium'),
        low: token('low'),
        info: token('info'),
        success: token('success'),
        warning: token('warning'),
        campaign: token('campaign'),
        danger: {
          DEFAULT: token('danger'),
          hover: token('danger-hover'),
          fg: token('danger-fg'),
        },
      },
      fontFamily: {
        sans: [
          'Inter Variable',
          'Inter',
          'ui-sans-serif',
          'system-ui',
          '-apple-system',
          'Segoe UI',
          'Roboto',
          'Helvetica Neue',
          'Arial',
          'sans-serif',
        ],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem' }],
        ui: ['0.8125rem', { lineHeight: '1.25rem' }],
      },
      letterSpacing: {
        label: '0.08em',
      },
      spacing: {
        sidebar: 'var(--pl-sidebar-width)',
        topbar: 'var(--pl-topbar-height)',
      },
      maxWidth: {
        content: 'var(--pl-content-max)',
      },
      borderRadius: {
        control: 'var(--pl-radius-control)',
        card: 'var(--pl-radius-card)',
        panel: 'var(--pl-radius-panel)',
      },
      boxShadow: {
        panel: 'var(--pl-shadow-panel)',
        overlay: 'var(--pl-shadow-overlay)',
        drawer: 'var(--pl-shadow-drawer)',
      },
      transitionDuration: {
        fast: '120ms',
        base: '160ms',
      },
      zIndex: {
        chrome: '30',
        overlay: '50',
        modal: '60',
        tooltip: '70',
      },
    },
  },
  plugins: [],
} satisfies Config;
