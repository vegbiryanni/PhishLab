import {expect,it} from 'vitest';

const screens = import.meta.glob(['./*.tsx', '../pages/**/*.tsx', '!**/*.test.tsx'], {
  query: '?raw', import: 'default', eager: true,
});

it('keeps status and accent washes off application surfaces', () => {
  expect(Object.keys(screens)).toContain('./Layout.tsx');
  for (const [name, source] of Object.entries(screens)) {
    expect(source, name).not.toMatch(/\bbg-(?:accent|campaign|critical|high|medium|low|success|warning)\/\d/);
    expect(source, name).not.toContain('theme-legacy-light');
  }
});
