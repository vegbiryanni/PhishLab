import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth-context';
import { AuthProvider } from './AuthProvider';

afterEach(() => vi.restoreAllMocks());

function Identity() {
  const { me } = useAuth();
  return <span>{me?.username ?? 'signed out'}</span>;
}

it('purges cached evidence on expiry even with a profile refresh in flight', async () => {
  const client = new QueryClient();
  client.setQueryData(['search', 'private'], { content: 'case' });
  let finish!: (profile: unknown) => void;
  vi.spyOn(api, 'get').mockReturnValue(new Promise(resolve => { finish = resolve; }));
  render(<QueryClientProvider client={client}><AuthProvider><Identity /></AuthProvider></QueryClientProvider>);
  await act(async () => {
    window.dispatchEvent(new Event('phishlab:auth-expired'));
    finish({username: 'previous'});
  });
  expect(client.getQueryData(['search', 'private'])).toBeUndefined();
  expect(screen.getByText('signed out')).toBeVisible();
});
