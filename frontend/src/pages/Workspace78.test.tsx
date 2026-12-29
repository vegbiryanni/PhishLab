import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import { api } from '../lib/api';
import { AuthContext } from '../lib/auth-context';
import { installDomStubs, makeAuth } from './investigation/workspace-test-utils';
import { ProfilePage } from './ProfilePage';
import { SettingsPage } from './SettingsPage';
import { SearchPage } from './SearchPage';

beforeAll(installDomStubs);
afterEach(() => vi.restoreAllMocks());
function mount(page: React.ReactElement, path = '/') {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthContext.Provider value={makeAuth('admin')}>
      <MemoryRouter initialEntries={[path]}>{page}</MemoryRouter>
    </AuthContext.Provider>
  </QueryClientProvider>);
}

it('blocks mismatched password confirmation before submission', () => {
  mount(<ProfilePage />);
  fireEvent.change(screen.getByLabelText('Current password'), {target: {value: 'old'}});
  fireEvent.change(screen.getByLabelText('New password'), {target: {value: 'Different!123'}});
  fireEvent.change(screen.getByLabelText('Confirm new password'), {target: {value: 'different'}});
  expect(screen.getByRole('button', {name: 'Change password'})).toBeDisabled();
  expect(screen.getByText('Passwords do not match.')).toBeVisible();
});

it('rejects oversized search links without contacting the API', () => {
  const get = vi.spyOn(api, 'get');
  mount(<SearchPage />, '/search?q=' + 'x'.repeat(121));
  expect(get).not.toHaveBeenCalled();
  expect(screen.getByText(/Use 2 to 120 characters/)).toBeVisible();
});

it('reviews runtime differences before writing', async () => {
  const settings = {max_upload_mb: 10, score_cap: 100, unverified_auth_factor: 0.5, correlation_threshold: 0.5,
    retention_days: 30, audit_log_retention_days: 30, auto_enrich: false};
  vi.spyOn(api, 'get').mockImplementation(async path => path === '/settings' ?
    {settings, limits: {}, defaults: {}, catalog: {rules: [], categories: [], fixed_parameters: {}}} as any : null);
  const put = vi.spyOn(api, 'put').mockImplementation(() => new Promise(() => {}));
  mount(<SettingsPage />);
  fireEvent.change((await screen.findAllByRole('spinbutton'))[0], {target: {value: '12'}});
  fireEvent.click(screen.getByText('Review changes'));
  expect(put).not.toHaveBeenCalled();
  expect(screen.getByRole('dialog')).toHaveTextContent('10 → 12');
  fireEvent.click(screen.getByText('Save settings'));
  await waitFor(() => expect(put).toHaveBeenCalledWith('/settings', {max_upload_mb: 12}));
});
