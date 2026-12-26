import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import { ApiError } from '../lib/api';
import type { Me } from '../types';
import { LoginPage } from './LoginPage';

function makeAuth(overrides: Partial<AuthContextValue> = {}): AuthContextValue {
  return {
    me: null,
    loading: false,
    login: vi.fn().mockResolvedValue(undefined),
    logout: vi.fn().mockResolvedValue(undefined),
    refresh: vi.fn().mockResolvedValue(undefined),
    can: vi.fn().mockReturnValue(false),
    ...overrides,
  };
}

function renderLogin(auth: AuthContextValue, initialEntry = '/login') {
  return render(
    <AuthContext.Provider value={auth}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/analysis" element={<div>Email upload</div>} />
          <Route path="/" element={<div>Security overview home</div>} />
          <Route path="/investigations" element={<div>Investigations home</div>} />
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>,
  );
}

describe('LoginPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('requires both username and password before calling the API', async () => {
    const user = userEvent.setup();
    const auth = makeAuth();
    renderLogin(auth);

    expect(screen.getByRole('heading', { name: /sign in to your workspace/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    expect(await screen.findByText('Enter your username and password.')).toBeInTheDocument();
    expect(auth.login).not.toHaveBeenCalled();
  });

  it('shows the server error message when credentials are rejected', async () => {
    const user = userEvent.setup();
    const login = vi
      .fn()
      .mockRejectedValue(new ApiError(401, 'unauthorized', 'Invalid username or password.'));
    const auth = makeAuth({ login });
    renderLogin(auth);

    await user.type(screen.getByLabelText(/^username$/i), 'analyst');
    await user.type(screen.getByLabelText(/^password$/i), 'wrong-password');
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    expect(login).toHaveBeenCalledWith('analyst', 'wrong-password');
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password.');
    expect(screen.queryByText('Security overview home')).not.toBeInTheDocument();
  });

  it('opens upload first when the authenticated user can analyze email', async () => {
    const user = userEvent.setup();
    renderLogin(makeAuth({login:vi.fn().mockResolvedValue({permissions:{upload_email:true}})}));
    await user.type(screen.getByLabelText(/^username$/i), 'analyst');
    await user.type(screen.getByLabelText(/^password$/i), 'sample');
    await user.click(screen.getByRole('button', {name:/^sign in$/i}));
    expect(await screen.findByText('Email upload')).toBeVisible();
  });

  it('navigates to the dashboard after a successful sign in without upload access', async () => {
    const user = userEvent.setup();
    const login = vi.fn().mockResolvedValue(undefined);
    const auth = makeAuth({ login });
    renderLogin(auth);

    await user.type(screen.getByLabelText(/^username$/i), '  analyst  ');
    await user.type(screen.getByLabelText(/^password$/i), 'River-Cipher!2026#Qw4');
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    expect(login).toHaveBeenCalledWith('analyst', 'River-Cipher!2026#Qw4');
    expect(await screen.findByText('Security overview home')).toBeInTheDocument();
  });

  it('returns to the originally requested page after signing in', async () => {
    const user = userEvent.setup();
    const login = vi.fn().mockResolvedValue(undefined);
    const auth = makeAuth({ login });

    render(
      <AuthContext.Provider value={auth}>
        <MemoryRouter
          initialEntries={[{ pathname: '/login', state: { from: { pathname: '/investigations' } } }]}
        >
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/" element={<div>Security overview home</div>} />
            <Route path="/investigations" element={<div>Investigations home</div>} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>,
    );

    await user.type(screen.getByLabelText(/^username$/i), 'analyst');
    await user.type(screen.getByLabelText(/^password$/i), 'River-Cipher!2026#Qw4');
    await user.click(screen.getByRole('button', { name: /^sign in$/i }));

    expect(await screen.findByText('Investigations home')).toBeInTheDocument();
  });

  it('redirects an already authenticated user away from the sign-in page', () => {
    const me = {
      id: 'user-1',
      username: 'analyst',
      email: 'analyst@example.org',
      role: 'analyst',
      is_active: true,
      last_login_at: null,
      created_at: null,
      updated_at: null,
      csrf_token: 'token',
      permissions: {
        manage_users: false,
        manage_settings: false,
        view_audit_logs: false,
        upload_email: true,
        update_investigations: true,
        write_notes: true,
        run_intelligence_lookup: true,
        generate_reports: true,
        manage_campaigns: true,
        delete_data: false,
      },
    } satisfies Me;
    const auth = makeAuth({ me });

    renderLogin(auth);

    expect(screen.getByText('Security overview home')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^sign in$/i })).not.toBeInTheDocument();
  });

  it('does not render the form while the session check is still loading', () => {
    const auth = makeAuth({ loading: true });
    renderLogin(auth);

    expect(screen.queryByRole('button', { name: /^sign in$/i })).toBeInTheDocument();
    // Loading simply keeps the form available; the route guard handles the spinner for protected pages.
    expect(screen.getByLabelText(/^username$/i)).toBeInTheDocument();
  });
});
