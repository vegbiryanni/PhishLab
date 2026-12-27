import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, type To } from 'react-router-dom';
import { Eye, EyeOff, FileSearch, LockKeyhole, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../lib/auth-context';
import { errorMessage } from '../lib/api';
import { BrandMark } from '../components/BrandMark';
import { ThemeToggle } from '../components/ThemeToggle';
import { Button, ErrorAlert, Input, Label } from '../components/ui';

interface LocationState {
  from?: { pathname?: string; search?: string; hash?: string };
}

const PRINCIPLES = [
  {
    icon: FileSearch,
    title: 'Static parsing',
    detail: 'Suspicious messages are parsed without opening attachments or visiting links.',
  },
  {
    icon: ShieldCheck,
    title: 'Explainable scoring',
    detail: 'Every risk contribution is shown with the evidence behind it.',
  },
  {
    icon: ShieldAlert,
    title: 'Evidence-backed reports',
    detail: 'Indicators, notes and exports stay tied to the investigation.',
  },
];

export function LoginPage() {
  const { me, loading, login } = useAuth();
  const [signedInDestination, setSignedInDestination] = useState<To>();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const origin = (location.state as LocationState | null)?.from;
  const from = origin?.pathname ?? '/';

  if (signedInDestination) return <Navigate to={signedInDestination} replace />;
  if (!loading && me && !submitting) {
    return <Navigate to={from === '/login' ? '/' : from} replace />;
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!username.trim() || !password) {
      setError('Enter your username and password.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const profile = await login(username.trim(), password);
      const landing = profile?.role === 'admin' || profile?.permissions.upload_email ? '/analysis' : '/';
      const destination = from === '/' || from === '/login' ? landing :
        { pathname: from, search: origin?.search, hash: origin?.hash };
      setSignedInDestination(destination);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative min-h-screen bg-canvas text-fg lg:grid lg:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
      <div className="absolute right-4 top-4 z-chrome sm:right-6 sm:top-6">
        <ThemeToggle />
      </div>

      <aside className="relative hidden flex-col justify-between border-r border-line bg-sidebar p-10 lg:flex xl:p-14">
        <div className="flex items-center gap-3">
          <BrandMark className="h-9 w-9" />
          <div className="min-w-0 leading-tight">
            <p className="text-base font-semibold tracking-tight text-fg">PhishLab</p>
            <p className="text-2xs font-medium uppercase tracking-label text-fg-muted">Email Threat Intelligence Lab</p>
          </div>
        </div>

        <div className="max-w-xl py-10">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-secondary">Email threat intelligence</p>
          <p className="mt-3 text-3xl font-semibold leading-tight tracking-tight text-fg xl:text-4xl">
            Read the message. Trace the evidence.
          </p>
          <p className="mt-4 max-w-lg text-sm leading-relaxed text-fg-secondary">
            PhishLab parses suspicious emails statically, explains each risk contribution, and keeps indicators, notes and
            reports in one investigation record.
          </p>

          <ul className="mt-8 space-y-3 border-t border-line pt-6">
            {PRINCIPLES.map((principle) => {
              const Icon = principle.icon;
              return (
                <li key={principle.title} className="flex items-start gap-3 rounded-control border border-line bg-panel px-3.5 py-3">
                  <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-control border border-line bg-panel-raised text-fg-secondary">
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-fg">{principle.title}</p>
                    <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">{principle.detail}</p>
                  </div>
                </li>
              );
            })}
          </ul>
        </div>

        <p className="text-2xs leading-relaxed text-fg-muted">
          Static analysis only. Attachments are never executed and URLs are never visited.
        </p>
      </aside>

      <main className="flex min-h-screen items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-[26rem]">
          <div className="mb-7 flex items-center gap-3 pr-12 lg:hidden">
            <BrandMark className="h-9 w-9" />
            <div className="min-w-0 leading-tight">
              <p className="text-base font-semibold tracking-tight text-fg">PhishLab</p>
              <p className="text-2xs font-medium uppercase tracking-label text-fg-muted">Email Threat Intelligence Lab</p>
            </div>
          </div>

          <div className="card p-6 sm:p-8">
            <p className="inline-flex items-center gap-1.5 text-2xs font-semibold uppercase tracking-label text-fg-secondary">
              <LockKeyhole className="h-3.5 w-3.5" aria-hidden="true" /> Workspace access
            </p>
            <h1 className="mt-2 text-2xl font-semibold tracking-tight text-fg">Sign in to your workspace</h1>
            <p className="mt-2 text-sm leading-relaxed text-fg-muted">
              Use the account provided by your PhishLab administrator. Sessions are stored in secure, HttpOnly cookies.
            </p>

            <form onSubmit={handleSubmit} className="mt-6 space-y-4" noValidate>
              {error ? <ErrorAlert title="Sign-in failed" message={error} /> : null}
              <div>
                <Label htmlFor="username">Username</Label>
                <Input
                  id="username"
                  name="username"
                  autoComplete="username"
                  autoFocus
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  placeholder="e.g. analyst"
                  disabled={submitting}
                />
              </div>
              <div>
                <Label htmlFor="password">Password</Label>
                <div className="relative">
                  <Input
                    id="password"
                    name="password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    placeholder="Enter your password"
                    disabled={submitting}
                    className="pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((value) => !value)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2 top-1/2 inline-flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-control text-fg-muted transition-colors duration-fast hover:bg-panel-hover hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>
              <Button type="submit" className="w-full justify-center" loading={submitting}>
                <LockKeyhole className="h-4 w-4" aria-hidden="true" /> Sign in
              </Button>
            </form>

            <div className="mt-6 flex items-start gap-2.5 border-t border-line pt-5 text-2xs leading-relaxed text-fg-muted">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
              <span>
                PhishLab is a defensive analysis tool. Uploaded emails are parsed statically; attachments are never
                executed and links are never visited. Accounts are created by administrators — there is no
                self-registration.
              </span>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
