import { useEffect, useState, type FormEvent } from 'react';
import { useMutation } from '@tanstack/react-query';
import {
  CheckCircle2,
  KeyRound,
  LockKeyhole,
  Mail,
  Save,
  ShieldCheck,
  UserRound,
  XCircle,
} from 'lucide-react';
import { ApiError, api, errorMessage } from '../lib/api';
import { formatDate, humanize, titleCase } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type { Me } from '../types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorAlert,
  Input,
  Label,
  Notice,
  PageHeader,
} from '../components/ui';

const PERMISSION_LABELS: Record<string, string> = {
  manage_users: 'Create, edit and delete user accounts',
  manage_settings: 'Change runtime settings and risk weights',
  view_audit_logs: 'View the audit trail',
  upload_email: 'Upload and analyze email files',
  update_investigations: 'Update investigation status, priority, assignee and tags',
  write_notes: 'Write and edit analyst notes',
  run_intelligence_lookup: 'Run threat-intelligence lookups with consent',
  generate_reports: 'Generate and delete investigation reports',
  manage_campaigns: 'Edit campaigns and manage membership',
  delete_data: 'Delete investigations, campaigns and indicators',
};

const PASSWORD_HINT =
  'At least 12 characters, with three of: lowercase, uppercase, digit and symbol. Must not contain your username or the mailbox part of your email address, and must differ from your current password.';

export function ProfilePage() {
  const [access, setAccess] = useState(false);
  const { me, refresh, logout } = useAuth();
  const [email, setEmail] = useState(me?.email ?? '');
  const [emailMessage, setEmailMessage] = useState<string | null>(null);
  const [emailError, setEmailError] = useState<string | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordMessage, setPasswordMessage] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  useEffect(() => {
    if (me?.email) setEmail(me.email);
  }, [me?.email]);

  const profileMutation = useMutation({
    mutationFn: (nextEmail: string) => api.patch<Me>('/auth/profile', { email: nextEmail }),
    onSuccess: async () => {
      setEmailError(null);
      setEmailMessage('Email address updated. Use it the next time you sign in.');
      await refresh();
    },
    onError: (error) => {
      setEmailMessage(null);
      setEmailError(
        error instanceof ApiError && error.code === 'email_taken'
          ? 'That email address is already in use by another account.'
          : errorMessage(error),
      );
    },
  });

  const passwordMutation = useMutation({
    mutationFn: (payload: { current_password: string; new_password: string }) =>
      api.post<{ message: string }>('/auth/change-password', payload),
    onSuccess: async (data) => {
      setPasswordError(null);
      setPasswordMessage(data.message);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      await refresh();
    },
    onError: (error) => {
      setPasswordMessage(null);
      if (error instanceof ApiError) {
        if (error.code === 'invalid_current_password') {
          setPasswordError('The current password you entered is incorrect.');
          return;
        }
        if (error.code === 'password_reused') {
          setPasswordError('The new password must differ from your current password.');
          return;
        }
      }
      setPasswordError(errorMessage(error));
    },
  });

  if (!me) return null;

  const emailDirty = email.trim().toLowerCase() !== me.email.toLowerCase();
  const permissions = Object.entries(me.permissions ?? {});
  const granted = permissions.filter(([, value]) => value).length;
  const classes = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{L}\p{N}]/u].filter(re => re.test(newPassword)).length;
  const mailbox = me.email.split('@')[0].toLowerCase();
  const includesIdentity = newPassword.toLowerCase().includes(me.username.toLowerCase()) ||
    (mailbox.length >= 3 && newPassword.toLowerCase().includes(mailbox));
  const checks = [
    {label: '12–200 characters', valid: newPassword.length >= 12 && newPassword.length <= 200},
    {label: 'Three character types', valid: classes >= 3},
    {label: 'Excludes username and mailbox', valid: !includesIdentity},
    {label: 'Different from current password', valid: newPassword !== currentPassword},
  ];

  function submitEmail(event: FormEvent) {
    event.preventDefault();
    const value = email.trim();
    if (!value || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
      setEmailMessage(null);
      setEmailError('Enter a valid email address.');
      return;
    }
    setEmailError(null);
    setEmailMessage(null);
    profileMutation.mutate(value);
  }

  function submitPassword(event: FormEvent) {
    event.preventDefault();
    setPasswordError(null);
    setPasswordMessage(null);
    if (!currentPassword) {
      setPasswordError('Enter your current password.');
      return;
    }
    if (newPassword.length < 12) {
      setPasswordError('The new password must be at least 12 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError('The new password and confirmation do not match.');
      return;
    }
    if (newPassword === currentPassword) {
      setPasswordError('The new password must differ from your current password.');
      return;
    }
    passwordMutation.mutate({ current_password: currentPassword, new_password: newPassword });
  }

  return (
    <div>
      <PageHeader
        eyebrow="Account"
        title="Profile & security"
        description="Update your sign-in details and review the permissions assigned to your account."
        actions={
          <Button variant="outline" onClick={() => void logout()}>
            Sign out
          </Button>
        }
      />

      <div className="space-y-4">
        <nav aria-label="Profile sections" className="flex gap-2 border-b border-line pb-3">
          <Button variant={access ? 'ghost' : 'secondary'} aria-pressed={!access} onClick={() => setAccess(false)}>Account & security</Button>
          <Button variant={access ? 'secondary' : 'ghost'} aria-pressed={access} onClick={() => setAccess(true)}>Permissions</Button>
        </nav>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserRound className="h-4 w-4 text-fg-muted" /> Account details
            </CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Username</dt>
                <dd className="mt-0.5 flex items-center gap-2 text-sm font-semibold text-fg">
                  <span className="flex h-7 w-7 items-center justify-center rounded-full bg-line-strong text-[11px] font-bold uppercase text-fg">
                    {me.username.slice(0, 1)}
                  </span>
                  <span className="break-all">{me.username}</span>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Role</dt>
                <dd className="mt-0.5">
                  <Badge tone={me.role === 'admin' ? 'violet' : me.role === 'analyst' ? 'sky' : 'slate'}>
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" /> {titleCase(me.role)}
                  </Badge>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Email</dt>
                <dd className="mt-0.5 break-all text-sm text-fg">{me.email}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Last sign-in</dt>
                <dd className="mt-0.5 text-sm text-fg">{me.last_login_at ? formatDate(me.last_login_at) : 'This session'}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Account status</dt>
                <dd className="mt-0.5">
                  <Badge tone={me.is_active ? 'emerald' : 'slate'}>{me.is_active ? 'Active' : 'Inactive'}</Badge>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Account created</dt>
                <dd className="mt-0.5 text-sm text-fg">{formatDate(me.created_at, false)}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Permissions granted</dt>
                <dd className="mt-0.5 text-sm text-fg">
                  {granted} of {permissions.length}
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>

        {!access ? <div className="grid items-start gap-4 xl:grid-cols-[2fr_3fr]">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Mail className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Email address
              </CardTitle>
              <p className="mt-0.5 text-xs text-fg-muted">
                Your email identifies your account on the sign-in page and receives no automatic notifications. Changing it is recorded in the
                audit trail.
              </p>
            </CardHeader>
            <CardContent>
              <form onSubmit={submitEmail} className="space-y-3" noValidate>
                {emailError ? <ErrorAlert title="Could not update email" message={emailError} /> : null}
                {emailMessage ? <Notice tone="sky">{emailMessage}</Notice> : null}
                <div>
                  <Label htmlFor="profile-email">Email address</Label>
                  <Input
                    id="profile-email"
                    type="email"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    autoComplete="email"
                    disabled={profileMutation.isPending}
                  />
                </div>
                <div className="flex justify-end">
                  <Button type="submit" loading={profileMutation.isPending} disabled={!emailDirty}>
                    <Save className="h-4 w-4" aria-hidden="true" /> Save email
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Change password
              </CardTitle>
              <p className="mt-0.5 text-xs text-fg-muted">
                Changing your password rotates your session credentials. Other existing sessions stay valid until they expire.
              </p>
            </CardHeader>
            <CardContent>
              <form onSubmit={submitPassword} className="space-y-3" noValidate>
                {passwordError ? <ErrorAlert title="Could not change password" message={passwordError} /> : null}
                {passwordMessage ? <Notice tone="sky">{passwordMessage}</Notice> : null}
                <div>
                  <Label htmlFor="current-password">Current password</Label>
                  <Input
                    id="current-password"
                    type="password"
                    value={currentPassword}
                    onChange={(event) => setCurrentPassword(event.target.value)}
                    autoComplete="current-password"
                    disabled={passwordMutation.isPending}
                  />
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="new-password">New password</Label>
                    <Input
                      id="new-password"
                      type="password"
                      value={newPassword}
                      onChange={(event) => setNewPassword(event.target.value)}
                      autoComplete="new-password"
                      maxLength={200}
                      disabled={passwordMutation.isPending}
                    />
                  </div>
                  <div>
                    <Label htmlFor="confirm-password">Confirm new password</Label>
                    <Input
                      id="confirm-password"
                      type="password"
                      value={confirmPassword}
                      onChange={(event) => setConfirmPassword(event.target.value)}
                      autoComplete="new-password"
                      maxLength={200}
                      disabled={passwordMutation.isPending}
                    />
                  </div>
                </div>
                <p className="text-[11px] leading-relaxed text-fg-muted">{PASSWORD_HINT}</p>
                {newPassword && <ul aria-live="polite" className="grid gap-1 text-xs sm:grid-cols-2">
                  {checks.map(({label, valid}) => <li key={label} className={valid ? 'text-success' : 'text-fg-muted'}>
                    {valid ? '✓' : '○'} {label}
                  </li>)}
                </ul>}
                {confirmPassword && newPassword !== confirmPassword && <p role="alert" className="text-xs text-critical">Passwords do not match.</p>}
                <div className="flex justify-end">
                  <Button
                    type="submit"
                    loading={passwordMutation.isPending}
                    disabled={!currentPassword || !newPassword || newPassword !== confirmPassword || checks.some(check => !check.valid)}
                  >
                    <LockKeyhole className="h-4 w-4" aria-hidden="true" /> Change password
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        </div> : <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Effective permissions
            </CardTitle>
            <p className="mt-0.5 text-xs text-fg-muted">
              Derived from your {humanize(me.role)} role. Administrators can change roles from Users &amp; access.
            </p>
          </CardHeader>
          <CardContent>
            <ul className="grid gap-2 sm:grid-cols-2">
              {permissions.map(([key, allowed]) => (
                <li
                  key={key}
                  className={`flex items-start justify-between gap-3 rounded-lg border px-3 py-2 ${
                    allowed ? 'border-line bg-panel' : 'border-line bg-inset'
                  }`}
                >
                  <div className="min-w-0">
                    <p className={`text-xs font-semibold ${allowed ? 'text-fg' : 'text-fg-muted'}`}>
                      {PERMISSION_LABELS[key] ?? humanize(key)}
                    </p>
                  </div>
                  {allowed ? (
                    <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-success">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Allowed
                    </span>
                  ) : (
                    <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-fg-muted">
                      <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Not allowed
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>}
      </div>
    </div>
  );
}
