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
        description="Manage your email address and password. Role permissions are assigned by an administrator and enforced by the API on every request."
        actions={
          <Button variant="outline" onClick={() => void logout()}>
            Sign out
          </Button>
        }
      />

      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserRound className="h-4 w-4 text-slate-500" aria-hidden="true" /> Account summary
            </CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Username</dt>
                <dd className="mt-0.5 flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <span className="flex h-7 w-7 items-center justify-center rounded-full bg-slate-900 text-[11px] font-bold uppercase text-white">
                    {me.username.slice(0, 1)}
                  </span>
                  {me.username}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Role</dt>
                <dd className="mt-0.5">
                  <Badge tone={me.role === 'admin' ? 'violet' : me.role === 'analyst' ? 'sky' : 'slate'}>
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" /> {titleCase(me.role)}
                  </Badge>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Email</dt>
                <dd className="mt-0.5 break-all text-sm text-slate-800">{me.email}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Last sign-in</dt>
                <dd className="mt-0.5 text-sm text-slate-800">{me.last_login_at ? formatDate(me.last_login_at) : 'This session'}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Account status</dt>
                <dd className="mt-0.5">
                  <Badge tone={me.is_active ? 'emerald' : 'slate'}>{me.is_active ? 'Active' : 'Inactive'}</Badge>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Account created</dt>
                <dd className="mt-0.5 text-sm text-slate-800">{formatDate(me.created_at, false)}</dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">Permissions granted</dt>
                <dd className="mt-0.5 text-sm text-slate-800">
                  {granted} of {permissions.length}
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>

        <div className="grid gap-4 xl:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Mail className="h-4 w-4 text-slate-500" aria-hidden="true" /> Email address
              </CardTitle>
              <p className="mt-0.5 text-xs text-slate-500">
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
                <KeyRound className="h-4 w-4 text-slate-500" aria-hidden="true" /> Change password
              </CardTitle>
              <p className="mt-0.5 text-xs text-slate-500">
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
                <p className="text-[11px] leading-relaxed text-slate-500">{PASSWORD_HINT}</p>
                <div className="flex justify-end">
                  <Button
                    type="submit"
                    loading={passwordMutation.isPending}
                    disabled={!currentPassword || !newPassword || !confirmPassword}
                  >
                    <LockKeyhole className="h-4 w-4" aria-hidden="true" /> Change password
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-slate-500" aria-hidden="true" /> Effective permissions
            </CardTitle>
            <p className="mt-0.5 text-xs text-slate-500">
              Derived from your {humanize(me.role)} role. Administrators can change roles from Users &amp; access.
            </p>
          </CardHeader>
          <CardContent>
            <ul className="grid gap-2 sm:grid-cols-2">
              {permissions.map(([key, allowed]) => (
                <li
                  key={key}
                  className={`flex items-start justify-between gap-3 rounded-lg border px-3 py-2 ${
                    allowed ? 'border-slate-200 bg-white' : 'border-slate-100 bg-slate-50/60'
                  }`}
                >
                  <div className="min-w-0">
                    <p className={`text-xs font-semibold ${allowed ? 'text-slate-800' : 'text-slate-500'}`}>
                      {PERMISSION_LABELS[key] ?? humanize(key)}
                    </p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-400">{key}</p>
                  </div>
                  {allowed ? (
                    <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-emerald-700">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Allowed
                    </span>
                  ) : (
                    <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-slate-400">
                      <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Not allowed
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
