import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  UserX,
  X,
} from 'lucide-react';
import { ApiError, api, errorMessage, withQuery } from '../lib/api';
import { formatDate, titleCase } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type { Role, User, UsersListResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  ErrorAlert,
  Input,
  Label,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  Select,
  Switch,
} from '../components/ui';

const ROLES: Array<{ value: Role; label: string; summary: string; tone: 'violet' | 'sky' | 'slate' }> = [
  {
    value: 'admin',
    label: 'Administrator',
    summary: 'Full access: users, settings, audit logs, deletion, uploads, investigations, campaigns, reports and lookups.',
    tone: 'violet',
  },
  {
    value: 'analyst',
    label: 'Analyst',
    summary: 'Upload emails, triage investigations, write notes, run lookups, manage campaigns and generate reports. No user, settings or audit access.',
    tone: 'sky',
  },
  {
    value: 'viewer',
    label: 'Viewer',
    summary: 'Read-only access to dashboards, investigations, indicators, campaigns and report downloads. No write actions.',
    tone: 'slate',
  },
];

const PASSWORD_HINT =
  'At least 12 characters, with three of: lowercase, uppercase, digit and symbol. Must not contain the username or email mailbox name.';

function roleTone(role: string): 'violet' | 'sky' | 'slate' {
  if (role === 'admin') return 'violet';
  if (role === 'analyst') return 'sky';
  return 'slate';
}

function conflictTitle(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case 'username_taken':
        return 'Username already exists';
      case 'email_taken':
        return 'Email address already in use';
      case 'self_demotion':
        return 'Cannot remove your own administrator role';
      case 'self_deactivation':
        return 'Cannot deactivate your own account';
      case 'self_delete':
        return 'Cannot delete your own account';
      case 'last_admin':
        return 'At least one active administrator is required';
      case 'user_has_notes':
        return 'User has authored analyst notes';
      default:
        return fallback;
    }
  }
  return fallback;
}

interface CreateForm {
  username: string;
  email: string;
  password: string;
  role: Role;
}

interface EditForm {
  email: string;
  role: Role;
  is_active: boolean;
}

export function UsersPage() {
  const { me, refresh } = useAuth();
  const queryClient = useQueryClient();
  const [params] = useSearchParams();
  const [searchInput, setSearchInput] = useState(params.get('q') ?? '');
  const [queryText, setQueryText] = useState(searchInput);
  const [account, inspect] = useState<User | null>(null);
  const [reset, setReset] = useState(false);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [matrix, setMatrix] = useState(false);
  function closeAccount() {
    inspect(null);
    setPassword('');
    setConfirm('');
    setReset(false);
    setEditError(null);
  }
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [message, setMessage] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateForm>({ username: '', email: '', password: '', role: 'viewer' });
  const [createError, setCreateError] = useState<unknown>(null);

  const [editTarget, setEditTarget] = useState<User | null>(null);
  const [editForm, setEditForm] = useState<EditForm>({ email: '', role: 'viewer', is_active: true });
  const [editError, setEditError] = useState<unknown>(null);

  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);

  const listPath = useMemo(
    () =>
      withQuery('/users', {
        q: queryText || undefined,
        role: roleFilter || undefined,
        is_active: statusFilter === '' ? undefined : statusFilter === 'active',
      }),
    [queryText, roleFilter, statusFilter],
  );

  const query = useQuery({
    queryKey: ['users', listPath],
    queryFn: ({ signal }) => api.get<UsersListResponse>(listPath, signal),
  });

  useEffect(() => {
    if (message) {
      const timer = window.setTimeout(() => setMessage(null), 8000);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [message]);

  const createMutation = useMutation({
    mutationFn: (payload: CreateForm) =>
      api.post<User>('/users', {
        username: payload.username.trim(),
        email: payload.email.trim(),
        password: payload.password,
        role: payload.role,
      }),
    onSuccess: (created) => {
      setCreateOpen(false);
      setCreateForm({ username: '', email: '', password: '', role: 'viewer' });
      setCreateError(null);
      setMessage(`User '${created.username}' was created with role ${created.role}.`);
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    },
    onError: (error) => setCreateError(error),
  });

  const updateMutation = useMutation({
    mutationFn: ({ userId, payload }: { userId: string; payload: Record<string, unknown> }) =>
      api.patch<User>(`/users/${userId}`, payload),
    onSuccess: (updated) => {
      const wasSelf = updated.id === me?.id;
      closeAccount();
      setEditTarget(null);
      setEditError(null);
      setMessage(`User '${updated.username}' was updated.`);
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      if (wasSelf) void refresh();
    },
    onError: (error) => setEditError(error),
  });

  const deleteMutation = useMutation({
    mutationFn: (userId: string) => api.delete<{ message: string }>(`/users/${userId}`),
    onError: () => setDeleteTarget(null),
    onSuccess: () => {
      const username = deleteTarget?.username;
      setDeleteTarget(null);
      setMessage(`User '${username ?? 'unknown'}' was deleted.`);
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    setQueryText(searchInput.trim());
  }

  function clearFilters() {
    setSearchInput('');
    setQueryText('');
    setRoleFilter('');
    setStatusFilter('');
  }

  function openCreate() {
    setCreateForm({ username: '', email: '', password: '', role: 'viewer' });
    setCreateError(null);
    createMutation.reset();
    setCreateOpen(true);
  }

  function submitCreate() {
    const { username, email, password } = createForm;
    if (username.trim().length < 3) {
      setCreateError(new ApiError(422, 'validation_error', 'Username must be at least 3 characters.'));
      return;
    }
    if (!/^[A-Za-z0-9._-]+$/.test(username.trim())) {
      setCreateError(new ApiError(422, 'validation_error', 'Username may contain only letters, digits, dot, underscore and hyphen.'));
      return;
    }
    if (!email.trim() || !email.includes('@')) {
      setCreateError(new ApiError(422, 'validation_error', 'Enter a valid email address.'));
      return;
    }
    if (password.length < 12) {
      setCreateError(new ApiError(422, 'validation_error', 'Password must be at least 12 characters.'));
      return;
    }
    if (password.length > 200) {
      setCreateError(new ApiError(422, 'validation_error', 'Password must be no more than 200 characters.'));
      return;
    }
    setCreateError(null);
    createMutation.mutate(createForm);
  }

  function openEdit(user: User) {
    setEditTarget(user);
    setEditForm({ email: user.email, role: user.role, is_active: user.is_active });
    setEditError(null);
    updateMutation.reset();
  }

  function submitEdit() {
    if (!editTarget) return;
    const payload: Record<string, unknown> = {};
    if (editForm.email.trim().toLowerCase() !== editTarget.email.toLowerCase()) payload.email = editForm.email.trim();
    if (editForm.role !== editTarget.role) payload.role = editForm.role;
    if (editForm.is_active !== editTarget.is_active) payload.is_active = editForm.is_active;
    if (!Object.keys(payload).length) {
      setEditTarget(null);
      return;
    }
    if (!editForm.email.includes('@')) {
      setEditError(new ApiError(422, 'validation_error', 'Enter a valid email address.'));
      return;
    }
    setEditError(null);
    updateMutation.mutate({ userId: editTarget.id, payload });
  }

  const users = query.data?.users ?? [];
  const total = query.data?.total ?? 0;
  const activeCount = users.filter((user) => user.is_active).length;
  const adminCount = users.filter((user) => user.role === 'admin' && user.is_active).length;
  const hasFilters = Boolean(queryText || roleFilter || statusFilter);
  const editIsSelf = editTarget?.id === me?.id;
  const editDirty = editTarget
    ? editForm.email.trim().toLowerCase() !== editTarget.email.toLowerCase() ||
      editForm.role !== editTarget.role ||
      editForm.is_active !== editTarget.is_active
    : false;

  return (
    <div>
      <PageHeader
        eyebrow="Administration"
        title="Users & access"
        description="Manage sign-in access, review permissions and trace account activity."
        actions={
          <>
            <Button variant="outline" onClick={() => setMatrix(true)}>
              <ShieldCheck className="h-4 w-4" /> Role permissions
            </Button>
            <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching && !query.isLoading}>
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            <Button onClick={openCreate}>
              <Plus className="h-4 w-4" aria-hidden="true" /> New user
            </Button>
          </>
        }
      />

      <div className="space-y-4">
        {message ? <Notice tone="sky">{message}</Notice> : null}
        {deleteMutation.isError ? (
          <ErrorAlert
            title={conflictTitle(deleteMutation.error, 'Could not delete user')}
            message={errorMessage(deleteMutation.error)}
          />
        ) : null}

        <Card>
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Account directory</h2>
              {query.data && <p role="status" className="text-xs text-fg-muted">
                {total} matching · {activeCount} active · {adminCount} active administrators
              </p>}
            </div>
            <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <Label htmlFor="users-search">Search username or email</Label>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
                  <Input
                    id="users-search"
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="e.g. analyst or @example.org"
                    className="pl-8"
                  />
                </div>
              </div>
              <Button type="submit" variant="secondary">Search</Button>
              {hasFilters ? (
                <Button variant="ghost" onClick={clearFilters}>
                  <X className="h-4 w-4" aria-hidden="true" /> Clear filters
                </Button>
              ) : null}
            </form>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <Label htmlFor="users-role">Role</Label>
                <Select id="users-role" value={roleFilter} onChange={(event) => setRoleFilter(event.target.value)}>
                  <option value="">All roles</option>
                  {ROLES.map((role) => (
                    <option key={role.value} value={role.value}>{role.label}</option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="users-status">Account status</Label>
                <Select id="users-status" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
                  <option value="">All statuses</option>
                  <option value="active">Active</option>
                  <option value="inactive">Inactive</option>
                </Select>
              </div>
            </div>
          </div>
        </Card>

        {query.isLoading ? <LoadingState label="Loading users…" /> : null}
        {query.isError ? <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} /> : null}

        {query.data ? (
          <Card>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last sign-in</th>
                    <th>Created</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.length ? (
                    users.map((user) => {
                      const isSelf = user.id === me?.id;
                      return (
                        <tr key={user.id}>
                          <td>
                            <div className="flex items-center gap-2">
                              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-line-strong text-[11px] font-bold uppercase text-fg">
                                {user.username.slice(0, 1)}
                              </span>
                              <div className="min-w-0">
                                <p className="truncate text-xs font-semibold text-fg">
                                  <button className="link" aria-label={`Inspect ${user.username}`} onClick={() => inspect(user)}>
                                    {user.username}
                                  </button>
                                  {isSelf ? (
                                    <span className="ml-1.5 rounded-full border border-line bg-inset px-1.5 py-0.5 text-[10px] font-medium text-accent">
                                      you
                                    </span>
                                  ) : null}
                                </p>
                                <p className="truncate text-[11px] text-fg-muted">{user.email}</p>
                              </div>
                            </div>
                          </td>
                          <td>
                            <Badge tone={roleTone(user.role)}>{titleCase(user.role)}</Badge>
                          </td>
                          <td>
                            <Badge tone={user.is_active ? 'emerald' : 'slate'}>
                              {user.is_active ? 'Active' : 'Inactive'}
                            </Badge>
                          </td>
                          <td className="whitespace-nowrap text-[11px] text-fg-muted">
                            {user.last_login_at ? formatDate(user.last_login_at) : 'Never'}
                          </td>
                          <td className="whitespace-nowrap text-[11px] text-fg-muted">{formatDate(user.created_at, false)}</td>
                          <td className="text-right">
                            <div className="inline-flex flex-wrap justify-end gap-1.5">
                              <Button size="sm" variant="outline" onClick={() => openEdit(user)}>
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" /> Edit
                              </Button>
                              <Button size="sm" variant="secondary" onClick={() => inspect(user)}>Details</Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center">
                        <UserX className="mx-auto h-6 w-6 text-fg-muted" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-fg-secondary">No users match these filters</p>
                        <p className="mt-1 text-xs text-fg-muted">
                          {hasFilters ? 'Adjust or clear the filters above.' : 'Create the first account with the New user button.'}
                        </p>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="border-t border-line px-4 py-2.5 text-[11px] text-fg-muted">
              Roles are enforced by the API on every request. Hiding navigation items in the interface is only a convenience.
            </div>
          </Card>
        ) : null}
      </div>

      <Modal open={matrix} onOpenChange={setMatrix} title="Role permissions" size="lg"
        description="Fixed role assignments. Only administrators can change an account’s role.">
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Capability</th><th>Admin</th><th>Analyst</th><th>Viewer</th></tr></thead>
            <tbody>
              {[
                ['Read investigations and download reports', 3],
                ['Upload email and update investigations', 2],
                ['Write notes and run lookups', 2],
                ['Manage campaigns, generate and delete reports', 2],
                ['Rebuild campaigns', 1],
                ['Delete investigation data', 1],
                ['Manage accounts and settings', 1],
                ['View audit logs', 1],
              ].map(([label, count]) => (
                <tr key={label}><th scope="row">{label}</th>
                  {[1, 2, 3].map(i => <td key={i} className={i > Number(count) ? 'text-fg-muted' : ''}>
                    {i <= Number(count) ? 'Yes' : 'No'}
                  </td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Modal>
      {account && <Modal open onOpenChange={() => { if (!updateMutation.isPending) closeAccount(); }}
        title={reset ? `Reset password for ${account.username}` : account.username}
        description={`${titleCase(account.role)} · ${account.is_active ? 'Active' : 'Inactive'}`}>
        {reset ? (
          <div className="space-y-3">
            <p className="text-xs text-fg-secondary">{PASSWORD_HINT} Share the new password through a secure channel.</p>
            <Label htmlFor="reset-password">New password</Label>
            <Input id="reset-password" type="password" autoComplete="new-password" maxLength={200}
              value={password} onChange={e => setPassword(e.target.value)} />
            <Label htmlFor="confirm-reset">Confirm password</Label>
            <Input id="confirm-reset" type="password" autoComplete="new-password" maxLength={200}
              value={confirm} onChange={e => setConfirm(e.target.value)} />
            {confirm && confirm !== password && <p role="alert">Passwords do not match.</p>}
            {editError ? <ErrorAlert message={errorMessage(editError)} /> : null}
            <Button disabled={password.length < 12 || password !== confirm || account.id === me?.id}
              loading={updateMutation.isPending}
              onClick={() => updateMutation.mutate({userId: account.id, payload: {password}})}>Confirm reset</Button>
          </div>
        ) : (
          <div className="space-y-4 text-xs">
            <dl className="grid grid-cols-[auto_1fr] gap-3 break-all">
              <dt>Email</dt><dd>{account.email}</dd>
              <dt>Account ID</dt><dd>{account.id}</dd>
              <dt>Created</dt><dd>{formatDate(account.created_at)}</dd>
              <dt>Updated</dt><dd>{formatDate(account.updated_at)}</dd>
              <dt>Last sign-in</dt><dd>{account.last_login_at ? formatDate(account.last_login_at) : 'Never'}</dd>
            </dl>
            <Link className="link inline-block" to={`/audit-logs?user_id=${account.id}`}>View activity</Link>
            <div className="flex flex-wrap items-center gap-3">
              <Button onClick={() => { closeAccount(); openEdit(account); }}>Edit access</Button>
              {account.id === me?.id ? <Link className="link" to="/profile">Change my password</Link> :
                <Button variant="outline" onClick={() => setReset(true)}>Reset password</Button>}
            </div>
            <div className="space-y-2 border-t border-line pt-4">
              <p>Deactivate this account under Edit access to preserve note attribution.</p>
              <Button variant="outline" className="text-critical" disabled={account.id === me?.id}
                onClick={() => { closeAccount(); deleteMutation.reset(); setDeleteTarget(account); }}>
                <Trash2 className="h-4 w-4" /> Delete account
              </Button>
            </div>
          </div>
        )}
      </Modal>}
      <Modal
        open={createOpen}
        onOpenChange={(open) => {
          if (createMutation.isPending) return;
          setCreateOpen(open);
          if (!open) {
            setCreateForm(current => ({ ...current, password: '' }));
            setCreateError(null);
          }
        }}
        title="Create user"
        description="The account is active immediately and can sign in with the initial password. Share it through a secure channel and ask the user to change it from their profile."
        size="md"
        footer={
          <>
            <Button variant="outline" onClick={() => {
              setCreateForm(current => ({ ...current, password: '' }));
              setCreateOpen(false);
            }} disabled={createMutation.isPending}>
              Cancel
            </Button>
            <Button loading={createMutation.isPending} onClick={submitCreate}>
              <Plus className="h-4 w-4" aria-hidden="true" /> Create user
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <Label htmlFor="create-username">Username</Label>
              <Input
                id="create-username"
                value={createForm.username}
                onChange={(event) => setCreateForm({ ...createForm, username: event.target.value })}
                placeholder="e.g. j.doe"
                autoComplete="off"
                maxLength={64}
                disabled={createMutation.isPending}
              />
              <p className="mt-1 text-[11px] text-fg-muted">3–64 characters: letters, digits, dot, underscore or hyphen.</p>
            </div>
            <div>
              <Label htmlFor="create-email">Email</Label>
              <Input
                id="create-email"
                type="email"
                value={createForm.email}
                onChange={(event) => setCreateForm({ ...createForm, email: event.target.value })}
                placeholder="analyst@example.org"
                autoComplete="off"
                disabled={createMutation.isPending}
              />
            </div>
          </div>
          <div>
            <Label htmlFor="create-role">Role</Label>
            <Select
              id="create-role"
              value={createForm.role}
              onChange={(event) => setCreateForm({ ...createForm, role: event.target.value as Role })}
              disabled={createMutation.isPending}
            >
              {ROLES.map((role) => (
                <option key={role.value} value={role.value}>{role.label}</option>
              ))}
            </Select>
            <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">
              {ROLES.find((role) => role.value === createForm.role)?.summary}
            </p>
          </div>
          <div>
            <Label htmlFor="create-password">Initial password</Label>
            <Input
              id="create-password"
              type="password"
              value={createForm.password}
              onChange={(event) => setCreateForm({ ...createForm, password: event.target.value })}
              placeholder="At least 12 characters"
              autoComplete="new-password"
              maxLength={200}
              disabled={createMutation.isPending}
            />
            <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">{PASSWORD_HINT}</p>
          </div>
          {createError ? (
            <ErrorAlert title={conflictTitle(createError, 'Could not create user')} message={errorMessage(createError)} />
          ) : null}
        </div>
      </Modal>

      <Modal
        open={Boolean(editTarget)}
        onOpenChange={(open) => {
          if (!open) {
            setEditTarget(null);
            setEditError(null);
          }
        }}
        title={editTarget ? `Edit ${editTarget.username}` : 'Edit user'}
        description="Role and activation changes take effect on the next request."
        size="md"
        footer={
          <>
            <Button
              variant="outline"
              onClick={() => {
                setEditTarget(null);
                setEditError(null);
              }}
              disabled={updateMutation.isPending}
            >
              Cancel
            </Button>
            <Button loading={updateMutation.isPending} disabled={!editDirty} onClick={submitEdit}>
              Save changes
            </Button>
          </>
        }
      >
        {editTarget ? (
          <div className="space-y-3">
            <div>
              <Label htmlFor="edit-email">Email</Label>
              <Input
                id="edit-email"
                type="email"
                value={editForm.email}
                onChange={(event) => setEditForm({ ...editForm, email: event.target.value })}
                disabled={updateMutation.isPending}
              />
            </div>
            <div>
              <Label htmlFor="edit-role">Role</Label>
              <Select
                id="edit-role"
                value={editForm.role}
                onChange={(event) => setEditForm({ ...editForm, role: event.target.value as Role })}
                disabled={updateMutation.isPending || editIsSelf}
              >
                {ROLES.map((role) => (
                  <option key={role.value} value={role.value}>{role.label}</option>
                ))}
              </Select>
              {editIsSelf ? (
                <p className="mt-1 text-[11px] text-medium">You cannot change your own administrator role.</p>
              ) : (
                <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">
                  {ROLES.find((role) => role.value === editForm.role)?.summary}
                </p>
              )}
            </div>
            <div className="flex items-center justify-between gap-3 rounded-lg border border-line px-3 py-2.5">
              <div>
                <p className="text-xs font-semibold text-fg">Account active</p>
                <p className="mt-0.5 text-[11px] leading-relaxed text-fg-muted">
                  {editIsSelf
                    ? 'You cannot deactivate your own account.'
                    : 'Inactive users cannot sign in. Existing sessions are rejected on their next request.'}
                </p>
              </div>
              <Switch
                checked={editForm.is_active}
                onCheckedChange={(checked) => setEditForm({ ...editForm, is_active: checked })}
                disabled={updateMutation.isPending || editIsSelf}
                aria-label="Account active"
              />
            </div>
            {editError ? (
              <ErrorAlert title={conflictTitle(editError, 'Could not update user')} message={errorMessage(editError)} />
            ) : null}
          </div>
        ) : null}
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open && !deleteMutation.isPending) {
            setDeleteTarget(null);
            deleteMutation.reset();
          }
        }}
        title="Delete this user account?"
        description={
          <>
            <p>
              {deleteTarget ? `'${deleteTarget.username}'` : 'This user'} will be permanently removed and can no longer sign in. Activity
              history remains in the audit trail.
            </p>
            <p className="mt-2 text-xs text-fg-muted">
              Users who have authored analyst notes cannot be deleted; deactivate the account instead to preserve attribution.
            </p>
          </>
        }
        confirmLabel="Delete user"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.id);
        }}
      />
    </div>
  );
}
