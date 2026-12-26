import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserCog,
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
  CardContent,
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
  password: string;
}

export function UsersPage() {
  const { me, refresh } = useAuth();
  const queryClient = useQueryClient();
  const [searchInput, setSearchInput] = useState('');
  const [queryText, setQueryText] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [message, setMessage] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateForm>({ username: '', email: '', password: '', role: 'viewer' });
  const [createError, setCreateError] = useState<unknown>(null);

  const [editTarget, setEditTarget] = useState<User | null>(null);
  const [editForm, setEditForm] = useState<EditForm>({ email: '', role: 'viewer', is_active: true, password: '' });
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
    setEditForm({ email: user.email, role: user.role, is_active: user.is_active, password: '' });
    setEditError(null);
    updateMutation.reset();
  }

  function submitEdit() {
    if (!editTarget) return;
    const payload: Record<string, unknown> = {};
    if (editForm.email.trim().toLowerCase() !== editTarget.email.toLowerCase()) payload.email = editForm.email.trim();
    if (editForm.role !== editTarget.role) payload.role = editForm.role;
    if (editForm.is_active !== editTarget.is_active) payload.is_active = editForm.is_active;
    if (editForm.password) {
      if (editForm.password.length < 12) {
        setEditError(new ApiError(422, 'validation_error', 'New password must be at least 12 characters.'));
        return;
      }
      payload.password = editForm.password;
    }
    if (!Object.keys(payload).length) {
      setEditTarget(null);
      return;
    }
    if (editForm.email.trim() && !editForm.email.includes('@')) {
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
      editForm.is_active !== editTarget.is_active ||
      editForm.password.length > 0
    : false;

  return (
    <div>
      <PageHeader
        eyebrow="Administration"
        title="Users & access"
        description="Create accounts and assign the server-enforced role model. Accounts are never self-registered. Deactivate accounts instead of deleting them when analyst-note authorship must be preserved."
        actions={
          <>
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

        <div className="grid gap-3 sm:grid-cols-3">
          {ROLES.map((role) => (
            <Card key={role.value}>
              <CardContent className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Badge tone={role.tone}>{role.label}</Badge>
                  <span className="text-[11px] text-slate-400">{role.value}</span>
                </div>
                <p className="text-[11px] leading-relaxed text-slate-500">{role.summary}</p>
              </CardContent>
            </Card>
          ))}
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <Card>
            <CardContent className="flex items-center gap-3">
              <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-600">
                <UserCog className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Matching users</p>
                <p className="text-lg font-semibold tabular-nums text-slate-950">{total}</p>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="flex items-center gap-3">
              <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700">
                <UserCheck className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Active (in view)</p>
                <p className="text-lg font-semibold tabular-nums text-slate-950">{activeCount}</p>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="flex items-center gap-3">
              <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-violet-50 text-violet-700">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Active administrators (in view)</p>
                <p className="text-lg font-semibold tabular-nums text-slate-950">{adminCount}</p>
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <div className="space-y-3 p-4">
            <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <Label htmlFor="users-search">Search username or email</Label>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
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
                              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-slate-900 text-[11px] font-bold uppercase text-white">
                                {user.username.slice(0, 1)}
                              </span>
                              <div className="min-w-0">
                                <p className="truncate text-xs font-semibold text-slate-900">
                                  {user.username}
                                  {isSelf ? (
                                    <span className="ml-1.5 rounded-full border border-sky-200 bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700">
                                      you
                                    </span>
                                  ) : null}
                                </p>
                                <p className="truncate text-[11px] text-slate-500">{user.email}</p>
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
                          <td className="whitespace-nowrap text-[11px] text-slate-500">
                            {user.last_login_at ? formatDate(user.last_login_at) : 'Never'}
                          </td>
                          <td className="whitespace-nowrap text-[11px] text-slate-500">{formatDate(user.created_at, false)}</td>
                          <td className="text-right">
                            <div className="inline-flex flex-wrap justify-end gap-1.5">
                              <Button size="sm" variant="outline" onClick={() => openEdit(user)}>
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" /> Edit
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                className="text-rose-600 hover:bg-rose-50"
                                disabled={isSelf}
                                title={isSelf ? 'You cannot delete your own account.' : `Delete ${user.username}`}
                                onClick={() => {
                                  deleteMutation.reset();
                                  setDeleteTarget(user);
                                }}
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Delete
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center">
                        <UserX className="mx-auto h-6 w-6 text-slate-300" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-slate-700">No users match these filters</p>
                        <p className="mt-1 text-xs text-slate-500">
                          {hasFilters ? 'Adjust or clear the filters above.' : 'Create the first account with the New user button.'}
                        </p>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="border-t border-slate-100 px-4 py-2.5 text-[11px] text-slate-500">
              Roles are enforced by the API on every request. Hiding navigation items in the interface is only a convenience.
            </div>
          </Card>
        ) : null}
      </div>

      <Modal
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setCreateError(null);
        }}
        title="Create user"
        description="The account is active immediately and can sign in with the initial password. Share it through a secure channel and ask the user to change it from their profile."
        size="md"
        footer={
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)} disabled={createMutation.isPending}>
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
              <p className="mt-1 text-[11px] text-slate-500">3–64 characters: letters, digits, dot, underscore or hyphen.</p>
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
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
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
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{PASSWORD_HINT}</p>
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
        description="Role and activation changes take effect on the user's next request. Leave the password field blank to keep the current password."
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
                <p className="mt-1 text-[11px] text-amber-700">You cannot change your own administrator role.</p>
              ) : (
                <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
                  {ROLES.find((role) => role.value === editForm.role)?.summary}
                </p>
              )}
            </div>
            <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 px-3 py-2.5">
              <div>
                <p className="text-xs font-semibold text-slate-800">Account active</p>
                <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">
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
            <div>
              <Label htmlFor="edit-password">
                Reset password <span className="font-normal normal-case text-slate-400">(optional)</span>
              </Label>
              <Input
                id="edit-password"
                type="password"
                value={editForm.password}
                onChange={(event) => setEditForm({ ...editForm, password: event.target.value })}
                placeholder="Leave blank to keep current password"
                autoComplete="new-password"
                maxLength={200}
                disabled={updateMutation.isPending}
              />
              <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{PASSWORD_HINT}</p>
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
          if (!open) {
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
            <p className="mt-2 text-xs text-slate-500">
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
