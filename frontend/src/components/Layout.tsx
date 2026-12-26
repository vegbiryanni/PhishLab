import { Suspense, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import {
  FileSearch,
  FileText,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radar,
  ScrollText,
  Search,
  Settings,
  ShieldCheck,
  Upload,
  UserCog,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../lib/auth-context';
import { cn } from '../lib/cn';
import { humanize } from '../lib/format';
import { BrandMark } from './BrandMark';
import { ThemeToggle } from './ThemeToggle';
import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  LoadingState,
  PortalScope,
} from './ui';

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  end?: boolean;
  adminOnly?: boolean;
  permission?: string;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Workspace',
    items: [
      { to: '/', label: 'Security Overview', icon: <LayoutDashboard className="h-4 w-4" aria-hidden="true" />, end: true },
      {
        to: '/analysis',
        label: 'Email Analysis',
        icon: <Upload className="h-4 w-4" aria-hidden="true" />,
        permission: 'upload_email',
      },
      { to: '/investigations', label: 'Investigations', icon: <FileSearch className="h-4 w-4" aria-hidden="true" /> },
      { to: '/intelligence', label: 'Threat Intelligence', icon: <Radar className="h-4 w-4" aria-hidden="true" /> },
      { to: '/iocs', label: 'IOC Explorer', icon: <Fingerprint className="h-4 w-4" aria-hidden="true" /> },
      { to: '/campaigns', label: 'Campaign Intelligence', icon: <Network className="h-4 w-4" aria-hidden="true" /> },
      { to: '/reports', label: 'Reports', icon: <FileText className="h-4 w-4" aria-hidden="true" /> },
    ],
  },
  {
    label: 'Administration',
    items: [
      {
        to: '/audit-logs',
        label: 'Audit Logs',
        icon: <ScrollText className="h-4 w-4" aria-hidden="true" />,
        adminOnly: true,
        permission: 'view_audit_logs',
      },
      {
        to: '/users',
        label: 'User & Access',
        icon: <UserCog className="h-4 w-4" aria-hidden="true" />,
        adminOnly: true,
        permission: 'manage_users',
      },
      {
        to: '/settings',
        label: 'Settings',
        icon: <Settings className="h-4 w-4" aria-hidden="true" />,
        adminOnly: true,
        permission: 'manage_settings',
      },
    ],
  },
];

function SidebarContent({
  onNavigate,
  can,
  isAdmin,
}: {
  onNavigate?: () => void;
  can: (permission: string) => boolean;
  isAdmin: boolean;
}) {
  const groups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => {
      if (item.adminOnly && !isAdmin) return false;
      if (item.permission && !can(item.permission)) return false;
      return true;
    }),
  })).filter((group) => group.items.length > 0);

  return (
    <div className="flex h-full flex-col bg-sidebar">
      <Link to="/" aria-label="PhishLab home" onClick={onNavigate} className="flex h-topbar shrink-0 items-center gap-2.5 border-b border-line px-4 hover:bg-panel-hover focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
        <BrandMark className="h-8 w-8" />
        <div className="min-w-0 leading-tight">
          <p className="truncate text-sm font-semibold tracking-tight text-fg">PhishLab</p>
          <p className="truncate text-2xs font-medium uppercase tracking-label text-fg-muted">Email Threat Lab</p>
        </div>
      </Link>

      <nav aria-label="Primary" className="flex-1 overflow-y-auto px-2.5 py-3">
        {groups.map((group, index) => (
          <div key={group.label} className={cn(index > 0 && 'mt-5 border-t border-line pt-4')}>
            <p className="mb-1.5 px-2.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">{group.label}</p>
            <ul className="space-y-0.5">
              {group.items.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-control px-2.5 py-2 text-ui font-medium transition-colors duration-fast focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-sidebar',
                        isActive
                          ? 'bg-accent/10 text-accent ring-1 ring-inset ring-accent/25'
                          : 'text-fg-secondary hover:bg-panel-hover hover:text-fg',
                      )
                    }
                  >
                    {item.icon}
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>

      <div className="border-t border-line px-4 py-3 text-2xs leading-relaxed text-fg-muted">
        Static analysis only. Attachments are never executed and URLs are never visited.
      </div>
    </div>
  );
}

const MIGRATED_ROUTES = new Set(['/', '/investigations', '/analysis', '/intelligence', '/iocs', '/campaigns', '/reports']);
const MIGRATED_INVESTIGATION_WORKSPACE = /^\/investigations\/[^/]+(?:\/[^/]+)?$/;
const MIGRATED_DETAIL = /^\/(?:iocs|campaigns)\/[^/]+$/;

function isMigratedRoute(pathname: string): boolean {
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (MIGRATED_ROUTES.has(normalized)) return true;
  // Phase 4 migrated the Threat Intelligence page, IOC Explorer and indicator detail.
  // Phase 3 migrated the investigation detail workspace (all 11 tab routes).
  return MIGRATED_INVESTIGATION_WORKSPACE.test(normalized) || MIGRATED_DETAIL.test(normalized);
}

export function Layout() {
  const { me, logout, can } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchText, setSearchText] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const isAdmin = me?.role === 'admin';

  // Keep the shell search in step with the search page URL (including history
  // navigation and links into /search?q=…).
  useEffect(() => {
    if (location.pathname === '/search') {
      setSearchText(new URLSearchParams(location.search).get('q') ?? '');
    }
  }, [location.pathname, location.search]);

  // "/" or Ctrl/Cmd+K focuses the global search, like most analyst consoles.
  useEffect(() => {
    if (mobileOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null;
      const isEditable =
        !!target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      const isCommandK = (event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k';
      const isSlash = event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey;
      if (!isCommandK && (isEditable || !isSlash)) return;
      event.preventDefault();
      searchInputRef.current?.focus();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    const term = searchText.trim();
    if (term.length < 2) return;
    navigate(`/search?q=${encodeURIComponent(term)}`);
    setMobileOpen(false);
  }

  async function handleLogout() {
    await logout();
    queryClient.clear();
    navigate('/login', { replace: true });
  }

  return (
    <div className="flex h-full min-h-screen bg-canvas text-fg">
      <aside className="hidden w-sidebar shrink-0 border-r border-line bg-sidebar lg:block">
        <div className="sticky top-0 h-screen">
          <SidebarContent can={can} isAdmin={isAdmin} />
        </div>
      </aside>

      <DialogPrimitive.Root open={mobileOpen} onOpenChange={setMobileOpen}>
        <DialogPrimitive.Portal>
          <DialogPrimitive.Overlay className="fixed inset-0 z-overlay bg-scrim/70 lg:hidden" />
          <DialogPrimitive.Content
            id="mobile-navigation"
            aria-describedby={undefined}
            onCloseAutoFocus={(event) => {
              event.preventDefault();
              menuButtonRef.current?.focus();
            }}
            className="fixed inset-y-0 left-0 z-modal flex w-72 max-w-[85vw] flex-col border-r border-line bg-sidebar text-fg shadow-drawer focus:outline-none lg:hidden"
          >
            <DialogPrimitive.Title className="sr-only">Navigation</DialogPrimitive.Title>
            <DialogPrimitive.Close asChild>
              <button
                type="button"
                aria-label="Close navigation"
                className="absolute right-3 top-3 z-10 inline-flex h-8 w-8 items-center justify-center rounded-control text-fg-muted transition-colors duration-fast hover:bg-panel-hover hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </DialogPrimitive.Close>
            <SidebarContent can={can} isAdmin={isAdmin} onNavigate={() => setMobileOpen(false)} />
          </DialogPrimitive.Content>
        </DialogPrimitive.Portal>
      </DialogPrimitive.Root>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-chrome flex h-topbar shrink-0 items-center gap-2 border-b border-line bg-topbar/95 px-3 backdrop-blur sm:gap-3 sm:px-5">
          <button
            ref={menuButtonRef}
            type="button"
            className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-control text-fg-secondary transition-colors duration-fast hover:bg-panel-hover hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent lg:hidden"
            aria-label="Open navigation"
            aria-haspopup="dialog"
            aria-expanded={mobileOpen}
            aria-controls="mobile-navigation"
            onClick={() => setMobileOpen(true)}
          >
            <Menu className="h-5 w-5" aria-hidden="true" />
          </button>

          <form onSubmit={submitSearch} className="relative min-w-0 flex-1 max-w-lg" role="search">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted"
              aria-hidden="true"
            />
            <input
              ref={searchInputRef}
              type="search"
              value={searchText}
              onChange={(event) => setSearchText(event.target.value)}
              placeholder="Search investigations, IOCs, campaigns, notes…"
              aria-label="Global search"
              className="h-9 w-full rounded-control border border-control bg-inset pl-9 pr-10 text-sm text-fg outline-none transition-colors duration-fast placeholder:text-fg-muted hover:border-control-hover focus:border-accent focus:bg-panel focus:ring-2 focus:ring-accent/25"
            />
            {searchText ? (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => {
                  setSearchText('');
                  searchInputRef.current?.focus();
                }}
                className="absolute right-2 top-1/2 inline-flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-control text-fg-muted transition-colors duration-fast hover:bg-panel-hover hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ) : (
              <kbd
                aria-hidden="true"
                className="pointer-events-none absolute right-2.5 top-1/2 hidden -translate-y-1/2 items-center rounded border border-line bg-panel-raised px-1.5 py-0.5 font-mono text-2xs text-fg-muted sm:inline-flex"
              >
                /
              </kbd>
            )}
          </form>

          <div className="ml-auto flex shrink-0 items-center gap-1.5 sm:gap-2">
            <Badge tone="slate" className="hidden sm:inline-flex">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" /> {humanize(me?.role ?? '')}
            </Badge>
            <ThemeToggle />
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" className="gap-2" aria-label="Account menu">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-accent text-2xs font-bold uppercase text-accent-fg">
                    {(me?.username ?? '?').slice(0, 1)}
                  </span>
                  <span className="hidden max-w-[8rem] truncate sm:inline">{me?.username}</span>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent>
                <DropdownMenuLabel>
                  <span className="block text-sm font-medium text-fg">{me?.username}</span>
                  <span className="block truncate text-2xs font-normal text-fg-muted">{me?.email}</span>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => navigate('/profile')}>
                  <Users className="h-4 w-4" aria-hidden="true" /> Profile & password
                </DropdownMenuItem>
                {isAdmin ? (
                  <DropdownMenuItem onSelect={() => navigate('/users')}>
                    <UserCog className="h-4 w-4" aria-hidden="true" /> User management
                  </DropdownMenuItem>
                ) : null}
                <DropdownMenuSeparator />
                <DropdownMenuItem tone="danger" onSelect={() => void handleLogout()}>
                  <LogOut className="h-4 w-4" aria-hidden="true" /> Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <main className="flex flex-1 flex-col" key={location.pathname}>
          {/* Pages not yet migrated to the semantic tokens render on the legacy
              light palette; remove this scope as each page is redesigned.
              Migrated routes (overview, email analysis, investigation queue,
              the investigation detail workspace with its tabs, Threat
              Intelligence, IOC Explorer, indicator detail, campaigns and reports) use the semantic
              tokens in both themes. */}
          <PortalScope
            className={cn(
              'flex flex-1 flex-col',
              !isMigratedRoute(location.pathname) && 'theme-legacy-light',
            )}
          >
            <div className="mx-auto w-full max-w-content flex-1 px-4 py-5 sm:px-6 lg:px-8">
              <Suspense fallback={<LoadingState label="Loading page…" />}>
                <Outlet />
              </Suspense>
            </div>
          </PortalScope>
        </main>
      </div>
    </div>
  );
}
