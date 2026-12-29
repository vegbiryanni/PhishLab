import { memo, Suspense, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import {
  FileSearch,
  ArrowUp,
  ArrowUpRight,
  ListFilter,
  Rows3,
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
  Modal,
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

function visibleGroups(can: (permission: string) => boolean, isAdmin: boolean) {
  return NAV_GROUPS.map(group => ({
    ...group,
    items: group.items.filter(item => (!item.adminOnly || isAdmin) && (!item.permission || can(item.permission))),
  })).filter(group => group.items.length);
}

function QuickNavigation({ close, compact, toggle }: {
  close: () => void;
  compact: boolean;
  toggle: () => void;
}) {
  const { me, can } = useAuth();
  const [term, setTerm] = useState('');
  const navigate = useNavigate();
  const pages = visibleGroups(can, me?.role === 'admin').flatMap(group => group.items).concat([
    { label: 'Global search', to: '/search', icon: <Search size={16} /> },
    { label: 'Profile & security', to: '/profile', icon: <UserCog size={16} /> },
  ]).filter(page => page.label.toLowerCase().includes(term.trim().toLowerCase()));

  return (
    <Modal open onOpenChange={close} title="Quick navigation"
      description="Filter pages and press Enter to open the first match."
      footer={<Button variant="outline" aria-pressed={compact} onClick={toggle} aria-label="Compact tables">
        <Rows3 size={16} /> Compact tables: {compact ? 'On' : 'Off'}
      </Button>}>
      <input autoFocus type="search" className="field-input" aria-label="Filter pages" placeholder="Find a page"
        value={term} onChange={e => setTerm(e.target.value)}
        onKeyDown={e => {
          if (e.key === 'Enter' && !e.nativeEvent.isComposing && pages.length) {
            e.preventDefault();
            close();
            navigate(pages[0].to);
          }
        }} />
      <div className="mt-3 space-y-0.5 text-sm">
        {!pages.length && <p role="status" className="py-3 text-fg-muted">No matching pages. Try a shorter name.</p>}
        {pages.map((page, i) => (
          <Link key={page.to} to={page.to} onClick={close}
            className={cn('flex items-center gap-3 rounded-control px-3 py-2 hover:bg-panel-hover focus-visible:bg-panel-hover',
              i === 0 && term.trim() && 'bg-inset text-accent')}>
            {page.icon}{page.label}<ArrowUpRight className="ml-auto text-fg-muted" size={14} />
          </Link>
        ))}
      </div>
    </Modal>
  );
}

function BackToTop() {
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    const update = () => setVisible(window.scrollY > window.innerHeight);
    update();
    window.addEventListener('scroll', update, { passive: true });
    return () => window.removeEventListener('scroll', update);
  }, []);
  return visible ? <Button className="fixed bottom-5 right-5 z-chrome shadow-panel" variant="outline"
    aria-label="Back to top" onClick={() => {
      document.getElementById('workspace')?.focus({preventScroll: true});
      window.scrollTo(0, 0);
    }}><ArrowUp size={16} /></Button> : null;
}

const SidebarContent = memo(function SidebarContent({
  onNavigate,
  can,
  isAdmin,
}: {
  onNavigate?: () => void;
  can: (permission: string) => boolean;
  isAdmin: boolean;
}) {
  const groups = visibleGroups(can, isAdmin);

  return (
    <div className="flex h-full flex-col bg-sidebar">
      <Link to="/" aria-label="PhishLab home" onClick={onNavigate} className="flex h-topbar shrink-0 items-center gap-2.5 border-b border-line px-4 hover:bg-panel-hover focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
        <BrandMark className="h-8 w-8" />
        <div className="min-w-0 leading-tight">
          <p className="truncate text-sm font-semibold tracking-tight text-fg">
            PhishLab
            {import.meta.env.VITE_DEMO_MODE === 'true' && (
              <span className="ml-2 rounded border border-line px-1.5 text-xs font-medium text-fg-secondary">Demo</span>
            )}
          </p>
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
                          ? 'bg-panel-hover text-fg shadow-[inset_3px_0_rgb(var(--pl-accent))]'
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
});

export function Layout() {
  const { me, logout, can } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [jumpOpen, setJumpOpen] = useState(false);
  const jumpButton = useRef<HTMLButtonElement>(null);
  const [compact, setCompact] = useState(() => {
    try { return localStorage.getItem('phishlab.compact') === 'true'; } catch { return false; }
  });
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const isAdmin = me?.role === 'admin';
  const section = '/' + location.pathname.split('/')[1];
  const pageTitle = NAV_GROUPS.flatMap(group => group.items).find(item => item.to === section)?.label
    ?? (section === '/profile' ? 'Profile' : section === '/search' ? 'Global search' : 'Workspace');
  useEffect(() => {
    document.title = `${pageTitle} · PhishLab`;
    return () => { document.title = 'PhishLab'; };
  }, [pageTitle]);

  function closeJump() {
    setJumpOpen(false);
    jumpButton.current?.focus();
  }

  // "/" or Ctrl/Cmd+K focuses the global search, like most analyst consoles.
  useEffect(() => {
    if (mobileOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing || document.querySelector('[role="dialog"],[role="menu"]')) return;
      if (event.altKey && !event.ctrlKey && !event.metaKey && event.key.toLowerCase() === 'j') {
        event.preventDefault();
        setJumpOpen(true);
        return;
      }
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
      document.getElementById('global-search')?.focus();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  async function handleLogout() {
    await logout();
    queryClient.clear();
    navigate('/login', { replace: true });
  }

  return (
    <div className="flex h-full min-h-screen bg-canvas text-fg" data-compact={compact}>
      <a className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-2 focus:z-modal focus:rounded-control focus:bg-panel focus:p-3"
        href="#workspace">Skip to content</a>
      {jumpOpen && <QuickNavigation close={closeJump} compact={compact} toggle={() => {
        setCompact(!compact);
        try { localStorage.setItem('phishlab.compact', String(!compact)); } catch { /* Session only. */ }
      }} />}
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
        <header className="sticky top-0 z-chrome flex h-topbar shrink-0 items-center gap-2 border-b border-line bg-topbar px-3 sm:gap-3 sm:px-5">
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

          <GlobalSearch />

          <div className="ml-auto flex shrink-0 items-center gap-1.5 sm:gap-2">
            <button ref={jumpButton} type="button" aria-label="Quick navigation" aria-keyshortcuts="Alt+J"
              aria-haspopup="dialog" title="Quick navigation and table density (Alt+J)"
              className="inline-flex h-9 items-center gap-2 rounded-control border border-line px-2 text-xs text-fg-secondary hover:bg-panel-hover"
              onClick={() => setJumpOpen(true)}>
              <ListFilter size={16} /><span className="hidden md:inline">Jump to</span>
              <kbd className="hidden text-fg-muted xl:inline">Alt J</kbd>
            </button>
            <Badge tone="slate" className="hidden sm:inline-flex">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" /> {humanize(me?.role ?? '')}
            </Badge>
            <ThemeToggle />
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" className="gap-2" aria-label="Account menu">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-line-strong text-2xs font-bold uppercase text-fg">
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

        <span className="sr-only" aria-live="polite">{pageTitle}</span>
        <main id="workspace" tabIndex={-1} className="flex min-w-0 flex-1 flex-col" key={location.pathname}>
          <PortalScope className="flex flex-1 flex-col">
            <div className="mx-auto w-full max-w-content flex-1 px-4 py-5 sm:px-6 lg:px-8">
              <Suspense fallback={<LoadingState label="Loading page…" />}>
                <Outlet />
              </Suspense>
            </div>
          </PortalScope>
        </main>
        <BackToTop />
      </div>
    </div>
  );
}

function GlobalSearch() {
  const [text, setText] = useState('');
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (pathname === '/search') setText(new URLSearchParams(search).get('q') ?? '');
  }, [pathname, search]);

  function submit(event: FormEvent) {
    event.preventDefault();
    const term = text.trim().replace(/\s+/g, ' ');
    if (term.length >= 2) navigate(`/search?q=${encodeURIComponent(term)}`);
  }
  return (
    <form onSubmit={submit} className="relative min-w-0 flex-1 max-w-lg" role="search">
      <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
      <input ref={input} id="global-search" type="search" maxLength={120} value={text}
        onChange={event => setText(event.target.value)} placeholder="Search investigations, IOCs, campaigns, notes…"
        aria-label="Global search" aria-keyshortcuts="/ Control+k Meta+k"
        className="h-9 w-full rounded-control border border-control bg-inset pl-9 pr-9 text-sm text-fg placeholder:text-fg-muted hover:border-control-hover focus:border-accent focus:bg-panel" />
      {text ? (
        <button type="button" aria-label="Clear search" onClick={() => { setText(''); input.current?.focus(); }}
          className="absolute right-1 top-1/2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-control text-fg-muted hover:bg-panel-hover hover:text-fg">
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      ) : (
        <kbd aria-hidden="true" className="pointer-events-none absolute right-2.5 top-1/2 hidden -translate-y-1/2 rounded border border-line bg-panel-raised px-1.5 py-0.5 text-2xs text-fg-muted sm:inline-flex">
          /
        </kbd>
      )}
    </form>
  );
}
