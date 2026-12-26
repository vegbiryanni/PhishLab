import { Link } from 'react-router-dom';
import { ArrowLeft, Compass } from 'lucide-react';
import { useAuth } from '../lib/auth-context';

export function NotFoundPage() {
  const { me } = useAuth();
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center px-4 text-center">
      <span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-100 text-slate-500">
        <Compass className="h-7 w-7" aria-hidden="true" />
      </span>
      <p className="mt-4 text-xs font-semibold uppercase tracking-wider text-sky-700">404</p>
      <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-950">Page not found</h1>
      <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-500">
        The page you requested does not exist, was moved, or belongs to a record that is no longer available.
      </p>
      <div className="mt-5 flex flex-wrap justify-center gap-2">
        <Link
          to={me ? '/' : '/login'}
          className="inline-flex h-9 items-center gap-2 rounded-lg bg-sky-600 px-3.5 text-sm font-medium text-white shadow-sm transition hover:bg-sky-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" /> {me ? 'Back to Security Overview' : 'Go to sign in'}
        </Link>
      </div>
    </div>
  );
}
