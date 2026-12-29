import { ReactNode } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { Mechanism, MECHANISM_LABEL } from '../lib/vault';

export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 28 28" fill="none">
      <rect width="28" height="28" rx="7" fill="#3B3FA8" />
      <rect x="8" y="13" width="12" height="9" rx="2" stroke="#FFFFFF" strokeWidth="2" />
      <path d="M10.5 13v-2.5a3.5 3.5 0 0 1 7 0V13" stroke="#FFFFFF" strokeWidth="2" />
    </svg>
  );
}

const LINKS: [string, string][] = [
  ['/files', 'My files'], ['/shared', 'Shared with me'], ['/people', 'People'],
  ['/attributes', 'Roles and attributes'], ['/compare', 'Compare methods'],
  ['/activity', 'Activity'], ['/account', 'Account and security'],
];

/** The signed-in layout: sidebar on the left, the page on the right. */
export function Shell({ children }: { children: ReactNode }) {
  return (
    <div className="shell">
      <aside className="sidebar">
        <Link to="/files" className="brand"><Logo /> SecureShare</Link>
        <Link to="/upload" className="btn primary">Upload file</Link>
        <nav className="nav" aria-label="Main">
          {LINKS.map(([to, label]) => <NavLink key={to} to={to}>{label}</NavLink>)}
        </nav>
        <div className="keys-note">
          <span className="good small">Keys unlocked</span>
          <span>Held only in this browser tab. Signing out locks them.</span>
        </div>
      </aside>
      <main className="main">{children}</main>
    </div>
  );
}

export function MethodPill({ mechanism, detail }: { mechanism: Mechanism; detail?: string }) {
  return <span className={`pill ${mechanism}`}>{MECHANISM_LABEL[mechanism]}{detail ? ` · ${detail}` : ''}</span>;
}

export function Progress({ value, label }: { value: number; label: string }) {
  const percent = Math.round(value * 100);
  return (
    <div className="stack-sm">
      <span className="small muted">{label} · {percent}%</span>
      <div className="bar" role="progressbar" aria-label={label} aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
        <div style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

export function ErrorNote({ error }: { error: string | null }) {
  return error ? <div className="alert error" role="alert">{error}</div> : null;
}

export const messageOf = (error: unknown) => (error instanceof Error ? error.message : String(error));

export function formatWhen(iso: string): string {
  const date = new Date(iso);
  const sameDay = date.toDateString() === new Date().toDateString();
  const time = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return sameDay ? `Today, ${time}` : date.toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

export function formatMs(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(ms < 10 ? 1 : 0)} ms`;
}
