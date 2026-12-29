import { FormEvent, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { ErrorNote, Logo, messageOf } from '../components/Shell';
import { WrongPasswordError } from '../lib/keys';
import { useSession } from '../lib/session';
import { signIn } from '../lib/vault';

export default function Login() {
  const session = useSession();
  const navigate = useNavigate();
  const from = (useLocation().state as { from?: string } | null)?.from ?? '/files';
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const { identity, token } = await signIn(username.trim(), password);
      session.start(identity, token);
      navigate(from, { replace: true });
    } catch (problem) {
      setError(problem instanceof WrongPasswordError
        ? 'That password does not unlock this account. Nothing was sent to the server. Try again, or use your recovery file.'
        : messageOf(problem));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="center">
      <span className="brand"><Logo size={30} /> SecureShare</span>
      <form className="card" onSubmit={submit}>
        <div className="stack-sm">
          <h1>Sign in</h1>
          <p className="muted">Your password unlocks your keys in this browser. It is never sent to the server.</p>
        </div>
        <label className="field">Username
          <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        </label>
        <label className="field">Password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        <ErrorNote error={error} />
        <button type="submit" className="btn primary" disabled={busy}>{busy ? 'Unlocking…' : 'Unlock and sign in'}</button>
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <Link to="/recover">Use my recovery file</Link>
          <Link to="/signup">Create account</Link>
        </div>
      </form>
      <div className="card" style={{ padding: '20px 24px', gap: 8 }}>
        <span className="small" style={{ fontWeight: 600 }}>How sign-in works</span>
        <span className="small muted">1. Your browser downloads your locked key bundle.</span>
        <span className="small muted">2. Your password unlocks it locally. A wrong password stops here.</span>
        <span className="small muted">3. Your key signs a one-time challenge from the server to prove it is you.</span>
      </div>
    </div>
  );
}
