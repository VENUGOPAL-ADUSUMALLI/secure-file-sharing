import { FormEvent, useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { ErrorNote, messageOf, Progress } from '../components/Shell';
import { Identity, passwordScore } from '../lib/keys';
import { useSession } from '../lib/session';
import { createAccount, RecoveryFile, usernameTaken } from '../lib/vault';

const STEPS = ['', 'Making your two key pairs', 'Locking your keys with your password', 'Registering your public keys', 'Done'];
const STRENGTH = ['Too short: use at least 10 characters', 'Weak', 'Fair', 'Good', 'Strong'];

export function downloadJson(name: string, value: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

interface Created { identity: Identity; token: string; recoveryCode: string; recovery: RecoveryFile }

export default function Signup() {
  const session = useSession();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [step, setStep] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<Created | null>(null);
  const [saved, setSaved] = useState(false);
  const score = passwordScore(password);

  if (session.identity && !created) return <Navigate to="/files" replace />;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    const name = username.trim();
    if (!/^[A-Za-z0-9._-]{3,30}$/.test(name)) return setError('Usernames are 3 to 30 letters, digits, dots, dashes or underscores.');
    if (score < 2) return setError('Choose a longer password: at least 12 characters.');
    if (password !== confirm) return setError('The two passwords do not match.');
    try {
      if (await usernameTaken(name)) return setError(`The username ${name} is taken.`);
      setCreated(await createAccount(name, password, setStep));
    } catch (problem) {
      setError(messageOf(problem));
    } finally {
      setStep(0);
    }
  }

  function finish() {
    session.start(created!.identity, created!.token);
    navigate('/files', { replace: true });
  }

  return (
    <div className="auth">
      <section className="auth-side">
        <span className="brand" style={{ color: '#fff', padding: 0 }}>SecureShare</span>
        <h2 style={{ fontSize: 32, lineHeight: 1.15 }}>What happens when you create an account</h2>
        <ol>
          <li><span className="num">1</span><span>Your browser creates two key pairs. The private halves never leave it unencrypted.</span></li>
          <li><span className="num">2</span><span>Your password locks those keys, here in the browser.</span></li>
          <li><span className="num">3</span><span>The server receives your public keys and the locked bundle. It never sees your password.</span></li>
        </ol>
        <p style={{ marginTop: 'auto', fontSize: 14, color: '#d9dbf5' }}>
          If you forget your password, nobody can reset it for you. The recovery file and its code are the only way back in.
        </p>
      </section>
      <main className="auth-main">
        {created ? (
          <div className="auth-form">
            <h1>Save your recovery file</h1>
            <p className="muted">Your account <strong>{created.identity.username}</strong> exists. Before you continue, save these two things somewhere safe and separate. They are shown only once.</p>
            <div className="card">
              <span className="small muted">Recovery code</span>
              <span className="mono" style={{ fontSize: 18, letterSpacing: '0.04em', overflowWrap: 'anywhere' }}>{created.recoveryCode}</span>
              <button type="button" className="btn small" onClick={() => navigator.clipboard?.writeText(created.recoveryCode)}>Copy code</button>
            </div>
            <button type="button" className="btn" onClick={() => { downloadJson(`secureshare-recovery-${created.identity.username}.json`, created.recovery); setSaved(true); }}>
              Download recovery file
            </button>
            <p className="small muted">The file holds your keys locked with the code above. Neither is any use without the other.</p>
            <button type="button" className="btn primary" disabled={!saved} onClick={finish}>I saved both. Continue</button>
          </div>
        ) : (
          <form className="auth-form" onSubmit={submit}>
            <h1>Create your account</h1>
            <label className="field">Username
              <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
            </label>
            <label className="field">Password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />
              <span className="strength" aria-hidden="true">{[1, 2, 3, 4].map((n) => <span key={n} className={n <= score ? 'on' : ''} />)}</span>
              <span className="small muted" style={{ fontWeight: 400 }}>{password ? STRENGTH[score] : 'Use 12 characters or more. A few unrelated words work well.'}</span>
            </label>
            <label className="field">Confirm password
              <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />
            </label>
            {step > 0 && <div className="card"><Progress value={step / 4} label={STEPS[step]} /></div>}
            <ErrorNote error={error} />
            <button type="submit" className="btn primary" disabled={step > 0}>{step > 0 ? 'Creating…' : 'Create account'}</button>
            <p className="small muted">Already have an account? <Link to="/login">Sign in</Link></p>
          </form>
        )}
      </main>
    </div>
  );
}
