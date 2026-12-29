import { FormEvent, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ErrorNote, Logo, messageOf } from '../components/Shell';
import { setToken } from '../lib/api';
import { passwordScore, WrongPasswordError } from '../lib/keys';
import { useSession } from '../lib/session';
import { recoverAccount, RecoveryFile, storeBundle } from '../lib/vault';

export default function Recover() {
  const session = useSession();
  const navigate = useNavigate();
  const [file, setFile] = useState<File | null>(null);
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    if (!file) return setError('Choose your recovery file.');
    if (passwordScore(password) < 2) return setError('Choose a longer new password: at least 12 characters.');
    setBusy(true);
    try {
      let recovery: RecoveryFile;
      try { recovery = JSON.parse(await file.text()); } catch { throw new Error('That file is not a SecureShare recovery file.'); }
      const { identity, token, newBundle } = await recoverAccount(recovery, code, password);
      // Signed in with the recovered key; now lock the keys under the new password.
      setToken(token);
      await storeBundle(newBundle);
      session.start(identity, token);
      navigate('/files', { replace: true });
    } catch (problem) {
      setError(problem instanceof WrongPasswordError ? 'That recovery code does not open this file.' : messageOf(problem));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="center">
      <span className="brand"><Logo size={30} /> SecureShare</span>
      <form className="card" onSubmit={submit}>
        <div className="stack-sm">
          <h1>Recover your account</h1>
          <p className="muted">Use the recovery file and code you saved when you created the account, then set a new password.</p>
        </div>
        <label className="field">Recovery file
          <input type="file" accept="application/json,.json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </label>
        <label className="field">Recovery code
          <input type="text" value={code} onChange={(e) => setCode(e.target.value)} placeholder="XXXXX-XXXXX-XXXXX-XXXXX" autoComplete="off" required />
        </label>
        <label className="field">New password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />
        </label>
        <ErrorNote error={error} />
        <button type="submit" className="btn primary" disabled={busy}>{busy ? 'Recovering…' : 'Recover and sign in'}</button>
        <Link to="/login">Back to sign in</Link>
      </form>
    </div>
  );
}
