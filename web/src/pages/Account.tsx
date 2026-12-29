import { FormEvent, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ErrorNote, formatWhen, messageOf } from '../components/Shell';
import { getJson } from '../lib/api';
import { generateRecoveryCode, lockBundle, passwordScore, rsaFingerprint, umbralFingerprint, umbralPublicB64, WrongPasswordError } from '../lib/keys';
import { useSession, useIdentity } from '../lib/session';
import { changePassword } from '../lib/vault';
import { downloadJson } from './Signup';

export default function Account() {
  const identity = useIdentity();
  const session = useSession();
  const navigate = useNavigate();
  const [info, setInfo] = useState<{ created_at: string; sessions: number } | null>(null);
  const [prints, setPrints] = useState<{ rsa: string; umbral: string } | null>(null);
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [code, setCode] = useState<string | null>(null);

  useEffect(() => {
    getJson<{ created_at: string; sessions: number }>('/api/account/').then(setInfo).catch(() => {});
    Promise.all([rsaFingerprint(identity.rsaPublicPem), umbralFingerprint(umbralPublicB64(identity))])
      .then(([rsa, umbral]) => setPrints({ rsa, umbral }));
  }, [identity]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null); setDone(null);
    if (passwordScore(next) < 2) return setError('Choose a longer new password: at least 12 characters.');
    setBusy(true);
    try {
      await changePassword(identity, current, next);
      setCurrent(''); setNext('');
      setDone('Password changed. Your keys are the same; they are now locked with the new password.');
    } catch (problem) {
      setError(problem instanceof WrongPasswordError ? 'The current password is wrong.' : messageOf(problem));
    } finally {
      setBusy(false);
    }
  }

  async function newRecovery() {
    const fresh = generateRecoveryCode();
    downloadJson(`secureshare-recovery-${identity.username}.json`, {
      type: 'secureshare-recovery', username: identity.username, key_bundle: await lockBundle(identity, fresh),
    });
    setCode(fresh);
  }

  async function signOut(everywhere: boolean) {
    await session.end(everywhere);
    navigate('/login', { replace: true });
  }

  return (
    <>
      <div className="head">
        <div className="row">
          <span className="avatar" aria-hidden="true" style={{ width: 56, height: 56, fontSize: 22 }}>{identity.username[0].toUpperCase()}</span>
          <div className="stack-sm"><h1>{identity.username}</h1><span className="muted">{info ? `Account created ${formatWhen(info.created_at)}` : ' '}</span></div>
        </div>
        <button type="button" className="btn" onClick={() => signOut(false)}>Sign out and lock keys</button>
      </div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', alignItems: 'start', gap: 20 }}>
        <section className="card">
          <h2>Your keys</h2>
          <div className="stack-sm"><strong className="small">Key-wrapping key (RSA-2048)</strong><span className="mono">{prints?.rsa ?? '…'}</span><span className="small muted">Opens file keys that others wrap for you</span></div>
          <div className="stack-sm"><strong className="small">Signing and re-encryption key (Umbral)</strong><span className="mono">{prints?.umbral ?? '…'}</span><span className="small muted">Proves it is you at sign-in; used for proxy re-encryption. This is the fingerprint others see on the People page.</span></div>
          <span className="small good">Private halves exist only in this browser tab and in your locked bundle.</span>
        </section>
        <section className="card">
          <h2>Recovery file</h2>
          <p className="small">A copy of your keys locked with a recovery code. It is the only way back in if you forget your password. Making a new one does not cancel older ones.</p>
          <button type="button" className="btn" style={{ alignSelf: 'flex-start' }} onClick={newRecovery}>Make a new recovery file</button>
          {code && <div className="stack-sm"><span className="small muted">Recovery code for the file just downloaded. Shown once:</span><span className="mono" style={{ fontSize: 16, overflowWrap: 'anywhere' }}>{code}</span></div>}
        </section>
        <form className="card" onSubmit={submit}>
          <h2>Change password</h2>
          <label className="field">Current password<input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required /></label>
          <label className="field">New password<input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required /></label>
          <span className="small muted">Your keys stay the same. They are re-locked with the new password; no file is re-encrypted.</span>
          <ErrorNote error={error} />
          {done && <div className="alert ok" role="status">{done}</div>}
          <button type="submit" className="btn" style={{ alignSelf: 'flex-start' }} disabled={busy}>{busy ? 'Changing…' : 'Change password'}</button>
        </form>
        <section className="card">
          <h2>Sign-ins</h2>
          <p className="small">{info ? `${info.sessions} active ${info.sessions === 1 ? 'sign-in' : 'sign-ins'} for this account, including this one.` : ' '}</p>
          <p className="small muted">Signing out everywhere discards every login token. Each browser must unlock the keys with the password again.</p>
          <button type="button" className="btn danger" style={{ alignSelf: 'flex-start' }} onClick={() => signOut(true)}>Sign out everywhere</button>
        </section>
      </div>
    </>
  );
}
