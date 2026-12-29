import { FormEvent, useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ErrorNote, messageOf, Progress } from '../components/Shell';
import { formatSize } from '../lib/bytes';
import { recordActivity } from '../lib/local';
import { useIdentity } from '../lib/session';
import { BROWSER_MECHANISMS, displayName, listUsers, Mechanism, MECHANISM_LABEL, uploadFile } from '../lib/vault';
import { fileLink } from './Files';

const ABOUT: Record<Mechanism, string> = {
  naive: 'Simplest. Removing someone re-encrypts the file and re-wraps the key for everyone left.',
  tree: 'Best for large groups. Removing someone changes only the keys on their branch.',
  pre: 'Best for large files. Removing someone never re-encrypts the file.',
  abe: 'Share by role, not by name. Anyone whose attributes match the policy can read.',
};

export default function Upload() {
  const identity = useIdentity();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [file, setFile] = useState<File | null>(null);
  const [mechanism, setMechanism] = useState<Mechanism>('pre');
  const [recipients, setRecipients] = useState<string[]>(params.get('with') ? [params.get('with')!] : []);
  const [adding, setAdding] = useState('');
  const [people, setPeople] = useState<string[]>([]);
  const [threshold, setThreshold] = useState(1);
  const [shares, setShares] = useState(1);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listUsers().then((users) => setPeople(users.map((user) => user.username).filter((name) => name !== identity.username))).catch(() => {});
  }, [identity.username]);

  function add() {
    const name = adding.trim();
    if (!name) return;
    if (!people.includes(name)) return setError(`There is no user called ${name}.`);
    if (!recipients.includes(name)) setRecipients([...recipients, name]);
    setAdding('');
    setError(null);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    if (!file) return setError('Choose a file first.');
    setProgress(0);
    try {
      const { summary, cost } = await uploadFile(identity, file, { mechanism, recipients, threshold, shares, onProgress: setProgress });
      recordActivity(identity.username, { action: 'upload', file: summary.file_id, person: recipients.join(', '), mechanism, cost });
      navigate(fileLink(summary), { state: { notice: `${displayName(summary)} was encrypted and uploaded.` } });
    } catch (problem) {
      setError(messageOf(problem));
      setProgress(null);
    }
  }

  return (
    <form className="stack" style={{ gap: 20 }} onSubmit={submit}>
      <div className="stack-sm">
        <h1>Upload a file</h1>
        <span className="muted">The file is encrypted in this browser. Only ciphertext is uploaded.</span>
      </div>
      <div className="split">
        <div className="wide stack" style={{ gap: 20 }}>
          <div className="drop">
            <div className="stack-sm">
              <strong>{file ? file.name : 'No file chosen'}</strong>
              <span className="small muted">{file ? `${formatSize(file.size)} · ready to encrypt` : 'Any file type. It is read here, never sent in the clear.'}</span>
            </div>
            <label className="btn small" style={{ cursor: 'pointer' }}>
              {file ? 'Choose another file' : 'Choose a file'}
              <input type="file" className="sr" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
          </div>

          <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
            <legend style={{ fontWeight: 600, fontSize: 16, padding: 0, marginBottom: 10 }}>Protection method</legend>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
              {(Object.keys(ABOUT) as Mechanism[]).map((key) => {
                const available = BROWSER_MECHANISMS.includes(key);
                return (
                  <label key={key} className={`method ${mechanism === key ? 'on' : ''} ${available ? '' : 'off'}`}>
                    <input type="radio" name="mechanism" checked={mechanism === key} disabled={!available} onChange={() => setMechanism(key)} />
                    <span className="stack-sm" style={{ gap: 4 }}>
                      <strong>{MECHANISM_LABEL[key]}</strong>
                      <span className="small muted">{ABOUT[key]}</span>
                      {!available && <span className="small" style={{ color: 'var(--warn)', fontWeight: 600 }}>Not in the browser yet. Available in the console and Python client.</span>}
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div className="card">
            <span style={{ fontWeight: 600, fontSize: 14 }}>Share with</span>
            <div className="row">
              {recipients.map((name) => (
                <span key={name} className="chip">{name}
                  <button type="button" aria-label={`Remove ${name}`} onClick={() => setRecipients(recipients.filter((other) => other !== name))}>×</button>
                </span>
              ))}
              {recipients.length === 0 && <span className="small muted">Nobody yet. Only you will be able to read it.</span>}
            </div>
            <div className="row" style={{ alignItems: 'flex-end' }}>
              <label className="field" style={{ flex: '1 1 200px' }}>Add a person
                <input type="text" list="people" value={adding} onChange={(e) => setAdding(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } }} placeholder="Username" autoComplete="off" />
              </label>
              <datalist id="people">{people.filter((name) => !recipients.includes(name)).map((name) => <option key={name} value={name} />)}</datalist>
              <button type="button" className="btn" onClick={add}>Add</button>
            </div>
            {mechanism === 'pre' && (
              <div className="row" style={{ alignItems: 'flex-end', borderTop: '1px solid var(--line)', paddingTop: 14 }}>
                <label className="field" style={{ width: 170 }}>Proxies needed to read
                  <input type="number" min={1} max={shares} value={threshold} onChange={(e) => setThreshold(Math.min(shares, Math.max(1, Number(e.target.value) || 1)))} />
                </label>
                <label className="field" style={{ width: 170 }}>Out of proxies
                  <input type="number" min={1} max={5} value={shares} onChange={(e) => { const n = Math.min(5, Math.max(1, Number(e.target.value) || 1)); setShares(n); setThreshold(Math.min(threshold, n)); }} />
                </label>
                <span className="small muted" style={{ flex: '1 1 200px' }}>
                  {shares === 1 ? 'One proxy: it must be trusted to delete a removed person\'s key.'
                    : `With ${threshold} of ${shares}, fewer than ${threshold} dishonest ${threshold === 2 ? 'proxy' : 'proxies'} cannot keep a removed person reading.`}
                </span>
              </div>
            )}
          </div>
        </div>

        <aside className="narrow card">
          <h2>What will happen</h2>
          <p className="small">1. A new file key is created and the file is encrypted in 1 MB chunks.</p>
          {mechanism === 'naive' ? (
            <p className="small">2. The file key is wrapped once for you and once for each person, with their public key.</p>
          ) : mechanism === 'tree' ? (
            <>
              <p className="small">2. A key tree is built with one leaf per person. Each leaf key is wrapped with that person's public key.</p>
              <p className="small">3. The file key is encrypted under the tree's root key.</p>
            </>
          ) : (
            <>
              <p className="small">2. The file key is sealed under your own key.</p>
              <p className="small">3. One re-encryption key per person is made{shares > 1 ? ` and split across ${shares} proxies` : ''}.</p>
            </>
          )}
          <p className="small">{mechanism === 'naive' ? '3' : '4'}. Ciphertext is uploaded. Nothing readable leaves this browser.</p>
          {progress !== null && <Progress value={progress} label="Encrypting and uploading" />}
          <ErrorNote error={error} />
          <button type="submit" className="btn primary" disabled={progress !== null}>{progress !== null ? 'Working…' : 'Encrypt and upload'}</button>
          <Link to="/compare" className="small">Not sure which method? Compare them</Link>
        </aside>
      </div>
    </form>
  );
}
