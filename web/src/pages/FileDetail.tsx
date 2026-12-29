import { useCallback, useEffect, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { ErrorNote, formatMs, formatWhen, messageOf, MethodPill, Progress } from '../components/Shell';
import { ApiError } from '../lib/api';
import { formatSize } from '../lib/bytes';
import { lastCost, recordActivity } from '../lib/local';
import { useIdentity } from '../lib/session';
import {
  AccessDeniedError, BROWSER_MECHANISMS, Cost, displayName, FileSummary, getFile, listUsers, MECHANISM_LABEL, openFile,
  readersOf, revokeFile, shareFile,
} from '../lib/vault';

const TEXT = /\.(txt|md|csv|json|log|xml|html|css|js|ts|py|yaml|yml)$/i;
const IMAGE: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp' };
const PREVIEW_LIMIT = 5 * 1024 * 1024;

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function CostPanel({ cost, title }: { cost: Cost; title: string }) {
  return (
    <section className="card">
      <h2>{title}</h2>
      <div className="stats">
        <div className="stat"><b>{cost.keyOps}</b><span className="small muted">key operations</span></div>
        <div className="stat"><b>{formatMs(cost.ms)}</b><span className="small muted">total time</span></div>
        <div className="stat"><b>{cost.requests}</b><span className="small muted">requests sent</span></div>
        <div className="stat"><b>{cost.action === 'upload' ? formatSize(cost.bytesSent) : cost.reencrypted ? 'Yes' : 'No'}</b>
          <span className="small muted">{cost.action === 'upload' ? 'sent to the server' : 'file re-encrypted'}</span></div>
      </div>
      <p className="small">{cost.note}</p>
      {cost.action !== 'upload' && <p className="small muted">{formatSize(cost.bytesSent)} sent to the server. Measured in this browser.</p>}
    </section>
  );
}

export default function FileDetail() {
  const identity = useIdentity();
  const me = identity.username;
  const fileId = useParams()['*'] ?? '';
  const notice = (useLocation().state as { notice?: string } | null)?.notice;
  const [file, setFile] = useState<FileSummary | null>(null);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [denied, setDenied] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [cost, setCost] = useState<{ cost: Cost; title: string } | null>(null);
  const [preview, setPreview] = useState<{ text?: string; image?: string } | null>(null);
  const [people, setPeople] = useState<string[]>([]);
  const [newcomer, setNewcomer] = useState('');
  const [confirming, setConfirming] = useState<string | null>(null);

  const load = useCallback(() => {
    getFile(fileId).then(setFile).catch((problem) => {
      if (problem instanceof ApiError && problem.status === 404) setMissing(true); else setError(messageOf(problem));
    });
  }, [fileId]);

  useEffect(() => {
    load();
    listUsers().then((users) => setPeople(users.map((user) => user.username))).catch(() => {});
    const last = lastCost(me, fileId);
    if (last) setCost({ cost: last.cost, title: last.action === 'upload' ? 'What uploading cost' : last.action === 'share' ? `What sharing with ${last.person} cost` : `What removing ${last.person} cost` });
  }, [load, me, fileId]);

  if (missing) {
    return (
      <div className="card" style={{ maxWidth: 520 }}>
        <h1>This file does not exist</h1>
        <p className="muted">It may have been deleted by its owner, or the link is wrong.</p>
        <Link to="/files" className="btn primary" style={{ alignSelf: 'flex-start' }}>Go to My files</Link>
      </div>
    );
  }
  if (!file) return <><ErrorNote error={error} /><p className="muted">Loading…</p></>;

  const name = displayName(file);
  const isOwner = file.owner === me;
  const readers = readersOf(file);
  const canRead = readers.includes(me);
  const inBrowser = BROWSER_MECHANISMS.includes(file.mechanism);

  async function open(mode: 'download' | 'preview') {
    setError(null); setDenied(null); setPreview(null); setProgress(0);
    try {
      const blob = await openFile(identity, file!, setProgress);
      if (mode === 'download') return save(blob, name);
      const extension = name.split('.').pop()?.toLowerCase() ?? '';
      if (IMAGE[extension]) setPreview({ image: URL.createObjectURL(new Blob([blob], { type: IMAGE[extension] })) });
      else setPreview({ text: await blob.text() });
    } catch (problem) {
      if (problem instanceof AccessDeniedError) setDenied(problem.message); else setError(messageOf(problem));
    } finally {
      setProgress(null);
    }
  }

  async function act(kind: 'share' | 'revoke', person: string) {
    setError(null); setBusy(`${kind}:${person}`); setConfirming(null);
    try {
      const done = kind === 'share' ? await shareFile(identity, file!, person) : await revokeFile(identity, file!, person);
      recordActivity(me, { action: kind, file: file!.file_id, person, mechanism: file!.mechanism, cost: done.cost });
      setCost({ cost: done.cost, title: kind === 'share' ? `What sharing with ${person} cost` : `What removing ${person} cost` });
      setNewcomer('');
      load();
    } catch (problem) {
      setError(messageOf(problem));
    } finally {
      setBusy(null);
    }
  }

  if (!canRead || denied) {
    return (
      <section className="card error" style={{ alignItems: 'center', textAlign: 'center', padding: '40px 32px' }}>
        <h1>You do not have access</h1>
        <p style={{ maxWidth: 560 }}>
          <strong>{name}</strong> belongs to {file.owner}. {denied ?? 'You are not one of the people who can decrypt it. If you could before, its owner removed your access, and the key you held no longer opens it.'}
        </p>
        <Link to="/shared" className="btn primary">Back to Shared with me</Link>
      </section>
    );
  }

  const previewable = file.size <= PREVIEW_LIMIT && (TEXT.test(name) || Boolean(IMAGE[name.split('.').pop()?.toLowerCase() ?? '']));
  const candidates = people.filter((person) => !readers.includes(person));

  return (
    <>
      <Link to={isOwner ? '/files' : '/shared'} className="small">Back to {isOwner ? 'My files' : 'Shared with me'}</Link>
      {notice && <div className="alert ok" role="status">{notice}</div>}
      <div className="head">
        <div className="stack-sm">
          <h1 style={{ overflowWrap: 'anywhere' }}>{name}</h1>
          <div className="row small muted">
            <MethodPill mechanism={file.mechanism} detail={file.mechanism === 'pre' ? `${file.threshold ?? 1} of ${file.shares ?? 1}` : undefined} />
            <span>{formatSize(file.size)} · uploaded {formatWhen(file.created_at)} · owner: {isOwner ? 'you' : file.owner}</span>
          </div>
        </div>
        <div className="row">
          {previewable && <button type="button" className="btn" disabled={progress !== null || !inBrowser} onClick={() => open('preview')}>Preview</button>}
          <button type="button" className="btn primary" disabled={progress !== null || !inBrowser} onClick={() => open('download')}>Decrypt and download</button>
        </div>
      </div>
      {!inBrowser && <div className="alert error">{MECHANISM_LABEL[file.mechanism]} files cannot be opened in the browser yet. Use the Python client or the console for this file.</div>}
      {progress !== null && <Progress value={progress} label="Downloading and decrypting" />}
      <ErrorNote error={error} />
      {preview && (
        <section className="card">
          <div className="head"><h2>Preview</h2><button type="button" className="btn small" onClick={() => setPreview(null)}>Close</button></div>
          {preview.image ? <img src={preview.image} alt={`Preview of ${name}`} style={{ maxWidth: '100%', borderRadius: 8 }} />
            : <pre className="mono" style={{ margin: 0, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: 360, overflow: 'auto' }}>{preview.text}</pre>}
          <p className="small muted">Decrypted in this browser. The server sent ciphertext.</p>
        </section>
      )}

      <div className="split">
        <section className="wide card">
          <h2>People with access</h2>
          <div>
            {readers.map((person) => (
              <div key={person} className="member">
                <span className="stack-sm" style={{ gap: 2 }}>
                  <strong>{person}{person === me ? ' (you)' : ''}</strong>
                  <span className="small muted">{person === file.owner ? 'Owner' : 'Can read'}</span>
                </span>
                {person === file.owner ? <span className="small muted">Cannot be removed</span>
                  : !isOwner ? null
                  : confirming === person ? (
                    <span className="row">
                      <button type="button" className="btn small danger" onClick={() => act('revoke', person)}>Yes, remove {person}</button>
                      <button type="button" className="btn small" onClick={() => setConfirming(null)}>Keep</button>
                    </span>
                  ) : (
                    <button type="button" className="btn small danger" disabled={busy !== null || !inBrowser} onClick={() => setConfirming(person)}>
                      {busy === `revoke:${person}` ? 'Removing…' : 'Remove access'}
                    </button>
                  )}
              </div>
            ))}
          </div>
          {isOwner && inBrowser && (
            <form className="row" style={{ alignItems: 'flex-end', borderTop: '1px solid var(--line)', paddingTop: 14 }}
              onSubmit={(event) => { event.preventDefault(); if (newcomer.trim()) act('share', newcomer.trim()); }}>
              <label className="field" style={{ flex: '1 1 220px' }}>Share with someone new
                <input type="text" list="candidates" value={newcomer} onChange={(e) => setNewcomer(e.target.value)} placeholder="Username" autoComplete="off" />
              </label>
              <datalist id="candidates">{candidates.map((person) => <option key={person} value={person} />)}</datalist>
              <button type="submit" className="btn primary" disabled={busy !== null || !newcomer.trim()}>{busy?.startsWith('share') ? 'Sharing…' : 'Share'}</button>
            </form>
          )}
          {!isOwner && <p className="small muted">Only {file.owner} can share this file or remove access.</p>}
        </section>

        <aside className="narrow stack" style={{ gap: 20 }}>
          {cost && isOwner && <CostPanel cost={cost.cost} title={cost.title} />}
          <section className="card">
            <h2>How this file is protected</h2>
            {file.mechanism === 'naive' && <p className="small">The file key is wrapped separately for each person with their public key. Removing someone re-encrypts the whole file under a new key and wraps that key again for everyone who stays.</p>}
            {file.mechanism === 'pre' && <p className="small">The file key is sealed under the owner's key. Each reader has a re-encryption key held by {file.shares && file.shares > 1 ? `${file.shares} proxies, any ${file.threshold} of which can serve a reader` : 'one proxy'}. Removing someone deletes their re-encryption key; the file is never re-encrypted.</p>}
            {file.mechanism === 'tree' && <p className="small">Each reader sits at a leaf of a key tree and holds the keys on the path from their leaf to the root; the root key opens the file key. Removing someone replaces only the keys on their path, then re-encrypts the file.</p>}
            {file.mechanism === 'abe' && <p className="small">The file key is sealed under the policy <span className="mono">{file.policy}</span>. Anyone whose attributes satisfy it can read.</p>}
            <p className="small muted">The server stores {formatSize(file.size)} of ciphertext and cannot decrypt it.</p>
          </section>
        </aside>
      </div>
    </>
  );
}
