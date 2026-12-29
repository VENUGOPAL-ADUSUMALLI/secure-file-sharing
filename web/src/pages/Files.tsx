import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ErrorNote, formatWhen, MethodPill } from '../components/Shell';
import { formatSize } from '../lib/bytes';
import { useIdentity } from '../lib/session';
import { useFiles } from '../lib/useFiles';
import { displayName, FileSummary, Mechanism, MECHANISM_LABEL, readersOf } from '../lib/vault';

const detailOf = (file: FileSummary) =>
  file.mechanism === 'pre' ? `${file.threshold ?? 1} of ${file.shares ?? 1}` : undefined;

export const fileLink = (file: FileSummary) => `/file/${file.file_id.split('/').map(encodeURIComponent).join('/')}`;

function peopleOf(file: FileSummary, me: string): string {
  if (file.mechanism === 'abe') return `Policy: ${file.policy ?? ''}`;
  const others = readersOf(file).filter((name) => name !== me && name !== file.owner);
  if (!others.length) return 'Only you';
  return others.length > 3 ? `${others.length} people` : others.join(', ');
}

export function MyFiles() {
  const me = useIdentity().username;
  const { files, error } = useFiles();
  const [query, setQuery] = useState('');
  const [method, setMethod] = useState<Mechanism | 'all'>('all');
  const mine = useMemo(() => (files ?? []).filter((file) => file.owner === me), [files, me]);
  const shown = mine
    .filter((file) => method === 'all' || file.mechanism === method)
    .filter((file) => displayName(file).toLowerCase().includes(query.trim().toLowerCase()));
  const total = mine.reduce((sum, file) => sum + file.size, 0);

  return (
    <>
      <div className="head">
        <div className="stack-sm">
          <h1>My files</h1>
          <span className="muted">{files ? `${mine.length} ${mine.length === 1 ? 'file' : 'files'} you own. Only the people listed can decrypt them.` : 'Loading…'}</span>
        </div>
        <div className="row">
          <label><span className="sr">Search files</span>
            <input type="search" placeholder="Search files" value={query} onChange={(e) => setQuery(e.target.value)} style={{ width: 240 }} />
          </label>
          <Link to="/account" className="avatar" aria-label={`Account: ${me}`}>{me[0].toUpperCase()}</Link>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="row" role="group" aria-label="Filter by protection method">
        {(['all', 'naive', 'tree', 'pre', 'abe'] as const).map((key) => (
          <button key={key} type="button" className="btn small" aria-pressed={method === key} onClick={() => setMethod(key)}
            style={method === key ? { background: 'var(--accent-soft)', borderColor: 'var(--accent)', color: 'var(--accent-dark)' } : { fontWeight: 400 }}>
            {key === 'all' ? 'All methods' : MECHANISM_LABEL[key]}
          </button>
        ))}
      </div>
      {files && mine.length === 0 ? (
        <div className="card" style={{ maxWidth: 520 }}>
          <h2>No files yet</h2>
          <p className="muted">Upload your first file. It is encrypted before it leaves this browser.</p>
          <Link to="/upload" className="btn primary" style={{ alignSelf: 'flex-start' }}>Upload a file</Link>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th scope="col">Name</th><th scope="col">Protection method</th><th scope="col">Size</th><th scope="col">People</th><th scope="col">Uploaded</th><th scope="col">Open</th></tr></thead>
            <tbody>
              {shown.map((file) => (
                <tr key={file.file_id}>
                  <th scope="row">{displayName(file)}</th>
                  <td><MethodPill mechanism={file.mechanism} detail={detailOf(file)} /></td>
                  <td>{formatSize(file.size)}</td>
                  <td>{peopleOf(file, me)}</td>
                  <td>{formatWhen(file.created_at)}</td>
                  <td><Link to={fileLink(file)}>Open</Link></td>
                </tr>
              ))}
              {files && shown.length === 0 && <tr><td colSpan={6} className="muted">No files match.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
      {mine.length > 0 && <p className="small muted">Stored on the server as ciphertext: {formatSize(total)} across {mine.length} {mine.length === 1 ? 'file' : 'files'}. The server holds no key that opens any of them.</p>}
    </>
  );
}

export function SharedWithMe() {
  const me = useIdentity().username;
  const { files, error } = useFiles();
  const shared = (files ?? []).filter((file) => file.owner !== me && readersOf(file).includes(me));

  return (
    <>
      <div className="stack-sm">
        <h1>Shared with me</h1>
        <span className="muted">Files other people gave you access to. They are decrypted here, with your key.</span>
      </div>
      <ErrorNote error={error} />
      {files && shared.length === 0 ? (
        <div className="card" style={{ maxWidth: 520 }}>
          <h2>Nothing shared with you yet</h2>
          <p className="muted">When someone shares a file with <strong>{me}</strong>, it appears here. If a file you had is missing, its owner removed your access.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th scope="col">Name</th><th scope="col">Owner</th><th scope="col">Protection method</th><th scope="col">Size</th><th scope="col">Uploaded</th><th scope="col">Open</th></tr></thead>
            <tbody>
              {shared.map((file) => (
                <tr key={file.file_id}>
                  <th scope="row">{displayName(file)}</th>
                  <td>{file.owner}</td>
                  <td><MethodPill mechanism={file.mechanism} detail={detailOf(file)} /></td>
                  <td>{formatSize(file.size)}</td>
                  <td>{formatWhen(file.created_at)}</td>
                  <td><Link to={fileLink(file)}>Open</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
