import { formatMs, formatWhen } from '../components/Shell';
import { formatSize } from '../lib/bytes';
import { activityOf } from '../lib/local';
import { useIdentity } from '../lib/session';
import { MECHANISM_LABEL } from '../lib/vault';

const VERB = { upload: 'Uploaded', share: 'Shared', revoke: 'Removed' } as const;

export default function Activity() {
  const me = useIdentity().username;
  const entries = activityOf(me);
  const count = (action: string) => entries.filter((entry) => entry.action === action).length;
  const short = (file: string) => (file.startsWith(`${me}/`) ? file.slice(me.length + 1) : file);

  function exportCsv() {
    const rows = [['when', 'action', 'file', 'person', 'method', 'key_ops', 'requests', 'bytes_sent', 'ms', 'reencrypted'],
      ...entries.map((e) => [e.when, e.action, e.file, e.person, e.mechanism, e.cost.keyOps, e.cost.requests, e.cost.bytesSent, e.cost.ms.toFixed(1), e.cost.reencrypted])];
    const csv = rows.map((row) => row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(',')).join('\n');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    link.download = `secureshare-activity-${me}.csv`;
    link.click();
  }

  return (
    <>
      <div className="head">
        <div className="stack-sm"><h1>Activity</h1><span className="muted">What you did from this browser, with what each action cost.</span></div>
        <button type="button" className="btn" disabled={!entries.length} onClick={exportCsv}>Export as CSV</button>
      </div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))' }}>
        <div className="card"><b style={{ fontSize: 30, fontFamily: 'Space Grotesk' }}>{count('upload')}</b><span className="muted">uploads</span></div>
        <div className="card"><b style={{ fontSize: 30, fontFamily: 'Space Grotesk' }}>{count('share')}</b><span className="muted">shares</span></div>
        <div className="card"><b style={{ fontSize: 30, fontFamily: 'Space Grotesk' }}>{count('revoke')}</b><span className="muted">removals</span></div>
        <div className="card"><b style={{ fontSize: 30, fontFamily: 'Space Grotesk' }}>{entries.filter((e) => e.cost.reencrypted).length}</b><span className="muted">files re-encrypted by removals</span></div>
      </div>
      {entries.length === 0 ? (
        <div className="card" style={{ maxWidth: 520 }}><h2>Nothing yet</h2><p className="muted">Upload, share or remove access, and the cost of each action is recorded here.</p></div>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th scope="col">When</th><th scope="col">Action</th><th scope="col">File</th><th scope="col">Person</th><th scope="col">Method</th><th scope="col">Key ops</th><th scope="col">Requests</th><th scope="col">Sent</th><th scope="col">Time</th><th scope="col">Re-encrypted</th></tr></thead>
            <tbody>
              {entries.map((entry, index) => (
                <tr key={index}>
                  <td>{formatWhen(entry.when)}</td>
                  <th scope="row" className={entry.action === 'revoke' ? 'bad' : ''}>{VERB[entry.action]}</th>
                  <td>{short(entry.file)}</td><td>{entry.person || '—'}</td><td>{MECHANISM_LABEL[entry.mechanism]}</td>
                  <td>{entry.cost.keyOps}</td><td>{entry.cost.requests}</td><td>{formatSize(entry.cost.bytesSent)}</td><td>{formatMs(entry.cost.ms)}</td>
                  <td>{entry.action === 'upload' ? '—' : entry.cost.reencrypted ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="small muted">Costs are measured in this browser and this log is kept in this browser only. It is not sent to the server, and it does not include what you did from another device.</p>
    </>
  );
}
