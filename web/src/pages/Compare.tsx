import { formatMs } from '../components/Shell';
import { activityOf } from '../lib/local';
import { useIdentity } from '../lib/session';
import { Mechanism, MECHANISM_LABEL } from '../lib/vault';

// From benchmark_results/tables.md (run 28 Dec 2026, one machine, no network).
const KEY_OPS: [Mechanism, number][] = [['naive', 255], ['tree', 16], ['pre', 0], ['abe', 255]];
const SECONDS: [Mechanism, number][] = [['naive', 3.275], ['tree', 3.39], ['pre', 0.013], ['abe', 3.339]];
const COLOR: Record<Mechanism, string> = { naive: '#4b5563', tree: '#3b3fa8', pre: '#0b5e55', abe: '#b26b00' };

function Bars({ rows, format }: { rows: [Mechanism, number][]; format: (value: number) => string }) {
  const max = Math.max(...rows.map(([, value]) => value));
  return (
    <div style={{ display: 'grid', gridTemplateColumns: '150px minmax(0, 1fr) 56px', gap: '10px 12px', alignItems: 'center', fontSize: 14 }}>
      {rows.map(([mechanism, value]) => [
        <span key={`${mechanism}-l`}>{MECHANISM_LABEL[mechanism]}</span>,
        <div key={`${mechanism}-b`} style={{ height: 18, borderRadius: 4, background: '#e9ebef' }}>
          <div style={{ width: `${(value / max) * 100}%`, height: 18, borderRadius: 4, background: COLOR[mechanism] }} />
        </div>,
        <span key={`${mechanism}-v`} style={{ fontWeight: 600, textAlign: 'right' }}>{format(value)}</span>,
      ])}
    </div>
  );
}

export default function Compare() {
  const me = useIdentity().username;
  const removals = activityOf(me).filter((entry) => entry.action === 'revoke');
  const mine = (['naive', 'tree', 'pre'] as Mechanism[]).map((mechanism) => {
    const rows = removals.filter((entry) => entry.mechanism === mechanism);
    return { mechanism, count: rows.length, ms: rows.length ? rows.reduce((sum, entry) => sum + entry.cost.ms, 0) / rows.length : 0, ops: rows.length ? rows.reduce((sum, entry) => sum + entry.cost.keyOps, 0) / rows.length : 0 };
  });

  return (
    <>
      <div className="stack-sm"><h1>Compare methods</h1><span className="muted">What it costs to remove one person from a shared file, measured on the real system.</span></div>
      <div className="split" style={{ alignItems: 'stretch' }}>
        <section className="wide card"><h2>Key operations to remove one of 256 people</h2><Bars rows={KEY_OPS} format={(v) => String(v)} />
          <span className="small muted">4 KiB file. Source: project benchmark, 28 Dec 2026, one machine, no network.</span></section>
        <section className="narrow card"><h2>Seconds to remove one person, 256 MiB file</h2><Bars rows={SECONDS} format={(v) => v.toFixed(v < 1 ? 3 : 2)} />
          <span className="small muted">Group of 8. Only proxy re-encryption avoids re-encrypting the file.</span></section>
      </div>
      <div className="table-wrap">
        <table className="t" style={{ fontSize: 14 }}>
          <thead><tr><th scope="col"><span className="sr">Property</span></th><th scope="col">Naive</th><th scope="col">Key tree</th><th scope="col">Proxy re-encryption</th><th scope="col">Attribute-based</th></tr></thead>
          <tbody>
            <tr><th scope="row">Access is given to</th><td>A list of people</td><td>A list of people</td><td>A list of people</td><td>A policy over attributes</td></tr>
            <tr><th scope="row">Key work to remove one of n</th><td>n − 1 key wraps</td><td>At most 2 · log₂ n encryptions</td><td className="good">None</td><td>One new key per other holder</td></tr>
            <tr><th scope="row">File re-encrypted?</th><td>Yes</td><td>Yes</td><td className="good">No</td><td>Yes, every file using the attribute</td></tr>
            <tr><th scope="row">Extra trust needed</th><td>None</td><td>None</td><td>Fewer than T proxies misbehave</td><td>The owner's master key</td></tr>
            <tr><th scope="row">Best when</th><td>Small groups, rare removal</td><td>Large groups, small files</td><td>Large files, frequent removal</td><td>Many files shared by role</td></tr>
            <tr><th scope="row">In this web app</th><td className="good">Yes</td><td className="good">Yes</td><td className="good">Yes</td><td>Not yet</td></tr>
          </tbody>
        </table>
      </div>
      <section className="card" style={{ maxWidth: 760 }}>
        <h2>Your own removals, from this browser</h2>
        {removals.length === 0 ? <p className="small muted">Remove someone's access to a file and the measured cost appears here.</p> : mine.filter((row) => row.count).map((row) => (
          <p key={row.mechanism} className="small"><strong>{MECHANISM_LABEL[row.mechanism]}:</strong> {row.count} {row.count === 1 ? 'removal' : 'removals'}, average {formatMs(row.ms)} and {row.ops.toFixed(1)} key operations each.</p>
        ))}
      </section>
    </>
  );
}
