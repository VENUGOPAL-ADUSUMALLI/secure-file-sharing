import { Link } from 'react-router-dom';
import { useFiles } from '../lib/useFiles';
import { displayName } from '../lib/vault';
import { fileLink } from './Files';

export default function Attributes() {
  const { files } = useFiles();
  const abe = (files ?? []).filter((file) => file.mechanism === 'abe');
  return (
    <>
      <div className="stack-sm"><h1>Roles and attributes</h1><span className="muted">For attribute-based files: a file opens for anyone whose attributes match its policy.</span></div>
      <section className="card warn" style={{ maxWidth: 760 }}>
        <h2>Not available in the browser yet</h2>
        <p className="small">Attribute-based encryption needs a pairing library that does not exist for browsers in a form compatible with this project's scheme. Giving and taking away attributes, and uploading under a policy, work today in the demonstration console and the Python client.</p>
      </section>
      <section className="card" style={{ maxWidth: 760 }}>
        <h2>Attribute-based files on this server</h2>
        {abe.length === 0 ? <p className="small muted">None.</p> : abe.map((file) => (
          <div key={file.file_id} className="member">
            <span className="stack-sm" style={{ gap: 2 }}><strong>{displayName(file)}</strong><span className="mono">{file.policy}</span></span>
            <Link to={fileLink(file)}>Details</Link>
          </div>
        ))}
      </section>
    </>
  );
}
