import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ErrorNote, formatWhen, messageOf } from '../components/Shell';
import { umbralFingerprint } from '../lib/keys';
import { setVerified, verifiedKeys } from '../lib/local';
import { useIdentity } from '../lib/session';
import { listUsers, publicKeys } from '../lib/vault';

interface Person { username: string; joined: string; fingerprint: string }

export default function People() {
  const me = useIdentity().username;
  const [people, setPeople] = useState<Person[] | null>(null);
  const [verified, setVerifiedState] = useState(() => verifiedKeys(me));
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      const users = (await listUsers()).filter((user) => user.username !== me);
      const keys = await publicKeys(users.map((user) => user.username));
      setPeople(await Promise.all(users.map(async (user) => ({
        username: user.username, joined: user.created_at,
        fingerprint: await umbralFingerprint(keys[user.username].umbral_public_key_b64),
      }))));
    })().catch((problem) => setError(messageOf(problem)));
  }, [me]);

  function toggle(person: Person) {
    setVerified(me, person.username, verified[person.username] === person.fingerprint ? null : person.fingerprint);
    setVerifiedState(verifiedKeys(me));
  }

  const shown = (people ?? []).filter((person) => person.username.toLowerCase().includes(query.trim().toLowerCase()));

  return (
    <>
      <div className="head">
        <div className="stack-sm">
          <h1>People</h1>
          <span className="muted">Everyone registered. You share by encrypting to a person's public key.</span>
        </div>
        <label><span className="sr">Search people</span>
          <input type="search" placeholder="Search people" value={query} onChange={(e) => setQuery(e.target.value)} style={{ width: 260 }} />
        </label>
      </div>
      <ErrorNote error={error} />
      {people && people.length === 0 && <div className="card" style={{ maxWidth: 520 }}><h2>Nobody else yet</h2><p className="muted">You are the only registered user. Ask someone to create an account, then share with them.</p></div>}
      <div className="grid">
        {shown.map((person) => {
          const known = verified[person.username];
          const changed = known !== undefined && known !== person.fingerprint;
          return (
            <article key={person.username} className={`card ${changed ? 'warn' : ''}`}>
              <div className="row">
                <span className="avatar" aria-hidden="true">{person.username[0].toUpperCase()}</span>
                <span className="stack-sm" style={{ gap: 2 }}><strong>{person.username}</strong><span className="small muted">Joined {formatWhen(person.joined)}</span></span>
              </div>
              <span className="mono">Key {person.fingerprint}</span>
              {changed && <p className="small" style={{ color: 'var(--warn)', fontWeight: 600 }}>This key is different from the one you verified ({known}). Check with {person.username} before sharing.</p>}
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <button type="button" className="btn small" aria-pressed={known === person.fingerprint} onClick={() => toggle(person)}>
                  {known === person.fingerprint ? 'Verified ✓' : changed ? 'Accept new key' : 'Mark as verified'}
                </button>
                <Link to={`/upload?with=${encodeURIComponent(person.username)}`}>Share a file</Link>
              </div>
            </article>
          );
        })}
      </div>
      <section className="card" style={{ maxWidth: 760 }}>
        <h2>Why fingerprints matter</h2>
        <p className="small">The server hands out public keys, so a dishonest server could hand out the wrong one. Compare the fingerprint with the person over a call or in person, then mark it verified. This browser then warns you on this page if their key ever changes. Verified marks are remembered in this browser only.</p>
      </section>
    </>
  );
}
