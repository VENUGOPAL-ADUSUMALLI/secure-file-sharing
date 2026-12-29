import { Link } from 'react-router-dom';
import { Logo } from '../components/Shell';

export default function Welcome() {
  return (
    <div>
      <header className="public-head">
        <span className="brand"><Logo size={28} /> SecureShare</span>
        <nav className="row" aria-label="Account">
          <Link to="/login" className="btn link">Sign in</Link>
          <Link to="/signup" className="btn primary">Create account</Link>
        </nav>
      </header>
      <main>
        <section className="hero">
          <div className="stack" style={{ flex: '1 1 460px', minWidth: 0, gap: 22 }}>
            <span className="pill tree" style={{ alignSelf: 'flex-start' }}>End-to-end encrypted file sharing</span>
            <h1>Share files the server cannot read.</h1>
            <p className="muted" style={{ fontSize: 18, maxWidth: 520 }}>
              Every file is encrypted in your browser before it is uploaded. Remove someone's access with one
              click, and see exactly what that removal cost.
            </p>
            <div className="row">
              <Link to="/signup" className="btn primary">Create account</Link>
              <Link to="/login" className="btn">Sign in</Link>
            </div>
            <p className="small muted">Your password and keys never leave this browser.</p>
          </div>
          <div className="card" style={{ flex: '1 1 380px', minWidth: 0, boxShadow: '0 12px 32px rgba(17,24,39,0.07)' }}>
            <h2>How it stays private</h2>
            <p className="muted">1. Your browser makes your keys and locks them with your password.</p>
            <p className="muted">2. Each file gets its own key and is encrypted before upload.</p>
            <p className="muted">3. That file key is wrapped for each person you share with.</p>
            <p className="muted">4. The server stores ciphertext and wrapped keys. It holds nothing that opens them.</p>
          </div>
        </section>
        <section className="features">
          <div className="card"><h3>Encrypted before upload</h3><p className="muted">Keys are made in your browser and locked with your password. The server stores ciphertext only.</p></div>
          <div className="card"><h3>Remove access for real</h3><p className="muted">A removed person's old key stops working. You see who lost access and what changed.</p></div>
          <div className="card"><h3>Revocation methods, measured</h3><p className="muted">Choose naive re-encryption, a key tree or proxy re-encryption per file, and compare what each costs.</p></div>
        </section>
      </main>
    </div>
  );
}
