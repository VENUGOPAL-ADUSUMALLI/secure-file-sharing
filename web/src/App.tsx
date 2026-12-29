import { ReactNode } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Shell } from './components/Shell';
import { useSession } from './lib/session';
import Account from './pages/Account';
import Activity from './pages/Activity';
import Attributes from './pages/Attributes';
import Compare from './pages/Compare';
import FileDetail from './pages/FileDetail';
import { MyFiles, SharedWithMe } from './pages/Files';
import Login from './pages/Login';
import People from './pages/People';
import Recover from './pages/Recover';
import Signup from './pages/Signup';
import Upload from './pages/Upload';
import Welcome from './pages/Welcome';

function Private({ children }: { children: ReactNode }) {
  const { identity } = useSession();
  const location = useLocation();
  // Signed out, or the keys were locked: back to sign-in, remembering where to return.
  if (!identity) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <Shell>{children}</Shell>;
}

function Public({ children }: { children: ReactNode }) {
  const { identity } = useSession();
  return identity ? <Navigate to="/files" replace /> : <>{children}</>;
}

export default function App() {
  const { ready } = useSession();
  if (!ready) return <div className="center"><p className="muted">Loading…</p></div>;
  return (
    <Routes>
      <Route path="/" element={<Public><Welcome /></Public>} />
      <Route path="/signup" element={<Signup />} />
      <Route path="/login" element={<Public><Login /></Public>} />
      <Route path="/recover" element={<Public><Recover /></Public>} />
      <Route path="/files" element={<Private><MyFiles /></Private>} />
      <Route path="/shared" element={<Private><SharedWithMe /></Private>} />
      <Route path="/upload" element={<Private><Upload /></Private>} />
      <Route path="/file/*" element={<Private><FileDetail /></Private>} />
      <Route path="/people" element={<Private><People /></Private>} />
      <Route path="/attributes" element={<Private><Attributes /></Private>} />
      <Route path="/compare" element={<Private><Compare /></Private>} />
      <Route path="/activity" element={<Private><Activity /></Private>} />
      <Route path="/account" element={<Private><Account /></Private>} />
      <Route path="*" element={<div className="center"><div className="card"><h1>Page not found</h1><p className="muted">That address does not exist.</p><a className="btn primary" href="/app/">Go to the start</a></div></div>} />
    </Routes>
  );
}
