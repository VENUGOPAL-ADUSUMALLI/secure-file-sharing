// Things remembered in THIS browser only (localStorage), per user:
// the activity log with measured costs, and which key fingerprints the user
// has checked with the other person. Neither is sent to the server.

import { Cost, Mechanism } from './vault';

export interface ActivityEntry {
  when: string;
  action: Cost['action'];
  file: string;
  person: string;
  mechanism: Mechanism;
  cost: Cost;
}

const read = <T,>(key: string, fallback: T): T => {
  try { return JSON.parse(localStorage.getItem(key) ?? '') as T; } catch { return fallback; }
};

export function activityOf(username: string): ActivityEntry[] {
  return read<ActivityEntry[]>(`secureshare.activity.${username}`, []);
}

export function recordActivity(username: string, entry: Omit<ActivityEntry, 'when'>): void {
  const entries = [{ ...entry, when: new Date().toISOString() }, ...activityOf(username)].slice(0, 500);
  localStorage.setItem(`secureshare.activity.${username}`, JSON.stringify(entries));
}

export function lastCost(username: string, file: string): ActivityEntry | undefined {
  return activityOf(username).find((entry) => entry.file === file);
}

export function verifiedKeys(username: string): Record<string, string> {
  return read<Record<string, string>>(`secureshare.verified.${username}`, {});
}

export function setVerified(username: string, person: string, fingerprint: string | null): void {
  const all = verifiedKeys(username);
  if (fingerprint) all[person] = fingerprint; else delete all[person];
  localStorage.setItem(`secureshare.verified.${username}`, JSON.stringify(all));
}
