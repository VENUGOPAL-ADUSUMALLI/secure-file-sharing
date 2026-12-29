// End-to-end against a running vault server.
//
//   VAULT_TEST_SERVER=http://127.0.0.1:8767 npm test
//
// Skipped when the variable is not set, so `npm test` passes without a server.

import { beforeAll, describe, expect, it } from 'vitest';
import { configure, setToken } from './api';
import { Identity, WrongPasswordError } from './keys';
import {
  AccessDeniedError, changePassword, createAccount, getFile, openFile, recoverAccount, revokeFile, shareFile,
  signIn, storeBundle, uploadFile,
} from './vault';

const server = process.env.VAULT_TEST_SERVER;
const run = server ? describe : describe.skip;
const tag = Math.random().toString(36).slice(2, 8);
const name = (who: string) => `${who}-${tag}`;
const PASSWORD = 'correct horse battery staple';

interface User { identity: Identity; token: string }
const users: Record<string, User> = {};
const as = (who: string) => { setToken(users[who].token); return users[who].identity; };
const text = async (blob: Blob) => new TextDecoder().decode(await blob.arrayBuffer());
const small = () => new File(['Quarterly report - confidential. '.repeat(40)], 'report.txt');
// Larger than the inline limit, so it travels through an upload session in parts.
const large = () => new File([new Uint8Array(3 * 1024 * 1024 + 123).map((_, i) => i % 251)], 'large.bin');

run('the vault, driven from browser code', () => {
  beforeAll(async () => {
    configure({ base: server! });
    for (const who of ['alice', 'bob', 'carol']) {
      setToken(null);
      const made = await createAccount(name(who), PASSWORD);
      users[who] = { identity: made.identity, token: made.token };
      if (who === 'alice') (users as Record<string, unknown>).aliceRecovery = made;
    }
  }, 120000);

  it('signs in with the password and refuses a wrong one before contacting the login endpoints', async () => {
    setToken(null);
    const again = await signIn(name('alice'), PASSWORD);
    expect(again.token).toMatch(/^[0-9a-f]{64}$/);
    await expect(signIn(name('alice'), 'not the password')).rejects.toBeInstanceOf(WrongPasswordError);
  });

  for (const [label, options] of [
    ['naive', { mechanism: 'naive' as const }],
    ['key tree', { mechanism: 'tree' as const }],
    ['pre 1-of-1', { mechanism: 'pre' as const }],
    ['pre 2-of-3', { mechanism: 'pre' as const, threshold: 2, shares: 3 }],
  ] as const) {
    it(`${label}: upload, read, share, revoke`, async () => {
      const { summary, cost } = await uploadFile(as('alice'), small(), { ...options, recipients: [name('bob')] });
      expect(summary.owner).toBe(name('alice'));
      expect(cost.requests).toBeGreaterThan(0);
      const original = await small().text();

      expect(await text(await openFile(as('alice'), summary))).toBe(original);
      expect(await text(await openFile(as('bob'), summary))).toBe(original);
      await expect(openFile(as('carol'), summary)).rejects.toBeInstanceOf(AccessDeniedError);

      as('alice');
      const shared = await shareFile(users.alice.identity, await getFile(summary.file_id), name('carol'));
      expect(shared.cost.reencrypted).toBe(false);
      expect(await text(await openFile(as('carol'), summary))).toBe(original);

      as('alice');
      const revoked = await revokeFile(users.alice.identity, await getFile(summary.file_id), name('bob'));
      expect(revoked.cost.reencrypted).toBe(options.mechanism !== 'pre');
      if (options.mechanism === 'pre') expect(revoked.cost.keyOps).toBe(0);
      await expect(openFile(as('bob'), summary)).rejects.toBeInstanceOf(AccessDeniedError);
      expect(await text(await openFile(as('carol'), summary))).toBe(original);
      expect(await text(await openFile(as('alice'), summary))).toBe(original);
    });
  }

  it('key tree: grows when full, reuses a vacated leaf, and removal costs fewer key operations than naive', async () => {
    // Five more people, so the tree has to grow twice and a removal has a real path to re-key.
    const extra = ['dave', 'erin', 'frank', 'grace', 'heidi'];
    for (const who of extra) {
      setToken(null);
      const made = await createAccount(name(who), PASSWORD);
      users[who] = { identity: made.identity, token: made.token };
    }
    const original = await small().text();
    // alice + bob fill a tree of height 1.
    const { summary } = await uploadFile(as('alice'), small(), { mechanism: 'tree', recipients: [name('bob')] });
    const everyone = ['bob'];
    for (const who of ['carol', ...extra]) {
      as('alice');
      await shareFile(users.alice.identity, await getFile(summary.file_id), name(who));
      everyone.push(who);
      for (const reader of everyone) expect(await text(await openFile(as(reader), summary))).toBe(original);
    }
    as('alice');
    const eight = await getFile(summary.file_id);
    expect((eight as any).tree_height).toBe(3);          // 8 members
    const removed = await revokeFile(users.alice.identity, eight, name('dave'));
    expect(removed.cost.reencrypted).toBe(true);
    expect(removed.cost.keyOps).toBeLessThanOrEqual(2 * 3 + 1);   // <= 2 per level, plus the file key
    expect(removed.cost.keyOps).toBeLessThan(7);                  // naive would wrap for all 7 who remain
    await expect(openFile(as('dave'), summary)).rejects.toBeInstanceOf(AccessDeniedError);
    for (const reader of ['alice', ...everyone.filter((who) => who !== 'dave')]) {
      expect(await text(await openFile(as(reader), summary))).toBe(original);
    }
    // dave comes back into the vacated leaf with a fresh leaf key; everyone still reads.
    as('alice');
    await shareFile(users.alice.identity, await getFile(summary.file_id), name('dave'));
    for (const reader of ['alice', ...everyone]) expect(await text(await openFile(as(reader), summary))).toBe(original);
    // Remove everyone but the owner, one at a time.
    for (const who of everyone) {
      as('alice');
      await revokeFile(users.alice.identity, await getFile(summary.file_id), name(who));
      await expect(openFile(as(who), summary)).rejects.toBeInstanceOf(AccessDeniedError);
      expect(await text(await openFile(as('alice'), summary))).toBe(original);
    }
  });

  it('moves a large file through an upload session and reads it back identical', async () => {
    const file = large();
    const { summary } = await uploadFile(as('alice'), file, { mechanism: 'naive', recipients: [name('bob')] });
    const back = new Uint8Array(await (await openFile(as('bob'), summary)).arrayBuffer());
    expect(back.length).toBe(file.size);
    expect(Buffer.from(back).equals(Buffer.from(await file.arrayBuffer()))).toBe(true);

    as('alice');
    await revokeFile(users.alice.identity, await getFile(summary.file_id), name('bob'));
    await expect(openFile(as('bob'), summary)).rejects.toBeInstanceOf(AccessDeniedError);
    const after = new Uint8Array(await (await openFile(as('alice'), summary)).arrayBuffer());
    expect(Buffer.from(after).equals(Buffer.from(await file.arrayBuffer()))).toBe(true);
  });

  it('changes the password: the old one stops working, the new one works', async () => {
    await changePassword(as('carol'), PASSWORD, 'a different long password');
    setToken(null);
    await expect(signIn(name('carol'), PASSWORD)).rejects.toBeInstanceOf(WrongPasswordError);
    expect((await signIn(name('carol'), 'a different long password')).identity.username).toBe(name('carol'));
  });

  it('recovers an account with the recovery file and code', async () => {
    const made = (users as Record<string, any>).aliceRecovery;
    setToken(null);
    const recovered = await recoverAccount(made.recovery, made.recoveryCode.toLowerCase(), 'brand new long password');
    setToken(recovered.token);
    await storeBundle(recovered.newBundle);
    setToken(null);
    expect((await signIn(name('alice'), 'brand new long password')).identity.username).toBe(name('alice'));
    await expect(recoverAccount(made.recovery, 'AAAAA-AAAAA-AAAAA-AAAAA', 'x'.repeat(12))).rejects.toBeInstanceOf(WrongPasswordError);
  });
});
