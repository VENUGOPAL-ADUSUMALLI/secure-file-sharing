// Cross-check with the Python clients, in two phases driven from outside:
//
//   phase "upload"  browser code creates an owner and a reader, and uploads one
//                   file per mechanism shared with a Python-keystore user; for
//                   the key tree it also shares and removes, so the Python side
//                   reads a tree that has been patched.
//   phase "read"    browser code signs in as the reader and opens a file the
//                   Python client uploaded (and patched) meanwhile.
//
//   VAULT_TEST_SERVER=... VAULT_PY_RECIPIENT=pybob VAULT_CROSSCHECK_OUT=state.json \
//     VAULT_CROSSCHECK_PHASE=upload npm test
import { readFileSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { configure, setToken } from './api';
import { createAccount, getFile, openFile, revokeFile, shareFile, signIn, uploadFile } from './vault';

const server = process.env.VAULT_TEST_SERVER;
const recipient = process.env.VAULT_PY_RECIPIENT;
const phase = process.env.VAULT_CROSSCHECK_PHASE;
const out = process.env.VAULT_CROSSCHECK_OUT;
const PASSWORD = 'correct horse battery staple';

(server && recipient && out && phase === 'upload' ? describe : describe.skip)('files for a Python-client user', () => {
  it('uploads one file per mechanism, shared with the Python user', async () => {
    configure({ base: server! });
    const tag = Math.random().toString(36).slice(2, 8);
    setToken(null);
    const reader = await createAccount(`jsreader-${tag}`, PASSWORD);
    const extra = await createAccount(`jsextra-${tag}`, PASSWORD);
    const made = await createAccount(`jsowner-${tag}`, PASSWORD);
    setToken(made.token);
    const ids: string[] = [];
    for (const options of [{ mechanism: 'naive' as const }, { mechanism: 'tree' as const }, { mechanism: 'pre' as const }, { mechanism: 'pre' as const, threshold: 2, shares: 3 }]) {
      const file = new File(['Hello from the browser client. '.repeat(50)], `x-${options.mechanism}-${options.shares ?? 1}.txt`);
      const { summary } = await uploadFile(made.identity, file, { ...options, recipients: [recipient!, reader.identity.username] });
      if (options.mechanism === 'tree') {
        // Patch the tree both ways before Python reads it: a join that grows it, then a removal.
        await shareFile(made.identity, await getFile(summary.file_id), extra.identity.username);
        await revokeFile(made.identity, await getFile(summary.file_id), reader.identity.username);
      }
      ids.push(summary.file_id);
    }
    writeFileSync(out!, JSON.stringify({ ids, reader: reader.identity.username }));
    expect(ids.length).toBe(4);
  });
});

(server && out && phase === 'read' ? describe : describe.skip)('a file from the Python client', () => {
  it('opens a Python-built key tree after Python patched it', async () => {
    configure({ base: server! });
    const state = JSON.parse(readFileSync(out!, 'utf8'));
    setToken(null);
    const { identity, token } = await signIn(state.reader, PASSWORD);
    setToken(token);
    for (const fileId of state.pyFiles as string[]) {
      const text = new TextDecoder().decode(await (await openFile(identity, await getFile(fileId))).arrayBuffer());
      expect(text.startsWith('Hello from the Python client.')).toBe(true);
    }
  });
});
