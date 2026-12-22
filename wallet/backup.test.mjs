// Run after make pq-wallet. Exercise the actual bundled worker, including WASM.
import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { Script } from 'node:vm';
import { keccak256, toUtf8Bytes } from 'ethers';

const dist = new URL('../build/bin/pq-wallet/', import.meta.url);
const app = await readFile(new URL('wallet.js', dist), 'utf8');
const workerName = app.match(/signer-[a-f0-9]{16}\.js/)[0];
const worker = new Script(await readFile(new URL(workerName, dist), 'utf8'));
const password = () => randomBytes(24).toString('base64url');

async function run(data) {
  let reply, closed = false;
  const self = {
    postMessage(result) { reply = structuredClone(result); },
    close() { closed = true; },
  };
  worker.runInNewContext({ self, crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa });
  await self.onmessage({ data: structuredClone(data) });
  assert.ok(closed && reply);
  return reply;
}

for (const [type, tag, length] of [[0x44, 'MLDSA44', 32], [0x46, 'SLHDSA', 48], [0x45, 'LEANSPHINCS', 32]]) {
  test(tag + ' encrypted JSON and private key recovery', async () => {
    const first = password(), second = password();
    const created = await run({ action: 'create', type, password: first });
    const file = created.result.file;
    assert.ok(Object.keys(created.result).join() === 'file' && file.cipher === 'AES-256-GCM');
    assert.ok((await run({ action: 'reveal', type, file, password: second })).failed);
    const { privateKey } = (await run({ action: 'reveal', type, file, password: first })).result;
    const [prefix, algorithm, version, seed, check] = privateKey.split('-');
    assert.ok(prefix === 'BFT' && algorithm === tag && version === 'V1' && seed.length === 2 * length);
    assert.ok(check === keccak256(toUtf8Bytes(privateKey.slice(0, -9))).slice(2, 10));
    const changed = privateKey.slice(0, -1) + (privateKey.endsWith('0') ? '1' : '0');
    for (const invalid of [changed, '0x' + seed, privateKey.slice(1), privateKey.replace('V1', 'V2'),
      privateKey.replace(tag, tag === 'MLDSA44' ? 'LEANSPHINCS' : 'MLDSA44')]) {
      const error = await run({ action: 'import', privateKey: invalid });
      assert.ok(error.failed && Object.keys(error).length === 1);
    }

    const recovered = (await run({ action: 'import', privateKey })).result;
    assert.ok(recovered.file.address === file.address && recovered.file.type === type);
    assert.ok(recovered.session.key.extractable === false && !JSON.stringify(recovered).includes(seed));
    assert.ok((await run({ action: 'reveal', type, file, session: recovered.session })).failed);
    assert.ok((await run({ action: 'reveal', type, ...recovered })).result.privateKey === privateKey);
    const backup = (await run({ action: 'backup', type, ...recovered, password: second })).result.file;
    assert.ok(backup.address === file.address && backup.salt !== file.salt && backup.iv !== file.iv);
    assert.ok(!JSON.stringify(backup).includes(seed) && !('session' in backup));
    assert.ok((await run({ action: 'restore', type, file: backup, password: first })).failed);
    const restored = await run({ action: 'restore', type, file: backup, password: second });
    assert.ok(restored.result.address === file.address);
  });
}
