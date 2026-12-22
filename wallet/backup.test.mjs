// Run after make pq-wallet. Exercise the actual bundled worker, including WASM.
import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { test } from 'node:test';
import { Script } from 'node:vm';
import { dataLength, decodeRlp, keccak256, toUtf8Bytes } from 'ethers';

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

// Public recovery fixtures use synthetic counting bytes. No live wallet is involved.
for (const [type, tag, length, pkBytes, sigBytes, expected] of [
  [0x44, 'MLDSA44', 32, 1312, 2420, '0x1919fd904B09E889ef6fD21ED73F3f89Cae73220'],
  [0x46, 'SLHDSA', 48, 32, 7856, '0x4900589b63e1a1126551d8F1E6995bCc4E7C3069'],
  [0x45, 'LEANSPHINCS', 32, 40, 6772, '0x85B7D4d39A343E75c0A9b415c1ed682968eEeC9c'],
  [0x47, 'FALCON512', 48, 897, 666, '0x1eDaeeCf51124F7aAf1E42cFf6191f3EA98457d5'],
  [0x48, 'FALCON1024', 48, 1793, 1280, '0x8308ebA040f792Ff0C03103C467C93C87c7a8513'],
  [0x49, 'MAYO1', 48, 1456, 464, '0x25979A7937B6Ad138362f10146255A1b548A6D1a'],
  [0x4a, 'SQISIGN1', 48, 83, 200, '0x75b00db9154C592E0EC4a7f1d826f91F001b6F1E'],
  [0x4b, 'SQISIGN5', 48, 169, 406, '0x2235b12DA6Ce929057705fBF4535c2B33A98494c'],
  [0x4c, 'MLDSA65', 32, 1952, 3309, '0xbF2230B1552eDC46B6c6a8b7df3ed44da2AB4E78'],
  [0x4d, 'MLDSA87', 32, 2592, 4627, '0x31101d2B9B57E2832D3D59ad25f79f9A4a414BD0'],
]) {
  test(tag + ' stable address for a V1 backup', async () => {
    const bytes = Array.from({ length }, (_, i) => i.toString(16).padStart(2, '0')).join('');
    const body = 'BFT-' + tag + '-V1-' + bytes;
    const privateKey = body + '-' + keccak256(toUtf8Bytes(body)).slice(2, 10);
    const { result } = await run({ action: 'import', privateKey });
    assert.ok(result && result.file.type === type && result.file.address === expected);
  });

  test(tag + ' encrypted JSON and private key recovery', async () => {
    const first = password(), second = password();
    const created = await run({ action: 'create', type, password: first });
    assert.ok(created.result, 'Worker could not generate a key');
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

    const tx = { from: file.address, chainId: file.chainId, genesis: file.genesis, nonce: 0n,
      to: '0x1111111111111111111111111111111111111111', value: 123n, data: '0x', gas: 21000n, price: 1000000000n };
    const vectors = [];
    for (const [identity, fields] of [
      [{ file: backup, password: second }, tx],
      [recovered, { ...tx, nonce: 1n, to: null, data: '0x60006000f3', gas: 120000n }],
      [recovered, { ...tx, nonce: 2n, data: '0x12345678', gas: 80000n }],
    ]) {
      const { result } = await run({ action: 'sign', type, ...identity, tx: fields });
      assert.ok(result && result.hash === keccak256(result.raw), 'Invalid worker signature output');
      assert.equal(Number(result.raw.slice(0, 4)), type);
      const decoded = decodeRlp('0x' + result.raw.slice(4));
      assert.equal(dataLength(decoded[7]), pkBytes);
      assert.equal(dataLength(decoded[8]), sigBytes);
      vectors.push({ address: file.address, raw: result.raw });
    }
    // Export only signed test transactions for the optional Go interoperability test.
    if (process.env.BFT_WALLET_VECTORS) {
      await writeFile(process.env.BFT_WALLET_VECTORS + '/' + type + '.json', JSON.stringify(vectors), { flag: 'wx', mode: 0o600 });
    }
  });
}
