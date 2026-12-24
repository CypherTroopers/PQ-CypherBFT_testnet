// Run after make pq-wallet. Exercise the actual bundled worker, including WASM.
import assert from 'node:assert/strict';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { test } from 'node:test';
import { Script } from 'node:vm';
import { dataLength, decodeRlp, keccak256, toUtf8Bytes, Wallet } from 'ethers';
import { frameHash, registration, SET_KEY_GAS, SET_KEY_PROFILE } from './src/set-key.js';
import { CHAIN_HEX, GENESIS, SCHEMES, schemeFor, transferGas } from './src/protocol.js';

const dist = new URL('../build/bin/pq-wallet/', import.meta.url);
const app = await readFile(new URL('wallet.js', dist), 'utf8');
const workerName = app.match(/signer-[a-f0-9]{16}\.js/)[0];
const worker = new Script(await readFile(new URL(workerName, dist), 'utf8'));
const password = () => randomBytes(24).toString('base64url');

async function run(data, crypto = webcrypto) {
  let reply, closed = false;
  const self = {
    postMessage(result) { reply = structuredClone(result); },
    close() { closed = true; },
  };
  worker.runInNewContext({ self, crypto, TextEncoder, TextDecoder, atob, btoa });
  await self.onmessage({ data: structuredClone(data) });
  assert.ok(closed && reply);
  return reply;
}

// Test-only adapter for the bundled worker. It never replaces runtime code.
function failingCrypto(after, malformed = false) {
  let calls = 0;
  return {
    subtle: webcrypto.subtle,
    getRandomValues(out) {
      if (calls++ === after) {
        if (malformed === 'noop') return out;
        if (malformed === 'short') return new Uint8Array();
        throw new Error('Entropy unavailable');
      }
      return webcrypto.getRandomValues(out);
    },
  };
}

test('Incomplete browser entropy cannot produce a backup', async () => {
  for (const { type } of SCHEMES) {
    for (const action of ['create', 'createSetKey']) {
      const account = '0x1111111111111111111111111111111111111111';
      const rejected = await run({ action, type, password: password(), account }, failingCrypto(0));
      assert.ok(rejected.failed && Object.keys(rejected).length === 1);
    }
  }
  for (const step of [0, 1, 2]) {
    const rejected = await run({ action: 'create', type: 0x44, password: password() }, failingCrypto(step));
    assert.ok(rejected.failed && Object.keys(rejected).length === 1);
  }
  for (const [type, step] of [[0x45, 0], [0x44, 1], [0x44, 2]]) {
    for (const failure of ['short', 'noop']) {
      const rejected = await run({ action: 'create', type, password: password() }, failingCrypto(step, failure));
      assert.ok(rejected.failed && Object.keys(rejected).length === 1, 'Invalid random source result accepted');
    }
  }
});

test('The page pins the exact JavaScript, CSS and font bytes', async () => {
  const html = await readFile(new URL('index.html', dist), 'utf8');
  for (const file of ['wallet.js', 'wallet.css', 'manrope.woff2']) {
    const sri = 'sha384-' + createHash('sha384').update(await readFile(new URL(file, dist))).digest('base64');
    assert.ok(html.includes('./' + file + '" integrity="' + sri + '"'));
  }
  const bytes = await readFile(new URL(workerName, dist));
  assert.equal(workerName, 'signer-' + createHash('sha256').update(bytes).digest('hex').slice(0,16) + '.js');
});

test('Simple transfers match the signed-size schedule and reject stale estimates', async t => {
  globalThis.window = { addEventListener() {}, dispatchEvent() {} };
  t.after(() => { delete globalThis.window; });
  const { prepare } = await import('./src/network.js');
  const fees = [709875n, 996563n, 1363688n, 1488750n, 1287000n, 303188n, 586313n, 370125n, 62813n, 117750n];
  const address = '0x1111111111111111111111111111111111111111';
  const values = { amount: '1', to: '0x2222222222222222222222222222222222222222' };
  const quantity = n => '0x' + n.toString(16);
  let balance, gas, call;
  t.mock.method(globalThis, 'fetch', async (_, { body }) => {
    const { method, id, params } = JSON.parse(body);
    if (method === 'eth_estimateGas') call = params[0];
    const result = { eth_chainId: CHAIN_HEX, eth_getBlockByNumber: params[0] === '0x0' ? { hash: GENESIS } : { gasLimit: '0x1000000' },
      eth_getCode: '0x', eth_getTransactionCount: '0x80', eth_getBalance: quantity(balance), eth_estimateGas: quantity(gas) }[method];
    return { ok: true, json: async () => ({ jsonrpc: '2.0', id, result }) };
  });
  assert.equal(SCHEMES.length, fees.length);
  for (const [i, scheme] of SCHEMES.entries()) {
    const file = { type: scheme.type, address };
    gas = fees[i];
    assert.equal(transferGas(scheme), gas);
    balance = 10n ** 18n + gas * 10n ** 9n;
    const { tx } = await prepare(file, 'send', values);
    assert.equal(tx.gas, gas);
    assert.equal(tx.value + tx.gas * tx.price, balance);
    assert.equal(call.pqType, quantity(scheme.type));
    balance--;
    await assert.rejects(prepare(file, 'send', values), /more test BFT/);
    balance++;
    gas = 21000n;
    await assert.rejects(prepare(file, 'send', values), /fixed fee/);
  }
});

test('MetaMask selects the trial network before account access and signs only once', async t => {
  const owner = Wallet.createRandom();
  const head = { setKeyProfile: SET_KEY_PROFILE, metaMaskSetKey: false, number: '0x1',
    timestamp: '0x1', gasLimit: '0x1000000' };
  const block = ([height]) => height === '0x0' ? { hash: GENESIS } : head;
  const events = [];
  let chain = '0x1', connected, active = owner.address;
  const request = async ({ method, params }) => {
    events.push(method);
    switch (method) {
    case 'eth_chainId': return chain;
    case 'wallet_switchEthereumChain': throw { code: 4902 };
    case 'wallet_addEthereumChain': chain = params[0].chainId; return;
    case 'eth_getBlockByNumber': return block(params);
    case 'eth_requestAccounts': connected = chain; return [active];
    case 'eth_accounts': return [active];
    case 'eth_signTypedData_v4': {
      if (connected !== CHAIN_HEX) throw { code: 4100 };
      const { domain, types, message } = JSON.parse(params[1]);
      return owner.signTypedData(domain, { SetAccountKey: types.SetAccountKey }, message);
    }
    default: throw Error('Unexpected MetaMask call');
    }
  };
  globalThis.window = { ethereum: { isMetaMask: true, request }, addEventListener() {}, dispatchEvent() {} };
  t.after(() => { delete globalThis.window; });
  t.mock.method(globalThis, 'fetch', async (_, { body }) => {
    const { method, id, params } = JSON.parse(body);
    const result = { eth_chainId: CHAIN_HEX, eth_getBlockByNumber: block(params),
      eth_getCode: '0x', eth_getTransactionCount: '0x3', eth_getBalance: '0xde0b6b3a7640000' }[method];
    return { ok: true, json: async () => ({ jsonrpc: '2.0', id, result }) };
  });
  const { connectForMigration, approveRegistration } = await import('./src/network.js');
  await assert.rejects(connectForMigration(), /not enabled/);
  assert.equal(events.length, 0);
  head.metaMaskSetKey = true;
  const tx = await connectForMigration();
  assert.equal(connected, CHAIN_HEX);
  const pass = password(), type = 0x44;
  const { file } = (await run({ action: 'createSetKey', account: owner.address, type, password: pass })).result;
  const pq = (await run({ action: 'register', file, type, tx, password: pass })).result;
  active = Wallet.createRandom().address;
  await assert.rejects(approveRegistration(file, tx, pq), /account changed/);
  active = owner.address;
  const locked = () => { throw Error('Session locked'); };
  await assert.rejects(approveRegistration(file, tx, pq, locked), /Session locked/);
  assert.ok(!events.includes('eth_signTypedData_v4'));
  const signed = await approveRegistration(file, tx, pq);
  assert.equal(signed.hash, frameHash(signed.raw));
  assert.deepEqual(events.filter(name => /sign/i.test(name)), ['eth_signTypedData_v4']);
});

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

  test(tag + ' Set-key backup, typed approval and PQ-only calls', async () => {
    const owner = Wallet.createRandom(), pass = password();
    const { file } = (await run({ action: 'createSetKey', account: owner.address, type, password: pass })).result;
    assert.ok(file.address === owner.address && dataLength(file.binding) === 64);
    for (const change of [{ address: Wallet.createRandom().address }, { binding: undefined },
      { binding: '0x' + '00'.repeat(64) }, { format: 'cph-pq-testnet-v1' }]) {
      assert.ok((await run({ action: 'restore', type, file: { ...file, ...change }, password: pass })).failed);
    }
    const opened = { file, type, password: pass };
    const { privateKey } = (await run({ ...opened, action: 'reveal' })).result;
    assert.ok(privateKey.includes('-SK1-'));
    const restored = (await run({ action: 'import', privateKey })).result;
    assert.ok(restored.file.address === file.address && restored.file.binding === file.binding && !restored.session.key.extractable);
    assert.ok((await run({ action: 'backup', type, ...restored, password: pass })).failed);
    const saved = (await run({ action: 'backup', type, ...restored, password: pass, privateKey })).result.file;
    assert.ok((await run({ action: 'restore', type, file: saved, password: pass })).result.address === file.address);

    const base = { chainId: file.chainId, genesis: file.genesis, from: file.address, price: 1000000000n, data: '0x' };
    const tx = { ...base, to: file.address, nonce: 3n, value: 0n, gas: SET_KEY_GAS, validUntil: 2000000000n };
    const pq = (await run({ ...opened, action: 'register', tx })).result;
    assert.ok(pq && dataLength(pq.publicKey) === pkBytes && dataLength(pq.signature) === sigBytes);
    const { typedData: { domain, types, message }, complete } = registration(file, tx, pq);
    const sign = (wallet, data) => wallet.signTypedData(domain, { SetAccountKey: types.SetAccountKey }, data);
    const wrong = await sign(Wallet.createRandom(), message);
    assert.throws(() => complete(wrong));
    const stale = await sign(owner, { ...message, validUntil: '2000000001' });
    assert.throws(() => complete(stale));
    const initial = complete(await sign(owner, message));
    assert.equal(initial.hash, message.frameHash);
    assert.equal(frameHash(initial.raw), initial.hash);
    const send = { ...base, nonce: 4n, gas: transferGas(schemeFor(type)), value: 123n, to: '0x1111111111111111111111111111111111111111' };
    const vectors = [initial];
    for (const [source, fields] of [[opened, send], [{ type, ...restored }, {
      ...send, to: '0x2222222222222222222222222222222222222222', data: '0x1234', gas: 80000n, nonce: 5n,
    }]]) {
      const { result } = await run({ action: 'sign', ...source, tx: fields });
      assert.ok(result && frameHash(result.raw) === result.hash);
      assert.equal(decodeRlp('0x' + result.raw.slice(4))[4].length, 3);
      vectors.push(result);
    }
    for (const fields of [tx, { ...send, to: null }, { ...send, from: Wallet.createRandom().address }]) {
      assert.ok((await run({ ...opened, action: 'sign', tx: fields })).failed);
    }
    if (process.env.BFT_WALLET_VECTORS) {
      await writeFile(process.env.BFT_WALLET_VECTORS + '/set-key-' + type + '.json',
        JSON.stringify({ address: file.address, binding: file.binding, vectors }), { flag: 'wx', mode: 0o600 });
    }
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
    for (const action of ['reveal', 'backup']) {
      assert.ok((await run({ action, type, ...recovered, password: second })).failed);
      assert.ok((await run({ action, type, ...recovered, password: second, privateKey: changed })).failed);
    }
    assert.ok((await run({ action: 'reveal', type, ...recovered, privateKey })).result.privateKey === privateKey);
    const backup = (await run({ action: 'backup', type, ...recovered, password: second, privateKey })).result.file;
    assert.ok(backup.address === file.address && backup.salt !== file.salt && backup.iv !== file.iv);
    assert.ok(!JSON.stringify(backup).includes(seed) && !('session' in backup));
    assert.ok((await run({ action: 'restore', type, file: backup, password: first })).failed);
    const restored = await run({ action: 'restore', type, file: backup, password: second });
    assert.ok(restored.result.address === file.address);

    const tx = { from: file.address, chainId: file.chainId, genesis: file.genesis, nonce: 0n,
      to: '0x1111111111111111111111111111111111111111', value: 123n, data: '0x', gas: transferGas(schemeFor(type)), price: 1000000000n };
    // leanSPHINCS signs deterministically. All other suites need fresh randomness.
    const unavailable = await run({ action: 'sign', type, ...recovered, tx }, failingCrypto(0));
    if (type === 0x45) assert.ok(unavailable.result?.raw);
    else assert.ok(unavailable.failed && Object.keys(unavailable).length === 1);
    if (type !== 0x45) {
      for (const failure of ['short', 'noop']) {
        const malformed = await run({ action: 'sign', type, ...recovered, tx }, failingCrypto(0, failure));
        assert.ok(malformed.failed && Object.keys(malformed).length === 1);
      }
    }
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
