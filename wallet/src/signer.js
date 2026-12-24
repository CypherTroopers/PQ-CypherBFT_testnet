// One dedicated worker per operation. Only an explicit reveal returns the
// portable private key. Expanded signing keys never leave this worker.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { getAddress, getBytes, hexlify, isHexString, keccak256, toUtf8Bytes, ZeroAddress } from 'ethers';
import leanWasm from 'lean-wallet.wasm';
import oqsWasm from 'oqs-wallet.wasm';
import { addressFor, CHAIN, envelope, GENESIS, SCHEMES, schemeFor } from './protocol.js';
import { keyBinding, signFrame } from './set-key.js';

const FORMAT = 'cph-pq-testnet-v1';
const BOUND_FORMAT = 'bft-pq-set-key-v1';
const ITERATIONS = 600000;
// Web Crypto must fill and return the exact view. Never use a replacement
// array or a silent no-op as a seed, salt, IV or signing input.
function fillRandom(out) {
  out.fill(0); // WASM can reuse memory from a previous call.
  if (crypto.getRandomValues(out) !== out || !out.some(byte => byte !== 0)) throw Error();
  return out;
}
const random = n => fillRandom(new Uint8Array(n));
function aad({ type, address, binding }) {
  const fields = [binding ? BOUND_FORMAT : FORMAT, CHAIN, GENESIS, type, address];
  if (binding) fields.push(binding);
  return toUtf8Bytes(fields.join('|'));
}

// V1 carries the original seed, not a library-specific expanded secret key.
// The checksum detects copying errors, including a change of signature scheme.
function privateKeyText(scheme, seed, owner) {
  const tag = owner ? 'SK1-' + owner.slice(2).toLowerCase() : 'V1';
  const body = 'BFT-' + scheme.keyTag + '-' + tag + '-' + hexlify(seed).slice(2);
  return body + '-' + keccak256(toUtf8Bytes(body)).slice(2, 10);
}

function parsePrivateKey(text) {
  if (typeof text !== 'string' || text.length > 200) throw Error();
  const value = text.trim();
  const match = /^BFT-([A-Z0-9]+)-(?:V1|SK1-([0-9a-f]{40}))-([0-9a-f]+)-[0-9a-f]{8}$/.exec(value);
  const scheme = match && SCHEMES.find(item => item.keyTag === match[1]);
  if (!scheme || match[3].length !== scheme.seed * 2) throw Error();
  const owner = match[2] && getAddress('0x' + match[2]);
  const seed = getBytes('0x' + match[3]);
  if (privateKeyText(scheme, seed, owner) !== value) {
    seed.fill(0);
    throw Error();
  }
  return { scheme, seed, owner };
}

async function passwordKey(password, salt) {
  if (typeof password !== 'string' || password.length < 12 || password.length > 256) throw Error();
  const bytes = toUtf8Bytes(password);
  try {
    const key = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
      key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { bytes.fill(0); }
}

async function seal(seed, descriptor, key) {
  const iv = random(12);
  const encrypted = await crypto.subtle.encrypt({
    name: 'AES-GCM', iv, additionalData: aad(descriptor),
  }, key, seed);
  return { iv: hexlify(iv), encrypted: hexlify(new Uint8Array(encrypted)) };
}

async function encrypt(seed, descriptor, password) {
  const salt = random(16);
  const key = await passwordKey(password, salt);
  return { format: descriptor.binding ? BOUND_FORMAT : FORMAT, chainId: CHAIN, genesis: GENESIS, ...descriptor,
    kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, cipher: 'AES-256-GCM',
    salt: hexlify(salt), ...await seal(seed, descriptor, key) };
}

async function decrypt(file, scheme, password, session) {
  if (file.type !== scheme.type || typeof file.address !== 'string' || file.address.length !== 42) throw Error();
  if (file.binding !== undefined && !isHexString(file.binding, 64)) throw Error();
  const iv = getBytes((session || file).iv);
  const encrypted = getBytes((session || file).encrypted);
  if (iv.length !== 12 || encrypted.length !== scheme.seed + 16) throw Error();
  let key;
  if (session) {
    if (file.format !== undefined || session.key.extractable) throw Error();
    key = session.key;
  } else {
    if (file.format !== (file.binding ? BOUND_FORMAT : FORMAT) || file.chainId !== CHAIN || file.genesis !== GENESIS ||
        file.kdf !== 'PBKDF2-SHA256' || file.iterations !== ITERATIONS || file.cipher !== 'AES-256-GCM') throw Error();
    const salt = getBytes(file.salt);
    if (salt.length !== 16) throw Error();
    key = await passwordKey(password, salt);
  }
  return new Uint8Array(await crypto.subtle.decrypt({
    name: 'AES-GCM', iv, additionalData: aad(file),
  }, key, encrypted));
}

// The Rust module uses one 32+40+40+6772-byte buffer. Key generation can
// grow WASM memory, so create fresh views after each call.
async function lean(seed) {
  const { instance } = await WebAssembly.instantiate(leanWasm, {});
  const { memory, allocate, run, release } = instance.exports;
  const ptr = allocate();
  const view = (offset, size) => new Uint8Array(memory.buffer, ptr + offset, size);
  view(0, 32).set(seed);
  if (!run(ptr, false)) throw Error();
  const publicKey = view(72, 40).slice();
  return {
    publicKey,
    sign(digest) {
      view(32, 8).set(toUtf8Bytes('CPHPQT01'));
      view(40, 32).set(digest);
      if (!run(ptr, true)) throw Error();
      return view(112, 6772).slice();
    },
    signWide(digest) {
      if (digest.length !== 40) throw Error();
      view(32, 40).set(digest);
      if (!run(ptr, true)) throw Error();
      return view(112, 6772).slice();
    },
    close() {
      view(0, 6884).fill(0);
      release(ptr);
      new Uint8Array(memory.buffer).fill(0);
    },
  };
}

// A reactor has no filesystem, network or process access. WASI calls in the
// library's C error paths abort the operation without printing diagnostics.
async function experimental(scheme, seed) {
  let memory;
  const deny = () => { throw Error(); };
  const view = (ptr, length) => {
    if (!ptr) throw Error();
    return new Uint8Array(memory.buffer, ptr, length);
  };
  const { instance } = await WebAssembly.instantiate(oqsWasm, {
    wallet: {
      random(ptr, length) {
        const out = view(ptr, length);
        for (let i = 0; i < length; i += 65536) fillRandom(out.subarray(i, i + 65536));
      },
    },
    wasi_snapshot_preview1: {
      fd_close: deny, fd_fdstat_get: deny, fd_seek: deny, fd_write: deny, poll_oneoff: deny, proc_exit: deny,
    },
  });
  const api = instance.exports;
  memory = api.memory;
  const close = () => new Uint8Array(memory.buffer).fill(0);
  try {
    api._initialize();
    const ptr = api.input();
    const input = view(ptr, 128);
    if (seed.length !== 48) throw Error();
    input.set(seed);
    input.set(toUtf8Bytes(scheme.oqs + '\0'), 48);
    const publicKey = view(api.derive(scheme.pub, scheme.sig), scheme.pub).slice();
    const prefix = toUtf8Bytes('Cypherium/EVM/native/' + scheme.domain + '\0');
    return {
      publicKey,
      sign(digest) {
        const msg = view(ptr, 128);
        msg.set(prefix);
        msg.set(digest, prefix.length);
        return view(api.sign(prefix.length + digest.length), scheme.sig).slice();
      },
      close,
    };
  } catch {
    close();
    throw Error();
  }
}

async function expand(scheme, seed) {
  if (seed.length !== scheme.seed) throw Error();
  if (scheme.type === 0x45) return lean(seed);
  if (scheme.oqs) return experimental(scheme, seed);
  const algo = { 0x44: ml_dsa44, 0x4c: ml_dsa65, 0x4d: ml_dsa87, 0x46: slh_dsa_sha2_128s }[scheme.type];
  if (!algo) throw Error();
  const { publicKey, secretKey } = algo.keygen(seed);
  const context = toUtf8Bytes('Cypherium/EVM/native/' + scheme.domain);
  return {
    publicKey,
    sign(digest) {
      // Use the suite's full hedging input and the same Web Crypto checks as keygen.
      const extraEntropy = random(algo.lengths.signRand);
      try {
        const signature = algo.sign(digest, secretKey, { context, extraEntropy });
        if (!algo.verify(signature, digest, publicKey, { context })) throw Error();
        return signature;
      } finally {
        extraEntropy.fill(0);
      }
    },
    close() { secretKey.fill(0); },
  };
}

async function perform({ action, password, type, file, tx, privateKey, session, account }) {
  if (!['create', 'createSetKey', 'restore', 'sign', 'register', 'import', 'reveal', 'backup'].includes(action)) throw Error();
  let scheme, seed, key, owner;
  try {
    if (action === 'import') {
      ({ scheme, seed, owner } = parsePrivateKey(privateKey));
    } else {
      scheme = schemeFor(type);
      if (action === 'createSetKey') owner = getAddress(account);
      if (action === 'create' || action === 'createSetKey') {
        seed = random(scheme.seed);
      } else {
        seed = await decrypt(file, scheme, password, session);
        if (file.binding) owner = getAddress(file.address);
      }
    }
    if (owner === ZeroAddress) throw Error();
    key = await expand(scheme, seed);
    const address = owner || addressFor(scheme, key.publicKey);
    const descriptor = { type: scheme.type, address };
    if (owner) descriptor.binding = keyBinding(scheme, key.publicKey);
    if (action === 'create' || action === 'createSetKey') return { file: await encrypt(seed, descriptor, password) };
    if (action === 'import') {
      // The encrypted session and its non-exportable key live only in this tab.
      // They are separate from the public descriptor and any downloadable file.
      const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      return { file: descriptor, session: { key: wrappingKey, ...await seal(seed, descriptor, wrappingKey) } };
    }
    if (address !== file.address || descriptor.binding !== file.binding) throw Error();
    // An open private-key session may sign, but it does not authorize
    // another export or a password change on an unattended device.
    if (session && (action === 'reveal' || action === 'backup')) {
      if (typeof privateKey !== 'string' || privateKey.length > 200 ||
          privateKey.trim() !== privateKeyText(scheme, seed, owner)) throw Error();
    }
    if (action === 'restore') return { address };
    if (action === 'reveal') return { privateKey: privateKeyText(scheme, seed, owner) };
    if (action === 'backup' && session) return { file: await encrypt(seed, descriptor, password) };
    if (owner && (action === 'sign' || action === 'register')) {
      if (tx.from !== owner) throw Error();
      return signFrame(scheme, tx, key, action === 'register');
    }
    if (action !== 'sign') throw Error();
    const request = envelope(scheme, tx, key.publicKey);
    return request.finish(key.sign(request.digest));
  } finally {
    seed?.fill(0);
    key?.close();
  }
}

self.onmessage = async ({ data }) => {
  try {
    const operation = perform(data);
    data.privateKey = data.password = '';
    data.session = undefined;
    const result = await operation;
    self.postMessage({ result });
  } catch {
    // Never stringify cryptographic exceptions or user input.
    self.postMessage({ failed: true });
  } finally {
    self.close();
  }
};
