// One dedicated worker per operation. Only an explicit reveal returns the
// portable private key. Expanded signing keys never leave this worker.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { getBytes, hexlify, keccak256, toUtf8Bytes } from 'ethers';
import leanWasm from 'lean-wallet.wasm';
import oqsWasm from 'oqs-wallet.wasm';
import { addressFor, CHAIN, envelope, GENESIS, SCHEMES, schemeFor } from './protocol.js';

const FORMAT = 'cph-pq-testnet-v1';
const ITERATIONS = 600000;
const random = n => crypto.getRandomValues(new Uint8Array(n));
const aad = (scheme, address) => toUtf8Bytes([FORMAT, CHAIN, GENESIS, scheme.type, address].join('|'));

// V1 carries the original seed, not a library-specific expanded secret key.
// The checksum detects copying errors, including a change of signature scheme.
function privateKeyText(scheme, seed) {
  const body = 'BFT-' + scheme.keyTag + '-V1-' + hexlify(seed).slice(2);
  return body + '-' + keccak256(toUtf8Bytes(body)).slice(2, 10);
}

function parsePrivateKey(text) {
  if (typeof text !== 'string' || text.length > 160) throw Error();
  const value = text.trim();
  const match = /^BFT-([A-Z0-9]+)-V1-([0-9a-f]+)-[0-9a-f]{8}$/.exec(value);
  const scheme = match && SCHEMES.find(item => item.keyTag === match[1]);
  if (!scheme || match[2].length !== scheme.seed * 2) throw Error();
  const seed = getBytes('0x' + match[2]);
  if (privateKeyText(scheme, seed) !== value) {
    seed.fill(0);
    throw Error();
  }
  return { scheme, seed };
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

async function seal(seed, scheme, address, key) {
  const iv = random(12);
  const encrypted = await crypto.subtle.encrypt({
    name: 'AES-GCM', iv, additionalData: aad(scheme, address),
  }, key, seed);
  return { iv: hexlify(iv), encrypted: hexlify(new Uint8Array(encrypted)) };
}

async function encrypt(seed, scheme, address, password) {
  const salt = random(16);
  const key = await passwordKey(password, salt);
  return { format: FORMAT, chainId: CHAIN, genesis: GENESIS, type: scheme.type, address,
    kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, cipher: 'AES-256-GCM',
    salt: hexlify(salt), ...await seal(seed, scheme, address, key) };
}

async function decrypt(file, scheme, password, session) {
  if (file.type !== scheme.type || typeof file.address !== 'string' || file.address.length !== 42) throw Error();
  const iv = getBytes((session || file).iv);
  const encrypted = getBytes((session || file).encrypted);
  if (iv.length !== 12 || encrypted.length !== scheme.seed + 16) throw Error();
  let key;
  if (session) {
    if (file.format !== undefined || session.key.extractable) throw Error();
    key = session.key;
  } else {
    if (file.format !== FORMAT || file.chainId !== CHAIN || file.genesis !== GENESIS ||
        file.kdf !== 'PBKDF2-SHA256' || file.iterations !== ITERATIONS || file.cipher !== 'AES-256-GCM') throw Error();
    const salt = getBytes(file.salt);
    if (salt.length !== 16) throw Error();
    key = await passwordKey(password, salt);
  }
  return new Uint8Array(await crypto.subtle.decrypt({
    name: 'AES-GCM', iv, additionalData: aad(scheme, file.address),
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
        for (let i = 0; i < length; i += 65536) crypto.getRandomValues(out.subarray(i, i + 65536));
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
  if (scheme.type === 0x45) return lean(seed);
  if (scheme.oqs) return experimental(scheme, seed);
  const algo = { 0x44: ml_dsa44, 0x4c: ml_dsa65, 0x4d: ml_dsa87, 0x46: slh_dsa_sha2_128s }[scheme.type];
  if (!algo) throw Error();
  const { publicKey, secretKey } = algo.keygen(seed);
  const context = toUtf8Bytes('Cypherium/EVM/native/' + scheme.domain);
  return {
    publicKey,
    sign(digest) {
      const signature = algo.sign(digest, secretKey, { context });
      if (!algo.verify(signature, digest, publicKey, { context })) throw Error();
      return signature;
    },
    close() { secretKey.fill(0); },
  };
}

async function perform({ action, password, type, file, tx, privateKey, session }) {
  if (!['create', 'restore', 'sign', 'import', 'reveal', 'backup'].includes(action)) throw Error();
  let scheme, seed, key;
  try {
    if (action === 'import') {
      ({ scheme, seed } = parsePrivateKey(privateKey));
    } else {
      scheme = schemeFor(type);
      seed = action === 'create' ? random(scheme.seed) : await decrypt(file, scheme, password, session);
    }
    key = await expand(scheme, seed);
    const address = addressFor(scheme, key.publicKey);
    if (action === 'create') return { file: await encrypt(seed, scheme, address, password) };
    if (action === 'import') {
      // The encrypted session and its non-exportable key live only in this tab.
      // They are separate from the public descriptor and any downloadable file.
      const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      return { file: { type: scheme.type, address },
        session: { key: wrappingKey, ...await seal(seed, scheme, address, wrappingKey) } };
    }
    if (address !== file.address) throw Error();
    if (action === 'restore') return { address };
    if (action === 'reveal') return { privateKey: privateKeyText(scheme, seed) };
    if (action === 'backup' && session) return { file: await encrypt(seed, scheme, address, password) };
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
    const result = await perform(data);
    self.postMessage({ result });
  } catch {
    // Never stringify cryptographic exceptions or user input.
    self.postMessage({ failed: true });
  } finally {
    self.close();
  }
};
