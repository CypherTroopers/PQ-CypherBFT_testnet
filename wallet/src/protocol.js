// Network and wire constants are checked against the Go implementation in
// core/types/native_pq.go. A wallet only signs transactions for this testnet.
import { concat, encodeRlp, getAddress, getBytes, hexlify, keccak256, toBeHex, toUtf8Bytes } from 'ethers';

export const CHAIN = 1616666;
export const CHAIN_HEX = toBeHex(CHAIN);
export const GENESIS = '0x37e47ab6507ce3b92a615a77fee4da0c45c6886ea053780d01d3d8c60218defd';
export const LOCAL_TRIAL = typeof TRIAL_RPC !== 'undefined' && !!TRIAL_RPC;
export const RPC = LOCAL_TRIAL ? TRIAL_RPC : 'https://rpc.funoncypherium.org/';
export const EXPLORER = 'https://exp.funoncypherium.org/';
export const GAS_PRICE = 1_000_000_000n;
export const MAX_GAS = 16_777_216n;
export const SCHEMES = Object.freeze([
  { name: 'ML-DSA-44', keyTag: 'MLDSA44', type: 0x44, domain: 'ML-DSA-44/v1', seed: 32, pub: 1312, sig: 2420, label: 'Lattice-based', detail: 'FIPS 204', symbol: 'lattice' },
  { name: 'ML-DSA-65', keyTag: 'MLDSA65', type: 0x4c, domain: 'ML-DSA-65/v1', seed: 32, pub: 1952, sig: 3309, label: 'Lattice-based', detail: 'FIPS 204', symbol: 'lattice' },
  { name: 'ML-DSA-87', keyTag: 'MLDSA87', type: 0x4d, domain: 'ML-DSA-87/v1', seed: 32, pub: 2592, sig: 4627, label: 'Lattice-based', detail: 'FIPS 204', symbol: 'lattice' },
  { name: 'SLH-DSA', keyTag: 'SLHDSA', type: 0x46, domain: 'SLH-DSA-SHA2-128s/v1', seed: 48, pub: 32, sig: 7856, label: 'Hash-based', detail: 'FIPS 205 · SHA2-128s', symbol: 'tree' },
  // Keep the address domain in sync with NativePQAddress across leanVM upgrades.
  { name: 'LeanSPHINCS', keyTag: 'LEANSPHINCS', type: 0x45, domain: 'leanSPHINCS/0.25.0', seed: 32, pub: 40, sig: 6772, label: 'Hash-based', detail: 'Experimental', symbol: 'leaves' },
  { name: 'Falcon-512', keyTag: 'FALCON512', type: 0x47, domain: 'Falcon-padded-512/v1', oqs: 'Falcon-padded-512', seed: 48, pub: 897, sig: 666, label: 'Padded', detail: 'Experimental', symbol: 'feather' },
  { name: 'Falcon-1024', keyTag: 'FALCON1024', type: 0x48, domain: 'Falcon-padded-1024/v1', oqs: 'Falcon-padded-1024', seed: 48, pub: 1793, sig: 1280, label: 'Padded', detail: 'Experimental', symbol: 'feather' },
  { name: 'MAYO-1', keyTag: 'MAYO1', type: 0x49, domain: 'MAYO-1/round3/v1', oqs: 'MAYO-1', seed: 48, pub: 1456, sig: 464, label: 'Round 3', detail: 'Experimental', symbol: 'grid' },
  { name: 'SQIsign Level I', keyTag: 'SQISIGN1', type: 0x4a, domain: 'SQIsign-p324-3/v3', oqs: 'SQIsign-p324-3', seed: 48, pub: 83, sig: 200, label: 'p324-3', detail: 'Experimental', symbol: 'nodes' },
  { name: 'SQIsign Level V', keyTag: 'SQISIGN5', type: 0x4b, domain: 'SQIsign-p664-17/v3', oqs: 'SQIsign-p664-17', seed: 48, pub: 169, sig: 406, label: 'p664-17', detail: 'Experimental', symbol: 'nodes' },
]);

export function schemeFor(type) {
  const scheme = SCHEMES.find(item => item.type === type);
  if (!scheme) throw new Error('Unsupported PQ wallet.');
  return scheme;
}

// Match core/types.TransferGas. Use the fixed reference envelope, never the
// length of the live transaction, which varies with amount and nonce.
export function transferGas(scheme) {
  const rlpSize = n => n + (n < 56 ? 1 : n < 256 ? 2 : 3);
  const bytes = 48 + rlpSize(scheme.pub) + rlpSize(scheme.sig);
  return (21_000n * BigInt(bytes) + 111n) / 112n;
}

export function addressFor(scheme, publicKey) {
  if (publicKey.length !== scheme.pub || !publicKey.some(Boolean)) throw new Error('Invalid public key.');
  const prefix = toUtf8Bytes('Cypherium/EVM/native/address/' + scheme.domain);
  return getAddress('0x' + keccak256(concat([prefix, publicKey])).slice(-40));
}

export function integer(n, bits) {
  const i = BigInt(n);
  if (i < 0n || i >= 1n << BigInt(bits)) throw new Error('Transaction field out of range.');
  return i === 0n ? '0x' : toBeHex(i);
}

// The type byte is outside the RLP list both for hashing and transmission.
export function envelope(scheme, tx, publicKey) {
  if (tx.chainId !== CHAIN || tx.genesis !== GENESIS || tx.from !== addressFor(scheme, publicKey) ||
      tx.gas < 21000n || tx.gas > MAX_GAS || tx.price <= 0n ||
      (tx.to === null && tx.data === '0x')) throw new Error('Invalid transaction request.');
  const fields = [integer(CHAIN, 64), integer(tx.nonce, 64), integer(tx.price, 256),
    integer(tx.gas, 64), tx.to === null ? '0x' : getAddress(tx.to), integer(tx.value, 256),
    hexlify(tx.data), hexlify(publicKey)];
  const encode = list => concat([toBeHex(scheme.type), encodeRlp(list)]);
  const digest = getBytes(keccak256(encode(fields)));
  return {
    digest,
    finish(signature) {
      if (signature.length !== scheme.sig) throw new Error('Signature length mismatch.');
      const raw = encode([...fields, hexlify(signature)]);
      if ((raw.length - 2) / 2 > 64 * 1024) throw new Error('Transaction too large.');
      return { raw, hash: keccak256(raw) };
    },
  };
}
