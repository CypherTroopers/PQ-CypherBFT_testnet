// Network and wire constants are checked against the Go implementation in
// core/types/native_pq.go. A wallet only signs transactions for this testnet.
import { concat, encodeRlp, getAddress, getBytes, hexlify, keccak256, toBeHex, toUtf8Bytes } from 'ethers';

export const CHAIN = 1616666;
export const CHAIN_HEX = toBeHex(CHAIN);
export const GENESIS = '0x81051e5e7405480011901e5eb276123c9122bbc4d6b8f3ffcb8b939e906ae2b7';
export const RPC = 'https://rpc.funoncypherium.org/';
export const EXPLORER = 'https://exp.funoncypherium.org/';
export const GAS_PRICE = 1_000_000_000n;
export const MAX_GAS = 16_777_216n;
export const SCHEMES = Object.freeze([
  { name: 'ML-DSA-44', keyTag: 'MLDSA44', type: 0x44, domain: 'ML-DSA-44/v1', seed: 32, pub: 1312, sig: 2420, label: 'Lattice-based', detail: 'FIPS 204', symbol: 'lattice' },
  { name: 'SLH-DSA', keyTag: 'SLHDSA', type: 0x46, domain: 'SLH-DSA-SHA2-128s/v1', seed: 48, pub: 32, sig: 7856, label: 'Hash-based', detail: 'FIPS 205 · SHA2-128s', symbol: 'tree' },
  { name: 'LeanSPHINCS', keyTag: 'LEANSPHINCS', type: 0x45, domain: 'leanSPHINCS/0.25.0', seed: 32, pub: 40, sig: 6772, label: 'Hash-based', detail: 'Experimental', symbol: 'leaves' },
]);

export function schemeFor(type) {
  const scheme = SCHEMES.find(item => item.type === type);
  if (!scheme) throw new Error('Unsupported PQ wallet.');
  return scheme;
}

export function addressFor(scheme, publicKey) {
  if (publicKey.length !== scheme.pub || !publicKey.some(Boolean)) throw new Error('Invalid public key.');
  const prefix = toUtf8Bytes('Cypherium/EVM/native/address/' + scheme.domain);
  return getAddress('0x' + keccak256(concat([prefix, publicKey])).slice(-40));
}

function integer(n, bits) {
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
