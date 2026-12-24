// Restricted Newchain profile. Keep the two layouts in sync with core/types/set_key.go.
import { shake256 } from '@noble/hashes/sha3.js';
import { concat, dataLength, dataSlice, decodeRlp, encodeRlp, getAddress, getBytes, hexlify,
  keccak256, Signature, toBeHex, toUtf8Bytes, verifyTypedData, zeroPadBytes, zeroPadValue } from 'ethers';
import { CHAIN, GENESIS, integer, MAX_GAS, schemeFor } from './protocol.js';

export const SET_KEY_PROFILE = 'newchain-set-key-v1';
export const SET_KEY_GAS = 80000n;
export const ACCOUNT_CODE = concat(['0xef0101', toBeHex(0x8141, 20)]);
export const KEY_SLOT = 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500n;
const METAMASK = getAddress(toBeHex(0x81b1, 20));
const LEAN = 0x45;
const zeroes = n => new Uint8Array(n);

function claim(scheme, pub) {
  if (pub.length !== scheme.pub || !pub.some(Boolean)) throw Error('Invalid public key.');
  const verifier = toBeHex(scheme.type === LEAN ? 0x81a3 : 0x8200 + scheme.type, 20);
  const id = pub.length > 43 ? keccak256(pub) : hexlify(pub);
  return { verifier, id };
}

// This is exactly the two words written by the testnet. The owner is not
// re-derived from the new public key. The encrypted backup binds both.
export function keyBinding(scheme, pub) {
  const { verifier, id } = claim(scheme, pub);
  return zeroPadBytes(concat([verifier, toBeHex(dataLength(id)), id]), 64);
}

function proof(target, key, width, limit, data) {
  return ['0x03', '0x', target, [toBeHex(limit), '0x'], '0x',
    concat([toBeHex(dataLength(key)), toBeHex(width), key, zeroes(width), data])];
}

const encode = body => concat(['0x06', encodeRlp(body)]);

// EIP-8141 elides only the proof bytes, preserving their lengths and claims.
// Both signatures and the returned transaction ID commit to the same frames.
function wideHash(body) {
  const signed = body.slice();
  signed[4] = body[4].map(f => {
    if (f[0] !== '0x03') return f;
    const d = getBytes(f[5]);
    const end = 2 + d[0] + d[1];
    return [f[0], '0x40', f[2], f[3], f[4], concat([d.slice(0, end), toBeHex(d.length - end, 4)])];
  });
  return shake256(getBytes(encode(signed)), { dkLen: 40 });
}

export function frameHash(raw) {
  if (raw.slice(0, 4) !== '0x06') throw Error('Wrong transaction type.');
  return dataSlice(wideHash(decodeRlp(dataSlice(raw, 1))), 0, 32);
}

function frames(scheme, tx, pub, register, signature, approval) {
  const { from, to, gas, price, value, nonce, data, validUntil } = tx;
  if (tx.chainId !== CHAIN || tx.genesis !== GENESIS || getAddress(from) !== from ||
      nonce >= (1n << 64n) - 1n || gas < 21000n || gas > MAX_GAS || price <= 0n ||
      !to || getAddress(to) !== to || dataLength(signature) !== scheme.sig) throw Error();
  const { verifier, id } = claim(scheme, pub);
  const list = [];
  if (register) {
    if (to !== from || value !== 0n || data !== '0x' || gas !== SET_KEY_GAS ||
        typeof validUntil !== 'bigint' || validUntil <= 0n || dataLength(approval) !== 65) throw Error();
    list.push(proof(METAMASK, concat([zeroPadValue(from, 32), toBeHex(validUntil, 8)]), 32, 3000, approval));
  } else if (validUntil !== undefined || (from === to && data !== '0x')) {
    throw Error();
  }
  list.push(proof(verifier, id, scheme.type === LEAN ? 40 : 32, 23500,
    pub.length > 43 ? concat([pub, signature]) : signature));
  list.push(['0x01', '0x03', '0x', [toBeHex(5000), '0x'], '0x', '0x']);
  list.push(['0x02', '0x', register ? '0x' : to, [integer(gas, 64), '0x'], integer(value, 256),
    register ? concat(['0x01', verifier, id]) : hexlify(data)]);
  return [toBeHex(CHAIN), [], integer(nonce, 64), from, list, [integer(gas * price, 128), integer(price, 128)], []];
}

function signedFrame(body) {
  const raw = encode(body);
  if (dataLength(raw) > 65536) throw Error('Transaction too large.');
  return { raw, hash: dataSlice(wideHash(body), 0, 32) };
}

// This part runs in the signing worker. On registration only a proof of
// possession leaves the worker. The ECDSA key stays inside MetaMask.
export function signFrame(scheme, tx, key, register) {
  const pub = key.publicKey;
  const wide = wideHash(frames(scheme, tx, pub, register, zeroes(scheme.sig), zeroes(65)));
  const signature = scheme.type === LEAN ? key.signWide(wide) :
    key.sign(getBytes(keccak256(concat([toUtf8Bytes('PQ-CypherBFT/SetKey/v1\0'), wide.slice(0, 32)]))));
  if (signature.length !== scheme.sig) throw Error();
  if (register) return { publicKey: hexlify(pub), signature: hexlify(signature) };
  return signedFrame(frames(scheme, tx, pub, false, signature));
}

// Construct the entire EIP-712 message locally. Never forward typed data
// supplied by a provider, JSON backup, pasted input or query string.
export function registration(file, tx, pq) {
  const scheme = schemeFor(file.type);
  const pub = getBytes(pq.publicKey);
  if (file.address !== tx.from || file.binding !== keyBinding(scheme, pub)) throw Error();
  const make = approval => frames(scheme, tx, pub, true, pq.signature, approval);
  const hash = dataSlice(wideHash(make(zeroes(65))), 0, 32);
  const domain = { name: 'PQ-CypherBFT testnet', version: '1', chainId: CHAIN, verifyingContract: METAMASK, salt: GENESIS };
  const fields = list => list.map(([name, type]) => ({ name, type }));
  const types = {
    EIP712Domain: fields([['name','string'], ['version','string'], ['chainId','uint256'],
      ['verifyingContract','address'], ['salt','bytes32']]),
    SetAccountKey: fields([['action','string'], ['account','address'], ['newSignature','string'],
      ['keyFingerprint','bytes32'], ['nonce','uint256'], ['maximumFeeWei','uint256'],
      ['validUntil','uint256'], ['frameHash','bytes32']]),
  };
  const message = {
    action: 'Replace my signing key and permanently disable ECDSA on this testnet',
    account: tx.from, newSignature: scheme.type === 0x46 ? 'SLH-DSA-SHA2-128s' : scheme.name,
    keyFingerprint: keccak256(pub), nonce: String(tx.nonce), maximumFeeWei: String(tx.gas * tx.price),
    validUntil: String(tx.validUntil), frameHash: hash,
  };
  return {
    typedData: { types, primaryType: 'SetAccountKey', domain, message },
    complete(response) {
      const sig = Signature.from(response);
      const owner = verifyTypedData(domain, { SetAccountKey: types.SetAccountKey }, message, sig);
      if (owner !== tx.from) throw Error();
      const signed = signedFrame(make(concat([toBeHex(sig.yParity), sig.r, sig.s])));
      if (signed.hash !== hash) throw Error();
      return signed;
    },
  };
}
