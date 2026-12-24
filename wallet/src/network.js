import { concat, getAddress, getCreateAddress, isHexString, keccak256, parseEther, toQuantity, ZeroAddress } from 'ethers';
import { CHAIN, CHAIN_HEX, GENESIS, GAS_PRICE, MAX_GAS, EXPLORER, LOCAL_TRIAL, RPC, schemeFor, transferGas } from './protocol.js';
import { ACCOUNT_CODE, frameHash, KEY_SLOT, registration, SET_KEY_GAS, SET_KEY_PROFILE } from './set-key.js';

export class Notice extends Error {}

let sequence = 0;
export async function rpc(method, params = []) {
  const id = ++sequence;
  let reply;
  try {
    const response = await fetch(RPC, {
      method: 'POST', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method, params, id }),
      signal: AbortSignal.timeout(20000),
    });
    if (!response.ok) throw Error();
    reply = await response.json();
    if (reply.id !== id || reply.jsonrpc !== '2.0') throw Error();
  } catch {
    throw new Notice('The testnet RPC is unavailable. Check your connection and try again.');
  }
  if (reply.error || !('result' in reply)) {
    const message = String(reply.error?.message).toLowerCase();
    if (/insufficient|exceeds allowance|not enough funds/.test(message)) throw new Notice('You need more test BFT for the amount and gas.');
    if (message.includes('nonce')) throw new Notice('The transaction count changed. Refresh and review the transaction again.');
    if (message.includes('set-key')) throw new Notice('The key or approval is no longer valid. Reopen your backup and check the account.');
    if (/revert|invalid opcode/.test(message)) throw new Notice('Contract execution reverted. Check the input and BFT amount.');
    if (/underpriced|gas price|fee cap/.test(message)) throw new Notice('The gas price changed. Review the fee again.');
    if (method === 'eth_estimateGas') throw new Notice('Gas estimation failed. Check your balance, destination and contract data.');
    throw new Notice('The testnet could not process this request. Check the transaction in Explorer.');
  }
  return reply.result;
}

function quantity(value, bits = 256) {
  if (typeof value !== 'string' || !/^0x(0|[1-9a-f][0-9a-f]*)$/i.test(value) || value.length > bits / 4 + 2) {
    throw new Notice('Unexpected data from the network.');
  }
  return BigInt(value);
}

export async function network(call = rpc) {
  const id = await call('eth_chainId', []);
  if (quantity(id, 64) !== BigInt(CHAIN)) throw new Notice('Wrong network. Select PQ-CypherBFT testnet.');
  const genesis = await call('eth_getBlockByNumber', ['0x0', false]);
  if (genesis?.hash?.toLowerCase() !== GENESIS) throw new Notice('Genesis mismatch. Sending is disabled on this network.');
}

export async function status() {
  await network();
  return quantity(await rpc('eth_blockNumber'), 64);
}

export async function balance(address) {
  return quantity(await rpc('eth_getBalance', [getAddress(address), 'latest']));
}

export function asAddress(input) {
  try {
    if (!/^0x[0-9a-fA-F]{40}$/.test(input)) throw Error();
    const a = getAddress(input);
    if (a === ZeroAddress) throw Error();
    return a;
  } catch { throw new Notice('Enter a valid, nonzero 0x address. Check the address checksum.'); }
}

export function asAmount(input, allowZero = false) {
  if (!/^(?:0|[1-9][0-9]{0,59})(?:\.[0-9]{1,18})?$/.test(input)) {
    throw new Notice('Enter a BFT amount with up to 18 decimals.');
  }
  const value = parseEther(input);
  if ((!allowZero && value === 0n) || value >= (1n << 256n)) throw new Notice('Enter a valid BFT amount.');
  return value;
}

function dataBytes(input) {
  if (!isHexString(input, true)) throw new Notice('Enter complete bytes in 0x-prefixed hexadecimal.');
  return (input.length - 2) / 2;
}

async function transactionCount(from) {
  return quantity(await rpc('eth_getTransactionCount', [from, 'pending']), 64);
}

function requireProfile(header, initial = false) {
  if (header?.setKeyProfile !== SET_KEY_PROFILE || (initial && header.metaMaskSetKey !== true)) {
    throw new Notice(initial ? 'This network has not enabled the MetaMask migration trial. Your address is unchanged.' :
      'This network does not support this Set-key backup. Check your testnet connection.');
  }
  return toQuantity(quantity(header.number, 64));
}

// Pin code and both words to one confirmed height. Never infer ownership
// from an address in a backup, a pending transaction or a receipt alone.
export async function registered(file) {
  await network();
  const at = requireProfile(await rpc('eth_getBlockByNumber', ['latest', false]));
  const address = asAddress(file.address);
  const code = await rpc('eth_getCode', [address, at]);
  if (code === '0x') return false;
  if (code === ACCOUNT_CODE) {
    const words = await Promise.all([KEY_SLOT, KEY_SLOT + 1n].map(slot =>
      rpc('eth_getStorageAt', [address, toQuantity(slot), at])));
    if (words.every(word => isHexString(word, 32)) && concat(words) === file.binding) return true;
  }
  throw new Notice('This backup does not match the current signing key. Open the backup registered to this address.');
}

function gasPrice(header) {
  const base = header.baseFeePerGas ? quantity(header.baseFeePerGas) : 0n;
  return base > GAS_PRICE ? base * 2n : GAS_PRICE;
}

export async function prepare(file, action, values) {
  if (file.binding) {
    if (action === 'deploy') throw new Notice('Set-key accounts support sends and calls only in this trial.');
    if (!(await registered(file))) throw new Notice('Finish registering your PQ key before sending.');
  }
  const from = asAddress(file.address);
  const to = action === 'deploy' ? null : asAddress(values.to.trim());
  const value = asAmount(values.amount.trim() || '0', action !== 'send');
  const data = action === 'send' ? '0x' : values.data.trim() || '0x';
  const size = dataBytes(data);
  const scheme = schemeFor(file.type);
  if (action === 'deploy' && (!size || size > 49152)) throw new Notice('Enter 1 to 49,152 bytes of contract creation code.');
  if (size + scheme.pub + scheme.sig > 65536) throw new Notice('The transaction exceeds the testnet size limit.');
  await network();
  const [nonce, funds, latest, code] = await Promise.all([
    transactionCount(from), balance(from), rpc('eth_getBlockByNumber', ['latest', false]),
    to ? rpc('eth_getCode', [to, 'latest']) : null,
  ]);
  const keyed = code === ACCOUNT_CODE && latest.setKeyProfile === SET_KEY_PROFILE;
  if (action === 'send' && code !== '0x' && !keyed) throw new Notice('The destination has contract code. Use Contracts → Execute to review a payable call.');
  if (action === 'call' && (code === '0x' || keyed)) throw new Notice('No contract code was found at this address.');
  const price = action === 'send' ? GAS_PRICE : gasPrice(latest);
  const minimum = action === 'send' ? transferGas(scheme) : 21000n;
  if (funds < value + minimum * price) throw new Notice('You need more test BFT for the amount and gas.');
  const call = { from, to, pqType: toQuantity(scheme.type), gasPrice: toQuantity(price), value: toQuantity(value), data };
  const estimate = quantity(await rpc('eth_estimateGas', [call]), 64);
  if (action === 'send' && estimate !== minimum) throw new Notice('This transfer does not match the fixed fee. Check the destination and network.');
  if (estimate < 21000n || estimate > MAX_GAS) throw new Notice('The gas estimate is outside the testnet limit.');
  // A buffer for state changes is only a limit. The receipt gives the actual fee.
  const ceiling = quantity(latest.gasLimit, 64);
  const buffered = action === 'send' ? estimate : estimate * 11n / 10n;
  const gas = [buffered, MAX_GAS, ceiling, (funds - value) / price].reduce((a,b) => a < b ? a : b);
  if (gas < estimate) throw new Notice('Insufficient test BFT or block capacity for this transaction.');
  const tx = { from, to, value, data, price, gas, nonce, chainId: CHAIN, genesis: GENESIS };
  return { action, tx, created: to === null ? getCreateAddress({ from, nonce }) : null };
}

export async function readContract(from, address, input) {
  const to = asAddress(address.trim());
  const data = input.trim() || '0x';
  if (dataBytes(data) > 65536) throw new Notice('The call is too large.');
  await network();
  if (await rpc('eth_getCode', [to, 'latest']) === '0x') throw new Notice('No contract code was found at this address.');
  const result = await rpc('eth_call', [{ from, to, data }, 'latest']);
  dataBytes(result);
  return result;
}

export async function recheck(tx, file) {
  await network();
  if (file?.binding && !(await registered(file))) throw new Notice('This address no longer has the expected PQ key.');
  if (await transactionCount(tx.from) !== tx.nonce) throw new Notice('Nonce changed. Go back and review the transaction again.');
}

export async function broadcast(signed) {
  const expected = signed.raw.startsWith('0x06') ? frameHash(signed.raw) : keccak256(signed.raw);
  if (!isHexString(signed.hash, 32) || expected !== signed.hash) throw new Notice('Local transaction check failed.');
  const hash = await rpc('eth_sendRawTransaction', [signed.raw]);
  if (hash !== signed.hash) throw new Notice('The returned transaction hash does not match. Check Explorer before retrying.');
}

export async function receipt(record) {
  const r = await rpc('eth_getTransactionReceipt', [record.hash]);
  if (r === null) return null;
  if (r.transactionHash !== record.hash || asAddress(r.from) !== record.from ||
     (r.to ? asAddress(r.to) : null) !== record.to || !['0x0', '0x1'].includes(r.status)) {
    throw new Notice('Inconsistent receipt. Verify the transaction in Explorer.');
  }
  if (r.status === '0x1' && record.created && asAddress(r.contractAddress) !== record.created) {
    throw new Notice('The contract address does not match the transaction.');
  }
  return { success: r.status === '0x1', block: quantity(r.blockNumber,64),
    fee: quantity(r.gasUsed,64) * quantity(r.effectiveGasPrice) };
}

// Never ask MetaMask for a secret or a signature over arbitrary data.
let provider;
window.addEventListener('eip6963:announceProvider', e => {
  if (e.detail?.info?.rdns === 'io.metamask' && e.detail.provider?.request) provider ??= e.detail.provider;
});
window.dispatchEvent(new Event('eip6963:requestProvider'));

function metamask() {
  const p = provider ?? window.ethereum?.providers?.find(wallet => wallet.isMetaMask) ??
    (window.ethereum?.isMetaMask ? window.ethereum : null);
  if (!p?.request) throw new Notice('Open this page in the MetaMask browser or install the MetaMask extension.');
  return p;
}

async function request(method, params = []) {
  try { return await metamask().request({ method, params }); }
  catch (error) {
    if (error instanceof Notice) throw error;
    if (error.code === 4001) throw new Notice('MetaMask request cancelled.');
    if (error.code === 4100) throw new Notice('Allow this account on PQ-CypherBFT testnet in MetaMask’s site permissions, then try again.');
    if (error.code === 4902 && method === 'wallet_switchEthereumChain') {
      await request('wallet_addEthereumChain', [{ chainId: CHAIN_HEX, chainName: 'PQ-CypherBFT testnet',
        nativeCurrency: { name: 'BFT', symbol: 'BFT', decimals: 18 }, rpcUrls: [RPC],
        ...(LOCAL_TRIAL ? {} : { blockExplorerUrls: [EXPLORER] }) }]);
      return;
    }
    throw new Notice('MetaMask could not complete the request. Check your account and network.');
  }
}

export async function connectMeta() {
  // MetaMask grants signing access per network. Adding a chain after
  // connecting can leave the account visible but unable to sign on it.
  if (quantity(await request('eth_chainId')) !== BigInt(CHAIN)) {
    await request('wallet_switchEthereumChain', [{ chainId: CHAIN_HEX }]);
  }
  const [account] = await request('eth_requestAccounts');
  await network(request);
  return asAddress(account);
}

async function trialHeader() {
  await network();
  const header = await rpc('eth_getBlockByNumber', ['latest', false]);
  requireProfile(header, true);
  return header;
}

export async function connectForMigration(expected) {
  // Detect unsupported networks before asking MetaMask for any permission.
  await trialHeader();
  const from = await connectMeta();
  if (expected && expected !== from) throw new Notice('Select the MetaMask account shown on this backup.');
  await checkOwner(from);
  return migrationTx(from);
}

async function checkOwner(from) {
  await network(request);
  // The trial and public nodes may have the same chain ID and genesis.
  requireProfile(await request('eth_getBlockByNumber', ['latest', false]), true);
  const [active] = await request('eth_accounts');
  if (asAddress(active) !== from) throw new Notice('MetaMask account changed. Switch back to the address shown here.');
}

const now = () => BigInt(Math.floor(Date.now() / 1000));

export async function migrationTx(from, previous) {
  const latest = await trialHeader();
  const at = requireProfile(latest, true);
  const [code, nonce, pending, funds] = await Promise.all([
    rpc('eth_getCode', [from, at]), rpc('eth_getTransactionCount', [from, at]), transactionCount(from), balance(from),
  ]);
  if (code === ACCOUNT_CODE) throw new Notice('This address already uses a PQ key. Restore its backup to open it.');
  if (code !== '0x') throw new Notice('Only an account without contract code or an existing delegation can migrate.');
  if (quantity(nonce, 64) !== pending) throw new Notice('Wait for pending transactions to confirm before migrating.');
  const price = gasPrice(latest);
  if (funds < SET_KEY_GAS * price) throw new Notice('You need more test BFT at this address to pay for registration.');
  if (quantity(latest.gasLimit, 64) < SET_KEY_GAS) throw new Notice('The block gas limit is too low for registration.');
  const validUntil = previous?.validUntil ?? now() + 900n;
  if (validUntil <= now() || validUntil <= quantity(latest.timestamp, 64)) throw new Notice('Approval expired. Review the fee and deadline again.');
  if (previous && (previous.from !== from || previous.nonce !== pending || previous.price !== price)) {
    throw new Notice('The nonce or fee changed. Review registration again.');
  }
  return { from, to: from, value: 0n, data: '0x', price, gas: SET_KEY_GAS, nonce: pending, chainId: CHAIN, genesis: GENESIS, validUntil };
}

// Exactly one initial authorization. No personal_sign, eth_sign, separate
// funding transaction, or ECDSA fallback on subsequent PQ payments.
export async function approveRegistration(file, tx, pq, checkSession = () => {}) {
  const approval = registration(file, tx, pq);
  const check = () => Promise.all([checkOwner(file.address), migrationTx(file.address, tx)]);
  await check();
  checkSession();
  const response = await request('eth_signTypedData_v4', [file.address, JSON.stringify(approval.typedData)]);
  await check();
  try { return approval.complete(response); }
  catch { throw new Notice('MetaMask signed with an unexpected key or returned an invalid approval. Nothing was sent.'); }
}

export async function fundMeta(from, to, amount, checkSession = () => {}) {
  const value = asAmount(amount.trim());
  await Promise.all([network(),network(request)]);
  const [active] = await request('eth_accounts');
  if (asAddress(active) !== from) throw new Notice('MetaMask account changed. Reconnect before sending.');
  if (from === to) throw new Notice('Select a different account to fund this wallet.');
  if (await rpc('eth_getCode', [from, 'latest']) === ACCOUNT_CODE) throw new Notice('Use the registered PQ wallet to send from this address.');
  const target = await rpc('eth_getCode', [to, 'latest']);
  const transfer = { from, to: asAddress(to), value: toQuantity(value) };
  const gas = 21000n, price = GAS_PRICE;
  if (target === ACCOUNT_CODE) {
    requireProfile(await rpc('eth_getBlockByNumber', ['latest', false]));
  } else if (target !== '0x') throw new Notice('This address now has contract code. Check it before sending.');
  if (await balance(from) < value + gas * price) throw new Notice('Not enough test BFT in MetaMask to cover the amount and fee.');
  checkSession();
  const hash = await request('eth_sendTransaction', [{ ...transfer, chainId: CHAIN_HEX, gas: toQuantity(gas), gasPrice: toQuantity(price) }]);
  if (!isHexString(hash, 32)) throw new Notice('MetaMask did not return a transaction hash.');
  return { hash, from, to, value, action: 'fund' };
}
