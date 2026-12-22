import { getAddress, getCreateAddress, isHexString, keccak256, parseEther, toQuantity, ZeroAddress } from 'ethers';
import { CHAIN, CHAIN_HEX, GENESIS, GAS_PRICE, MAX_GAS, EXPLORER, RPC, schemeFor } from './protocol.js';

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

export async function prepare(file, action, values) {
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
  if (action === 'send' && code !== '0x') throw new Notice('The destination has contract code. Use Contracts → Execute to review a payable call.');
  if (action === 'call' && code === '0x') throw new Notice('No contract code was found at this address.');
  let price = GAS_PRICE;
  if (action !== 'send' && latest.baseFeePerGas) {
    const base = quantity(latest.baseFeePerGas);
    if (base > price) price = base * 2n;
  }
  if (funds < value + 21000n * price) throw new Notice('You need more test BFT for the amount and gas.');
  const call = { from, to, gasPrice: toQuantity(price), value: toQuantity(value), data };
  const estimate = quantity(await rpc('eth_estimateGas', [call]), 64);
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

export async function recheck(tx) {
  await network();
  if (await transactionCount(tx.from) !== tx.nonce) throw new Notice('Nonce changed. Go back and review the transaction again.');
}

export async function broadcast(signed) {
  if (!isHexString(signed.hash, 32) || keccak256(signed.raw) !== signed.hash) throw new Notice('Local transaction check failed.');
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
  if (!p?.request) throw new Notice('Open this page in the MetaMask browser or install the MetaMask extension to fund a wallet.');
  return p;
}

async function request(method, params = []) {
  try { return await metamask().request({ method, params }); }
  catch (error) {
    if (error instanceof Notice) throw error;
    if (error.code === 4001) throw new Notice('MetaMask request cancelled.');
    if (error.code === 4902 && method === 'wallet_switchEthereumChain') {
      await request('wallet_addEthereumChain', [{ chainId: CHAIN_HEX, chainName: 'PQ-CypherBFT testnet',
        nativeCurrency: { name: 'BFT', symbol: 'BFT', decimals: 18 }, rpcUrls: [RPC], blockExplorerUrls: [EXPLORER] }]);
      return;
    }
    throw new Notice('MetaMask could not complete the request. Check your account and network.');
  }
}

export async function connectMeta() {
  const [account] = await request('eth_requestAccounts');
  if (quantity(await request('eth_chainId')) !== BigInt(CHAIN)) {
    await request('wallet_switchEthereumChain', [{ chainId: CHAIN_HEX }]);
  }
  await network(request);
  return asAddress(account);
}

export async function fundMeta(from, to, amount) {
  const value = asAmount(amount.trim());
  await Promise.all([network(),network(request)]);
  const [active] = await request('eth_accounts');
  if (asAddress(active) !== from) throw new Notice('MetaMask account changed. Reconnect before sending.');
  if (await balance(from) < value + 21000n * GAS_PRICE) throw new Notice('Not enough test BFT in MetaMask to cover the amount and fee.');
  const hash = await request('eth_sendTransaction', [{ from, to: asAddress(to), value: toQuantity(value),
    chainId: CHAIN_HEX, gas: '0x5208', gasPrice: toQuantity(GAS_PRICE) }]);
  if (!isHexString(hash, 32)) throw new Notice('MetaMask did not return a transaction hash.');
  return { hash, from, to, value, action: 'fund' };
}
