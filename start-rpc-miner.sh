#!/usr/bin/env bash
# Start the same miner with a loopback HTTP backend and a restricted RPC gateway.
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if (( $# == 0 )); then
    source ./start-miner.sh
    start_miner_pm2 cypher-rpc-miner ./start-rpc-miner.sh --pm2
fi
[[ $# == 1 && $1 == --pm2 && -n ${pm_id:-} ]] ||
    { echo "Usage: ./start-rpc-miner.sh" >&2; exit 1; }

# Recheck the snapshot and the pinned public files on PM2 restarts.
./start.sh --setup-only
data=${CYPHER_DATADIR:?Missing PM2 data directory}
ip=${NODE_IP:?Missing PM2 node IP}
bootnodes=$(awk -F '"' '$2 ~ /^enode:/ {print $2}' "$data/peers.toml" | paste -sd, -)
[[ -n "$bootnodes" ]] || { echo "No publicTestNet bootnodes found." >&2; exit 1; }

# Keep the gateway in this script. It only forwards to the local HTTP API.
node --input-type=commonjs - "$$" "$ip" <<'GATEWAY' &
'use strict';

// Public 161666 RPC. The miner and its gateway share a PM2 entry.
// Forward reconstructed, explicitly allowed JSON-RPC requests to loopback.
// Do not use the privileged IPC socket or pass through client HTTP headers.
const http = require('node:http');
const {setTimeout: delay} = require('node:timers/promises');

const publicIP = '0.0.0.0';
const publicPort = 8000;
const hosts = new Set([process.argv[3] + ':8000', '127.0.0.1:8000', 'localhost:8000', 'localhost']);
const maxInput = 1024 * 1024;
const maxOutput = 12 * 1024 * 1024;
const maxBatch = 20;
const allowed = new Set([
  'web3_clientVersion', 'web3_sha3', 'net_version', 'net_listening', 'net_peerCount',
  'eth_chainId', 'eth_protocolVersion', 'eth_syncing', 'eth_blockNumber',
  'eth_keyBlockNumber', 'eth_getKeyBlockByNumber', 'eth_getKeyBlockByHash',
  'eth_gasPrice', 'eth_feeHistory', 'eth_maxPriorityFeePerGas',
  'eth_call', 'eth_estimateGas', 'eth_getBalance', 'eth_getTransactionCount',
  'eth_getCode', 'eth_getStorageAt', 'eth_getLogs', 'eth_getTransactionReceipt',
  'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getTransactionByHash',
  'eth_getTransactionByBlockHashAndIndex', 'eth_getTransactionByBlockNumberAndIndex',
  'eth_getBlockTransactionCountByNumber', 'eth_getBlockTransactionCountByHash',
  'eth_sendRawTransaction'
]);

function logRangeOK(filter) {
  if (!filter || typeof filter !== 'object' || Array.isArray(filter)) return false;
  const keys = ['fromBlock', 'toBlock', 'blockHash', 'address', 'topics'];
  if (Object.keys(filter).some(key => !keys.includes(key))) return false;
  const from = filter.fromBlock ?? 'latest', to = filter.toBlock ?? 'latest';
  if (from === 'latest' && to === 'latest') return true;
  const height = x => typeof x === 'string' && /^0x[0-9a-f]{1,14}$/i.test(x);
  if (!height(from) || !height(to)) return false;
  const span = BigInt(to) - BigInt(from);
  return span >= 0n && span < 2048n;
}

function sanitize(msg) {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg) ||
      msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' ||
      !(msg.id === null || Number.isSafeInteger(msg.id) ||
        (typeof msg.id === 'string' && msg.id.length <= 256))) {
    return error(null, -32600, 'Invalid Request');
  }
  const {id, method, params = []} = msg;
  if (!allowed.has(method)) return error(id, -32601, 'Method not available');
  if (!Array.isArray(params) ||
      (method === 'eth_sendRawTransaction' &&
       (params.length !== 1 || typeof params[0] !== 'string' ||
        params[0].length % 2 !== 0 || !/^0x[0-9a-f]+$/i.test(params[0]))) ||
      (method === 'eth_getLogs' && !logRangeOK(params[0]))) {
    return error(id, -32602, 'Invalid parameters or log range');
  }
  return {jsonrpc: '2.0', id, method, params};
}

function error(id, code, message) {
  return {jsonrpc: '2.0', id, error: {code, message}};
}

async function forward(payload, signal) {
  const response = await fetch('http://127.0.0.1:18545/', {
    method: 'POST', redirect: 'error', signal,
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error('RPC unavailable');
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > maxOutput) throw new Error('RPC response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

function createServer(send = forward) {
  const clients = new Map();
  let active = 0;
  function admit(ip, count) {
    const now = Date.now();
    const bucket = clients.get(ip) || {time: now, tokens: 60};
    bucket.tokens = Math.min(60, bucket.tokens + Math.max(0, now - bucket.time) / 50);
    bucket.time = now;
    if (!clients.has(ip) && clients.size >= 4096) clients.delete(clients.keys().next().value);
    clients.set(ip, bucket);
    if (bucket.tokens < count) return false;
    bucket.tokens -= count;
    return true;
  }

  const server = http.createServer({
    requestTimeout: 10000, headersTimeout: 5000, keepAliveTimeout: 5000,
    connectionsCheckingInterval: 1000, maxHeaderSize: 16384
  }, async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json');
    const fail = status => { res.writeHead(status, {Connection: 'close'}); res.end(); };
    if (req.url !== '/' || !hosts.has(req.headers.host)) return fail(403);
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    if (req.method !== 'POST') return fail(405);
    if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '') ||
        req.headers['content-encoding']) return fail(415);
    if (Number(req.headers['content-length']) > maxInput) return fail(413);
    const ip = req.socket.remoteAddress;
    if (active >= 24 || !admit(ip, 1)) return fail(429);
    active++;
    const abort = new AbortController();
    res.once('close', () => abort.abort());
    try {
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > maxInput) return fail(413);
        chunks.push(chunk);
      }
      let payload;
      try { payload = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { return res.end(JSON.stringify(error(null, -32700, 'Parse error'))); }
      const batch = Array.isArray(payload);
      const messages = batch ? payload : [payload];
      if (!messages.length || messages.length > maxBatch) {
        return res.end(JSON.stringify(error(null, -32600, 'Expected 1 to 20 requests')));
      }
      if (!admit(ip, messages.length - 1)) return fail(429);
      const checked = messages.map(sanitize);
      const valid = checked.filter(m => !m.error);
      const rejected = checked.filter(m => m.error);
      if (!valid.length) return res.end(JSON.stringify(batch ? rejected : rejected[0]));
      const signal = AbortSignal.any([abort.signal, AbortSignal.timeout(15000)]);
      const answer = await send(batch ? valid : valid[0], signal);
      // Preserve precise numeric values from the node, even in a mixed batch.
      if (!rejected.length) return res.end(answer);
      if (!answer.startsWith('[') || !answer.endsWith(']')) return fail(502);
      res.end('[' + [answer.slice(1, -1), ...rejected.map(m => JSON.stringify(m))].filter(Boolean).join(',') + ']');
    } catch {
      if (!res.destroyed && !res.headersSent) fail(502);
    } finally { active--; }
  });
  server.maxConnections = 128;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(20000, socket => socket.destroy());
  return server;
}

// Bash execs cypher with the same PID. Do not outlive that process or
// expose an unrelated service if the loopback port belongs to another chain.
async function main(parent) {
  const stopped = () => !Number.isSafeInteger(parent) || parent <= 1 || process.ppid !== parent;
  const server = createServer(async (payload, signal) => {
    if (stopped()) throw new Error('Node stopped');
    return forward(payload, signal);
  });
  const stop = () => { server.close(); server.closeAllConnections(); process.exit(0); };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  setInterval(() => { if (stopped()) stop(); }, 500).unref();
  const query = async method => {
    const reply = await forward({jsonrpc:'2.0', id:1, method, params:[]}, AbortSignal.timeout(3000));
    return JSON.parse(reply).result;
  };
  let attempts = 0;
  while (!stopped()) {
    try {
      if (Number(await query('eth_chainId')) !== 161666 || await query('net_version') !== '161666') {
        throw new Error('Wrong chain');
      }
      if (stopped()) return;
      server.once('error', e => { console.error('Public RPC listener failed:', e.code); process.exit(1); });
      server.listen(publicPort, publicIP, () => console.log('Public 161666 RPC listening on ' + publicIP + ':' + publicPort));
      return;
    } catch {
      if (++attempts % 30 === 0) console.warn('Public RPC waiting for the local node on network 161666');
      await delay(1000);
    }
  }
}

main(Number(process.argv[2]));
GATEWAY

exec ./build/bin/cypher \
    --networkid 161666 --datadir "$data" \
    --forkcommittee "$data/committee.json" --config "$data/peers.toml" \
    --bootnodes "$bootnodes" --nat "extip:$ip" \
    --port 6000 --rnetport 7102 \
    --syncmode full --gcmode archive --cache 512 \
    --miner.threads 1 --verbosity 4 --metrics \
    --http --http.addr 127.0.0.1 --http.port 18545 \
    --http.api eth,net,web3 --http.vhosts localhost --rpc.gascap 50000000
