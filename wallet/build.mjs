import { build } from 'esbuild';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

const base = fileURLToPath(new URL('.', import.meta.url));
const out = resolve(base, '../build/bin/pq-wallet');
// An isolated trial may pin a local restricted RPC at build time. Never
// accept an RPC endpoint from a link, a wallet backup or browser storage.
const trialRPC = process.env.BFT_WALLET_TRIAL_RPC || '';
if (trialRPC) {
  const url = new URL(trialRPC);
  if (!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/$/.test(trialRPC) || url.href !== trialRPC) {
    throw new Error('BFT_WALLET_TRIAL_RPC must be http://127.0.0.1:PORT/ with an explicit local port.');
  }
}
const wasm = resolve(process.argv[2] || join(base, 'target/wasm32-unknown-unknown/release/cypher_leansphincs_wallet.wasm'));
const oqs = resolve(base, '../build/cache/liboqs-0.17.0');
const options = { absWorkingDir: base, bundle: true, minify: true, platform: 'browser', target: 'es2022',
  sourcemap: false, charset: 'utf8', legalComments: 'inline', write: false };
await mkdir(out, { recursive:true });
const worker = await build({ ...options, entryPoints:['src/signer.js'], plugins:[{
  name:'wallet-signatures', setup(b) {
    b.onResolve({filter:/^lean-wallet\.wasm$/}, () => ({ path: wasm, namespace:'wasm' }));
    b.onResolve({filter:/^oqs-wallet\.wasm$/}, () => ({ path: join(oqs, 'wallet/signatures.wasm'), namespace:'wasm' }));
    b.onLoad({filter:/.*/, namespace:'wasm'}, async ({ path }) => ({ contents:await readFile(path), loader:'binary' }));
  },
}] });
const signer = worker.outputFiles[0].contents;
const workerName = 'signer-' + createHash('sha256').update(signer).digest('hex').slice(0,16) + '.js';
await writeFile(join(out, workerName), signer);
const app = await build({ ...options, entryPoints:['src/app.js'], define: {
  SIGNER_FILE:JSON.stringify(workerName), TRIAL_RPC:JSON.stringify(trialRPC),
} });
await writeFile(join(out, 'wallet.js'), app.outputFiles[0].contents);
for (const name of ['wallet.css', 'mark.png']) {
  await copyFile(join(base,name),join(out,name));
}
await copyFile(join(base,'node_modules/@fontsource-variable/manrope/files/manrope-latin-wght-normal.woff2'),join(out,'manrope.woff2'));
// Pin exactly the bytes served to browsers. The worker keeps its own
// network-denying CSP. It is also covered by the signed release manifest.
let html = await readFile(join(base,'index.html'),'utf8');
for (const file of ['wallet.js', 'wallet.css', 'manrope.woff2']) {
  const sri = 'sha384-' + createHash('sha384').update(await readFile(join(out,file))).digest('base64');
  const marker = './' + file + '"';
  if (html.split(marker).length !== 2) throw Error('Expected exactly one resource tag for ' + file);
  html = html.replace(marker, marker + ' integrity="' + sri + '"');
}
await writeFile(join(out, 'index.html'), html);
const notices = [];
for (const lib of ['ethers/LICENSE.md','@noble/post-quantum/LICENSE','@noble/hashes/LICENSE',
  '@noble/curves/LICENSE','@fontsource-variable/manrope/LICENSE']) {
  notices.push(lib.split('/LICENSE')[0], await readFile(join(base,'node_modules',lib),'utf8'));
}
const mit = notices[1].slice(notices[1].indexOf('Permission is hereby granted'));
if (!mit.startsWith('Permission')) throw Error('Missing license');
notices.push('qrcode-generator\nCopyright (c) 2009 Kazuhiko Arase\n\n'+mit,
  'leanEthereum/leanVM, bindings v0.26.0\nCopyright (c) 2026 leanEthereum\n\n'+mit);
for (const path of ['LICENSE.txt', 'src/sig/falcon/pqclean_falcon-padded-512_clean/LICENSE',
  'src/sig/falcon/pqclean_falcon-padded-1024_clean/LICENSE', 'src/sig/mayo/pqmayo_mayo-1_opt/LICENSE',
  'src/sig/sqisign/the-sqisign_sqisign_common/LICENSE']) {
  notices.push('liboqs 0.17.0 / ' + path, await readFile(join(oqs, 'src', path), 'utf8'));
}
const aes = await readFile(join(oqs, 'src', 'src/common/aes/aes_c.c'), 'utf8');
const bearSSL = aes.match(/\/\*\n \* AES implementation based on code from BearSSL[\s\S]*?\*\//);
if (!bearSSL) throw Error('Missing AES notice');
notices.push(bearSSL[0]);
await writeFile(join(out,'notices.txt'), notices.join('\n\n'));
console.log('Built the browser wallet in build/bin/pq-wallet with', workerName);
if (trialRPC) console.log('Local trial only. Serve on 127.0.0.1 and select the same RPC in MetaMask.');
