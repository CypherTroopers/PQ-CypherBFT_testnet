import { build } from 'esbuild';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

const base = fileURLToPath(new URL('.', import.meta.url));
const out = resolve(base, '../build/bin/pq-wallet');
const wasm = resolve(process.argv[2] || join(base, 'target/wasm32-unknown-unknown/release/cypher_leansphincs_wallet.wasm'));
const options = { absWorkingDir: base, bundle: true, minify: true, platform: 'browser', target: 'es2022',
  sourcemap: false, charset: 'utf8', legalComments: 'inline', write: false };
await mkdir(out, { recursive:true });
const worker = await build({ ...options, entryPoints:['src/signer.js'], plugins:[{
  name:'lean-wallet', setup(b) {
    b.onResolve({filter:/^lean-wallet\.wasm$/}, () => ({ path: wasm, namespace:'wasm' }));
    b.onLoad({filter:/.*/, namespace:'wasm'}, async () => ({ contents:await readFile(wasm), loader:'binary' }));
  },
}] });
const signer = worker.outputFiles[0].contents;
const workerName = 'signer-' + createHash('sha256').update(signer).digest('hex').slice(0,16) + '.js';
await writeFile(join(out, workerName), signer);
const app = await build({ ...options, entryPoints:['src/app.js'], define: { SIGNER_FILE:JSON.stringify(workerName) } });
await writeFile(join(out, 'wallet.js'), app.outputFiles[0].contents);
for (const name of ['index.html', 'wallet.css', 'mark.png']) {
  await copyFile(join(base,name),join(out,name));
}
await copyFile(join(base,'node_modules/@fontsource-variable/manrope/files/manrope-latin-wght-normal.woff2'),join(out,'manrope.woff2'));
const notices = [];
for (const lib of ['ethers/LICENSE.md','@noble/post-quantum/LICENSE','@noble/hashes/LICENSE',
  '@noble/curves/LICENSE','@fontsource-variable/manrope/LICENSE']) {
  notices.push(lib.split('/LICENSE')[0], await readFile(join(base,'node_modules',lib),'utf8'));
}
const mit = notices[1].slice(notices[1].indexOf('Permission is hereby granted'));
if (!mit.startsWith('Permission')) throw Error('Missing license');
notices.push('qrcode-generator\nCopyright (c) 2009 Kazuhiko Arase\n\n'+mit,
  'leanEthereum/leanVM, bindings v0.25.0\nCopyright (c) 2026 leanEthereum\n\n'+mit);
await writeFile(join(out,'notices.txt'), notices.join('\n\n'));
console.log('Built the browser wallet in build/bin/pq-wallet with', workerName);
