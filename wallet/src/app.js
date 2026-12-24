import { formatEther, keccak256 } from 'ethers';
import qrcode from 'qrcode-generator';
import { EXPLORER, GAS_PRICE, LOCAL_TRIAL, SCHEMES, schemeFor, transferGas } from './protocol.js';
import { Notice, approveRegistration, asAddress, balance, broadcast, connectForMigration, connectMeta,
  fundMeta, migrationTx, prepare, readContract, receipt, recheck, registered, status } from './network.js';

const $ = id => document.getElementById(id);
if (LOCAL_TRIAL) {
  document.querySelector('nav .external').remove();
  document.querySelector('.testnet').textContent = 'Local trial';
  if (location.hostname !== '127.0.0.1') {
    $('panel').textContent = 'This local trial must be served from 127.0.0.1.';
    throw new Error('Local trial origin required.');
  }
}
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const shorten = a => a.slice(0,7) + '…' + a.slice(-5);
const icons = {
  arrow: 'M4 12h16m-6-6 6 6-6 6', back: 'M20 12H4m6-6-6 6 6 6',
  external: 'M6 18 18 6M6 6h12v12', close: 'M6 18 18 6M6 6l12 12',
  shield: 'M12 2 4 5v6c0 5 3.2 8.5 8 11 4.8-2.5 8-6 8-11V5z M8.7 11.6l2.2 2.2 4.6-4.7',
  wallet: 'M20 8H5a2 2 0 0 1-.5-4L16 2v6 M3 6v12a2 2 0 0 0 2 2h15V8m0 4h-5v4h5',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  coin: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M10 7h3a2.5 2.5 0 0 1 0 5h-3V7m0 5h3a2.5 2.5 0 0 1 0 5h-3v-5',
  refresh: 'M20 4v6h-6M4 20v-6h6M4.6 9a8 8 0 0 1 14.8-1l.6 2M4 14l.6 2a8 8 0 0 0 14.8-1',
  lattice: 'm12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5M12 12v10m-9-5 9-5V2m0 10 9 5',
  tree: 'M12 3 3 8l9 5 9-5zM3 12l9 5 9-5M3 16l9 5 9-5',
  leaves: 'M19 3C10 3 4 5 4 12a7 7 0 0 0 8 7c7-1 8-9 7-16ZM3 21l12-13M9 15h5M9 15v-5',
  feather: 'M3 21 17 7M7 17v-6l7-7a4.25 4.25 0 0 1 6 6l-7 7H7zm5-5h6',
  grid: 'M9 3 5 21M19 3l-4 18M4 8h17M3 16h17',
  nodes: 'M5 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm14 7a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM5 22a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM8 6l8 5m0 2-8 5M5 8v8',
  copy: 'M9 9h11v12H9zM15 9V3H4v12h5', add:'M12 5v14M5 12h14',
  send:'M21 3 3 10l8 3 3 8zM21 3 11 13', receive:'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM20 14v3m-6 3h6',
  code:'M7 6 2 12l5 6M17 6l5 6-5 6M14 4l-4 16',
  check:'m4 12 5 5L20 6', download:'M4 16v5h16v-5M12 3v12m-5-5 5 5 5-5',
  restore: 'M4 4v6h6M4 10a8 8 0 1 1 .6 6M12 8v5l3 2',
  key: 'M15 7h.01M21 8a6 6 0 0 1-7.8 5.7L10 17H7v3H3v-4l6.3-6.2A6 6 0 1 1 21 8Z',
};
const icon = name => '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8"><path d="' + icons[name] + '"/></svg>';
document.querySelectorAll('[data-icon]').forEach(n => { n.innerHTML = icon(n.dataset.icon); });

const wallets = [];
// An imported wallet has no portable JSON until its owner sets a password.
// Keep its temporary encryption key separate from the downloadable objects.
let sessions = new WeakMap();
const records = [];
const phases = ['choose','protect','backup'];
let selected = SCHEMES[0], file, draft, meta, metaBalance, funds, height, noticeTimer;
let page = 'choose', busy = false, checking = false, refreshQueued = false, review, formValues = {};
let migration;
const signedIn = () => file && !['choose','protect','backup','restore','import','migrate'].includes(page);
const panel = $('panel');
const dialog = $('key-dialog');
let revealTimer, revealDeadline;
const IDLE_MS = 5 * 60 * 1000;
const BACKGROUND_MS = 30 * 1000;
let idleDeadline, hiddenDeadline, lockTimer, locked = false;
const pendingTasks = new Set();

// Browsers can suspend timers. Check both clocks on resume and before
// accepting input, revealing a key, signing or broadcasting.
const deadline = ms => ({ wall: Date.now() + ms, tick: performance.now() + ms });
const remaining = d => d ? Math.min(d.wall - Date.now(), d.tick - performance.now()) : Infinity;
function lockWallet() {
  if (locked) return;
  locked = true;
  clearTimeout(lockTimer);
  clearTimeout(noticeTimer);
  for (const cancel of pendingTasks) cancel();
  hideSecrets();
  // Keep the option to save a new encrypted backup after a timeout.
  const unsaved = draft || (migration?.stage === 'backup' && !migration.restored && migration.backup);
  wallets.length = records.length = 0;
  sessions = new WeakMap();
  draft = migration = file = review = funds = meta = metaBalance = undefined;
  formValues = {};
  page = 'locked';
  document.body.classList.remove('busy');
  $('notice').hidden = $('activity').hidden = $('meta').hidden = true;
  $('activity').replaceChildren();
  $('meta-text').textContent = 'Connect MetaMask';
  $('account').replaceChildren();
  $('guidance').replaceChildren();
  comparison.hidden = true;
  panel.innerHTML = '<h1>Wallet locked</h1><p class="intro">Reopen with your encrypted backup and password or your testnet private key.</p>' +
    (unsaved?.encrypted ? '<button class="download" type="button" id="locked-download">Save encrypted backup</button>' : '') +
    '<button type="button" class="primary" id="reopen">Return to wallet</button>';
  if (unsaved?.encrypted) $('locked-download').addEventListener('click', () => download(unsaved));
  $('reopen').addEventListener('click', () => {
    history.replaceState(null, '', location.pathname);
    location.reload();
  });
  panel.focus();
}
function expired() {
  if (remaining(idleDeadline) <= 0 || remaining(hiddenDeadline) <= 0) lockWallet();
  if (remaining(revealDeadline) <= 0) dismissKeyDialog();
  return locked;
}
function requireSession() {
  if (expired()) throw new Notice('This session has ended.');
}
function scheduleLock() {
  clearTimeout(lockTimer);
  if (!idleDeadline || expired()) return;
  lockTimer = setTimeout(scheduleLock, Math.max(1, Math.min(remaining(idleDeadline), remaining(hiddenDeadline))));
}
function touchSession(event) {
  if (!event.isTrusted || document.hidden || expired()) return;
  if (page === 'choose' && !wallets.length && !meta && !busy) return;
  idleDeadline = deadline(IDLE_MS);
  scheduleLock();
}
for (const name of ['pointerdown', 'keydown', 'input', 'click', 'wheel']) {
  document.addEventListener(name, touchSession, { capture: true, passive: true });
}
const demo = '0x6015600a5f3960155ff33615600c575f546001015f555b5f545f5260205ff3';
const txLabel = { send: 'Send BFT', call: 'Execute contract', deploy: 'Deploy contract', fund: 'Fund from MetaMask', read: 'Read contract', migrate: 'Register PQ key' };

function notify(text, warning = false) {
  if (locked) return;
  clearTimeout(noticeTimer);
  const el = $('notice');
  el.textContent = text;
  el.className = warning ? 'warning' : '';
  el.hidden = false;
  noticeTimer = setTimeout(() => { el.hidden = true; }, warning ? 8000 : 3600);
}

function showError(message) {
  if (locked) return;
  const box = dialog.open ? $('dialog-error') : $('error');
  if (box) {
    box.textContent = message;
    box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  } else notify(message,true);
}

function localTask(payload) {
  requireSession();
  return new Promise((resolve,reject) => {
    const worker = new Worker('./' + SIGNER_FILE);
    const stop = () => { clearTimeout(timer); pendingTasks.delete(fail); worker.terminate(); };
    const fail = () => {
      stop();
      const failures = {
        create: 'Key creation failed. Use a recent browser with WebAssembly and Web Crypto enabled.',
        createSetKey: 'PQ key creation failed. Use a browser with WebAssembly and Web Crypto enabled.',
        register: 'Could not verify the new PQ key. Check your encrypted backup and its password.',
        reveal: 'Check the password or original BFT private key.',
        import: 'Invalid BFT private key. Copy the full key, including its prefix and checksum.',
        backup: 'Check the original BFT private key and the new password.',
      };
      reject(new Notice(failures[payload.action] || 'Could not open this wallet. Check your password, file and browser support.'));
    };
    const timer = setTimeout(fail, 120000);
    pendingTasks.add(fail);
    worker.onerror = event => { event.preventDefault(); fail(); };
    worker.onmessage = ({ data }) => {
      if (expired()) return;
      if (!data.result) { fail(); return; }
      stop();
      resolve(data.result);
    };
    try { worker.postMessage(payload); } catch { fail(); }
    finally { payload.password = ''; payload.privateKey = ''; payload.session = undefined; }
  });
}

function format(n) {
  if (n === undefined) return '—';
  return formatEther(n).replace(/\.0$/, '');
}

function price(n) {
  return esc(format(n)) + ' BFT';
}

function amountHTML(n) {
  if (n === undefined) return '—';
  const [whole, fraction] = formatEther(n).split('.');
  const main = BigInt(whole).toLocaleString('en-US');
  if (n > 0n && n < 1000000000000n) return '&lt;0.000001';
  const decimals = fraction.slice(0,6).replace(/0+$/,'').padEnd(2,'0');
  return esc(main + '.' + decimals);
}

function wave() {
  // Contour lines on the account card are rendered locally at every scale.
  let paths = '';
  for (let i=0;i<60;i++) {
    const n = i / 59;
    paths += '<path d="M-15 ' + (162+114*n) + ' C102 ' + (315-175*n) + ' 185 ' + (50+300*n) +
      ' 288 ' + (150-25*n) + ' S397 ' + (19+181*n) + ' 510 ' + (2+225*n) + '"/>';
  }
  return '<svg class="wave" viewBox="0 0 478 260" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="tide"><stop stop-color="#77ffdc" stop-opacity=".04"/><stop offset=".48" stop-color="#7dffc8" stop-opacity=".26"/><stop offset="1" stop-color="#97f5d6" stop-opacity=".95"/></linearGradient></defs><g stroke="url(#tide)" fill="none" stroke-width=".92">' + paths + '</g></svg>';
}
// Presentation only. The protocol is the single source of key and signature sizes.
const guide = {
  MLDSA44: { use:'Frequent transfers', level:'Category 2', speed:'Quick',
    note:'The lightest ML-DSA option. A good fit if you send test BFT often.' },
  MLDSA65: { use:'Balanced daily use', level:'Category 3', speed:'Quick',
    note:'A middle ground between the smaller ML-DSA-44 and the higher security category of ML-DSA-87.' },
  MLDSA87: { use:'For HODLers · Military-grade security', level:'Category 5', speed:'Moderate',
    note:'Choose the highest ML-DSA security category for long-term holding. Each signature uses more data.' },
  SLHDSA: { use:'Hash-based standard', level:'Category 1', speed:'Slower',
    note:'A hash-based standard with the smallest public key and the largest signature here.' },
  LEANSPHINCS: { use:'Compact hash design', level:'Research', speed:'Slower',
    note:'Try a hash-based design with a smaller signature than SLH-DSA on this testnet.' },
  FALCON512: { use:'Compact transfers', level:'Target 1', speed:'Quick',
    note:'Sends less key and signature data than any ML-DSA option.' },
  FALCON1024: { use:'Higher-tier Falcon', level:'Target 5', speed:'Quick',
    note:'Targets a higher security category than Falcon-512 while keeping signatures compact.' },
  MAYO1: { use:'Short signatures', level:'Target 1', speed:'Quick',
    note:'Pairs a short signature with a larger public key. Both travel with each transfer.' },
  SQISIGN1: { use:'Least data sent', level:'Target 1', speed:'Moderate',
    note:'Uses the least data for the key and signature combined. Signing takes more time on your device.' },
  SQISIGN5: { use:'Compact at Level V', level:'Target 5', speed:'Slowest',
    note:'Targets a higher category than SQIsign Level I with little added data. Signing can take several seconds.' },
};
const bytes = n => n.toLocaleString('en-US') + ' B';
const oneBFT = 10n ** 18n;
const transferFee = scheme => transferGas(scheme) * GAS_PRICE;

function feeAmount(wei) {
  const [whole, fraction] = formatEther(wei).split('.');
  return whole + '.' + fraction.padEnd(9, '0');
}

const comparison = document.createElement('section');
comparison.id = 'scheme-guide';
comparison.tabIndex = -1;
comparison.setAttribute('aria-labelledby', 'guide-title');
$('activity').before(comparison);

function showComparison() {
  comparison.hidden = page !== 'choose';
  if (comparison.hidden || comparison.childElementCount) return;
  comparison.innerHTML = `<h2 id="guide-title">Compare all 10 wallets</h2>
    <p>A signature approves a transaction. The public key lets the network check it. Select a wallet name to preview it before you create one.</p>
    <p class="guide-foot">Simple transfers have a fixed fee based on the sender’s signature, including after a key migration. Contract fees vary with gas used.</p>
    <table aria-labelledby="guide-title">
      <thead><tr><th scope="col">Wallet</th><th scope="col">What to expect</th><th scope="col">Signing</th>
        <th scope="col">Public key</th><th scope="col">Signature</th><th scope="col">Combined</th>
        <th scope="col">Transfer fee</th><th scope="col">Total<br>to send 1 BFT</th></tr></thead>
      <tbody>${SCHEMES.map(s=>{
        const info = guide[s.keyTag];
        const fee = transferFee(s);
        return `<tr>
          <th scope="row"><button type="button" class="text-btn" data-pick="${s.type}" aria-label="Select ${s.name}">${s.name} ${icon('arrow')}</button>
            <small>${s.detail} · ${info.level}</small></th>
          <td class="explanation">${info.note}</td>
          <td class="speed" data-label="Signing">${info.speed}</td>
          <td class="size" data-label="Public key">${bytes(s.pub)}</td>
          <td class="size" data-label="Signature">${bytes(s.sig)}</td>
          <td class="size" data-label="Combined">${bytes(s.pub+s.sig)}</td>
          <td class="quote" data-label="Transfer fee">${feeAmount(fee)} BFT</td>
          <td class="quote" data-label="Total for 1 BFT">${feeAmount(oneBFT + fee)} BFT</td>
        </tr>`;
      }).join('')}</tbody>
    </table>
    <p class="guide-foot">Fees use the size of a signed 1 BFT transfer relative to a 112-byte ECDSA transfer. The fee stays the same for any amount.</p>
    <p class="guide-foot">Combined counts the public key and signature in a regular transfer. Signing speed reflects a local wallet test and varies by device. It does not predict confirmation time.</p>
    <p class="guide-foot">FIPS identifies a NIST standard. Categories describe the security level a design aims for. Experimental targets are research claims. Use test BFT only.</p>
    <button class="text-btn" type="button" data-action="back-to-choices">${icon('back')} Back to wallet choices</button>`;
}

const art = wave();
function card() {
  const active = signedIn();
  const scheme = active ? schemeFor(file.type) : selected;
  const owned = active && wallets.length > 1 ? `<select id="switcher" aria-label="Select wallet">${wallets.map((w,i) => `<option value="${i}" ${w===file?'selected':''}>${schemeFor(w.type).name} · ${shorten(w.address)}</option>`).join('')}</select>` : '';
  $('account').innerHTML = `<div class="wallet-card tint-${scheme.type}" aria-label="${active?'Active wallet':'Wallet preview'}">
    ${art}
    <div class="card-top"><span class="card-brand"><img src="./mark.png" alt="" width="36" height="36"> PQ-CypherBFT testnet</span><span class="card-tag">${active?(file.binding?'Set-key':'Active'):migration?.stage==='done'?'Active':'Preview'}</span></div>
    ${active ? `<div class="card-main"><small>Available balance</small><strong class="${format(funds).split('.')[0].length>7?'compact':''}">${amountHTML(funds)} <b>BFT</b></strong></div>` :
    `<div class="card-main"><small>Signature scheme</small><strong>${scheme.name}</strong></div>`}
    <div class="card-bottom">${active ? `<button type="button" class="address" data-action="copy" aria-label="Copy wallet address">${shorten(file.address)} ${icon('copy')}</button><span>${scheme.name}</span>` :
    `<span class="card-kind">${scheme.label} · ${scheme.detail}</span><span class="chip">${icon(scheme.symbol)}</span>`}</div>
  </div>
  ${active ? `<div class="wallet-tools">${owned}<button data-action="add" type="button">${icon('add')} Add wallet</button><button data-action="save" type="button">${icon('download')} Backup</button><button type="button" data-action="private">${icon('key')} Private key</button><button type="button" data-action="lock">${icon('lock')} Close all</button></div>
    <div class="addressline"><span>Wallet address</span><button type="button" data-action="copy">${file.address} ${icon('copy')}</button></div>
    <div class="exact"><span>Exact balance</span> ${price(funds)}</div>
    ${sessions.has(file) ? `<div class="session-note">${icon('lock')}<div><b>Open with a private key</b><p>This tab can sign without a password. Close all wallets when you finish.</p><button class="text-btn" type="button" data-action="save">Create encrypted JSON backup ${icon('arrow')}</button></div></div>` : ''}` : ''}`;
  if (page === 'migrate') {
    $('guidance').innerHTML = `<div class="benefit">${icon('wallet')}<div><b>Same account, new key</b><p>Your address and on-chain records stay in place. You pay only the network fee. Apps that require an ECDSA signature may stop working.</p></div></div>
      <div class="benefit">${icon('lock')}<div><b>Only on this testnet</b><p>Keep using MetaMask on other networks. Never enter its recovery phrase or private key here.</p></div></div>`;
    return;
  }
  $('guidance').innerHTML = active ? `<div class="hint">${icon('lock')}<div>Auto-lock after 5 minutes of inactivity or 30 seconds in the background. Keep your backup safe.</div></div>` :
    `${page === 'choose' ? `<div class="choice-note" aria-live="polite">
      <b>${scheme.name} · ${guide[scheme.keyTag].use}</b>
      <p>${guide[scheme.keyTag].note}</p>
      <dl><div><dt>Public key</dt><dd>${bytes(scheme.pub)}</dd></div>
        <div><dt>Signature</dt><dd>${bytes(scheme.sig)}</dd></div>
        <div><dt>Combined</dt><dd>${bytes(scheme.pub+scheme.sig)}</dd></div></dl>
    </div>` : ''}
    <div class="benefit">${icon('lock')}<div><b>Sign in your browser</b><p>Open your wallet with an encrypted JSON file and password, or a BFT private key.</p></div></div>
    <div class="benefit">${icon('coin')}<div><b>One network for every wallet</b><p>Send test BFT between PQ wallets and MetaMask, or deploy an EVM contract.</p></div></div>`;
}


const next = (text, id='') => `<button type="submit" class="primary" ${id?'id="'+id+'"':''}>${text} ${icon('arrow')}</button>`;
const errorBox = '<p id="error" class="error" role="alert" hidden></p>';
const secret = (label='Wallet password', name='password', fresh=false) => `<label>${label}<input type="password" maxlength="256" minlength="12" required name="${name}" autocomplete="${fresh?'new-password':'current-password'}" placeholder="${fresh?'At least 12 characters':'Enter your wallet password'}"></label>`;
const back = (where, text='Back') => `<button type="button" class="text-btn" data-action="${where}">${icon('back')} ${text}</button>`;
const steps = () => `<div class="steps"><span>Step ${phases.indexOf(page)+1} of 3</span>
  <div>${phases.map((_,i)=>`<i class="${i<=phases.indexOf(page)?'done':''}"></i>`).join('')}</div></div>`;

function setup() {
  if (page === 'choose') return `${steps()}<h1>Create a PQ wallet</h1>
   <p class="intro">Every wallet sends and receives the same test BFT. You can create one without MetaMask.</p>
   <button type="button" class="text-btn compare-link" data-action="compare" aria-controls="scheme-guide">Compare all 10 wallets ${icon('arrow')}</button>
   <a class="migration-link" href="#set-key">${icon('shield')}<span>Keep my MetaMask address<small>Switch to PQ signing · Testnet trial</small></span>${icon('arrow')}</a>
   <p class="transfer-rates"><b>Transfer fees in BFT</b>ECDSA transfers cost 0.000021 BFT.</p>
   <form id="choose"><fieldset><legend class="sr">Signature type and transfer fee in BFT</legend>${SCHEMES.map(s=>`
   <label class="scheme"><input type="radio" name="scheme" value="${s.type}" ${s.type===selected.type?'checked':''}>
   <span class="symbol tint-${s.type}">${icon(s.symbol)}</span>
   <span class="scheme-status">${s.detail.split(' · ')[0]}</span>
   <span class="scheme-name"><strong>${s.name}</strong><small class="scheme-use">${guide[s.keyTag].use}</small>
     <small class="scheme-fee">Gas fee <b>${feeAmount(transferFee(s))}</b></small></span><i></i></label>`).join('')}</fieldset>
   ${next('Continue')}</form>
   <button class="restore-button" type="button" data-action="restore">${icon('restore')} Restore from backup</button>
   ${file?`<div class="secondary">${back('home','Back to wallet')}</div>`:''}`;
  if (page === 'restore' || page === 'import') return `${back('choose')}<h1>Restore a wallet</h1>
    <div class="modes restore-modes" role="group" aria-label="Restore using">
      <button type="button" data-action="restore" aria-pressed="${page==='restore'}">${icon('download')} JSON file</button>
      <button type="button" data-action="import" aria-pressed="${page==='import'}">${icon('key')} Private key</button>
    </div>
    ${page==='import' ? `<p class="intro">Paste your BFT testnet private key. The wallet detects the signature type automatically.</p>
    <form id="import" autocomplete="off">
      <label>Private key<input id="import-key" type="password" maxlength="200" required autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="off" translate="no" placeholder="BFT-…" aria-describedby="key-warning"></label>
      <p class="hint caution" id="key-warning">${icon('shield')}Use only a key exported by this testnet wallet. Never enter a MetaMask key, recovery phrase or validator key.</p>
      ${errorBox}${next('Open wallet')}</form>` :
    `<p class="intro">Choose your encrypted JSON file and enter its password. Your file stays on this device.</p>
    <form id="restore"><label>Wallet backup<input name="backup" type="file" accept=".json,application/json" required></label>
    ${secret()}<p class="hint">${icon('shield')}Never enter a MetaMask password or recovery phrase here.</p>
    ${errorBox}${next('Open wallet')}</form>`}`;
  if (page === 'protect') return `${steps()}<h1>Protect your wallet</h1>
    <p class="intro">Use a new password to encrypt your ${selected.name} backup and approve transactions.</p>
    ${selected.oqs ? `<p class="hint caution">${icon('shield')}Experimental testnet wallet. ${selected.oqs} is not a finalized NIST standard. Use test BFT only.</p>` : ''}
    <form id="protect">${secret('New wallet password','password',true)}${secret('Confirm password','confirm',true)}
    <p class="hint">${icon('lock')}There is no password reset. Use a unique test password and keep it separate from the backup.</p>
    ${errorBox}${next('Create wallet')}</form><div class="secondary">${back('choose','Change signature')}</div>`;
  return `${steps()}<h1>Save your backup</h1>
    <p class="intro">Save the encrypted file and its password separately. You can also save your ${selected.name} private key.</p>
    <button class="download" type="button" data-action="download">${icon('download')} Download encrypted file</button>
    <button class="outline full" type="button" data-action="private">${icon('key')} Reveal private key</button>
    <form id="backup"><label class="check"><input name="saved" type="checkbox" required disabled>I've saved my file and password or my private key.</label>
    <p class="hint">${icon('shield')}Anyone with your private key can spend your BFT without your password.</p>
    ${errorBox}<button type="submit" disabled class="primary">Open wallet ${icon('arrow')}</button></form>`;
}

function tabs() {
  const active = ['read','deploy','call'].includes(page) ? 'contracts' : page;
  return `<div class="tabs">${[['send','Send'],['receive','Receive'],['contracts','Contracts']].map(([key,title]) =>
    `<button type="button" data-action="${key}" aria-pressed="${key===active}">${icon(key==='contracts'?'code':key)}${title}</button>`).join('')}</div>`;
}
const coinAmount = (value='',optional=false) => `<label>Amount ${optional?'<small>Optional</small>':''}<span class="unit">
  <input name="amount" inputmode="decimal" maxlength="79" autocomplete="off" placeholder="0.00" value="${esc(value)}" ${optional?'':'required'}><b>BFT</b></span></label>`;

const nftNotice = 'After switching, this address cannot receive safe ERC-721 or ERC-1155 transfers. You can still send NFTs you own.';

function receive() {
  return `${tabs()}<h1>Receive test BFT</h1>
    <div class="receive"><canvas id="qr" width="216" height="216" aria-label="QR code for the wallet address"></canvas>
    <div><p>Send only on <strong>PQ-CypherBFT testnet</strong>.</p>
    <code>${file.address}</code><button type="button" class="text-btn" data-action="copy">${icon('copy')} Copy address</button></div></div>
    ${file.binding?`<p class="hint caution">${icon('shield')}${nftNotice}</p>`:''}
    <div class="rule"></div><h2>Fund from MetaMask · Optional</h2>
    ${!meta?`<p>You can send BFT to the address above from any testnet wallet, or connect MetaMask here.</p><button class="outline full" type="button" data-action="connect">${icon('wallet')} Connect MetaMask</button>${errorBox}`:
    `<form id="fund"><div class="summary-row"><span>${shorten(meta)}</span><b>${price(metaBalance)}</b></div>
    ${coinAmount()}<p class="hint">${icon('wallet')}Confirm the destination and fee in MetaMask.</p>${errorBox}${next('Review in MetaMask')}</form>`}`;
}

function transfer() {
  const contract = page !== 'send';
  const deploy = page === 'deploy';
  const read = page === 'read';
  const choices = wallets.filter(w => w !== file).map(w=>[w.address,schemeFor(w.type).name]);
  if (meta && meta !== file.address) choices.unshift([meta,'MetaMask']);
  return `${tabs()}<h1>${txLabel[page]}</h1>
    ${contract?`<div class="modes">${[['deploy','Deploy'],['call','Execute'],['read','Read']].filter(([key])=>key!=='deploy'||!file.binding).map(([key,text]) =>
    `<button type="button" data-action="${key}" aria-pressed="${page===key}">${text}</button>`).join('')}</div>`:
    `<p class="intro">Send to a PQ or MetaMask address on this testnet.</p>`}
    <form id="transfer">
    ${deploy?'':`<label>${contract?'Contract address':'Recipient address'}<input name="to" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="42" required value="${esc(formValues.to||'')}" placeholder="0x…"></label>`}
    ${!contract && choices.length?`<div class="choices">${choices.map(([addr,name])=>`<button type="button" data-fill="${addr}">${name} · ${addr.slice(-4)}</button>`).join('')}</div>`:''}
    ${contract?`<label>${deploy?'Creation bytecode':'Call data'}<textarea name="data" rows="3" maxlength="131074" spellcheck="false" placeholder="0x…" ${deploy?'required':''}>${esc(formValues.data||'')}</textarea></label>
    ${deploy?`<button type="button" class="text-btn" data-action="demo">Use sample counter</button>`:''}
    <p class="muted" id="sample-info" ${formValues.data===demo?'':'hidden'}>Empty data reads the counter. Nonempty data increments it.</p>`:''}
    ${read?'':coinAmount(formValues.amount,contract)}
    <p class="hint">${icon('shield')}${read?'Read-only call. No gas payment or signature.':'Review the details and gas fee before signing.'}</p>
    ${errorBox}${next(read?'Read without signing':'Review transaction')}</form>
    <div id="output" hidden></div>`;
}

function row(title,text) {return `<div class="summary-row"><span>${title}</span><b>${esc(text)}</b></div>`;}
function summary() {
  const {tx,action:mode,created} = review;
  return `${back('edit','Edit transaction')}<h1>Review transaction</h1>
    <p class="intro">${txLabel[mode]} · ${schemeFor(file.type).name}</p>
    <div class="summary">${row('From',tx.from)}${row(created?'New contract':'To',created||tx.to)}
    ${row('Amount',price(tx.value))}${row('Gas limit',tx.gas.toLocaleString('en-US'))}
    ${row('Gas price',tx.price+' wei')}${row('Maximum fee',price(tx.gas*tx.price))}
    ${row('Maximum total',price(tx.value+tx.gas*tx.price))}${row('Nonce',tx.nonce)}
    ${tx.data!=='0x'?`<details><summary>View data · ${(tx.data.length-2)/2} bytes</summary><code>${esc(tx.data)}</code></details>`:''}</div>
    <form id="sign">${sessions.has(file) ? `<p class="hint">${icon('key')}You opened this wallet with a private key. Confirm to sign without a password.</p>` : secret()}${errorBox}${next('Sign and send')}</form>`;
}

function activity() {
  const el = $('activity');
  el.hidden = !records.length;
  if (el.hidden) return;
  el.innerHTML = `<h2>Transactions this session</h2>${records.map((r,i)=>{
    const state = r.done ? r.done.success?'Confirmed':'Reverted' : r.unknown?'Check status':'Pending';
    const link = LOCAL_TRIAL ? `<code class="hash">${shorten(r.hash)}</code>` :
      `<a class="hash" target="_blank" rel="noopener noreferrer" href="${EXPLORER}tx/${r.hash}">${shorten(r.hash)} ${icon('external')}</a>`;
    return `<div class="record"><div><strong>${txLabel[r.action]}</strong><span>${link}<button type="button" class="copy-hash" data-action="copy-hash" data-index="${i}" aria-label="Copy transaction hash">${icon('copy')}</button></span></div>
    <div class="record-details"><span>${price(r.value)}</span><small>${r.done?`Fee ${price(r.done.fee)}`:'Awaiting receipt'}</small></div>
    <span class="state ${r.done?.success?'good':''}">${state}</span>
    ${r.done?.success && r.created?`<button type="button" class="text-btn" data-contract="${i}">Use contract ${icon('arrow')}</button>`:''}</div>`;
  }).join('')}
  ${records.some(r=>!r.done)?'<p class="muted">A transaction is final only after confirmation. If block production is paused, keep the hash and check Explorer later.</p>':''}`;
}

function show(pageName, focus=true) {
  requireSession();
  if (!idleDeadline && (pageName !== 'choose' || wallets.length)) {
    idleDeadline = deadline(IDLE_MS);
    scheduleLock();
  }
  if (page === 'migrate' && pageName !== 'migrate') {
    migration = undefined;
    if (location.hash === '#set-key') history.replaceState(null, '', location.pathname + location.search);
  }
  page = pageName;
  showComparison();
  $('meta').hidden = page === 'migrate';
  document.title = (page === 'migrate' ? 'Switch to PQ signing' : 'PQ Wallet') + ' · PQ-CypherBFT testnet';
  card();
  panel.innerHTML = page === 'migrate' ? migrationPage() : !signedIn() ? setup() :
    page === 'review' ? summary() : page === 'receive' ? receive() : transfer();
  if (focus) {
    panel.focus({preventScroll:true});
    if (innerWidth<830) panel.scrollIntoView({block:'start'});
  }
  if (page==='receive') {
    const qr = qrcode(0,'M');
    qr.addData(file.address);
    qr.make();
    const canvas = $('qr'), ctx = canvas.getContext('2d');
    const count = qr.getModuleCount(), unit = Math.floor(240/(count+8));
    canvas.width = canvas.height = (count+8)*unit;
    ctx.fillStyle = '#fff';
    ctx.fillRect(0,0,canvas.width,canvas.height);
    ctx.fillStyle = '#092f31';
    for(let i=0;i<count;i++) for(let j=0;j<count;j++) if(qr.isDark(i,j)) ctx.fillRect((j+4)*unit,(i+4)*unit,unit,unit);
  }
  activity();
}


function download(w) {
  if (!w?.encrypted || sessions.has(w)) throw new Notice('Set a password before saving a JSON file.');
  const blob = new Blob([JSON.stringify(w,null,2)], {type:'application/json'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'BFT-testnet-' + (w.binding ? 'Set-key-' : '') + schemeFor(w.type).name + '-' + w.address + '.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}

function changeWallet(w) {
  requireSession();
  const index = wallets.findIndex(other=>other.address===w.address);
  if (index < 0) wallets.push(w);
  else if (wallets[index] !== w) {
    // A verified restore or a new password replaces this address's old session.
    sessions.delete(wallets[index]);
    wallets[index] = w;
  }
  file = w;
  selected = schemeFor(file.type);
  formValues = {};
  funds = draft = review = undefined;
  show('receive',false);
  window.scrollTo(0,0);
  refresh();
}

function dismissKeyDialog() {
  clearTimeout(revealTimer);
  revealDeadline = undefined;
  if ($('revealed-key')) $('revealed-key').textContent = '';
  dialog.close();
  dialog.replaceChildren();
}

function openKeyDialog(backup) {
  const target = page === 'backup' ? draft : file;
  const reenter = sessions.has(target) ? '<label>Re-enter this wallet’s BFT private key<input type="password" name="original" required maxlength="200" autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="off" translate="no" placeholder="BFT-…"></label>' : '';
  const title = backup ? 'Create a JSON backup' : 'Reveal private key';
  dialog.innerHTML = `<div class="dialog-heading">
    <h2 id="dialog-title">${title}</h2><button type="button" aria-label="Close dialog" data-action="dismiss">${icon('close')}</button></div>
    <p class="key-owner">${schemeFor(target.type).name} · ${shorten(target.address)}</p>
    <form id="${backup ? 'protect-import' : 'reveal'}" autocomplete="off">
    ${backup ? `<p>Set a new password to encrypt the file and approve future transactions in this tab. The private key still works on its own.</p>
      ${reenter}${secret('New wallet password','password',true)}${secret('Confirm password','confirm',true)}` :
      `<p class="hint caution">${icon('shield')}Anyone with this key can spend your BFT. Make sure no one can see your screen.</p>
      ${reenter || secret()}`}
    <p id="dialog-error" role="alert" class="error" hidden></p>
    ${next(backup ? 'Encrypt and download' : 'Reveal private key')}</form>`;
  dialog.showModal();
}

function revealKey(value) {
  $('dialog-title').textContent = 'Your private key';
  $('reveal').remove();
  dialog.insertAdjacentHTML('beforeend', `<p class="hint caution">${icon('shield')}Keep this key private. Your clipboard may sync to other devices.</p>
    <code id="revealed-key" translate="no" tabindex="0"></code>
    <p class="muted" id="copy-status" role="status">Hides in 30 seconds or when you leave this window.</p>
    <button class="primary" type="button" data-action="copy-key">${icon('copy')} Copy private key</button>
    <button class="outline full" type="button" data-action="dismiss">Done</button>`);
  $('revealed-key').textContent = value;
  if (page === 'backup') $('backup').elements.saved.disabled = false;
  revealDeadline = deadline(30000);
  revealTimer = setTimeout(dismissKeyDialog, 30000);
  dialog.querySelector('[data-action="dismiss"]').focus();
}

async function copyKey() {
  if (expired() || !$('revealed-key') || document.hidden || !document.hasFocus()) return;
  if (!window.confirm('Copy this private key? Clipboard history and synced devices may keep it.')) return;
  if (expired() || !$('revealed-key') || document.hidden) return;
  const status = $('copy-status');
  try {
    await navigator.clipboard.writeText($('revealed-key').textContent);
    status.textContent = 'Copied. Hiding this key will not clear your clipboard.';
  } catch {
    status.textContent = 'Clipboard unavailable. Select the key and copy it manually.';
  }
}

async function refresh() {
  if (expired()) return;
  if (checking) { refreshQueued = true; return; }
  checking = true;
  try {
    height = await status();
    $('height').textContent = 'Block ' + height.toLocaleString('en-US');
    $('dot').className = 'dot online';
    $('genesis-note').hidden = height !== 0n;
    const current = file;
    if (current) {
      const updated = await balance(current.address);
      if (current === file && funds!==updated) {
        funds = updated;
        card();
      }
    }
    const previous = meta;
    if (previous) {
      const updated = await balance(previous);
      if (previous===meta) {
        metaBalance = updated;
        const el = document.querySelector('#fund .summary-row b');
        if (el) el.textContent = price(updated);
      }
    }
    const open = records.filter(r=>!r.done);
    // Rotate pending lookups. A paused testnet should never create a request storm.
    for(const record of open.sort((a,b)=>a.checked-b.checked).slice(0,4)) {
      record.checked = Date.now();
      const confirmation = await receipt(record);
      if (confirmation) {
        record.done = confirmation;
        if (record.action==='migrate' && migration?.record===record) {
          if (!confirmation.success) show('migrate',false);
          continue;
        }
        notify(confirmation.success?'Transaction confirmed.':'Execution reverted. Gas was charged.',!confirmation.success);
      }
    }
    if (open.length) activity();
    if (migration?.stage==='pending') {
      try { await confirmRegistration(migration); }
      catch (err) { showError(err instanceof Notice ? err.message : 'Could not verify the registered PQ key.'); }
    }
  } catch {
    $('height').textContent = 'Offline · Retry';
    $('dot').className = 'dot offline';
    $('genesis-note').hidden = true;
    if (funds!==undefined) {funds=undefined;card();}
  } finally {
    checking = false;
    if (refreshQueued) {
      refreshQueued = false;
      refresh();
    }
  }
}

function addRecord(r) {
  if (locked) return;
  records.unshift({...r,checked:0});
  formValues = {};
  review = undefined;
  show(r.action==='fund'?'receive':'send',false);
  activity();
  $('activity').scrollIntoView({block:'nearest'});
  notify(r.unknown?'Submission uncertain. Check the hash before retrying.':'Transaction submitted. Waiting for confirmation.',r.unknown);
  refresh();
}

async function connect() {
  const address = await connectMeta();
  await status();
  const n = await balance(address);
  requireSession();
  meta=address;
  if (!idleDeadline) { idleDeadline = deadline(IDLE_MS); scheduleLock(); }
  metaBalance=n;
  $('meta-text').textContent = shorten(meta);
  if (page==='receive' || page==='send') show(page,false);
  notify('MetaMask connected on PQ-CypherBFT testnet.');
}


function openMigration(backup) {
  if (backup) selected = schemeFor(backup.type);
  migration = { stage: 'connect', backup };
  if (location.hash !== '#set-key') history.replaceState(null, '', '#set-key');
  show('migrate');
}

function migrationPage() {
  const { stage, backup, tx, pq, record, restored } = migration;
  const header = back('choose', 'Wallet home');
  const account = tx?.from || backup?.address;
  const accountRow = account ? `<div class="key-owner"><span>Testnet address</span><code>${esc(account)}</code></div>` : '';
  const trial = `<p class="hint caution">${icon('shield')}<span><b>This change is permanent.</b> After confirmation, this testnet rejects transactions from your old ECDSA key. Losing your PQ key means losing access.</span></p>
    <p class="hint">${icon('wallet')}<span>${nftNotice} Existing token approvals stay active.</span></p>`;
  if (stage === 'connect') return `${header}<h1>Switch to PQ signing</h1>
    <p class="intro">${backup ? 'This backup is not registered yet. Connect the original account to finish, or check again if your transaction is pending.' :
      'Keep your current 0x address and use a new post-quantum key on PQ-CypherBFT testnet.'}</p>
    ${accountRow}
    <ol class="key-steps">
      <li><b>Connect MetaMask</b><span>Choose your existing account. No signature yet.</span></li>
      <li><b>Protect your PQ key</b><span>Save and verify an encrypted backup in your browser.</span></li>
      <li><b>Approve once in MetaMask</b><span>Review the new key and the network fee, then sign. Future sends use only your PQ key.</span></li>
    </ol>
    ${trial}<form id="migration-connect">${errorBox}${next('Connect MetaMask')}</form>
    <div class="secondary">${backup?'<button type="button" data-action="check-key">Check registration</button>':'<button type="button" data-action="restore">Already switched? Restore a backup</button>'}</div>`;
  if (stage === 'create') return `${header}<h1>Create your PQ key</h1>
    ${accountRow}<form id="migration-create">
    <label>New signing method<select name="scheme">${SCHEMES.map(s=>`<option value="${s.type}" ${s.type===selected.type?'selected':''}>${s.name} · ${s.detail}</option>`).join('')}</select></label>
    ${secret('New PQ backup password','password',true)}${secret('Confirm new password','confirm',true)}
    <p class="hint">${icon('lock')}Use a new test password. Never enter your MetaMask password or recovery phrase here.</p>
    ${row('Maximum network fee',price(tx.gas*tx.price))}
    ${errorBox}${next('Create encrypted backup')}</form>`;
  if (stage === 'backup') return `${header}<h1>Verify your backup</h1>${accountRow}
    <p class="intro">${restored?'Use this backup to prove that you hold the new key.':'Download the file, then open it here to check that you can restore this key. Keep your password separately.'}</p>
    ${restored?'':`<button class="download" type="button" data-action="save-key">${icon('download')} Download encrypted file</button>`}
    <form id="migration-verify">
    ${restored?'':'<label>Open the saved JSON file<input name="backup" type="file" accept=".json,application/json" required></label>'}
    ${sessions.has(backup)?'':secret('PQ backup password')}
    <p class="hint">${icon('key')}Your key stays in this browser. You will review the change before anything is sent.</p>
    ${errorBox}${next('Verify and review')}</form>`;
  if (stage === 'approve') return `${back('key-review','Review again')}<h1>Approve the new key</h1>
    <p class="intro">Check the selected MetaMask account and compare the key fingerprint. Cancel if either differs.</p>
    <div class="summary key-summary">${row('Address',account)}${row('Key fingerprint',keccak256(pq.publicKey))}
    ${row('Signature',selected.name)}${row('Network','PQ-CypherBFT testnet · 1616666')}
    ${row('Nonce',tx.nonce)}${row('Maximum fee',price(tx.gas*tx.price))}
    ${row('Valid until',new Date(Number(tx.validUntil)*1000).toUTCString())}
    <details><summary>Compare with MetaMask</summary>
      ${row('maximumFeeWei',tx.gas*tx.price)}${row('validUntil',tx.validUntil)}</details></div>
    <form id="migration-approve">
      <p class="hint caution">${icon('shield')}<span>${nftNotice} Existing token approvals stay active.</span></p>
      <label class="check"><input name="confirm" type="checkbox" required>I have my PQ backup and understand that this permanently disables ECDSA transactions for this testnet address.</label>
      ${errorBox}${next('Approve in MetaMask')}</form>`;
  if (stage === 'done') return `<span class="key-success">${icon('check')}</span><h1>Your PQ key is active</h1>
    <p class="intro">Your address is unchanged. Use your ${selected.name} backup for future transactions.</p>
    ${accountRow}${row('Confirmed in block',record.done.block)}${row('Network fee',price(record.done.fee))}
    <button class="primary" type="button" data-action="open-key">Open wallet ${icon('arrow')}</button>`;
  return `${header}<h1>${record.done?.success===false?'Registration failed':'Check registration'}</h1>
    <p class="intro" role="status">${record.done?.success===false?'The transaction reverted. Keep the backup and review the account before retrying.':
      record.unknown?'Submission is uncertain. Check the transaction before trying again.':'Waiting for confirmation and a match with the key stored on the testnet.'}</p>
    ${accountRow}${row('Transaction',record.hash)}
    <p class="hint">${icon('lock')}Keep the verified backup. You can reopen it later from Restore from backup.</p>
    ${errorBox}<button class="primary" type="button" data-action="check-key">Check registration ${icon('refresh')}</button>`;
}

async function parseBackup(backup) {
  if (!backup || backup.size>4096) throw new Notice('Select an encrypted PQ-CypherBFT testnet backup under 4 KiB.');
  try {
    const parsed=JSON.parse(await backup.text());
    schemeFor(parsed.type);
    const fields = ['address','chainId','cipher','encrypted','format','genesis','iterations','iv','kdf','salt','type'];
    if (parsed.binding !== undefined) fields.push('binding');
    if (asAddress(parsed.address)!==parsed.address || Object.keys(parsed).sort().join()!==fields.sort().join()) throw Error();
    return parsed;
  } catch {throw new Notice('Not a valid encrypted PQ testnet backup.');}
}

async function openBackup(backup) {
  const needsRegistration = backup.binding && !(await registered(backup));
  requireSession();
  if (needsRegistration) return openMigration(backup);
  changeWallet(backup);
}

function checkPassword(data) {
  if (data.get('password')!==data.get('confirm')) throw new Notice('Passwords do not match.');
  if (data.get('password').trim().length<12) throw new Notice('Use at least 12 nonblank characters.');
}

async function submitMigration(form, data) {
  const m = migration;
  if (form.id === 'migration-connect') {
    m.tx = await connectForMigration(m.backup?.address);
    m.restored = Boolean(m.backup);
    m.stage = m.restored ? 'backup' : 'create';
  } else if (form.id === 'migration-create') {
    checkPassword(data);
    form.reset();
    const result = await localTask({ action:'createSetKey', account:m.tx.from, type:selected.type, password:data.get('password') });
    m.backup = result.file;
    m.stage = 'backup';
  } else if (form.id === 'migration-verify') {
    const backup = m.restored ? m.backup : await parseBackup(data.get('backup'));
    if (backup.address!==m.backup.address || backup.type!==m.backup.type || backup.binding!==m.backup.binding) {
      throw new Notice('This is a different key. Select the file you just saved.');
    }
    if (form.elements.password) form.elements.password.value = '';
    m.tx = await migrationTx(backup.address);
    m.pq = await localTask({ action:'register', file:backup, type:backup.type,
      session:sessions.get(backup), password:data.get('password'), tx:m.tx });
    m.backup = backup;
    m.stage = 'approve';
  } else if (form.id === 'migration-approve') {
    if (!data.has('confirm') || m.stage !== 'approve') throw new Notice('Review the key change first.');
    form.reset();
    const signed = await approveRegistration(m.backup, m.tx, m.pq, requireSession);
    requireSession();
    m.record = { action:'migrate', hash:signed.hash, from:m.tx.from, to:m.tx.from, value:0n, checked:0 };
    m.pq = undefined;
    m.stage = 'pending';
    records.unshift(m.record);
    try { await broadcast(signed); }
    catch (err) {
      m.record.unknown = true;
      show('migrate');
      throw err;
    }
  }
  show('migrate');
  if (m.stage === 'pending') refresh();
}

async function confirmRegistration(m) {
  if (m.stage !== 'pending') return;
  if (m.record.done?.success && await registered(m.backup) && m===migration) {
    m.stage = 'done';
    show('migrate',false);
  }
}

async function submit(form) {
  if (form.id === 'import') {
    const request = localTask({action:'import', privateKey:$('import-key').value});
    form.reset();
    const result = await request;
    requireSession();
    sessions.set(result.file, result.session);
    await openBackup(result.file);
    return;
  }
  const data = new FormData(form);
  if (form.id.startsWith('migration-')) return submitMigration(form, data);
  if (form.id === 'choose') return show('protect');
  if (form.id === 'reveal') {
    const target = page === 'backup' ? draft : file;
    form.reset();
    const result = await localTask({action:'reveal', type:target.type, file:target,
      session:sessions.get(target), privateKey:data.get('original'), password:data.get('password')});
    if (form.isConnected && dialog.open && !document.hidden && document.hasFocus()) revealKey(result.privateKey);
    result.privateKey = '';
  } else if (form.id === 'protect' || form.id === 'protect-import') {
    checkPassword(data);
    form.reset();
    if (form.id === 'protect-import') {
      const result = await localTask({action:'backup', type:file.type, file,
        session:sessions.get(file), privateKey:data.get('original'), password:data.get('password')});
      if (!form.isConnected || !dialog.open) return;
      download(result.file);
      dismissKeyDialog();
      changeWallet(result.file);
      notify('Use your new password to sign and open this backup.');
      return;
    }
    const res = await localTask({action:'create', type:selected.type, password:data.get('password')});
    draft = res.file;
    show('backup');
  } else if (form.id === 'backup') {
    if (!draft || !data.has('saved')) throw new Notice('Save a backup first.');
    changeWallet(draft);
  } else if (form.id === 'restore') {
    const parsed=await parseBackup(data.get('backup'));
    form.elements.password.value='';
    await localTask({action:'restore',type:parsed.type,file:parsed,password:data.get('password')});
    await openBackup(parsed);
  } else if (form.id === 'transfer') {
    formValues = Object.fromEntries(data);
    if (page==='read') {
      const result = await readContract(file.address,formValues.to,formValues.data);
      const text = result + (result.length===66?'\nAs uint256 '+BigInt(result):'');
      $('output').textContent = text;
      $('output').hidden = false;
      return;
    }
    review = await prepare(file,page,formValues);
    show('review');
  } else if (form.id === 'sign') {
    const {tx,action:mode,created} = review;
    form.reset();
    await recheck(tx,file);
    const signed=await localTask({action:'sign',type:file.type,file,session:sessions.get(file),password:data.get('password'),tx});
    requireSession();
    const record = { hash:signed.hash,from:file.address,to:tx.to,value:tx.value,action:mode,created };
    try { await broadcast(signed); }
    catch (err) {
      record.unknown = true;
      addRecord(record);
      throw new Notice((err instanceof Notice?err.message:'No confirmation from the RPC.') + ' Check the hash before trying again.');
    }
    addRecord(record);
  } else if (form.id === 'fund') {
    addRecord(await fundMeta(meta,file.address,data.get('amount'),requireSession));
  }
}

async function guarded(button, fn, label) {
  if (expired() || busy) return;
  busy = true;
  const message = dialog.open ? $('dialog-error') : $('error');
  if (message) message.hidden = true;
  const original = button?.innerHTML;
  if (button && label) {
    button.textContent = label;
    button.setAttribute('aria-busy','true');
  }
  document.body.classList.add('busy');
  document.querySelectorAll('form, #switcher').forEach(el => { el.inert = true; });
  try { await fn(); }
  catch(err) {
    showError(err instanceof Notice ? err.message : 'Something went wrong. Check your entries and try again.');
  } finally {
    busy = false;
    document.body.classList.remove('busy');
    document.querySelectorAll('form, #switcher').forEach(el => { el.inert = false; });
    if (button && label && button.isConnected) {
      button.innerHTML = original;
      button.removeAttribute('aria-busy');
    }
  }
}

document.addEventListener('change', event=>{
  const target=event.target;
  if (expired() || busy) return;
  if (target.name==='scheme') {
    selected = schemeFor(Number(target.value));
    card();
  }
  if (target.name==='saved') target.form.querySelector('[type=submit]').disabled=!target.checked;
  if (target.id==='switcher') changeWallet(wallets[Number(target.value)]);
});

document.addEventListener('submit', event=>{
  event.preventDefault();
  const form=event.target;
  const text={'migration-connect':'Checking testnet…','migration-create':'Creating locally…',
    'migration-verify':'Checking key…','migration-approve':'Waiting for approval…',protect:'Creating locally…',restore:'Opening backup…',import:'Opening wallet…',reveal:'Checking…',
    'protect-import':'Encrypting…',sign:'Checking and signing…',transfer:'Checking testnet…',fund:'Waiting for MetaMask…'};
  guarded(event.submitter,()=>submit(form),text[form.id]);
});

document.addEventListener('click', event=>{
  const btn = event.target.closest('button');
  if (!btn || expired()) return;
  if (busy) {event.preventDefault();return;}
  if (btn.type==='submit') return;
  const cmd = btn.dataset.action || btn.id;
  if (page === 'choose' && cmd === 'compare') {
    comparison.focus({preventScroll:true});
    comparison.scrollIntoView({block:'start'});
    return;
  }
  if (page === 'choose' && (btn.dataset.pick || cmd === 'back-to-choices')) {
    const input = btn.dataset.pick ? $('choose').querySelector('input[value="' + btn.dataset.pick + '"]') :
      $('choose').querySelector('input:checked');
    if (!input.checked) input.click();
    input.focus({preventScroll:true});
    input.closest('label').scrollIntoView({block:'center'});
    return;
  }
  guarded(btn,async()=>{
    if (btn.dataset.fill) {
      $('transfer').elements.to.value=btn.dataset.fill;
      return;
    }
    if (btn.dataset.contract) {
      formValues={to:records[Number(btn.dataset.contract)].created,data:'0x01'};
      return show('call');
    }
    switch(cmd) {
      case 'save-key': download(migration.backup); break;
      case 'key-review':
        migration.pq=undefined;
        migration.stage='backup';
        show('migrate');
        break;
      case 'check-key':
        if (migration.record) {
          const m = migration;
          m.record.done ??= await receipt(m.record);
          await confirmRegistration(m);
          if (m.stage==='pending') throw new Notice('Registration is not confirmed. Check the transaction before retrying.');
        } else if (await registered(migration.backup)) {
          changeWallet(migration.backup);
        } else throw new Notice('This key is not registered yet.');
        break;
      case 'open-key': changeWallet(migration.backup); break;
      case 'refresh': await refresh(); break;
      case 'copy-hash':
        try { await navigator.clipboard.writeText(records[Number(btn.dataset.index)].hash); notify('Transaction hash copied.'); }
        catch { throw new Notice('Open the transaction in Explorer to copy the hash.'); }
        break;
      case 'connect': case 'meta': await connect();break;
      case 'copy':
        try { await navigator.clipboard.writeText(file.address); notify('Address copied.'); }
        catch {throw new Notice('Clipboard unavailable. Select the full wallet address to copy it.');}
        break;
      case 'add': case 'choose': draft=undefined;formValues={};show('choose');break;
      case 'restore': case 'import': show(cmd); break;
      case 'home': show('receive');break;
      case 'save': if (sessions.has(file)) openKeyDialog(true); else download(file);break;
      case 'private': openKeyDialog(false);break;
      case 'copy-key': await copyKey();break;
      case 'dismiss': dismissKeyDialog();break;
      case 'download':
        download(draft);
        $('backup').elements.saved.disabled=false;
        break;
      case 'edit': show(review.action); break;
      case 'demo':
        $('transfer').elements.data.value=demo;
        $('sample-info').hidden=false;
        break;
      case 'contracts': case 'send': case 'receive': case 'deploy': case 'call': case 'read': {
        const previous = $('transfer')?.elements.to?.value;
        formValues=(cmd==='read'||cmd==='call') && previous ? {to:previous} : {};
        review=undefined;
        show(cmd==='contracts'?(file.binding?'call':'deploy'):cmd);
        break;
      }
      case 'lock':
        if (wallets.length && !window.confirm('Close all wallets? You will need your private keys or JSON files and passwords to open them again.')) return;
        location.reload();
        break;
    }
  },cmd==='connect'?'Connecting…':null);
});

document.addEventListener('input',event=>{
  if(event.target.name==='data' && $('sample-info')) $('sample-info').hidden=event.target.value!==demo;
});

window.addEventListener('beforeunload',event=>{
  if (locked) return;
  if (page==='backup' || migration?.stage==='backup' || (busy && (page==='review' || page==='receive' || page==='migrate'))) {event.preventDefault();event.returnValue=true;}
});
window.addEventListener('pageshow', event=>{ if(event.persisted) location.reload(); });
dialog.addEventListener('cancel', event=>{event.preventDefault();dismissKeyDialog();});
function hideSecrets() {
  document.querySelectorAll('input[type=password]').forEach(input => { input.value = ''; });
  if (dialog.open) dismissKeyDialog();
}
window.addEventListener('pagehide',lockWallet);
window.addEventListener('blur',()=>{if ($('revealed-key') || (busy && $('reveal'))) dismissKeyDialog();});
document.addEventListener('visibilitychange', () => {
  if (expired()) return;
  if (document.hidden) {
    hideSecrets();
    if (idleDeadline) hiddenDeadline = deadline(BACKGROUND_MS);
  } else {
    hiddenDeadline = undefined;
    refresh();
  }
  scheduleLock();
});
window.addEventListener('hashchange',()=>{
  if (expired()) return;
  if (busy) {
    history.replaceState(null, '', page==='migrate'?'#set-key':location.pathname);
    return;
  }
  if (location.hash==='#set-key' && page!=='migrate') openMigration();
  else if (page==='migrate' && location.hash!=='#set-key') show('choose');
});
if (location.hash==='#set-key') openMigration();
else show('choose',false);
refresh();
setInterval(()=>{if(!document.hidden && !busy)refresh();},15000);
