import { formatEther } from 'ethers';
import qrcode from 'qrcode-generator';
import { EXPLORER, SCHEMES, schemeFor } from './protocol.js';
import { Notice, asAddress, balance, broadcast, connectMeta, fundMeta, prepare, readContract, receipt, recheck, status } from './network.js';

const $ = id => document.getElementById(id);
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
const sessions = new WeakMap();
const records = [];
const phases = ['choose','protect','backup'];
let selected = SCHEMES[0], file, draft, meta, metaBalance, funds, height, noticeTimer;
let page = 'choose', busy = false, checking = false, refreshQueued = false, review, formValues = {};
const signedIn = () => file && !['choose','protect','backup','restore','import'].includes(page);
const panel = $('panel');
const dialog = $('key-dialog');
let revealTimer;
const demo = '0x6015600a5f3960155ff33615600c575f546001015f555b5f545f5260205ff3';
const txLabel = { send: 'Send BFT', call: 'Execute contract', deploy: 'Deploy contract', fund: 'Fund from MetaMask', read: 'Read contract' };

function notify(text, warning = false) {
  clearTimeout(noticeTimer);
  const el = $('notice');
  el.textContent = text;
  el.className = warning ? 'warning' : '';
  el.hidden = false;
  noticeTimer = setTimeout(() => { el.hidden = true; }, warning ? 8000 : 3600);
}

function showError(message) {
  const box = dialog.open ? $('dialog-error') : $('error');
  if (box) {
    box.textContent = message;
    box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  } else notify(message,true);
}

function localTask(payload) {
  return new Promise((resolve,reject) => {
    const worker = new Worker('./' + SIGNER_FILE);
    const stop = () => { clearTimeout(timer); worker.terminate(); };
    const fail = () => {
      stop();
      const failures = {
        create: 'Key creation failed. Use a recent browser with WebAssembly and Web Crypto enabled.',
        import: 'Invalid BFT private key. Copy the full key, including its prefix and checksum.',
        backup: 'Could not create an encrypted backup. Keep this tab open and try again.',
      };
      reject(new Notice(failures[payload.action] || 'Could not open this wallet. Check your password, file and browser support.'));
    };
    const timer = setTimeout(fail, 120000);
    worker.onerror = event => { event.preventDefault(); fail(); };
    worker.onmessage = ({ data }) => {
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
const art = wave();
function card() {
  const active = signedIn();
  const scheme = active ? schemeFor(file.type) : selected;
  const owned = active && wallets.length > 1 ? `<select id="switcher" aria-label="Select wallet">${wallets.map((w,i) => `<option value="${i}" ${w===file?'selected':''}>${schemeFor(w.type).name} · ${shorten(w.address)}</option>`).join('')}</select>` : '';
  $('account').innerHTML = `<div class="wallet-card tint-${scheme.type}" aria-label="${active?'Active wallet':'Wallet preview'}">
    ${art}
    <div class="card-top"><span class="card-brand"><img src="./mark.png" alt="" width="36" height="36"> PQ-CypherBFT testnet</span><span class="card-tag">${active?'Active':'Preview'}</span></div>
    ${active ? `<div class="card-main"><small>Available balance</small><strong class="${format(funds).split('.')[0].length>7?'compact':''}">${amountHTML(funds)} <b>BFT</b></strong></div>` :
    `<div class="card-main"><small>Signature scheme</small><strong>${scheme.name}</strong></div>`}
    <div class="card-bottom">${active ? `<button type="button" class="address" data-action="copy" aria-label="Copy wallet address">${shorten(file.address)} ${icon('copy')}</button><span>${scheme.name}</span>` :
    `<span class="card-kind">${scheme.label} · ${scheme.detail}</span><span class="chip">${icon(scheme.symbol)}</span>`}</div>
  </div>
  ${active ? `<div class="wallet-tools">${owned}<button data-action="add" type="button">${icon('add')} Add wallet</button><button data-action="save" type="button">${icon('download')} Backup</button><button type="button" data-action="private">${icon('key')} Private key</button><button type="button" data-action="lock">${icon('lock')} Close all</button></div>
    <div class="addressline"><span>Wallet address</span><button type="button" data-action="copy">${file.address} ${icon('copy')}</button></div>
    <div class="exact"><span>Exact balance</span> ${price(funds)}</div>
    ${sessions.has(file) ? `<div class="session-note">${icon('lock')}<div><b>Open with a private key</b><p>This tab can sign without a password. Close all wallets when you finish.</p><button class="text-btn" type="button" data-action="save">Create encrypted JSON backup ${icon('arrow')}</button></div></div>` : ''}` : ''}`;
  $('guidance').innerHTML = active ? `<div class="hint">${icon('lock')}<div>Keep your backup safe. Closing or reloading this page clears the open wallets.</div></div>` :
    `<div class="benefit">${icon('lock')}<div><b>Sign in your browser</b><p>Open your wallet with an encrypted JSON file and password, or a BFT private key.</p></div></div>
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
   <p class="intro">Choose a signature. You can use your PQ wallet without MetaMask.</p>
   <form id="choose"><fieldset><legend class="sr">Signature type</legend>${SCHEMES.map(s=>`
   <label class="scheme"><input type="radio" name="scheme" value="${s.type}" ${s.type===selected.type?'checked':''}>
   <span class="symbol tint-${s.type}">${icon(s.symbol)}</span>
   <span class="scheme-name"><strong>${s.name}</strong><small>${s.detail}</small></span><i></i></label>`).join('')}</fieldset>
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
      <label>Private key<input id="import-key" type="password" required autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="off" translate="no" placeholder="BFT-…" aria-describedby="key-warning"></label>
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

function receive() {
  return `${tabs()}<h1>Receive test BFT</h1>
    <div class="receive"><canvas id="qr" width="216" height="216" aria-label="QR code for the wallet address"></canvas>
    <div><p>Send only on <strong>PQ-CypherBFT testnet</strong>.</p>
    <code>${file.address}</code><button type="button" class="text-btn" data-action="copy">${icon('copy')} Copy address</button></div></div>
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
  if (meta) choices.unshift([meta,'MetaMask']);
  return `${tabs()}<h1>${txLabel[page]}</h1>
    ${contract?`<div class="modes">${[['deploy','Deploy'],['call','Execute'],['read','Read']].map(([key,text]) =>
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
    return `<div class="record"><div><strong>${txLabel[r.action]}</strong><span><a class="hash" target="_blank" rel="noopener noreferrer" href="${EXPLORER}tx/${r.hash}">${shorten(r.hash)} ${icon('external')}</a><button type="button" class="copy-hash" data-action="copy-hash" data-index="${i}" aria-label="Copy transaction hash">${icon('copy')}</button></span></div>
    <div class="record-details"><span>${price(r.value)}</span><small>${r.done?`Fee ${price(r.done.fee)}`:'Awaiting receipt'}</small></div>
    <span class="state ${r.done?.success?'good':''}">${state}</span>
    ${r.done?.success && r.created?`<button type="button" class="text-btn" data-contract="${i}">Use contract ${icon('arrow')}</button>`:''}</div>`;
  }).join('')}
  ${records.some(r=>!r.done)?'<p class="muted">A transaction is final only after confirmation. If block production is paused, keep the hash and check Explorer later.</p>':''}`;
}

function show(pageName, focus=true) {
  page = pageName;
  card();
  panel.innerHTML = !signedIn() ? setup() : page === 'review' ? summary() : page === 'receive' ? receive() : transfer();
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
  link.download = 'BFT-testnet-' + schemeFor(w.type).name + '-' + w.address + '.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}

function changeWallet(w) {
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
  if ($('revealed-key')) $('revealed-key').textContent = '';
  dialog.close();
  dialog.replaceChildren();
}

function openKeyDialog(backup) {
  const target = page === 'backup' ? draft : file;
  const password = sessions.has(target) ? '' : secret();
  const title = backup ? 'Create a JSON backup' : 'Reveal private key';
  dialog.innerHTML = `<div class="dialog-heading">
    <h2 id="dialog-title">${title}</h2><button type="button" aria-label="Close dialog" data-action="dismiss">${icon('close')}</button></div>
    <p class="key-owner">${schemeFor(target.type).name} · ${shorten(target.address)}</p>
    <form id="${backup ? 'protect-import' : 'reveal'}" autocomplete="off">
    ${backup ? `<p>Set a new password to encrypt the file and approve future transactions in this tab. The private key still works on its own.</p>
      ${secret('New wallet password','password',true)}${secret('Confirm password','confirm',true)}` :
      `<p class="hint caution">${icon('shield')}Anyone with this key can spend your BFT. Make sure no one can see your screen.</p>
      ${password}`}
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
  revealTimer = setTimeout(dismissKeyDialog, 30000);
  dialog.querySelector('[data-action="copy-key"]').focus();
}

async function copyKey() {
  const status = $('copy-status');
  try {
    await navigator.clipboard.writeText($('revealed-key').textContent);
    status.textContent = 'Copied. Hiding this key will not clear your clipboard.';
  } catch {
    status.textContent = 'Clipboard unavailable. Select the key and copy it manually.';
  }
}

async function refresh() {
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
        notify(confirmation.success?'Transaction confirmed.':'Execution reverted. Gas was charged.',!confirmation.success);
      }
    }
    if (open.length) activity();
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
  meta=address;
  metaBalance=n;
  $('meta-text').textContent = shorten(meta);
  if (page==='receive' || page==='send') show(page,false);
  notify('MetaMask connected on PQ-CypherBFT testnet.');
}


async function submit(form) {
  if (form.id === 'import') {
    const request = localTask({action:'import', privateKey:$('import-key').value});
    form.reset();
    const result = await request;
    sessions.set(result.file, result.session);
    changeWallet(result.file);
    return;
  }
  const data = new FormData(form);
  if (form.id === 'choose') return show('protect');
  if (form.id === 'reveal') {
    const target = page === 'backup' ? draft : file;
    form.reset();
    const result = await localTask({action:'reveal', type:target.type, file:target,
      session:sessions.get(target), password:data.get('password')});
    if (form.isConnected && dialog.open && !document.hidden && document.hasFocus()) revealKey(result.privateKey);
    result.privateKey = '';
  } else if (form.id === 'protect' || form.id === 'protect-import') {
    if (data.get('password')!==data.get('confirm')) throw new Notice('Passwords do not match.');
    if (data.get('password').trim().length<12) throw new Notice('Use at least 12 nonblank characters.');
    form.reset();
    if (form.id === 'protect-import') {
      const result = await localTask({action:'backup', type:file.type, file,
        session:sessions.get(file), password:data.get('password')});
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
    const backup = data.get('backup');
    if (!backup || backup.size>4096) throw new Notice('Select an encrypted PQ-CypherBFT testnet backup under 4 KiB.');
    let parsed;
    try {
      parsed=JSON.parse(await backup.text());
      schemeFor(parsed.type);
      if (asAddress(parsed.address)!==parsed.address || Object.keys(parsed).sort().join()!==
        'address,chainId,cipher,encrypted,format,genesis,iterations,iv,kdf,salt,type') throw Error();
    } catch {throw new Notice('Not a valid encrypted PQ testnet backup.');}
    form.elements.password.value='';
    await localTask({action:'restore',type:parsed.type,file:parsed,password:data.get('password')});
    changeWallet(parsed);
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
    await recheck(tx);
    const signed=await localTask({action:'sign',type:file.type,file,session:sessions.get(file),password:data.get('password'),tx});
    const record = { hash:signed.hash,from:file.address,to:tx.to,value:tx.value,action:mode,created };
    try { await broadcast(signed); }
    catch (err) {
      record.unknown = true;
      addRecord(record);
      throw new Notice((err instanceof Notice?err.message:'No confirmation from the RPC.') + ' Check the hash before trying again.');
    }
    addRecord(record);
  } else if (form.id === 'fund') {
    addRecord(await fundMeta(meta,file.address,data.get('amount')));
  }
}

async function guarded(button, fn, label) {
  if (busy) return;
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
  if (busy) return;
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
  const text={protect:'Creating locally…',restore:'Opening backup…',import:'Opening wallet…',reveal:'Checking…',
    'protect-import':'Encrypting…',sign:'Checking and signing…',transfer:'Checking testnet…',fund:'Waiting for MetaMask…'};
  guarded(event.submitter,()=>submit(form),text[form.id]);
});

document.addEventListener('click', event=>{
  const btn = event.target.closest('button');
  if (!btn) return;
  if (busy) {event.preventDefault();return;}
  if (btn.type==='submit') return;
  const cmd = btn.dataset.action || btn.id;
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
        show(cmd==='contracts'?'deploy':cmd);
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
  if (page==='backup' || (busy && (page==='review' || page==='receive'))) {event.preventDefault();event.returnValue=true;}
});
window.addEventListener('pageshow', event=>{ if(event.persisted) location.reload(); });
dialog.addEventListener('cancel', event=>{event.preventDefault();dismissKeyDialog();});
function hideSecrets() {
  if ($('import-key')) $('import-key').value = '';
  if (dialog.open) dismissKeyDialog();
}
window.addEventListener('pagehide',hideSecrets);
window.addEventListener('blur',()=>{if ($('revealed-key') || (busy && $('reveal'))) dismissKeyDialog();});
document.addEventListener('visibilitychange',()=>{if(document.hidden)hideSecrets();else refresh();});
show('choose',false);
refresh();
setInterval(()=>{if(!document.hidden && !busy)refresh();},15000);
