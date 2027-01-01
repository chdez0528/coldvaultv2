'use strict';
const token = location.hash.slice(1), $ = s => document.querySelector(s);
async function api(path, body) {
  const r = await fetch('/api/' + path, { method: path === 'state' ? 'GET' : 'POST', headers: { 'X-ColdVault': token }, body: path === 'state' ? undefined : JSON.stringify(body || {}) });
  const j = await r.json().catch(() => { throw new Error('The app had a problem. If you were sending, look at Activity first and do not pay twice.'); });
  if (!r.ok) throw new Error(j.error);
  return j;
}
// All text goes through textContent, so nothing from a node or device can become markup.
function h(tag, props, ...kids) {
  const [t, ...cls] = tag.split('.'), e = document.createElement(t);
  if (cls.length) e.className = cls.join(' ');
  for (const [k, v] of Object.entries(props || {})) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : k in e ? e[k] = v : e.setAttribute(k, v);
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
const ICONS = { up: 'M7 17 17 7M8.5 7H17v8.5', down: 'M17 7 7 17M15.5 17H7V8.5', again: 'M20 11a8 8 0 1 0-2.3 6.3M20 5v6h-6', shield: 'M12 3l7.5 2.8v5.4c0 4.6-3.1 8-7.5 9.8-4.4-1.8-7.5-5.2-7.5-9.8V5.8L12 3ZM8.8 12l2.3 2.3 4.2-4.5' };
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg', e = document.createElementNS(ns, 'svg'), p = document.createElementNS(ns, 'path');
  e.setAttribute('viewBox', '0 0 24 24'); e.setAttribute('aria-hidden', 'true'); p.setAttribute('d', ICONS[name]); e.append(p);
  return e;
}
// A balance or past amount that Privacy Mode can hide. Never used where a payment or an address is being checked.
const mask = v => h('span.mask', {}, h('span.v', {}, v), h('span.dots', { role: 'img', 'aria-label': 'hidden' }, '••••••'));
// A round letter mark, with a small one for the network when a coin lives on another network than its own.
function coin(symbol, id = '', network = '') {
  const token = id.includes(':'), on = token ? id.split(':')[0] : symbol === 'ETH' && id !== 'eth' ? id : '';
  return h(symbol.length > 3 ? 'span.coin.long' : 'span.coin', { 'aria-hidden': 'true', 'data-c': token ? symbol : on ? 'eth' : id || symbol.toLowerCase() }, symbol.slice(0, 5), on && h('i', { 'data-c': on }, network.slice(0, 1)));
}
const cap = s => s && s[0].toUpperCase() + s.slice(1) + (/[.!?)]$/.test(s) ? '' : '.');

let S = null, view = { name: 'wallet' }, drawn = '';
const go = v => { view = v; drawn = ''; paint(); };
const asset = id => S.assets.find(a => a.id === id);

function device() {
  const d = S.device, u = S.update;
  if (u && u.stage === 'ask') return ['Update\nfirmware?', 'Hold OK on the device to restart it for the update.', true];
  if (u && u.stage === 'confirm') return ['Install\n' + u.version + '?', 'Hold OK on the device to install.', true];
  if (u && ['sending', 'installing'].includes(u.stage)) return ['Updating', 'Keep the cable in.', false];
  if (S.pairing && S.pairing.stage === 'code') return ['Same code\nas here?', 'Compare it with the code on your device.', true];
  if (S.waiting === 'sign') return ['Check and\nhold OK', 'Compare every line on the device with this screen. Hold OK to approve.', true];
  if (S.waiting === 'address') return ['Compare the\naddress', 'Press OK on the device if both addresses match.', true];
  if (!S.connected) return ['Not\nconnected', S.problem ? cap(S.problem) : 'Plug in your Azael.', false];
  if (d.updater) return ['Update\nscreen', 'Choose a firmware file in Settings.', true];
  const what = (d.simulated ? 'Simulator, firmware ' : 'Firmware ') + d.firmware + (S.wireless ? ', by Bluetooth' : '');
  if (!d.initialized) return ['Set up\non device', what, true];
  if (!d.unlocked) return ['Enter PIN\non device', what, true];
  return ['Ready', what, false];
}

const screens = {
  connect: () => [h('h1', {}, 'Connect your Azael'), h('p', {}, 'Plug it into this computer with a USB cable. It appears here by itself.'),
    h('h2', {}, 'No hardware yet?'), h('p', {}, 'The simulator runs the same firmware on your screen, with test coins.'),
    h('div.foot', {}, h('button.btn.main', { onclick: e => act(e, () => api('simulator')) }, 'Open the simulator')),
    h('h2', {}, 'Without a cable'), S.paired ? h('p', {}, 'This app connects by itself when Bluetooth is on in your Azael: unlock it, then choose Bluetooth and Turn on.')
      : h('p', {}, 'Unlock your Azael, choose Bluetooth, then Pair an app. After that, start here.'),
    !S.paired && h('div.foot', {}, h('button.btn', { onclick: e => act(e, pair) }, 'Pair by Bluetooth'))],
  setup: () => [h('h1', {}, 'Set up your wallet on the device'), h('p', {}, 'Everything secret happens there. This app never sees your words or your PIN.'),
    h('ol', {}, ...['Choose New wallet, or Restore wallet if you already have your words.', 'Write the 24 words on paper, in order. Do not photograph them.', 'Pick the right word three times to prove your copy is good.', 'Choose a PIN of 8 to 50 digits. Longer is safer. Eight wrong tries erase the device.'].map(t => h('li', {}, t)))],
  unlock: () => [h('h1', {}, 'Unlock your Azael'), h('p', {}, 'Enter your PIN on the device. Left and right change the digit, OK adds it, and holding OK finishes.')],

  wallet: () => [title('Wallet'), net(), ...lists(),
    !S.assets.length && h('p.soft', {}, 'Reading your addresses…')],

  receive: () => {
    const a = asset(view.id), img = h('img', { alt: 'QR code of the address' }), note = h('div', { role: 'status' });
    fetch('/api/qr', { method: 'POST', headers: { 'X-ColdVault': token }, body: JSON.stringify({ Text: a.address }) }).then(r => r.text()).then(t => img.src = 'data:image/svg+xml,' + encodeURIComponent(t));
    return [h('h1', {}, 'Receive ' + a.symbol), h('p', {}, `Send only ${a.symbol} on ${a.network} to this address.`),
      a.coin === 'eth' && h('p.soft', {}, 'The same address works on every Ethereum-style network shown here. Other tokens appear by themselves once they arrive, if Azael knows them.'),
      a.note && h('p.soft', {}, a.note),
      a.coin === 'btc' && h('p.soft', {}, 'You get a new address after each payment. Older ones keep working.'),
      h('div.card.recv', {}, img, h('div', {}, h('div.addr', {}, a.address), h('div.foot', {},
        h('button.btn.main', { onclick: e => act(e, async () => { await api('verify', { Asset: a.id }); note.replaceChildren(h('p.ok', {}, icon('shield'), 'The device shows the same address.')); }) }, 'Check on the device'),
        h('button.btn', { onclick: async e => { await navigator.clipboard.writeText(a.address); e.target.textContent = 'Copied'; } }, 'Copy')), note)),
      h('div.foot', {}, back())];
  },

  send: () => {
    const a = asset(view.id), to = h('input', { id: 'to', spellcheck: false, autocomplete: 'off', value: view.to || '' }), amt = h('input', { id: 'amt', inputMode: 'decimal', autocomplete: 'off', value: view.amount || '' });
    const memo = a.memo && h('input', { id: 'memo', spellcheck: false, autocomplete: 'off', maxLength: 64, value: view.memo || '' });
    const f = async e => { const q = await api('prepare', { Asset: a.id, To: to.value, Memo: memo ? memo.value : '', Amount: amt.value.trim() === 'Everything' ? 'max' : amt.value }); go({ name: 'review', q, id: a.id, to: to.value, memo: memo ? memo.value : '', amount: amt.value }); };
    return [h('h1', {}, 'Send ' + a.symbol), h('p.soft', {}, 'You have ', mask(a.balance), ` ${a.symbol} on ${a.network}.`),
      h('label', { htmlFor: 'to' }, 'To address'), to,
      memo && h('label', { htmlFor: 'memo' }, a.memo + ', if the receiver gave you one'), memo,
      memo && h('p.soft.hint', {}, 'Exchanges usually need it to find your payment. Without it the money can be lost.'),
      h('label', { htmlFor: 'amt' }, 'Amount in ' + a.symbol),
      h('div.amt', {}, amt, h('button.btn', { onclick: () => amt.value = 'Everything' }, 'All')),
      h('div.foot', {}, h('button.btn.main', { onclick: e => act(e, f) }, 'Review'), back())];
  },

  review: () => {
    const q = view.q;
    return [h('h1', {}, 'Review the payment'), h('p', {}, 'After you continue, check the same details on your Azael. If they differ, reject it there.'),
      h('dl', {}, h('dt', {}, 'Amount'), h('dd.big', {}, q.amount + ' ' + q.symbol), h('dt', {}, 'To'), h('dd.addr', {}, q.to), memoLine(q), h('dt', {}, 'Network'), h('dd', {}, q.network), h('dt', {}, 'Fee, at most'), h('dd', {}, q.fee + ' ' + q.feeSymbol)),
      q.dear && h('p.err', { role: 'alert' }, 'This fee is unusually high. Go back and try again later, or continue only if you accept it.'),
      q.twice && h('p.err', { role: 'alert' }, 'You sent ' + q.symbol + ' to this address not long ago, and that payment is not confirmed yet. Look at Activity first. If you continue, you may pay twice.'),
      h('div.foot', {}, h('button.btn.main', { onclick: async () => { go({ name: 'signing', q }); try { const e = await api('send', { ID: q.id }); go({ name: 'sent', e }); } catch (x) { go({ name: 'nope', msg: x.message }); } } }, 'Continue on the device'),
        h('button.btn', { onclick: () => go({ name: 'send', id: view.id, to: view.to, memo: view.memo, amount: view.amount }) }, 'Change'))];
  },
  signing: () => [h('h1', {}, 'Check your Azael'), h('p', {}, 'Approve only if the device shows exactly this:'),
    h('dl', {}, h('dt', {}, 'Amount'), h('dd.big', {}, view.q.amount + ' ' + view.q.symbol), h('dt', {}, 'To'), h('dd.addr', {}, view.q.to), memoLine(view.q)),
    h('div.foot', {}, h('button.btn.danger', { onclick: () => api('cancel') }, 'Cancel payment'))],
  sent: () => view.e.unsure ? [h('h1', {}, 'It may have been sent'), h('p.err', { role: 'alert' }, 'The network did not answer, so nobody can say yet whether it has this payment. Do not make a new payment now, or you may pay twice.'),
    h('p', {}, `${view.e.amount} ${view.e.symbol} to`), h('p.addr', {}, view.e.to), h('p', {}, 'Sending it again from here is safe: it is the same signed payment, and the network takes it only once. Activity shows when it is confirmed.'), h('p.addr', {}, view.e.hash),
    h('div.foot', {}, view.e.again && h('button.btn.main', { onclick: e => act(e, async () => { const x = await api('again', { Hash: view.e.hash }); go({ name: 'sent', e: x }); }) }, 'Send the same payment again'),
      h('button.btn', { onclick: () => go({ name: 'activity' }) }, 'Go to Activity'), h('button.link', { onclick: () => api('explorer', { Hash: view.e.hash }) }, 'Look on the public explorer'))]
    : [h('h1', {}, 'Payment sent'), h('p', {}, `${view.e.amount} ${view.e.symbol} is on its way. ${SLOW[view.e.symbol] || 'It usually confirms within a minute.'}`), h('p.addr', {}, view.e.hash),
    h('div.foot', {}, h('button.btn.main', { onclick: () => go({ name: 'wallet' }) }, 'Done'), h('button.link', { onclick: () => api('explorer', { Hash: view.e.hash }) }, 'See it on the public explorer'))],
  nope: () => [h('h1', {}, /activity|fetch/i.test(view.msg) ? 'No clear answer' : 'Not sent'), h('p.err', {}, /fetch/i.test(view.msg) ? 'The app had a problem. Look at Activity first and do not pay twice.' : cap(view.msg)), h('div.foot', {}, h('button.btn.main', { onclick: () => go({ name: 'wallet' }) }, 'Back to wallet'))],

  activity: () => [title('Activity'), net(), S.activity.length ? h('div.list', {}, S.activity.map(e => h('div.row.tx', {},
      coin(e.symbol), h('div.who', {}, h('div.name', {}, 'Sent ', mask(e.amount), ' ' + e.symbol), h('div.sub', {}, 'To ' + e.to), e.memo && h('div.sub', {}, 'Memo ' + e.memo), h('div.sub', {}, new Date(e.time).toLocaleString())),
      h('div.state', {}, h('div.tag.' + e.status, {}, e.unsure ? 'May be sent' : { pending: 'Waiting', confirmed: 'Confirmed', failed: 'Failed' }[e.status]),
        e.again && h('button.link', { onclick: x => act(x, async () => { const r = await api('again', { Hash: e.hash }); go({ name: 'sent', e: r }); }) }, 'Send the same one again'), h('button.link', { onclick: () => api('explorer', { Hash: e.hash }) }, 'Explorer')))))
    : h('p', {}, 'Payments you send from this app are listed here. Received payments show up in your balance.')],

  settings: () => [h('h1', {}, 'Settings'), h('section.card', {}, h('h2', {}, 'Network'), h('div.seg', { role: 'group', 'aria-label': 'Network' }, ...[['mainnet', 'Real money'], ['testnet', 'Test networks']].map(([k, t]) =>
      h('button', { 'aria-pressed': String(S.network === k), onclick: e => act(e, async () => { await api('network', { Name: k }); await tick(); }) }, t))),
    h('p.soft', {}, 'The simulator always uses test networks.')),
    h('section.card', {}, h('h2', {}, 'Firmware'), S.connected && !S.device.simulated ? h('div', {}, h('p', {}, S.device.updater ? 'The device is waiting for a firmware file.' : 'This device runs version ' + S.device.firmware + '.'),
      h('p.soft', {}, 'Choose a firmware file from the maker, ending in .cvf. The device checks its signature and refuses anything else. Your wallet stays on the device, but have your written words at hand.'),
      h('input', { type: 'file', accept: '.cvf', id: 'fw', 'aria-label': 'Firmware file' }),
      h('div.foot', {}, h('button.btn.main', { onclick: e => act(e, update) }, 'Update firmware'))) : h('p.soft', {}, S.connected ? 'The simulator is updated together with this app.' : 'Connect your Azael to update it.')),
    h('section.card', {}, h('h2', {}, 'Genuine check'), S.genuine ? h('p.' + GENUINE[S.genuine][0], {}, S.genuine === 'genuine' && icon('shield'), GENUINE[S.genuine][1]) : h('p.soft', {}, S.connected && S.device.simulated ? 'A simulator has no security chip to check.' : 'Runs by itself when you connect your Azael.')),
    h('section.card', {}, h('h2', {}, 'Bluetooth'), S.paired ? h('div', {}, h('p', {}, S.wireless ? 'Connected without a cable.' : 'This computer is paired with an Azael.'), h('p.soft', {}, 'To remove it, forget it here and choose Forget all on the device.'),
      h('div.foot', {}, h('button.btn.danger', { onclick: e => act(e, async () => { await api('unpair'); await tick(); }) }, 'Forget this device')))
      : h('div', {}, h('p.soft', {}, 'On the device: unlock it, choose Bluetooth, then Pair an app. Everything is encrypted between this app and the main chip.'), h('div.foot', {}, h('button.btn', { onclick: e => act(e, pair) }, 'Pair by Bluetooth')))),
    h('section.card', {}, h('h2', {}, 'Privacy'), h('p', {}, 'To show balances, this app asks public servers. They can see your addresses and your internet address, but never your words, PIN or keys.'),
    h('p.soft', {}, 'PublicNode: Ethereum-style networks, Cosmos, Polkadot. Hyperliquid: HyperEVM. Solana Foundation: Solana. Blockstream: Bitcoin. Litecoin Space: Litecoin. Blockchair: Dogecoin, Bitcoin Cash, Zcash. Ripple: XRP. TronGrid: Tron. Stellar Foundation: Stellar. Koios: Cardano. TON Center: TON. Mysten Labs: Sui. FastNEAR: NEAR. Aptos Labs: Aptos. Nodely: Algorand. Hedera and Swirlds Labs: Hedera. Glif: Filecoin. TzKT: Tezos. Kaspa.org: Kaspa.'))],
};
const memoLine = q => q.memo ? [h('dt', {}, q.memoName), h('dd.addr', {}, q.memo)] : null;
const SLOW = { BTC: 'Bitcoin usually confirms within an hour.', tBTC: 'Bitcoin usually confirms within an hour.', LTC: 'Litecoin usually confirms within a few minutes.', DOGE: 'Dogecoin usually confirms within a few minutes. This app looks again every few minutes.',
  BCH: 'Bitcoin Cash usually confirms within half an hour.', ZEC: 'Zcash usually confirms within a few minutes. This app looks again every few minutes.', ADA: 'Cardano usually confirms within a few minutes.', FIL: 'Filecoin usually confirms within a few minutes.' };
const pair = async () => { await api('pair'); await tick(); };
screens.pairing = () => {
  const p = S.pairing, say = same => async () => { await api('pairanswer', { Code: p.code, Same: same }); await tick(); }, close = () => act({ target: {} }, async () => { await api('pairclosed'); await tick(); });
  return [h('h1', {}, { search: 'Looking for your Azael', code: 'Compare the code', done: 'Paired', failed: 'Not paired' }[p.stage]),
    p.stage === 'search' && h('p', { role: 'status' }, 'Keep the device close, with Pair an app open on it.'),
    p.stage === 'code' && h('p', {}, 'Look at the screen of your Azael. It must show exactly this number.'),
    p.stage === 'code' && h('p.code', { role: 'status' }, p.code.slice(0, 3) + ' ' + p.code.slice(3)),
    p.stage === 'code' && (p.same ? h('p', { role: 'status' }, 'Now hold OK on your Azael to finish.')
      : h('p', {}, 'If it shows another number, or no number, choose No: someone nearby may be interfering.')),
    p.stage === 'code' && h('div.foot', {}, !p.same && h('button.btn.main', { onclick: e => act(e, say(true)) }, 'Yes, my device shows this number'),
      h('button.btn.danger', { onclick: e => act(e, say(false)) }, p.same ? 'Stop pairing' : 'No, stop pairing')),
    p.stage === 'done' && h('p', {}, 'This computer can now connect without a cable. You still approve every payment on the device.'),
    p.stage === 'failed' && h('p.err', {}, cap(p.error)),
    ['done', 'failed'].includes(p.stage) && h('div.foot', {}, h('button.btn.main', { onclick: close }, 'Close'))];
};
const GENUINE = {
  genuine: ['ok', 'A genuine Azael security chip answered. Still compare every payment on the device itself.'],
  development: ['err', 'Development device, for testing only. Anyone can make one, so this does not prove that it is a real Azael. Do not put real money on it.'],
  uncertified: ['err', 'This device was never certified by the maker. Do not put money on it.'],
  unchecked: ['err', 'This device has not proved that it is a real Azael. Disconnect it and connect it again. Until the check passes, do not send money to it and do not type your words into it.'],
  fake: ['err', 'This device could not prove that it is a real Azael. Do not type your words into it and do not send money to it.'],
};
async function update() {
  const f = document.querySelector('#fw').files[0];
  if (!f) throw new Error('Choose a firmware file first');
  const r = await fetch('/api/update', { method: 'POST', headers: { 'X-ColdVault': token }, body: await f.arrayBuffer() }), j = await r.json();
  if (!r.ok) throw new Error(j.error);
}
screens.update = () => {
  const u = S.update, finish = () => act({ target: {} }, async () => { await api('updated'); await tick(); });
  const text = { ask: (u.older ? 'This file is an older version than the one on your device. ' : '') + 'Hold OK on the device. It restarts and waits for the new firmware.', confirm: `${u.older ? 'This is an older version than the one on your device. Older versions can have known security holes, so go back only if the maker told you to. ' : ''}The device now shows version ${u.version}. Hold OK on it to install.`, sending: 'Sending the firmware. The old version stays until the new one is complete and checked.',
    installing: 'Installing. Keep the cable in. The device restarts by itself.', done: `Version ${u.version} is installed. Enter your PIN on the device as usual.` }[u.stage];
  return [h('h1', {}, u.stage === 'done' ? 'Update finished' : u.stage === 'failed' ? 'Not updated' : 'Update to ' + u.version),
    u.stage === 'failed' ? h('p.err', {}, cap(u.error)) : h(u.older && ['ask', 'confirm'].includes(u.stage) ? 'p.err' : 'p', { role: 'status' }, text),
    ['sending', 'installing'].includes(u.stage) && h('progress', { max: 100, value: u.percent, 'aria-label': 'Update progress' }),
    ['done', 'failed'].includes(u.stage) && h('div.foot', {}, h('button.btn.main', { onclick: finish }, 'Close'))];
};
// Bitcoin first, then what holds money, then the rest.
const order = l => [...l].sort((a, b) => (b.id === 'btc') - (a.id === 'btc') || (['eth', 'sol'].includes(b.id)) - (['eth', 'sol'].includes(a.id)) || (+b.balance > 0) - (+a.balance > 0));
const row = a => h('div.row', {}, coin(a.symbol, a.id, a.network),
      h('div.who', {}, h('div.name', {}, a.name), h('div.sub', {}, a.name === a.network ? a.symbol : a.network), a.error && h('div.err', {}, cap(a.error)),
        S.test && a.id === 'sol' && h('button.btn.pill', { onclick: e => act(e, () => api('testsol')) }, 'Get 1 test SOL'),
        S.test && a.id === 'eth' && h('button.btn.pill', { onclick: () => api('faucet') }, 'Get test ETH')),
      h('div.bal', {}, a.balance ? mask(a.balance) : '…', h('small', {}, a.symbol)),
      h('div.acts', {}, h('button.round', { title: 'Receive', 'aria-label': 'Receive ' + a.name, onclick: () => go({ name: 'receive', id: a.id }) }, icon('down')),
        h('button.round', { title: 'Send', 'aria-label': 'Send ' + a.name, disabled: !a.balance || a.balance === '0', onclick: () => go({ name: 'send', id: a.id }) }, icon('up'))));
let more = false;
// What has money or is always wanted comes first. The other coins wait behind one line.
const lists = () => {
  const l = order(S.assets), top = a => S.test || ['btc', 'eth', 'sol'].includes(a.id) || +a.balance > 0, rest = l.filter(a => !top(a)), bad = rest.filter(a => a.error).length;
  return [l.length > 0 && h('div.list', {}, l.filter(top).map(row)), rest.length > 0 && h('details.more', { open: more, ontoggle: e => { more = e.target.open; } },
    h('summary', {}, `${rest.length} more coins and tokens`), bad > 0 && h('p.soft', {}, `${bad} of these could not be updated just now.`), h('div.list', {}, rest.map(row)))];
};
const title = t => h('div.top', {}, h('h1', {}, t), h('button.btn.pill', { onclick: e => { api('refresh'); e.currentTarget.lastChild.data = 'Updating…'; } }, icon('again'), 'Update balances'));
const net = () => S.test && h('p.net', {}, h('b', {}, 'Test networks. These coins have no value.'));
const back = () => h('button.btn', { onclick: () => go({ name: 'wallet' }) }, 'Back');

async function act(e, f) {
  const b = e.currentTarget || e.target; b.disabled = true; // the button, also when its icon was clicked
  document.querySelectorAll('main > .err').forEach(x => x.remove());
  try { await f(e); } catch (x) { $('#main').append(h('p.err', { role: 'alert' }, cap(x.message))); }
  b.disabled = false;
}

function paint() {
  if (!S) return;
  const [lcd, where, ask] = device();
  $('#lcd').textContent = lcd; $('#where').textContent = where; document.body.classList.toggle('ask', ask);
  $('#net').hidden = !S.network; $('#net').textContent = S.test ? 'Test networks' : 'Mainnet'; $('#net').classList.toggle('test', !!S.test);
  const bad = S.connected && view.name !== 'settings' && GENUINE[S.genuine] && GENUINE[S.genuine][0] === 'err' ? GENUINE[S.genuine][1] : '';
  $('#alarm').hidden = !bad; if ($('#alarm').textContent !== bad) $('#alarm').textContent = bad;
  const ready = S.connected && S.device.unlocked;
  $('#lock').hidden = !ready;
  const free = view.name === 'settings' || view.name === 'nope' || view.name === 'sent' || view.name === 'signing';
  let name = view.name;
  if (!free && !ready) { name = !S.connected ? 'connect' : !S.device.initialized ? 'setup' : 'unlock'; if (view.name !== 'activity') view = { name: 'wallet' }; }
  if (view.id && !asset(view.id) && !free) { view = { name: 'wallet' }; name = ready ? 'wallet' : name; }
  // Redraw only when something on this screen changed, so typing is never lost.
  if (S.update) name = 'update';
  else if (S.pairing) name = 'pairing';
  else if (S.connected && S.device.updater && name !== 'activity') { view = { name: 'settings' }; name = 'settings'; }
  const live = { update: S.update, pairing: S.pairing, connect: S.paired, wallet: S.assets, activity: S.activity, settings: [S.network, S.genuine, S.paired, S.wireless, S.connected, S.device && S.device.updater, S.device && S.device.firmware] }[name];
  const key = JSON.stringify([name, view, live, S.test]);
  document.querySelectorAll('nav button').forEach(b => b.toggleAttribute('aria-current', b.dataset.v === (['activity', 'settings'].includes(view.name) ? view.name : 'wallet')));
  if (key === drawn) return;
  drawn = key;
  $('#main').replaceChildren(...screens[name]().flat().filter(Boolean));
}
async function tick() { try { S = await api('state'); } catch { S = { connected: false, assets: [], activity: [], waiting: '', problem: 'The app stopped. Close it and open it again' }; } paint(); }
document.querySelectorAll('nav button').forEach(b => b.onclick = () => { if (view.name !== 'signing') go({ name: b.dataset.v }); });
// Only what is shown changes. Nothing is stored, so balances are visible again after a restart.
$('#eye').onclick = () => $('#eye').setAttribute('aria-pressed', String(document.body.classList.toggle('private')));
$('#lock').onclick = e => act(e, () => api('lock'));
(async () => { for (;;) { await tick(); await new Promise(f => setTimeout(f, 600)); } })();
