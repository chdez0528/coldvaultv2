'use strict';
const token = location.hash.slice(1), $ = s => document.querySelector(s);
const api = (m, p, b) => fetch(p, { method: m, headers: { 'X-ColdVault': token }, body: b && JSON.stringify(b) });
const ctx = $('#lcd').getContext('2d'), img = ctx.createImageData(240, 240);
let on = true;

async function screen() {
  let after = 0;
  for (;;) {
    try {
      const r = await api('GET', '/api/frame?after=' + after);
      const off = r.headers.get('X-Off') === '1';
      if (off === on) { on = !off; $('#unit').classList.toggle('off', off); $('#plug').textContent = off ? 'Plug in' : 'Unplug'; }
      if (r.status === 200) {
        after = +r.headers.get('X-Seq');
        const v = new DataView(await r.arrayBuffer());
        for (let i = 0; i < 57600; i++) {
          const c = v.getUint16(i * 2, true), o = i * 4;
          img.data[o] = (c >> 11) * 255 / 31; img.data[o + 1] = (c >> 5 & 63) * 255 / 63; img.data[o + 2] = (c & 31) * 255 / 31; img.data[o + 3] = 255;
        }
        ctx.putImageData(img, 0, 0);
      } else { if (off) after = 0; await new Promise(f => setTimeout(f, 200)); }
    } catch { await new Promise(f => setTimeout(f, 1000)); }
  }
}

// One request at a time, so a press never overtakes its release.
let queue = Promise.resolve();
const held = [false, false, false], buttons = [...document.querySelectorAll('#keys button')].sort((a, b) => a.dataset.k - b.dataset.k); // same order as on the board
function key(k, down) {
  if (held[k] === down) return;
  held[k] = down;
  buttons[k].classList.toggle('on', down);
  queue = queue.then(() => api('POST', '/api/key', { Key: k, Down: down })).catch(() => {});
}
buttons.forEach((b, k) => {
  b.addEventListener('pointerdown', e => { b.setPointerCapture(e.pointerId); key(k, true); });
  for (const t of ['pointerup', 'pointercancel', 'lostpointercapture']) b.addEventListener(t, () => key(k, false));
});
const map = { ArrowLeft: 0, ArrowRight: 1, Enter: 2 };
addEventListener('keydown', e => {
  if (!(e.key in map) || (e.key === 'Enter' && e.target.closest('footer'))) return;
  e.preventDefault(); if (!e.repeat) key(map[e.key], true);
});
addEventListener('keyup', e => { if (e.key in map) key(map[e.key], false); });
addEventListener('blur', () => [0, 1, 2].forEach(k => key(k, false)));
$('#plug').onclick = () => api('POST', on ? '/api/unplug' : '/api/plug');
let sure = 0;
$('#forget').onclick = e => {
  if (Date.now() - sure > 4000) { sure = Date.now(); e.target.textContent = 'Click again to erase it'; setTimeout(() => e.target.textContent = 'Start over as a new device', 4000); return; }
  sure = 0; api('POST', '/api/forget'); e.target.textContent = 'Start over as a new device';
};
screen();
