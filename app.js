'use strict';
// Everything stays on this device: photos are encrypted with a key made from the code and kept in IndexedDB.
const $ = id => document.getElementById(id);
const ITER = 600000, HIDE_LOCK_MS = 60000, IDLE_LOCK_MS = 300000;
let urls = [], shown = 0, hiddenAt = 0, idleTimer = 0, fails = 0;

function db() {
  return new Promise((ok, no) => {
    const r = indexedDB.open('id-page', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('box');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
}
async function box(mode, fn) {
  const d = await db();
  try {
    return await new Promise((ok, no) => {
      const t = d.transaction('box', mode), q = fn(t.objectStore('box'));
      t.oncomplete = () => ok(q.result);
      t.onerror = t.onabort = () => no(t.error);
    });
  } finally { d.close(); }
}
const load = () => box('readonly', s => s.get('doc'));

async function keyFrom(pin, salt, iter) {
  const raw = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, raw,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes) };
}
const unseal = (key, s) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: s.iv }, key, s.data);

// Redraw as JPEG: smaller, and drops the place and time stored in the camera file.
async function shrink(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const k = Math.min(1, 1800 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement('canvas');
    c.width = Math.round(img.naturalWidth * k);
    c.height = Math.round(img.naturalHeight * k);
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    const blob = await new Promise(ok => c.toBlob(ok, 'image/jpeg', 0.9));
    if (!blob) throw new Error('no image');
    return blob.arrayBuffer();
  } finally { URL.revokeObjectURL(url); }
}
function checkLink(text) {
  if (!text) return '';
  let u;
  try { u = new URL(text); } catch { return null; }
  return u.protocol === 'https:' && (u.hostname === 'gov.ge' || u.hostname.endsWith('.gov.ge')) ? u.href : null;
}

function show(name) { for (const s of ['setup', 'lock', 'card']) $(s).hidden = s !== name; }
function lock() {
  clearTimeout(idleTimer);
  urls.forEach(u => URL.revokeObjectURL(u));
  urls = [];
  $('doc').removeAttribute('src');
  $('qrLink').removeAttribute('href');
  $('pin').value = '';
  $('lockErr').textContent = '';
  show('lock');
}
function touch() {
  if (!urls.length) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(lock, IDLE_LOCK_MS);
}
function draw() {
  $('doc').src = urls[shown];
  $('side').textContent = shown ? 'უკანა მხარე' : 'წინა მხარე';
}

for (const n of ['front', 'back']) $(n).addEventListener('change', () => {
  const f = $(n).files[0], p = $(n + 'Prev');
  if (p.src) URL.revokeObjectURL(p.src);
  p.hidden = !f;
  if (f) p.src = URL.createObjectURL(f); else p.removeAttribute('src');
});

$('setupForm').addEventListener('submit', async e => {
  e.preventDefault();
  const err = t => { $('setupErr').textContent = t; };
  const front = $('front').files[0], back = $('back').files[0], pin = $('pin1').value;
  const link = checkLink($('qr').value.trim());
  if (!front) return err('წინა მხარის ფოტო აირჩიე');
  if (link === null) return err('ლინკი https-ით უნდა იწყებოდეს და .gov.ge-ზე იყოს');
  if (pin.length < 6) return err('კოდი მინიმუმ 6 სიმბოლო უნდა იყოს');
  if (pin !== $('pin2').value) return err('კოდები ერთმანეთს არ ემთხვევა');
  err('');
  $('saveBtn').disabled = true;
  $('saveBtn').textContent = 'ვინახავ…';
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16)), key = await keyFrom(pin, salt, ITER);
    const rec = { salt, iter: ITER, front: await seal(key, await shrink(front)),
      back: back ? await seal(key, await shrink(back)) : null,
      link: await seal(key, new TextEncoder().encode(link)) };
    await box('readwrite', s => s.put(rec, 'doc'));
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    $('setupForm').reset();
    for (const n of ['frontPrev', 'backPrev']) {
      if ($(n).src) URL.revokeObjectURL($(n).src);
      $(n).removeAttribute('src'); $(n).hidden = true;
    }
    lock();
  } catch { err('ვერ შევინახე, სხვა ფოტო სცადე'); }
  $('saveBtn').disabled = false;
  $('saveBtn').textContent = 'შენახვა';
});

$('lockForm').addEventListener('submit', async e => {
  e.preventDefault();
  const pin = $('pin').value;
  if (!pin) return;
  $('openBtn').disabled = true;
  $('lockErr').textContent = '';
  try {
    const rec = await load(), key = await keyFrom(pin, rec.salt, rec.iter);
    const parts = [await unseal(key, rec.front)];
    if (rec.back) parts.push(await unseal(key, rec.back));
    const link = checkLink(new TextDecoder().decode(await unseal(key, rec.link)));
    urls = parts.map(b => URL.createObjectURL(new Blob([b], { type: 'image/jpeg' })));
    shown = 0; fails = 0;
    $('pin').value = '';
    $('flipHint').hidden = urls.length < 2;
    $('qrLink').hidden = !link;
    if (link) { $('qrLink').href = link; $('qrHost').textContent = new URL(link).hostname; }
    draw(); show('card'); touch();
  } catch {
    fails++;
    $('lockErr').textContent = 'კოდი არასწორია';
    if (fails >= 5) await new Promise(ok => setTimeout(ok, 10000));
  }
  $('openBtn').disabled = false;
});

$('flip').addEventListener('click', () => { if (urls.length > 1) { shown = 1 - shown; draw(); } touch(); });
$('lockBtn').addEventListener('click', lock);
$('wipeBtn').addEventListener('click', async () => {
  if (!confirm('წაიშალოს შენახული პირადობა? უკან ვეღარ დააბრუნებ.')) return;
  await box('readwrite', s => s.delete('doc'));
  show('setup');
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (urls.length && Date.now() - hiddenAt > HIDE_LOCK_MS) lock();
});

(async () => {
  // On iPhone the home screen copy has its own storage, so the upload must happen there.
  const ios = /iPhone|iPad/.test(navigator.userAgent), installed = navigator.standalone === true;
  $('installHint').hidden = !(ios && !installed);
  show(await load() ? 'lock' : 'setup');
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
})();
