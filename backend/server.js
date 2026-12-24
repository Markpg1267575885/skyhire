/* SkyHire M-Pesa backend: Safaricom Daraja STK push for paid job unlocks.
 * Endpoints
 *   POST /api/mpesa/stkpush        { jobId, phone }  -> { checkoutRequestId } | { status:"paid", ... }
 *   POST /api/mpesa/callback?k=... (called by Safaricom)
 *   GET  /api/mpesa/status/:id     -> { status: pending|paid|failed, reason?, receipt?, unlockToken? }
 *   GET  /api/jobs/:id/contact?token=...  -> { apply }   (only after a verified payment)
 *   GET  /health
 */
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const env = (k, d) => (process.env[k] !== undefined && process.env[k] !== '' ? process.env[k] : d);
const CFG = () => ({
  base: env('DARAJA_BASE', env('MPESA_ENV', 'sandbox') === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke'),
  key: env('CONSUMER_KEY', ''),
  secret: env('CONSUMER_SECRET', ''),
  shortcode: env('SHORTCODE', '174379'),
  passkey: env('PASSKEY', ''),
  type: env('TRANSACTION_TYPE', 'CustomerPayBillOnline'), // or CustomerBuyGoodsOnline for a Till
  partyB: env('PARTY_B', env('SHORTCODE', '174379')),     // Till number for buy goods, else the shortcode
  callbackUrl: env('CALLBACK_URL', process.env.RENDER_EXTERNAL_URL ? process.env.RENDER_EXTERNAL_URL + '/api/mpesa/callback' : ''), // public https URL of /api/mpesa/callback (no ?k). On Render it is filled in for you.
  callbackKey: env('CALLBACK_KEY', ''),                   // secret appended as ?k= so only Safaricom's URL works
  unlockSecret: env('UNLOCK_SECRET', ''),
  origin: env('ALLOWED_ORIGIN', '*')
});

/* ---------- storage: JSON file, fine for a small site. Swap for a database as you grow ---------- */
const DATA_DIR = env('DATA_DIR', path.join(__dirname, 'data'));
const PAY_FILE = path.join(DATA_DIR, 'payments.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
let payments = {};
try { payments = JSON.parse(fs.readFileSync(PAY_FILE, 'utf8')); } catch (e) { payments = {}; }
let saveT = null;
function save() { clearTimeout(saveT); saveT = setTimeout(() => { try { fs.writeFileSync(PAY_FILE, JSON.stringify(payments, null, 1)); } catch (e) { console.error('save failed', e.message); } }, 150); }

/* Premium jobs live on the server so the fee and apply details cannot be edited by the browser. */
const JOBS_FILE = env('JOBS_FILE', path.join(__dirname, 'jobs.json'));
function loadJobs() { try { return JSON.parse(fs.readFileSync(JOBS_FILE, 'utf8')); } catch (e) { return {}; } }

/* ---------- helpers ---------- */
function normPhone(v) {
  let d = String(v || '').replace(/\D/g, '');
  if (/^0[71]\d{8}$/.test(d)) d = '254' + d.slice(1);
  else if (/^[71]\d{8}$/.test(d)) d = '254' + d;
  return /^254[71]\d{8}$/.test(d) ? d : '';
}
function timestamp() { return new Date(Date.now() + 3 * 3600e3).toISOString().replace(/[-:T]/g, '').slice(0, 14); } // East Africa Time
function password(c, ts) { return Buffer.from(c.shortcode + c.passkey + ts).toString('base64'); }
function sign(c, jobId, id) { return crypto.createHmac('sha256', c.unlockSecret).update(jobId + '.' + id).digest('hex'); }
function makeToken(c, p) { return p.checkoutRequestId + '.' + sign(c, p.jobId, p.checkoutRequestId); }
function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }
const REASONS = {
  1: 'Your M-Pesa balance is too low. Top up and try again.',
  1001: 'Another M-Pesa payment is in progress on this number. Wait a moment and try again.',
  1019: 'The request expired. Try again.',
  1025: 'The M-Pesa prompt could not be shown on this phone. Try again.',
  1032: 'You cancelled the M-Pesa prompt. You were not charged.',
  1037: 'The M-Pesa prompt timed out on your phone. Try again and enter your PIN quickly.',
  2001: 'The M-Pesa PIN was wrong. You were not charged.'
};
const reasonFor = (code, desc) => REASONS[code] || ('The payment did not go through' + (desc ? ' (' + desc + ')' : '') + '. You were not charged.');

let tokenCache = { value: '', exp: 0 };
async function accessToken(c) {
  if (tokenCache.value && Date.now() < tokenCache.exp) return tokenCache.value;
  const r = await fetch(c.base + '/oauth/v1/generate?grant_type=client_credentials', {
    headers: { Authorization: 'Basic ' + Buffer.from(c.key + ':' + c.secret).toString('base64') }
  });
  if (!r.ok) throw new Error('Daraja auth failed (' + r.status + ')');
  const j = await r.json();
  tokenCache = { value: j.access_token, exp: Date.now() + (Number(j.expires_in || 3599) - 60) * 1000 };
  return tokenCache.value;
}
async function daraja(c, p, body) {
  const t = await accessToken(c);
  const r = await fetch(c.base + p, { method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  let j = {}; try { j = await r.json(); } catch (e) { /* empty body */ }
  return { http: r.status, body: j };
}

/* tiny in-memory rate limiter */
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now(), arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr); return arr.length > max;
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => cors({ origin: CFG().origin === '*' ? true : CFG().origin.split(',').map(s => s.trim()) })(req, res, next));

app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/api/mpesa/stkpush', async (req, res) => {
  const c = CFG();
  try {
    const jobs = loadJobs(), job = jobs[String(req.body.jobId)];
    if (!job || !(job.fee > 0)) return res.status(404).json({ error: 'This job does not need a payment.' });
    const phone = normPhone(req.body.phone);
    if (!phone) return res.status(400).json({ error: 'Enter a Safaricom number such as 0712 345 678.' });
    if (limited('ip:' + req.ip, 20, 10 * 60e3) || limited('ph:' + phone, 5, 10 * 60e3)) return res.status(429).json({ error: 'Too many attempts. Wait a few minutes and try again.' });

    const jobId = String(req.body.jobId);
    const done = Object.values(payments).find(p => p.jobId === jobId && p.phone === phone && p.status === 'paid');
    if (done) return res.json({ status: 'paid', receipt: done.receipt, unlockToken: makeToken(c, done) });

    const ts = timestamp(), amount = Math.round(job.fee);
    const out = await daraja(c, '/mpesa/stkpush/v1/processrequest', {
      BusinessShortCode: c.shortcode,
      Password: password(c, ts),
      Timestamp: ts,
      TransactionType: c.type,
      Amount: amount,
      PartyA: phone,
      PartyB: c.partyB,
      PhoneNumber: phone,
      CallBackURL: c.callbackUrl + (c.callbackKey ? '?k=' + encodeURIComponent(c.callbackKey) : ''),
      AccountReference: ('SKY' + jobId).slice(0, 12),
      TransactionDesc: 'Unlock job ' + jobId
    });
    if (String(out.body.ResponseCode) !== '0' || !out.body.CheckoutRequestID) {
      console.error('STK push rejected', out.http, JSON.stringify(out.body));
      return res.status(502).json({ error: 'M-Pesa could not send the prompt. Try again in a minute.' });
    }
    const id = out.body.CheckoutRequestID;
    payments[id] = { checkoutRequestId: id, merchantRequestId: out.body.MerchantRequestID, jobId, phone, amount, status: 'pending', createdAt: Date.now(), lastQuery: 0 };
    save();
    res.json({ checkoutRequestId: id });
  } catch (e) {
    console.error('stkpush error', e.message);
    res.status(500).json({ error: 'Payment service error. Try again shortly.' });
  }
});

/* Safaricom posts the result here. Always answer 200 so it does not retry. */
app.post('/api/mpesa/callback', (req, res) => {
  const c = CFG();
  if (c.callbackKey && !safeEq(req.query.k || '', c.callbackKey)) return res.status(403).json({ ResultCode: 1, ResultDesc: 'Forbidden' });
  try {
    const cb = req.body && req.body.Body && req.body.Body.stkCallback;
    const p = cb && payments[cb.CheckoutRequestID];
    if (p && p.status === 'pending') {
      if (Number(cb.ResultCode) === 0) {
        const items = (cb.CallbackMetadata && cb.CallbackMetadata.Item) || [];
        const get = n => (items.find(i => i.Name === n) || {}).Value;
        if (Number(get('Amount')) >= p.amount) {
          p.status = 'paid'; p.receipt = String(get('MpesaReceiptNumber') || ''); p.paidAt = Date.now(); p.payerPhone = String(get('PhoneNumber') || '');
        } else {
          p.status = 'failed'; p.reason = 'The amount paid did not match the fee. Contact us with your M-Pesa message.'; p.flag = 'amount_mismatch';
          console.error('Amount mismatch', p.checkoutRequestId, get('Amount'), p.amount);
        }
      } else {
        p.status = 'failed'; p.resultCode = Number(cb.ResultCode); p.reason = reasonFor(Number(cb.ResultCode), cb.ResultDesc);
      }
      save();
    }
  } catch (e) { console.error('callback error', e.message); }
  res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
});

app.get('/api/mpesa/status/:id', async (req, res) => {
  const c = CFG(), p = payments[req.params.id];
  if (!p) return res.status(404).json({ status: 'failed', reason: 'We could not find that payment.' });
  /* If the callback never arrived, ask Safaricom directly (at most every 10 seconds). */
  if (p.status === 'pending' && Date.now() - p.createdAt > 20000 && Date.now() - p.lastQuery > 10000) {
    p.lastQuery = Date.now();
    try {
      const ts = timestamp();
      const out = await daraja(c, '/mpesa/stkpushquery/v1/query', { BusinessShortCode: c.shortcode, Password: password(c, ts), Timestamp: ts, CheckoutRequestID: p.checkoutRequestId });
      const b = out.body;
      if (b && b.ResultCode !== undefined && String(b.ResultCode) !== '' && out.http === 200) {
        if (Number(b.ResultCode) !== 0) { p.status = 'failed'; p.resultCode = Number(b.ResultCode); p.reason = reasonFor(Number(b.ResultCode), b.ResultDesc); save(); }
        /* ResultCode 0 here does not carry the receipt number; wait for the callback to mark it paid. */
      }
    } catch (e) { /* still processing or network blip, keep waiting */ }
  }
  if (p.status === 'paid') return res.json({ status: 'paid', receipt: p.receipt, unlockToken: makeToken(c, p) });
  if (p.status === 'failed') return res.json({ status: 'failed', reason: p.reason });
  res.json({ status: 'pending' });
});

app.get('/api/jobs/:id/contact', (req, res) => {
  const c = CFG(), job = loadJobs()[String(req.params.id)];
  const token = String(req.query.token || ''), i = token.lastIndexOf('.');
  if (!job || i < 1) return res.status(403).json({ error: 'Not unlocked.' });
  const id = token.slice(0, i), p = payments[id];
  if (!p || p.status !== 'paid' || p.jobId !== String(req.params.id) || !safeEq(token, makeToken(c, p))) return res.status(403).json({ error: 'Not unlocked.' });
  res.json({ apply: job.apply });
});

module.exports = app;
if (require.main === module) {
  const c = CFG();
  const missing = ['CONSUMER_KEY', 'CONSUMER_SECRET', 'PASSKEY', 'CALLBACK_URL', 'UNLOCK_SECRET'].filter(k => (k === 'CALLBACK_URL' ? !c.callbackUrl : !env(k, '')));
  if (missing.length) { console.error('Missing settings in .env: ' + missing.join(', ')); process.exit(1); }
  if (!/^https:\/\//.test(c.callbackUrl)) console.warn('CALLBACK_URL should be a public https address, or Safaricom cannot reach it.');
  app.listen(Number(env('PORT', 3000)), () => console.log('SkyHire M-Pesa backend on port ' + env('PORT', 3000) + ' (' + c.base + ')'));
}
