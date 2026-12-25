/* End-to-end test against a fake Daraja. Run: npm test */
const assert = require('assert');
const express = require('express');
const os = require('os');
const fs = require('fs');
const path = require('path');

(async () => {
  const seen = { stk: [], query: 0 };
  const fake = express();
  fake.use(express.json());
  fake.get('/oauth/v1/generate', (req, res) => {
    assert(/^Basic /.test(req.headers.authorization || ''), 'oauth needs basic auth');
    res.json({ access_token: 'tok123', expires_in: '3599' });
  });
  fake.post('/mpesa/stkpush/v1/processrequest', (req, res) => {
    assert.strictEqual(req.headers.authorization, 'Bearer tok123');
    seen.stk.push(req.body);
    res.json({ MerchantRequestID: 'm' + seen.stk.length, CheckoutRequestID: 'ws_CO_' + seen.stk.length, ResponseCode: '0', ResponseDescription: 'Success', CustomerMessage: 'Success' });
  });
  fake.post('/mpesa/stkpushquery/v1/query', (req, res) => { seen.query++; res.json({ ResultCode: '1032', ResultDesc: 'Request cancelled by user' }); });
  const fsrv = await new Promise(r => { const s = fake.listen(0, () => r(s)); });

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'skymp-'));
  Object.assign(process.env, {
    DARAJA_BASE: 'http://127.0.0.1:' + fsrv.address().port, CONSUMER_KEY: 'k', CONSUMER_SECRET: 's', SHORTCODE: '174379', PASSKEY: 'pk',
    CALLBACK_URL: 'https://example.com/api/mpesa/callback', CALLBACK_KEY: 'cbsecret', UNLOCK_SECRET: 'unlocksecret', DATA_DIR: tmp, ALLOWED_ORIGIN: '*'
  });
  const app = require('./server.js');
  const srv = await new Promise(r => { const s = app.listen(0, () => r(s)); });
  const B = 'http://127.0.0.1:' + srv.address().port;
  let auth = '';
  const call = async (m, p, body) => { const r = await fetch(B + p, { method: m, headers: Object.assign({ 'Content-Type': 'application/json' }, auth ? { Authorization: 'Bearer ' + auth } : {}), body: body ? JSON.stringify(body) : undefined }); return { s: r.status, j: await r.json() }; };
  const cb = (id, code, items, k) => call('POST', '/api/mpesa/callback?k=' + (k || 'cbsecret'), { Body: { stkCallback: { MerchantRequestID: 'm', CheckoutRequestID: id, ResultCode: code, ResultDesc: 'x', CallbackMetadata: items ? { Item: items } : undefined } } });
  let n = 0; const ok = m => console.log('  ok ' + (++n) + '. ' + m);

  /* accounts */
  let r = await call('POST', '/api/mpesa/stkpush', { jobId: 4, phone: '0712345678' });
  assert.strictEqual(r.s, 401); ok('paying needs a login');
  r = await call('GET', '/api/jobs/1/contact');
  assert.strictEqual(r.s, 401); ok('apply details need a login, even for free jobs');
  r = await call('POST', '/api/auth/register', { name: 'A', email: 'bad', password: 'short' });
  assert.strictEqual(r.s, 400); ok('registration rejects bad details');
  r = await call('POST', '/api/auth/register', { name: 'Test User', email: 'Test@Example.com', password: 'correct horse' });
  assert.strictEqual(r.s, 200); assert(r.j.token); assert.strictEqual(r.j.user.email, 'test@example.com'); const regToken = r.j.token;
  ok('registers an account (email lower-cased)');
  r = await call('POST', '/api/auth/register', { name: 'Test User', email: 'test@example.com', password: 'another one' });
  assert.strictEqual(r.s, 409); ok('the same email cannot register twice');
  r = await call('POST', '/api/auth/login', { email: 'test@example.com', password: 'wrong password' });
  assert.strictEqual(r.s, 401); ok('wrong password is refused');
  r = await call('POST', '/api/auth/login', { email: 'nobody@example.com', password: 'whatever12' });
  assert.strictEqual(r.s, 401); assert.strictEqual(r.j.error, 'Wrong email or password.'); ok('unknown email gets the same message');
  r = await call('POST', '/api/auth/login', { email: 'test@example.com', password: 'correct horse' });
  assert.strictEqual(r.s, 200); auth = r.j.token; ok('logs in with the right password');
  await new Promise(x => setTimeout(x, 250));
  const saved = fs.readFileSync(path.join(tmp, 'users.json'), 'utf8');
  assert(!saved.includes('correct horse') && /"hash"/.test(saved)); ok('only a password hash is stored, never the password');
  r = await call('GET', '/api/auth/me');
  assert.strictEqual(r.j.user.name, 'Test User'); ok('session token identifies the user');
  const bad = auth; auth = auth.slice(0, -2) + 'xx';
  r = await call('GET', '/api/auth/me'); assert.strictEqual(r.s, 401); auth = bad; ok('a tampered session token is refused');
  r = await call('GET', '/api/jobs/1/contact');
  assert.strictEqual(r.j.apply, 'crew@savannaair.example'); ok('a logged-in visitor gets a free job\'s apply email');
  r = await call('GET', '/api/jobs/4/contact');
  assert.strictEqual(r.s, 403); ok('a premium job stays locked without payment, even when logged in');

  /* validation */
  r = await call('POST', '/api/mpesa/stkpush', { jobId: 4, phone: '12345' });
  assert.strictEqual(r.s, 400); ok('rejects a bad phone number');
  r = await call('POST', '/api/mpesa/stkpush', { jobId: 999, phone: '0712345678' });
  assert.strictEqual(r.s, 404); ok('rejects an unknown or free job');

  /* happy path */
  r = await call('POST', '/api/mpesa/stkpush', { jobId: 4, phone: '0712 345 678' });
  assert.strictEqual(r.s, 200); const id = r.j.checkoutRequestId; assert(id);
  const sent = seen.stk[0];
  assert.strictEqual(sent.Amount, 1000, 'amount comes from the server, not the browser');
  assert.strictEqual(sent.PhoneNumber, '254712345678');
  assert.strictEqual(sent.TransactionType, 'CustomerPayBillOnline');
  assert(/\?k=cbsecret$/.test(sent.CallBackURL));
  assert.strictEqual(Buffer.from(sent.Password, 'base64').toString().slice(0, 12), '174379' + 'pk' + sent.Timestamp.slice(0, 4));
  assert(/^\d{14}$/.test(sent.Timestamp));
  ok('sends a correct STK push (amount, phone, password, timestamp, callback key)');

  r = await call('GET', '/api/mpesa/status/' + id);
  assert.strictEqual(r.j.status, 'pending'); ok('status is pending before the callback');

  r = await cb(id, 0, [{ Name: 'Amount', Value: 1000 }, { Name: 'MpesaReceiptNumber', Value: 'SHK1A2B3C4' }, { Name: 'PhoneNumber', Value: 254712345678 }], 'wrong');
  assert.strictEqual(r.s, 403); ok('callback with the wrong key is refused');
  r = await call('GET', '/api/mpesa/status/' + id);
  assert.strictEqual(r.j.status, 'pending'); ok('a fake callback does not mark anything as paid');

  r = await cb(id, 0, [{ Name: 'Amount', Value: 1000 }, { Name: 'MpesaReceiptNumber', Value: 'SHK1A2B3C4' }, { Name: 'PhoneNumber', Value: 254712345678 }]);
  assert.deepStrictEqual(r.j, { ResultCode: 0, ResultDesc: 'Accepted' }); ok('real callback is accepted');
  r = await call('GET', '/api/mpesa/status/' + id);
  assert.strictEqual(r.j.status, 'paid'); assert.strictEqual(r.j.receipt, 'SHK1A2B3C4'); assert(r.j.unlockToken); const token = r.j.unlockToken;
  ok('status is paid with the M-Pesa receipt and an unlock token');

  r = await call('GET', '/api/jobs/4/contact?token=' + encodeURIComponent(token));
  assert.strictEqual(r.j.apply, 'apply@gulfhorizon.example'); ok('apply details are returned with a valid token');
  r = await call('GET', '/api/jobs/7/contact?token=' + encodeURIComponent(token));
  assert.strictEqual(r.s, 403); ok('the token does not unlock a different job');
  r = await call('GET', '/api/jobs/4/contact?token=' + encodeURIComponent(token.slice(0, -2) + 'aa'));
  assert.strictEqual(r.s, 403); ok('a tampered token is refused');
  r = await call('GET', '/api/jobs/4/contact');
  assert.strictEqual(r.s, 403); ok('no token, no details');

  r = await call('POST', '/api/mpesa/stkpush', { jobId: 4, phone: '0712345678' });
  assert.strictEqual(r.j.status, 'paid'); assert.strictEqual(seen.stk.length, 1); ok('paying twice for the same job is not charged again');

  /* failures */
  r = await call('POST', '/api/mpesa/stkpush', { jobId: 7, phone: '0722000111' }); const id2 = r.j.checkoutRequestId;
  await cb(id2, 1032);
  r = await call('GET', '/api/mpesa/status/' + id2);
  assert.strictEqual(r.j.status, 'failed'); assert(/cancelled/i.test(r.j.reason)); ok('cancelled prompt is reported as failed with a clear reason');

  r = await call('POST', '/api/mpesa/stkpush', { jobId: 11, phone: '0733000222' }); const id3 = r.j.checkoutRequestId;
  await cb(id3, 0, [{ Name: 'Amount', Value: 1 }, { Name: 'MpesaReceiptNumber', Value: 'LOWPAY' }]);
  r = await call('GET', '/api/mpesa/status/' + id3);
  assert.strictEqual(r.j.status, 'failed'); ok('underpayment does not unlock the job');

  /* persistence */
  r = await call('POST', '/api/mpesa/stkpush', { jobId: 13, phone: '0744000333' }); const id4 = r.j.checkoutRequestId;
  await new Promise(x => setTimeout(x, 200));
  const file = path.join(tmp, 'payments.json');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert(data[id4] && data[id4].status === 'pending'); ok('payments are saved to disk');

  /* rate limit */
  let last; for (let i = 0; i < 6; i++) last = await call('POST', '/api/mpesa/stkpush', { jobId: 13, phone: '0755000444' });
  assert.strictEqual(last.s, 429); ok('too many attempts for one number are limited');

  console.log('\nAll ' + n + ' checks passed.');
  srv.close(); fsrv.close(); process.exit(0);
})().catch(e => { console.error('\nFAILED:', e.message); process.exit(1); });
