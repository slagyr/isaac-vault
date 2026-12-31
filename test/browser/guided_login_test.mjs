import assert from 'node:assert/strict';
import test from 'node:test';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';

const PIN = 'https://orchard.example';
const EXTRA = 'https://elsewhere.example';
const USER = 'seasonal-account';
const PASS = 'pears-&-plums';
const CODE = '678901';
const site = (settings = {}) => ({username: USER, password: PASS, ...settings});

async function signIn(t, settings, origins = []) {
  const child = spawn(process.execPath, ['feature-steps/browser/practice.mjs'], {stdio: ['pipe', 'pipe', 'ignore']});
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  const closed = new Promise(resolve => child.on('close', resolve));
  t.after(async () => { child.stdin.end(); await closed; });
  const ask = async (op, on, value) => {
    child.stdin.write(JSON.stringify({op, on, value}) + '\n');
    const {value: line} = await lines.next();
    assert.ok(line, `worker closed during ${op}`);
    return JSON.parse(line);
  };
  const start = {op: 'navigate', pin: PIN, site: {path: '/sign-in', origins}, fixture: {sites: {[PIN]: settings}}};
  child.stdin.write(JSON.stringify(start) + '\n');
  const {value} = await lines.next();
  assert.equal(JSON.parse(value).origin, PIN);
  return ask;
}

async function fill(ask, on, field, value) {
  const intent = await ask('prepare', on, field);
  assert.equal(intent.ready, true, JSON.stringify(intent));
  return ask('fill', undefined, value);
}

async function passwordLogin(ask) {
  await fill(ask, 'Username', 'username', USER);
  await fill(ask, 'Password', 'password', PASS);
  await ask('click', 'Sign in');
}

test('agent completes a script-submitted sign-in with a large private handover', async t => {
  const ask = await signIn(t, site({script: true, large: true}));
  await passwordLogin(ask);
  const result = await ask('finish');
  assert.equal(result.address, `${PIN}/entries`);
  assert.ok(JSON.stringify(result.session).length > 65536);
  assert.ok(JSON.stringify(result.session).includes('welcome-aboard'));
});

test('the site can distribute a code pasted into the first of six fields', async t => {
  const ask = await signIn(t, site({'one-time-code': CODE, six: true}));
  await passwordLogin(ask);
  assert.equal((await ask('finish')).error, 'not signed in');
  const page = (await ask('look')).page;
  assert.equal(page.fields.filter(f => f.label === 'Code digit').length, 6);
  const first = page.fields.find(f => f.label === 'Code digit');
  assert.equal((await ask('prepare', 'Code digit', 'one-time-code')).error, 'ambiguous target');
  await fill(ask, first.number, 'one-time-code', CODE);
  await ask('click', 'Verify');
  assert.equal((await ask('finish')).address, `${PIN}/entries`);
});

test('a secret mirrored in common encodings stays out of look and handover', async t => {
  const ask = await signIn(t, site({mirror: true}));
  await fill(ask, 'Password', 'password', PASS);
  const {page} = await ask('look');
  const output = JSON.stringify(page);
  for (const text of [PASS, encodeURIComponent(PASS), Buffer.from(PASS).toString('base64'), PASS.replace('&', '&amp;')]) {
    assert.ok(!output.includes(text));
  }
  assert.equal(page.fields.find(f => f.label === 'Password').value, '(filled by the vault)');
  await fill(ask, 'Username', 'username', USER);
  await ask('click', 'Sign in');
  assert.equal((await ask('finish')).error, 'session contains a vault value');
});

test('password fills stop at three and form destinations must stay pinned', async t => {
  const ask = await signIn(t, site());
  for (let n = 0; n < 3; n++) await fill(ask, 'Password', 'password', PASS);
  assert.equal((await ask('prepare', 'Password', 'password')).error, 'password fill limit reached');
});

test('refuses a form that posts away from the approved site', async t => {
  const ask = await signIn(t, site({'wrong-action': EXTRA}));
  assert.equal((await ask('prepare', 'Password', 'password')).error, 'unsafe form destination');
});
