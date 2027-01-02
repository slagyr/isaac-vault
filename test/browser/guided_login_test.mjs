import assert from 'node:assert/strict';
import test from 'node:test';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';

const PIN = 'https://orchard.example';
const EXTRA = 'https://elsewhere.example';
const USER = 'seasonal-account';
const PASS = 'pears-&-plums';
const CODE = '678901';
const HIDDEN = '(filled by the vault)';
const site = (settings = {}) => ({username: USER, password: PASS, ...settings});

async function signIn(t, settings, origins = []) {
  const child = spawn(process.execPath, ['feature-steps/browser/practice.mjs'], {stdio: ['pipe', 'pipe', 'pipe']});
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  const closed = new Promise(resolve => child.on('close', resolve));
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', text => { stderr += text; });
  t.after(async () => {
    child.stdin.end();
    await closed;
    assert.ok(!settings['one-time-code'] || !stderr.includes(settings['one-time-code']), 'worker logs must omit the code');
  });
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
  const ambiguous = await ask('prepare', 'Code digit', 'one-time-code');
  assert.equal(ambiguous.error, 'ambiguous target');
  assert.deepEqual(ambiguous.choices.map(field => field.number), page.fields.filter(f => f.label === 'Code digit').map(f => f.number));
  await fill(ask, first.number, 'one-time-code', CODE);
  const filled = (await ask('look')).page.fields.filter(f => f.label === 'Code digit');
  assert.deepEqual(filled.map(f => f.value), Array(6).fill('(filled by the vault)'));
  await ask('click', 'Verify');
  assert.equal((await ask('finish')).address, `${PIN}/entries`);
});

async function spreadCode(t, spread) {
  const ask = await signIn(t, site({'one-time-code': CODE, spread}));
  await passwordLogin(ask);
  await ask('type', 'Device name', 'desk terminal');
  assert.equal((await fill(ask, 'Digit 1 of 6', 'one-time-code', CODE)).ok, true);
  const end = Date.now() + 3000;
  while (Date.now() < end) {
    const {page} = await ask('look');
    if (page?.text.includes('Distribution complete')) return {ask, page};
  }
  assert.fail('the page did not distribute the code');
}

for (const spread of ['input', 'timer', 'replacement']) {
  test(`digit fields stay private after ${spread} distribution`, async t => {
    const {ask, page} = await spreadCode(t, spread);
    const fields = page.fields.filter(f => f.label.startsWith('Digit '));
    assert.deepEqual(fields.map(f => f.value), Array(6).fill(HIDDEN));
    assert.equal(page.fields.find(f => f.label === 'Reference').value, 'Reference 42');
    assert.equal(page.fields.find(f => f.label === 'Device name').value, 'desk terminal');
    assert.equal((await ask('finish')).error, 'not signed in');
    assert.ok((await ask('type', 'Device name', 'travel terminal')).ok);
    assert.equal((await ask('look')).page.fields.find(f => f.label === 'Device name').value, 'travel terminal');
  });
}

test('a code fragment written into a new same-origin frame stays private and blocks finish', async t => {
  const {ask, page} = await spreadCode(t, 'frame');
  assert.equal((await ask('finish')).error, 'not signed in');
  assert.equal(page.fields.find(f => f.label === 'Code fragment').value, HIDDEN);
});

async function onePageLogin(t, home) {
  const ask = await signIn(t, site({'one-time-code': CODE, onePage: home}));
  await fill(ask, 'Username', 'username', USER);
  assert.equal((await ask('click', 'Next')).ok, true);
  await fill(ask, 'Password', 'password', PASS);
  assert.equal((await ask('click', 'Next')).ok, true);
  await fill(ask, 'Code', 'one-time-code', CODE);
  assert.equal((await ask('click', 'Verify')).ok, true);
  return ask;
}

for (const [name, placement, value] of [
  ['one matching digit', undefined, '1'],
  ['two matching digits', undefined, '01'],
  ['the username', undefined, USER],
  ['an unrelated value in a shadow root', 'shadow', '7'],
  ['a two-digit fragment in a same-origin frame', 'frame', '01'],
]) {
  test(`one-page handover permits ${name} without unmasking the box`, async t => {
    const ask = await onePageLogin(t, {placement, boxes: [{label: 'Quantity', value}]});
    const {page} = await ask('look');
    assert.equal(page.fields.find(field => field.label === 'Quantity').value, HIDDEN);
    const result = await ask('finish');
    assert.equal(result.address, `${PIN}/sign-in`);
    assert.ok(result.session.cookies.some(cookie => cookie.value === 'welcome-aboard'));
  });
}

for (const [name, home] of [
  ['the code in an ordinary text input', {boxes: [{label: 'Quantity', value: CODE}]}],
  ['the spaced code in a read-only input', {boxes: [{label: 'Quantity', value: '678 901', readOnly: true}]}],
  ['a dashed fragment in a shadow root', {placement: 'shadow', boxes: [{label: 'Quantity', value: '7-8-9'}]}],
  ['a fragment in a same-origin frame', {placement: 'frame', boxes: [{label: 'Quantity', value: '890'}]}],
  ['the code in six new neighboring boxes', {boxes: [...CODE].map((value, i) => ({label: `Entry ${i + 1}`, value}))}],
  ['a password echoed in an ordinary text box', {boxes: [{label: 'Summary', value: PASS}]}],
  ['an empty password box', {boxes: [{label: 'Password', value: '', type: 'password'}]}],
  ['an empty recognizable code box', {boxes: [{label: 'Entry', value: '', autocomplete: 'one-time-code'}]}],
  ['a code written by a timer after Verify', {delay: 350, boxes: [{label: 'Quantity', value: CODE}]}],
]) {
  test(`one-page handover refuses ${name}`, async t => {
    const ask = await onePageLogin(t, home);
    // Finish immediately, including when the page schedules a delayed render.
    const result = await ask('finish');
    assert.equal(result.error, 'not signed in');
    assert.equal(result.session, undefined);
    assert.ok(!JSON.stringify(result).includes(CODE));
    const {page} = await ask('look');
    assert.ok(!JSON.stringify(page).includes(CODE));
    for (const {label, value} of home.boxes) {
      if (value) assert.equal(page.fields.find(field => field.label === label).value, HIDDEN);
    }
  });
}

test('code digits spread over page text, headings and choice labels are blanked', async t => {
  const {ask, page} = await spreadCode(t, 'text');
  assert.deepEqual(page.headings, Array(7).fill(HIDDEN));
  assert.match(page.text, /\(filled by the vault\)/);
  assert.ok(!page.text.split('Invoice')[0].replace(/\s/g, '').includes(CODE));
  assert.match(page.text, /Invoice 96789014/);
  assert.match(page.text, /Count 42/);
  const choices = await ask('click', `Retry ${HIDDEN}`);
  assert.equal(choices.error, 'ambiguous target');
  assert.deepEqual(choices.choices.map(c => c.label), Array(2).fill(`Retry ${HIDDEN}`));
  assert.equal(page.fields.filter(f => f.kind === 'button' && f.label === HIDDEN).length, 6);
});

for (const [field, label, value] of [['username', 'Username', USER], ['password', 'Password', PASS]]) {
  test(`look hides shortened and transformed ${field} values in other fields`, async t => {
    const ask = await signIn(t, site({fieldSpread: field}));
    assert.equal((await fill(ask, label, field, value)).ok, true);
    const {page} = await ask('look');
    assert.deepEqual(page.fields.filter(f => ['Prefix', 'Suffix'].includes(f.label)).map(f => f.value), [HIDDEN, HIDDEN]);
    assert.ok(page.fields.some(f => f.kind === 'button' && f.label === HIDDEN));
  });
}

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

test('password fills stop at three', async t => {
  const ask = await signIn(t, site());
  for (let n = 0; n < 3; n++) await fill(ask, 'Password', 'password', PASS);
  assert.equal((await ask('prepare', 'Password', 'password')).error, 'password fill limit reached');
});

test('refuses a form that posts away from the approved site', async t => {
  const ask = await signIn(t, site({'wrong-action': EXTRA}));
  assert.equal((await ask('prepare', 'Password', 'password')).error, 'unsafe form destination');
});

test('a password shown as text still prevents early handover with a cookie', async t => {
  const ask = await signIn(t, site({guest: true}));
  await fill(ask, 'Password', 'password', PASS);
  await ask('click', 'Show password');
  assert.equal((await ask('finish')).error, 'not signed in');
});

test('a number from an earlier page cannot fill a different field', async t => {
  const ask = await signIn(t, site({pages: true}));
  const first = (await ask('look')).page.fields.find(f => f.label === 'Username');
  await fill(ask, first.number, 'username', USER);
  await ask('click', 'Next');
  assert.equal((await ask('prepare', first.number, 'password')).error, 'look again for numbers');
  assert.equal((await ask('look')).page.fields.find(f => f.label === 'Password').kind, 'password');
});

test('off-list script requests never leave the browser and off-list navigation closes sign-in', async t => {
  const ask = await signIn(t, site({external: EXTRA}));
  await fill(ask, 'Password', 'password', PASS);
  assert.equal((await ask('look')).page.headings[0], 'Cross-site request blocked');
  const result = await ask('click', 'Leave site');
  assert.equal(result.error, 'not the approved site');
  assert.equal(result.closed, true);
});

const QUOTED = 'Quince"\\Rind';
const escapeJson = text => JSON.stringify(text).slice(1, -1);

test('look blanks JSON representations and styled uppercase text', async t => {
  const ask = await signIn(t, site({password: QUOTED, escapedMirrors: true}));
  assert.equal((await fill(ask, 'Password', 'password', QUOTED)).ok, true);
  const {page: {text, headings}} = await ask('look');
  const marker = '(filled by the vault)';
  assert.deepEqual(headings, [marker]);
  assert.equal(text.split(marker).length - 1, 3);
});

for (const [representation, transform] of Object.entries({
  'JSON-escaped': escapeJson,
  'twice JSON-escaped': text => escapeJson(escapeJson(text)),
  uppercase: text => text.toUpperCase(),
})) {
  test(`finish rejects a ${representation} password in saved state`, async t => {
    const ask = await signIn(t, site({password: QUOTED, store: `saved: ${transform(QUOTED)}`}));
    await fill(ask, 'Username', 'username', USER);
    await fill(ask, 'Password', 'password', QUOTED);
    await ask('click', 'Sign in');
    assert.equal((await ask('finish')).error, 'session contains a vault value');
  });
}

test('ordinary code links, buttons and fields do not keep a signed-in browser open', async t => {
  const ask = await signIn(t, site({ordinary: true}));
  await passwordLogin(ask);
  assert.equal((await ask('finish')).address, `${PIN}/entries`);
});

test('a remembered account stays blank in look but can be handed over', async t => {
  const ask = await signIn(t, site({store: JSON.stringify({email: USER})}));
  await passwordLogin(ask);
  assert.equal((await ask('look')).page.text, '(filled by the vault)');
  const {session} = await ask('finish');
  assert.equal(JSON.parse(session.origins[0].localStorage[0].value).email, USER);
});

for (const [stored, allowed] of [[`invoice-9${CODE}4`, true], [`challenge ${CODE} saved`, false]]) {
  test(allowed ? 'an invoice number containing the code can be handed over' : 'a whole code token prevents handover', async t => {
    const ask = await signIn(t, site({'one-time-code': CODE, store: stored}));
    await passwordLogin(ask);
    await fill(ask, 'Code', 'one-time-code', CODE);
    await ask('click', 'Verify');
    const result = await ask('finish');
    if (allowed) assert.equal(result.address, `${PIN}/entries`);
    else assert.equal(result.error, 'session contains a vault value');
  });
}


test('an unlisted HTTPS script can build the sign-in form', async t => {
  const ask = await signIn(t, site({formScript: EXTRA}));
  const {page} = await ask('look');
  assert.ok(page.fields.some(field => field.label === 'Password'));
  await passwordLogin(ask);
  assert.equal((await ask('finish')).address, `${PIN}/entries`);
});
