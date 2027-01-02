import assert from 'node:assert/strict';
import {execFile, spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdir, mkdtemp, readFile, rm} from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {after, before, test} from 'node:test';
import {promisify} from 'node:util';
import {chromium, webkit} from '../../adapters/playwright/node_modules/playwright/index.mjs';

const CODE = 'local-browser-fixture';
const ACTION_TIMEOUT = 10_000;
const VAULT_REFUSAL = 'The request was refused by the vault.';
const ANSWERED = 'This request was already answered elsewhere.';
const SCREENSHOTS = process.env.VAULT_SCREENSHOTS;
const PROMPT_FAILURE = 'The passkey prompt did not finish.';
const origins = new Map();
let scratch, relay, origin, child, exited, readLine, port, ids;

// The browser uses real HTTPS and HTTP requests, not Playwright routing. Only TLS
// terminates here; in particular the browser's Host and Origin reach the daemon unchanged.
function forward(request, response) {
  if (request.method === 'POST') origins.set(request.url, request.headers.origin);
  const upstream = http.request({host: '127.0.0.1', port, method: request.method,
    path: request.url, headers: request.headers}, reply => {
    response.writeHead(reply.statusCode, reply.headers);
    reply.pipe(response);
  });
  upstream.on('error', () => { response.writeHead(502); response.end(); });
  request.pipe(upstream);
}

async function readFixture() {
  const line = await readLine.next();
  assert.equal(line.done, false, 'Vault fixture exited without a response');
  return JSON.parse(line.value);
}

before(async () => {
  scratch = await mkdtemp('/tmp/isaac-vault-browser-');
  const key = join(scratch, 'tls.key');
  const cert = join(scratch, 'tls.crt');
  await promisify(execFile)('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert],
  {timeout: ACTION_TIMEOUT});
  relay = https.createServer({key: await readFile(key), cert: await readFile(cert)}, forward);
  relay.listen(0, '127.0.0.1');
  await once(relay, 'listening');
  origin = `https://localhost:${relay.address().port}`;
  child = spawn('clojure', ['-M:approval-browser', origin, scratch, CODE],
    {stdio: ['pipe', 'pipe', 'inherit']});
  exited = once(child, 'close');
  readLine = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  ({port, ids} = await readFixture());
}, {timeout: 60_000});

after(async () => {
  relay?.closeAllConnections();
  relay?.close();
  if (child) {
    child.stdin.end();
    await exited;
  }
  if (scratch) await rm(scratch, {recursive: true, force: true});
}, {timeout: ACTION_TIMEOUT});

async function withBrowser(engine, exercise) {
  const browser = await engine.launch(engine === chromium ? {chromiumSandbox: true} : {});
  try {
    // Trust the ephemeral self-signed certificate only in this test context.
    const context = await browser.newContext({ignoreHTTPSErrors: true});
    context.setDefaultTimeout(ACTION_TIMEOUT);
    context.setDefaultNavigationTimeout(ACTION_TIMEOUT);
    await exercise(context, await context.newPage());
  } finally {
    await browser.close();
  }
}

async function statusIs(page, value) {
  await page.getByRole('status').filter({hasText: value}).first().waitFor();
}

async function postFromPage(page, button, path, expectedStatus) {
  const [reply] = await Promise.all([
    page.waitForResponse(r => r.url() === origin + path && r.request().method() === 'POST'),
    typeof button === 'function' ? button() : page.locator(button).click(),
  ]).catch(async cause => {
    const status = await page.locator('#status').textContent();
    throw new Error(`${path} did not complete (page status: ${JSON.stringify(status)})`, {cause});
  });
  assert.equal(origins.get(path), origin, `${path} must send the exact approval origin`);
  assert.equal(reply.status(), expectedStatus, path);
}

async function snapshot() {
  child.stdin.write('\n');
  return readFixture();
}

async function capture(page, engine, name) {
  if (!SCREENSHOTS) return;
  await mkdir(SCREENSHOTS, {recursive: true});
  for (const [device, viewport] of Object.entries({phone: {width: 320, height: 700}, desktop: {width: 1100, height: 760}})) {
    await page.setViewportSize(viewport);
    for (const colorScheme of ['light', 'dark']) {
      await page.emulateMedia({colorScheme});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), viewport.width);
      await page.screenshot({path: join(SCREENSHOTS, `${engine}-${name}-${device}-${colorScheme}.png`), fullPage: true});
    }
  }
}

async function actionsClearOfTabs(page) {
  const tabs = await page.getByRole('navigation', {name: 'Vault'}).boundingBox();
  for (const id of ['#approve', '#deny']) {
    const box = await page.locator(id).boundingBox();
    assert.ok(box.y >= 0 && box.y + box.height <= tabs.y, `${id} must be fully above the tabs`);
  }
}

for (const engine of [chromium, webkit]) {
  test(`${engine.name()} keeps the approval buttons reachable on a 320 × 700 phone`, async () => {
    await withBrowser(engine, async (_, page) => {
      await page.setViewportSize({width: 320, height: 700});
      await page.goto(`${origin}/approval/${ids[0]}`);
      assert.equal(await page.getByRole('radio').count(), 3);
      await actionsClearOfTabs(page);
      assert.equal(await page.locator('dd').allTextContents().then(facts => facts[0]), 'Bibelot');
      assert.equal(await page.getByText('Sign in', {exact: true}).count(), 2);
      assert.equal(await page.getByText(/Site maximum:/).count(), 0);

      await page.goto(`${origin}/approval/${ids[4]}`);
      assert.equal(await page.getByRole('radio').count(), 5);
      const list = page.getByRole('list');
      assert.deepEqual(await list.getByRole('listitem').allTextContents(), [
        'PATCH /api/tasks', 'GET /api/rows', 'GET /api/crops', 'GET /api/team', 'GET /api/tags', 'and 1 more',
      ]);
      await page.locator('#deny').evaluate(node => node.scrollIntoView({block: 'end'}));
      await actionsClearOfTabs(page);
      if (engine === webkit) await capture(page, 'webkit', 'choose-calls');
    });
  });
}

async function virtualPasskey(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {options: {protocol: 'ctap2', transport: 'internal',
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true}});
}

test('Chromium enrolls a virtual passkey, approves with it, and denies a separate request', async () => {
  await withBrowser(chromium, async (context, page) => {
    await virtualPasskey(context, page);

    await page.goto(`${origin}/enroll`);
    assert.equal(await page.getByLabel('Device name').isVisible(), false);
    await page.getByLabel('Registration code').fill(CODE);
    await postFromPage(page, '#enroll button', '/register/options', 200);
    const name = page.getByLabel('Device name');
    await name.fill('chromium-fixture');
    await postFromPage(page, '#enroll button', '/register', 200);
    await statusIs(page, 'Passkey registered.');

    await page.goto(origin);
    assert.equal(await page.title(), 'Waiting · Marigold vault');
    assert.deepEqual(await page.getByRole('navigation').getByRole('link').allTextContents(), ['5Waiting', 'Approved', 'Activity', 'Devices']);
    await capture(page, 'chromium', 'waiting');
    await page.clock.install();
    await page.getByRole('link', {name: /garden-log/}).click();
    assert.equal(await page.getByRole('radio', {name: '30 days'}).isChecked(), true);
    const day = page.getByRole('radio', {name: '1 day', exact: true});
    await day.check();
    await day.press('ArrowRight');
    assert.equal(await page.getByRole('radio', {name: '30 days'}).isChecked(), true);
    await page.getByRole('radio', {name: '30 days'}).press('ArrowLeft');
    assert.equal(await day.isChecked(), true);
    const tree = await page.locator('main').ariaSnapshot();
    assert.match(tree, /group "For how long\?"/);
    assert.match(tree, /radio "1 day" \[checked\]/);
    const countdown = page.locator('[data-left]').first();
    const before = await countdown.textContent();
    await page.clock.fastForward(70000);
    assert.notEqual(await countdown.textContent(), before);
    await capture(page, 'chromium', 'choose');
    await postFromPage(page, '#approve', `/approve/${ids[0]}`, 200);
    await statusIs(page, 'Approved');
    assert.equal(await page.getByText('For 1 day', {exact: true}).isVisible(), true);
    await page.getByRole('link', {name: /^Next/}).click();
    assert.equal(page.url(), `${origin}/approval/${ids[1]}`);
    await postFromPage(page, '#deny', `/deny/${ids[1]}`, 200);
    await statusIs(page, 'Request denied.');
    await exerciseDevices(context, page);
    const {requests} = await snapshot();
    assert.equal(requests[0].status, 'approved');
    assert.equal(requests[1].status, 'denied');
  });
});

async function exerciseDevices(context, page) {
  await page.setViewportSize({width: 320, height: 760});
  await page.getByRole('link', {name: 'Devices', exact: true}).click();
  assert.equal(await page.title(), 'Devices · Marigold vault');
  await page.getByText(/^Last approved /).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.getByLabel('Device name').fill('spare-tablet');
  await postFromPage(page, '#add-device button', '/devices/confirm', 200);
  await statusIs(page, 'Registration code ready.');
  const code = await page.locator('#registration-code').textContent();
  assert.match(code, /^(?:[0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.ok(!page.url().includes(code), 'The code must stay off the URL');

  const other = await context.browser().newContext({ignoreHTTPSErrors: true, viewport: {width: 320, height: 760}});
  other.setDefaultTimeout(ACTION_TIMEOUT);
  try {
    const tablet = await other.newPage();
    await virtualPasskey(other, tablet);
    const address = page.locator('#device-code').getByText(`${origin}/enroll`, {exact: true});
    assert.equal(await address.isVisible(), true);
    assert.equal(await page.locator('#device-code').getByRole('link').count(), 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await tablet.goto(await address.textContent());
    const input = tablet.getByLabel('Registration code');
    assert.equal(await tablet.locator('#enroll input').first().getAttribute('id'), 'code');
    assert.equal(await input.getAttribute('type'), 'text');
    assert.equal(await input.getAttribute('autocorrect'), 'off');
    assert.equal(await input.getAttribute('autocapitalize'), 'none');
    assert.equal(await tablet.getByLabel('Device name').isVisible(), false);
    assert.equal(await tablet.evaluate(() => document.documentElement.scrollWidth), 320);
    await input.fill(code.toLowerCase().replaceAll('-', ''));
    await postFromPage(tablet, '#enroll button', '/register', 200);
    await statusIs(tablet, 'Passkey registered.');
    await tablet.getByRole('link', {name: 'Devices', exact: true}).click();
    const remove = tablet.getByRole('button', {name: 'Remove spare-tablet'});
    await postFromPage(tablet, () => remove.click(), '/devices/options', 200);
    const group = tablet.getByRole('group', {name: 'Confirm removal of spare-tablet'});
    await group.getByText('Removing this device ends 0 approvals.').waitFor();
    await group.getByRole('button', {name: 'Keep'}).press('Escape');
    assert.equal(await remove.evaluate(node => document.activeElement === node), true);
    await postFromPage(tablet, () => remove.click(), '/devices/options', 200);
    await postFromPage(tablet, () => group.getByRole('button', {name: 'Confirm with passkey'}).click(),
      '/devices/confirm', 200);
    await tablet.getByText('spare-tablet', {exact: true}).waitFor({state: 'detached'});
    assert.equal(await tablet.evaluate(() => document.documentElement.scrollWidth), 320);
    const {audit} = await snapshot();
    assert.ok(audit.some(row => row.event === ':key/registered' && row.key === 'spare-tablet' && row.by === 'chromium-fixture'));
    assert.ok(audit.some(row => row.event === ':key/revoked' && row.key === 'spare-tablet' && row.by === 'spare-tablet'));
  } finally {
    await other.close();
  }
}

test('WebKit submits Deny from the real approval page', async () => {
  await withBrowser(webkit, async (context, page) => {
    const stalePage = await context.newPage();
    const url = `${origin}/approval/${ids[2]}`;
    const [reply] = await Promise.all([page.goto(url), stalePage.goto(url)]);
    const headers = reply.headers();
    assert.equal(headers['referrer-policy'], 'no-referrer');
    assert.equal(headers['content-security-policy'], "default-src 'self'; frame-ancestors 'none'");
    assert.equal(headers['cache-control'], 'no-store');
    await postFromPage(page, '#deny', `/deny/${ids[2]}`, 200);
    await statusIs(page, 'Request denied.');
    assert.equal((await snapshot()).requests[2].status, 'denied');
    await statusIs(stalePage, ANSWERED);
    assert.equal(await stalePage.getByRole('button', {name: 'Deny', exact: true}).isVisible(), false);
  });
});

async function stubWebKitPrompt(page, cancel) {
  await page.addInitScript(cancel => {
    // Some WebKit builds do not expose WebAuthn at all. Stub the browser's
    // credential interface, not the daemon's challenge or either POST.
    Object.defineProperty(globalThis, 'PublicKeyCredential', {
      value: {parseRequestOptionsFromJSON: options => options},
    });
    Object.defineProperty(navigator, 'credentials', {
      value: {get: async () => {
        document.documentElement.dataset.promptInvoked = 'true';
        if (cancel) throw new DOMException('fixture prompt cancelled', 'NotAllowedError');
        return {toJSON: () => ({})};
      }},
    });
  }, cancel);
}

test('WebKit reaches the verifier and displays a generic vault refusal', async () => {
  await withBrowser(webkit, async (_, page) => {
    // WebKit has no virtual authenticator. The browser, HTTP and verifier are real.
    await stubWebKitPrompt(page, false);
    await page.goto(`${origin}/approval/${ids[3]}`);
    await postFromPage(page, '#approve', `/approve/${ids[3]}`, 403);
    await statusIs(page, VAULT_REFUSAL);
    const {audit, requests} = await snapshot();
    assert.ok(audit.some(event => event.id === ids[3] && event.event === ':request/refused' &&
      event.reason === 'bad-assertion'), 'WebKit assertion reached the verifier');
    assert.equal(requests[3].status, 'pending');
  });
});

test('WebKit displays a different message when the passkey prompt is cancelled', async () => {
  await withBrowser(webkit, async (_, page) => {
    await stubWebKitPrompt(page, true);
    await page.goto(`${origin}/approval/${ids[4]}`);
    await page.locator('#approve').click();
    await statusIs(page, PROMPT_FAILURE);
    assert.equal(await page.locator('html').getAttribute('data-prompt-invoked'), 'true');
    assert.equal(origins.has(`/approve/${ids[4]}`), false);
    assert.equal(await page.locator('#approve').isEnabled(), true);
    assert.equal(await page.locator('#deny').isEnabled(), true);
  });
});


test('WebKit shows the live approval and ends it after keyboard confirmation', async () => {
  await withBrowser(webkit, async (_, page) => {
    await page.setViewportSize({width: 320, height: 760});
    await page.goto(`${origin}/approved`);
    assert.equal(await page.title(), 'Approved · Marigold vault');
    await page.getByText('garden-log', {exact: true}).waitFor();
    await page.getByText('1 today', {exact: true}).waitFor();
    await capture(page, 'webkit', 'approved');
    const end = page.getByRole('button', {name: 'End approval for garden-log'});
    await end.press('Enter');
    const keep = page.getByRole('button', {name: 'Keep'});
    assert.equal(await keep.evaluate(node => document.activeElement === node), true);
    await keep.press('Escape');
    assert.equal(await end.evaluate(node => document.activeElement === node), true);
    await end.press('Enter');
    await capture(page, 'webkit', 'confirm');
    assert.match(await page.locator('main').ariaSnapshot(), /group "End this approval\?"/);
    await postFromPage(page, () => page.getByRole('button', {name: 'End it'}).press('Enter'), `/end/${ids[0]}`, 200);
    await statusIs(page, 'Approval ended. No agent can use anything.');
    await page.reload();
    await page.getByText('No agent can use anything', {exact: true}).waitFor();
    const tabs = page.getByRole('navigation', {name: 'Vault'});
    assert.equal(await tabs.getByRole('link', {name: 'Devices'}).count(), 1);
    await tabs.getByRole('link', {name: 'Activity', exact: true}).click({timeout: ACTION_TIMEOUT});
    assert.equal(new URL(page.url()).pathname, '/activity');
    assert.equal(await tabs.getByRole('link', {name: 'Activity', exact: true}).getAttribute('aria-current'), 'page');
    await page.locator('main').getByText('Ended', {exact: true}).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  });
});
