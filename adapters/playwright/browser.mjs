import {chromium} from 'playwright';
import {login, urlOrigin} from './login.mjs';
import {egress} from './egress.mjs';
import {credentials} from './network-policy.mjs';
import {fileURLToPath} from 'node:url';

const MAX_FRAME = 65536;
const MAX_SESSION = 1024 * 1024;
const LAUNCH_TIMEOUT = 5000;
const PAGE_TIMEOUT = 15000;

async function* messages(input) {
  let pending = Buffer.alloc(0);
  for await (const bytes of input) {
    pending = Buffer.concat([pending, bytes]);
    let end;
    while ((end = pending.indexOf(10)) !== -1) {
      if (end > MAX_FRAME) throw new Error();
      yield JSON.parse(pending.subarray(0, end).toString('utf8'));
      pending = pending.subarray(end + 1);
    }
    if (pending.length > MAX_FRAME) throw new Error();
  }
}

async function reply(payload) {
  const text = JSON.stringify(payload);
  if (Buffer.byteLength(text) >= (payload.session ? MAX_SESSION : MAX_FRAME)) {
    const {blocked, blockedDestinationRedacted} = payload;
    return reply({error: 'sign-in response too large', blocked, blockedDestinationRedacted, ...(payload.session ? {closed: true} : {})});
  }
  await new Promise((resolve, reject) => process.stdout.write(`${text}\n`, error => error ? reject(error) : resolve()));
}

function loginUrl(pin, path) {
  if (urlOrigin(pin) !== pin || !pin.startsWith('https://') || typeof path !== 'string' || !path.startsWith('/')) throw new Error();
  const url = new URL(path, pin);
  if (url.origin !== pin || url.username || url.password) throw new Error();
  return url.href;
}

// The optional hooks are only supplied by a separately launched test script;
// the production entry point does not load any fixture or accept route handlers.
export async function run({routeFixture, fixtureOp, networkFixture} = {}) {
  process.umask(0o077);
  let browser, proxy, flow, policy;
  try {
    for await (const message of messages(process.stdin)) {
      if (message.op === 'navigate') {
        if (browser) throw new Error();
        const {pin, site} = message;
        const url = loginUrl(pin, site.path);
        const origins = [pin, ...(site.origins || [])];
        for (const origin of origins) loginUrl(origin, '/');
        policy = credentials(origins);
        proxy = await egress(pin, origins, policy, {...networkFixture, fixtureOnly: Boolean(routeFixture)});
        browser = await chromium.launch({headless: true, chromiumSandbox: true, timeout: LAUNCH_TIMEOUT,
          proxy: {server: proxy.server, bypass: proxy.bypass, username: proxy.username, password: proxy.password},
          args: ['--disable-quic', '--disable-http2', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
            `--ignore-certificate-errors-spki-list=${proxy.spki}`]});
        const context = await browser.newContext({acceptDownloads: false, serviceWorkers: 'block'});
        if (routeFixture) await routeFixture(context, message.fixture);
        const page = await context.newPage();
        const stop = () => { void browser.close().catch(() => {}); };
        flow = await login(page, context, pin, origins, stop, policy);
        // Only the script-served test fixtures bypass the real proxy.
        if (routeFixture) await context.route('**/*', async route => {
          const req = route.request();
          const origin = urlOrigin(req.url());
          if (!req.url().startsWith('https://') || !policy.permits(origin, req.url(), await req.allHeaders(), req.postDataBuffer() || undefined)) {
            await route.abort();
          } else await route.fallback();
        });
        const response = await page.goto(url, {waitUntil: 'domcontentloaded', timeout: PAGE_TIMEOUT})
          .catch(error => { if (!flow.offsite) throw error; });
        if (!flow.offsite && !response?.ok()) throw new Error();
        await reply({origin: flow.offsite ? 'null' : urlOrigin(page.url())});
      } else if (flow) {
        const result = await flow.operate(message);
        // prepare is internal to fill; keep its notices until the public reply.
        await reply({...result, ...(result.ready ? {} : policy.takeBlocks())});
        if (result.session || result.closed) break;
      } else {
        if (!fixtureOp) throw new Error();
        await reply(await fixtureOp(chromium, message));
      }
    }
  } catch {
    // No diagnostic from Playwright, the browser or the credential pipe is public.
    process.exitCode = 1;
  } finally {
    await browser?.close().catch(() => {});
    proxy?.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await run();
