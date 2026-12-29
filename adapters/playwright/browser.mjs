import {chromium} from 'playwright';
import {login, urlOrigin} from './login.mjs';
import {fileURLToPath} from 'node:url';

const MAX_FRAME = 65536;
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
  if (Buffer.byteLength(text) >= MAX_FRAME) throw new Error();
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
export async function run({routeFixture, fixtureOp} = {}) {
  process.umask(0o077);
  let browser;
  let flow;
  try {
    for await (const message of messages(process.stdin)) {
      switch (message.op) {
        case 'navigate': {
          if (browser) throw new Error();
          const {pin, site} = message;
          const url = loginUrl(pin, site.path);
          browser = await chromium.launch({headless: true, chromiumSandbox: true, timeout: LAUNCH_TIMEOUT});
          const context = await browser.newContext({acceptDownloads: false, serviceWorkers: 'block'});
          if (routeFixture) await routeFixture(context, message.fixture);
          const page = await context.newPage();
          flow = login(page, context, pin, site);
          const response = await page.goto(url, {waitUntil: 'domcontentloaded', timeout: PAGE_TIMEOUT});
          const origin = urlOrigin(page.url());
          if (origin === pin && !response?.ok()) throw new Error();
          await reply({origin});
          break;
        }
        case 'prepare': await reply({fields: await flow.prepare()}); break;
        case 'fill': await flow.fill(message.values); await reply({ok: true}); break;
        case 'session': await reply({session: await flow.session()}); break;
        default:
          if (!fixtureOp) throw new Error();
          await reply(await fixtureOp(chromium, message));
      }
    }
  } catch {
    // No diagnostic from Playwright, the browser or the credential pipe is public.
    process.exitCode = 1;
  } finally {
    await browser?.close().catch(() => {});
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await run();
