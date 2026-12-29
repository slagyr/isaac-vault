import {appendFile} from 'node:fs/promises';
import {run} from '../../adapters/playwright/browser.mjs';

const signedIn = site => `<div id="signed-in">${site.username}</div>`;
const form = (path, fields) => `<form method="post" action="${path}">${fields.map(([name, type]) =>
  `<input id="${name}" name="${name}" type="${type}">`).join('')}<button type="submit">Continue</button></form>`;
const loginForm = form('/sign-in', [['username', 'text'], ['password', 'password']]);
const codeForm = form('/verify', [['one-time-code', 'text']]);
const cookie = 'voyage=welcome-aboard; Secure; HttpOnly; SameSite=Lax; Path=/';
const headers = {'content-type': 'text/html'};

async function fixtures(sites, signIns, route) {
  const request = route.request();
  const {origin, pathname} = new URL(request.url());
  const site = sites[origin];
  const html = (body, extra = {}) => route.fulfill({body, headers: {...headers, ...extra}});
  // A document redirect still passes through Playwright interception on the next request,
  // unlike a routed HTTP 302 whose redirect hop may use the network.
  const redirect = target => html(`<script>location.replace(${JSON.stringify(target)});</script>`);
  if (pathname === '/extra-cookie') return html('', {'set-cookie': cookie});
  if (request.method() === 'POST') {
    const fields = new URLSearchParams(request.postData());
    if (pathname === '/sign-in') {
      if (signIns) await appendFile(signIns, `${origin}\n`, {mode: 0o600});
      if (!site || site.username !== fields.get('username') || site.password !== fields.get('password')) return html('Refused');
      if (site['one-time-code']) return html(codeForm, {'set-cookie': 'challenge=required; Secure; HttpOnly; Path=/'});
    } else if (pathname !== '/verify' || !site || fields.get('one-time-code') !== site['one-time-code']) {
      return html('Refused');
    }
    const extra = site['extra-cookie'] ? `<iframe src="${site['extra-cookie']}/extra-cookie"></iframe>` : '';
    const details = site['extra-cookie'] ? '<script>localStorage.setItem("fixture", "captains-log")</script>' : '';
    return html(signedIn(site) + extra + details, {'set-cookie': cookie});
  }
  if (pathname === '/sign-in') {
    if (site?.redirect) return redirect(`${site.redirect}/sign-in`);
    if (site?.embed) return html(`<iframe src="${site.embed}/sign-in"></iframe>`);
    if (site?.same) return html('<iframe src="/embedded"></iframe>');
    if (site?.['wrong-action']) return html(loginForm.replace('action="/sign-in"', `action="${site['wrong-action']}/sign-in"`));
    return html(loginForm);
  }
  if (pathname === '/embedded') return html(loginForm);
  if (site && ['/entries', '/bridge'].includes(pathname)) {
    return request.headerValue('cookie').then(value =>
      html(value?.includes('voyage=welcome-aboard') ? signedIn(site) : 'Not signed in'));
  }
  return route.abort();
}

const routeFixture = (context, {sites = {}, 'sign-ins': signIns} = {}) =>
  context.route('**/*', route => fixtures(sites, signIns, route));

async function denyFromPage(page, {url, html, script, headers}) {
  const root = new URL(url).origin;
  await page.route('**/*', route => {
    switch (route.request().url()) {
      case url: return route.fulfill({body: html, headers});
      case `${root}/approval.js`: return route.fulfill({body: script, contentType: 'text/javascript'});
      default: return route.fulfill({json: {status: 'denied'}});
    }
  });
  await page.goto(url);
  const [request] = await Promise.all([
    page.waitForRequest(req => req.method() === 'POST', {timeout: 3000}),
    page.getByRole('button', {name: 'Deny', exact: true}).click({timeout: 3000}),
  ]);
  return {method: request.method(), path: new URL(request.url()).pathname,
    origin: await request.headerValue('origin'), proof: request.postData()};
}

await run({routeFixture, fixtureOp: async (chromium, {op, fixture, session, url, ...args}) => {
  const browser = await chromium.launch({headless: true, chromiumSandbox: true});
  try {
    if (op === 'deny-from-page') return await denyFromPage(await browser.newPage(), {url, ...args});
    if (op !== 'inspect-session') throw new Error();
    const context = await browser.newContext({storageState: session, serviceWorkers: 'block'});
    await routeFixture(context, fixture);
    const page = await context.newPage();
    await page.goto(url);
    return {username: await page.locator('#signed-in').textContent({timeout: 3000})};
  } finally {
    await browser.close();
  }
}});
