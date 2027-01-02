import {appendFile} from 'node:fs/promises';
import {run} from '../../adapters/playwright/browser.mjs';

const signedIn = site => `<div id="signed-in">${site.username}</div>`;
const input = (name, label, type = 'text', extra = '') =>
  `<label>${label}<input id="${name}" name="${name}" type="${type}" ${extra}></label>`;
const form = (path, fields, button, extra = '') =>
  `<form method="post" action="${path}">${fields}${extra}<button type="submit">${button}</button></form>`;
const username = input('username', 'Username', 'text', 'autocomplete="username"');
const password = input('password', 'Password', 'password', 'autocomplete="current-password"');
const show = `<button type="button" onclick="document.querySelector('#password').type='text'">Show password</button>`;
const plain = form('/sign-in', input('device', 'Device name') + username + password, 'Sign in', show);
const codeForm = form('/verify', input('code', 'Code', 'text', 'autocomplete="one-time-code"'), 'Verify');
const sixForm = form('/verify', Array.from({length: 6}, (_, i) =>
  input(`digit-${i}`, 'Code digit', 'text', 'maxlength="1" autocomplete="one-time-code"')).join(''), 'Verify') +
  `<script>const boxes = [...document.querySelectorAll('input')]; boxes[0].addEventListener('paste', event => {
    event.preventDefault(); [...event.clipboardData.getData('text/plain')].forEach((digit, i) => { boxes[i].value = digit; });
  });</script>`;
const codeSpreadForm = mode => {
  const boxes = Array.from({length: 6}, (_, i) =>
    input(`digit-${i}`, `Digit ${i + 1} of 6`, 'text', 'maxlength="1"')).join('');
  return form('/verify', boxes + input('reference', 'Reference', 'text', 'value="Reference 42"') +
    input('device', 'Device name') + '<div id="status"></div><div id="mirror"></div>', 'Verify') + `<script>
  const mode = ${JSON.stringify(mode)};
  const first = document.querySelector('#digit-0');
  first.addEventListener('input', event => {
    const code = event.target.value;
    const distribute = () => {
      if (mode === 'text') {
        document.querySelector('#mirror').innerHTML = '<h1>' + [...code].map(d => '<div>' + d + '</div>').join('') + '</h1>' +
          '<p>Invoice 96789014</p><p>Count 42</p>' +
          [...code].map(d => '<h2>' + d + '</h2>').join('') +
          '<button aria-label="Retry ' + [...code].join(' ') + '">Retry</button>' +
          '<button aria-label="Retry ' + [...code].join(' ') + '">Retry</button>' +
          [...code].map(d => '<button type=button aria-label=' + d + '>Digit</button>').join('');
      } else if (mode === 'frame') {
        const iframe = document.createElement('iframe');
        iframe.src = '/code-fragment';
        iframe.onload = () => {
          iframe.contentDocument.querySelector('input').value = code.slice(-3);
          document.querySelector('#status').textContent = 'Distribution complete';
        };
        document.body.append(iframe);
        document.querySelectorAll('input[id^=digit-]').forEach(box => box.remove());
        return;
      } else {
        for (const [i, digit] of [...code].entries()) {
          let box = document.querySelector('#digit-' + i);
          if (mode === 'replacement') {
            const replacement = box.cloneNode();
            box.replaceWith(replacement);
            box = replacement;
          }
          box.value = digit;
        }
      }
      document.querySelector('#status').textContent = 'Distribution complete';
    };
    if (mode === 'timer') setTimeout(distribute, 400);
    else distribute();
  });
  </script>`;
};
const fieldSpread = field => input('prefix', 'Prefix', 'text', 'readonly') +
  input('suffix', 'Suffix', 'text', 'disabled') + '<input id=submit-copy type=button value=Continue>' + '<script>document.querySelector(' + JSON.stringify('#' + field) +
  `).addEventListener('change', event => {
    document.querySelector('#prefix').value = event.target.value.slice(0, 5);
    document.querySelector('#suffix').value = event.target.value.slice(-4).toUpperCase();
    document.querySelector('#submit-copy').value = event.target.value.slice(0, 5);
  });</script>`;
const scriptForm = `<section>${username}${password}<button>Sign in</button></section><script>
  document.querySelector('button').onclick = async () => {
    const body = new URLSearchParams({username: document.querySelector('#username').value,
      password: document.querySelector('#password').value});
    const response = await fetch('/sign-in', {method: 'POST', body});
    const url = await response.text(); if (response.ok) location.assign(url);
  };</script>`;
const mirrors = `<h1></h1><p></p><script>document.querySelector('#password').addEventListener('input', event => {
  const p = event.target.value;
  document.title = encodeURIComponent(p);
  document.querySelector('h1').textContent = btoa(p);
  document.querySelector('p').textContent = p.replace('&', '&amp;');
  localStorage.setItem('mirrored', btoa(p));
});</script>`;
const escapedMirrors = `<h1></h1><script>document.querySelector('#password').addEventListener('input', event => {
  const value = event.target.value;
  const escape = s => JSON.stringify(s).slice(1, -1);
  const upper = document.querySelector('h1');
  upper.style.textTransform = 'uppercase';
  upper.textContent = value;
  for (const [i, text] of [escape(value), escape(escape(value))].entries()) {
    const p = document.createElement('p'); p.textContent = text; document.body.append(p);
  }
});</script>`;
const homeBoxes = ({boxes = [], delay = 0} = {}) => {
  const settings = JSON.stringify({boxes, delay}).replace(/</g, '\\u003c');
  return `
  const {boxes, delay} = ${settings};
  function renderBoxes(root) {
    const render = () => {
      for (const {label, value, type = 'text', autocomplete, readOnly} of boxes) {
        const box = document.createElement('input');
        box.type = type;
        box.value = value;
        box.setAttribute('aria-label', label);
        if (autocomplete) box.autocomplete = autocomplete;
        if (readOnly) box.readOnly = true;
        root.append(box);
      }
    };
    if (delay) setTimeout(render, delay);
    else render();
  }`;
};
const onePageForm = site => {
  const next = {'/identify': form('/sign-in', password, 'Next'), '/sign-in': codeForm};
  const {placement} = site.onePage;
  const home = placement === 'frame' ? 'document.body.append(Object.assign(document.createElement("iframe"), {src: "/home-boxes"}));' :
    placement === 'shadow' ? 'renderBoxes(document.querySelector("section").attachShadow({mode: "open"}));' :
    'renderBoxes(document.querySelector("section"));';
  return form('/identify', username, 'Next') + `<script>
  ${homeBoxes(site.onePage)}
  document.addEventListener('submit', async event => {
    event.preventDefault();
    const {target} = event;
    const response = await fetch(target.action, {method: 'POST', body: new URLSearchParams(new FormData(target))});
    if (!response.ok) return;
    const path = new URL(target.action).pathname;
    if (path !== '/verify') target.outerHTML = ${JSON.stringify(next)}[path];
    else {
      target.outerHTML = '<h1>Signed in</h1><section></section>';
      ${home}
    }
  });</script>`;
};
const cookie = 'voyage=welcome-aboard; Secure; HttpOnly; SameSite=Lax; Path=/';
const headers = {'content-type': 'text/html'};

async function fixtures(sites, signIns, route) {
  const request = route.request();
  const {origin, pathname} = new URL(request.url());
  const site = sites[origin];
  const html = (body, extra = {}, status = 200) => route.fulfill({body, status, headers: {...headers, ...extra}});
  const redirect = (target, extra) => html(`<script>location.replace(${JSON.stringify(target)});</script>`, extra);
  const hasCookie = async token => (await request.headerValue('cookie'))?.includes(token);
  if (pathname === '/form.js') return route.fulfill({contentType: 'text/javascript', body: `document.body.innerHTML = ${JSON.stringify(plain)};`});
  if (pathname === '/extra-cookie') return html('', {'set-cookie': cookie});
  if (request.method() === 'POST') {
    const fields = new URLSearchParams(request.postData());
    if (pathname === '/identify') {
      if (site?.username !== fields.get('username')) return html(form('/identify', username, 'Next'), {}, 401);
      return html(form('/sign-in', password, 'Next'), {'set-cookie': 'identified=yes; Secure; HttpOnly; Path=/'});
    }
    if (pathname === '/sign-in') {
      if (signIns) await appendFile(signIns, `${origin}\n`, {mode: 0o600});
      const identified = site?.pages || site?.onePage ? await hasCookie('identified=yes') : site?.username === fields.get('username');
      if (!site || !identified || site.password !== fields.get('password')) {
        return html(site?.pages ? form('/sign-in', password, 'Next') : plain, {}, 401);
      }
      if (site['one-time-code']) return html(site.spread ? codeSpreadForm(site.spread) : site.six ? sixForm : codeForm,
        {'set-cookie': 'challenge=required; Secure; HttpOnly; Path=/'});
    } else if (pathname !== '/verify' || !site || !await hasCookie('challenge=required') ||
               (site.six ? Array.from({length: 6}, (_, i) => fields.get(`digit-${i}`)).join('') : fields.get('code')) !== site['one-time-code']) {
      return html(site?.six ? sixForm : codeForm, {}, 401);
    }
    if (site.onePage) return html('', {'set-cookie': cookie});
    const destination = site.pages ? '/bridge' : '/entries';
    return site.script ? html(destination, {'set-cookie': cookie}) : redirect(destination, {'set-cookie': cookie});
  }
  if (pathname === '/sign-in') {
    if (site?.redirect) return redirect(`${site.redirect}/sign-in`);
    if (site?.embed) return html(`<iframe src="${site.embed}/sign-in"></iframe>`);
    if (site?.same) return html('<iframe src="/embedded"></iframe>');
    if (site?.['wrong-action']) return html(plain.replace('action="/sign-in"', `action="${site['wrong-action']}/sign-in"`));
    if (site?.onePage) return html(onePageForm(site));
    if (site?.pages) return html(form('/identify', username, 'Next'));
    if (site?.formScript) return html(`<script defer src="${site.formScript}/form.js"></script>`);
    const external = site?.external ? `<h1>Waiting</h1><a href="${site.external}/extra-cookie">Leave site</a>
      <script>document.querySelector('#password').addEventListener('input', async event => {
        const heading = document.querySelector('h1');
        try {
          await fetch(${JSON.stringify(site.external + '/extra-cookie')}, {method: 'POST', mode: 'no-cors', body: event.target.value});
          heading.textContent = 'Cross-site request sent';
        } catch { heading.textContent = 'Cross-site request blocked'; }
      });</script>` : '';
    return html(site?.script ? scriptForm : plain + (site?.mirror ? mirrors : '') + (site?.escapedMirrors ? escapedMirrors : '') + (site?.fieldSpread ? fieldSpread(site.fieldSpread) : '') + external,
      site?.guest ? {'set-cookie': 'visitor=anonymous; Secure; Path=/'} : {});
  }
  if (pathname === '/home-boxes' && site?.onePage) return html(`<body><script>${homeBoxes(site.onePage)}
    renderBoxes(document.body);</script>`);
  if (pathname === '/code-fragment') return html(input('fragment', 'Code fragment'));
  if (pathname === '/embedded') return html(plain);
  if (site && ['/entries', '/bridge'].includes(pathname)) {
    if (!await hasCookie('voyage=welcome-aboard')) return html('Not signed in');
    const extra = site['extra-cookie'] ? `<iframe src="${site['extra-cookie']}/extra-cookie"></iframe>
      <script>localStorage.setItem("fixture", "captains-log")</script>` : '';
    const large = site.large ? '<script>localStorage.setItem("workspace", "w".repeat(80000))</script>' : '';
    const ordinary = site.ordinary ? `<a href="/entries">Invite code</a><button>Promo code</button>` +
      input('postal-code', 'Postal code') + input('country-code', 'Country code') : '';
    const store = site.store !== undefined ? `<script>localStorage.setItem('profile', ${JSON.stringify(site.store)})</script>` : '';
    return html(signedIn(site) + extra + large + ordinary + store);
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
