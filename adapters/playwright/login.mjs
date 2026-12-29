// Runs only inside the broker's private Playwright worker. No page output is returned.
const PAGE_TIMEOUT = 15000;
const refuse = () => { throw new Error('execution failed'); };
export const urlOrigin = url => new URL(url).origin;

function requireOrigin(frame, pin) {
  if (frame.isDetached() || urlOrigin(frame.url()) !== pin || urlOrigin(frame.page().url()) !== pin) refuse();
}

async function findForm(page, pin, selectors) {
  // A frame must contain the whole configured stage. Never find a field by
  // searching across origins, and do not retry a fill in a replacement document.
  const frames = [];
  for (const frame of page.frames()) {
    if (urlOrigin(frame.url()) !== pin) continue;
    const document = await frame.evaluateHandle(() => document);
    const matches = await document.evaluate((doc, selectors) => selectors.every(selector => doc.querySelector(selector)), selectors);
    if (matches) frames.push({frame, document});
    else await document.dispose();
  }
  if (frames.length !== 1) refuse();
  return frames[0];
}

// A single synchronous call in the selected *document*, not a Locator lookup
// followed by a second action that might silently re-resolve after navigation.
// window.origin checks the frame's security origin (including opaque sandboxed
// frames); the URL alone cannot distinguish a sandboxed frame from its parent.
function inDocument(doc, {pin, stage, values, submit}) {
  if (doc !== document || window.origin !== pin || location.origin !== pin ||
      top.origin !== pin || top.location.origin !== pin) throw new Error();
  const button = doc.querySelector(stage.submit);
  const fields = Object.entries(stage.fields).map(([key, selector]) => [key, doc.querySelector(selector)]);
  if (!(button instanceof HTMLButtonElement || button instanceof HTMLInputElement) || button.disabled ||
      button.type !== 'submit' || !button.form) throw new Error();
  const form = button.form;
  const action = new URL(button.hasAttribute('formaction') ? button.formAction : form.action);
  const method = button.hasAttribute('formmethod') ? button.formMethod : form.method;
  const target = button.getAttribute('formtarget') ?? form.getAttribute('target') ?? '';
  if (action.origin !== pin || action.username || action.password || method !== 'post' || !['', '_self'].includes(target)) {
    throw new Error();
  }
  const seen = new Set();
  for (const [key, field] of fields) {
    if (!(field instanceof HTMLInputElement) || field.form !== form || !field.name || field.readOnly || field.disabled ||
        seen.has(field) || (key === 'password' && field.type !== 'password')) throw new Error();
    seen.add(field);
  }
  if (submit) return button.click();
  if (values) {
    for (const [key, field] of fields) {
      // No handlers run between filling fields; verify context again before submitting.
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, values[key]);
    }
  }
}

export function login(page, context, pin, site) {
  let generation = 0;
  let prepared;
  let index = 0;
  let succeeded = false;
  const sensitive = [];
  const stages = [site.credentials, ...(site['one-time-code'] ? [site['one-time-code']] : [])];
  page.on('framenavigated', () => generation++);
  page.on('framedetached', () => generation++);
  page.on('frameattached', () => generation++);

  async function prepare() {
    if (prepared || index >= stages.length) refuse();
    requireOrigin(page.mainFrame(), pin);
    const stage = stages[index];
    if (await page.locator(site.success).isVisible()) refuse();
    const before = generation;
    const {frame, document} = await findForm(page, pin, [...Object.values(stage.fields), stage.submit]);
    requireOrigin(frame, pin);
    await document.evaluate(inDocument, {pin, stage});
    if (generation !== before) refuse();
    prepared = {frame, document, stage, before};
    return Object.keys(stage.fields);
  }

  async function fill(values) {
    if (!prepared) refuse();
    const {frame, document, stage, before} = prepared;
    prepared = null;
    const keys = Object.keys(stage.fields);
    if (Object.keys(values).length !== keys.length || keys.some(k => typeof values[k] !== 'string' || !values[k])) refuse();
    for (const key of keys) if (key !== 'username') sensitive.push(values[key]);
    requireOrigin(frame, pin);
    if (generation !== before) refuse();
    await document.evaluate(inDocument, {pin, stage, values});
    requireOrigin(frame, pin);
    if (generation !== before) refuse();
    await document.evaluate(inDocument, {pin, stage, submit: true});
    await document.dispose();
    index++;
    if (index < stages.length) {
      const next = stages[index];
      await page.waitForFunction(selector => !!document.querySelector(selector), Object.values(next.fields)[0], {timeout: PAGE_TIMEOUT});
    } else {
      await page.locator(site.success).waitFor({state: 'visible', timeout: PAGE_TIMEOUT});
      requireOrigin(page.mainFrame(), pin);
      succeeded = true;
    }
  }

  async function session() {
    if (!succeeded) refuse();
    requireOrigin(page.mainFrame(), pin);
    const state = await context.storageState();
    const host = new URL(pin).hostname;
    const output = {
      cookies: state.cookies.filter(cookie => cookie.domain === host && cookie.secure && !('partitionKey' in cookie)),
      origins: state.origins.filter(entry => entry.origin === pin),
    };
    // A misconfigured/unsafe site might mirror the value into browser storage.
    const containsSecret = value => typeof value === 'string'
      ? sensitive.some(secret => value.includes(secret) || value.includes(encodeURIComponent(secret)))
      : value !== null && typeof value === 'object' && Object.entries(value).some(pair => pair.some(containsSecret));
    requireOrigin(page.mainFrame(), pin);
    if (containsSecret(output)) refuse();
    return output;
  }

  return {prepare, fill, session};
}
