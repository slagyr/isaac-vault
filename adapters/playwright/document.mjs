// Serialized into Chromium's isolated world. Its state is scoped to this
// execution context/document and not visible to scripts in the page world.
export function documentCommand({op, pin, token, id, field, value}) {
  const fail = error => ({error});
  try {
    if (origin !== pin || location.origin !== pin || top.origin !== pin || top.location.origin !== pin) {
      return fail('not the approved site');
    }
  } catch { return fail('not the approved site'); }

  const state = globalThis.vaultDocument ??= {token, keys: new WeakMap(), filled: new WeakSet(), next: 0, code: new WeakSet()};
  const root = document.body;
  const bounded = (str, max) => str.length <= max ? str : '';
  const normalize = str => str.replace(/\s+/g, ' ').trim();
  const visible = el => {
    const rect = el.getBoundingClientRect();
    return el.isConnected && rect.width > 0 && rect.height > 0 && el.checkVisibility({visibilityProperty: true});
  };
  const controlSelector = 'input:not([type=hidden]), textarea, button, select, a[href], [role=button]';
  const controls = () => {
    const result = [];
    const walker = document.createTreeWalker(root || document, NodeFilter.SHOW_ELEMENT);
    for (let el, n = 0; n < 12000 && (el = walker.nextNode()); n++) {
      if (el.matches(controlSelector) && visible(el)) result.push(el);
      if (el.shadowRoot) {
        for (const nested of el.shadowRoot.querySelectorAll(controlSelector)) if (visible(nested)) result.push(nested);
      }
    }
    return result;
  };
  const isButton = el => el.matches('button, a[href], [role=button], input:is([type=button], [type=submit], [type=reset], [type=image])');
  const label = el => {
    const cited = (el.getAttribute('aria-labelledby') || '').split(/\s+/).slice(0, 8)
      .map(key => document.getElementById(key)?.textContent || '').join(' ');
    const labels = Array.from(el.labels || []).map(label => label.textContent).join(' ');
    return bounded(normalize(cited.trim() || el.getAttribute('aria-label') || labels.trim() ||
      (isButton(el) ? el.innerText || el.value || el.getAttribute('alt') : el.placeholder) || ''), 256);
  };
  const isCode = el => state.code.has(el) || el.autocomplete === 'one-time-code' ||
    /\b(code|otp|totp|2fa|mfa|verification pin)\b/i.test([el.name, el.id, label(el)].join(' ').replaceAll(/[_-]/g, ' '));
  const editable = el => el.matches('textarea, input:is([type=text], [type=password], [type=email], [type=tel], [type=search], [type=url], [type=number], :not([type]))') &&
    !el.matches(':disabled, [readonly]');

  if (op === 'scan' || op === 'look' || op === 'challenge') {
    const elements = controls();
    if (op === 'challenge') return {challenge: elements.some(el => el.type === 'password' || isCode(el))};
    const fields = elements.slice(0, 60).map(el => {
      if (!state.keys.has(el)) state.keys.set(el, ++state.next);
      const kind = isButton(el) ? 'button' : el.type || el.localName;
      const descriptor = {id: state.keys.get(el), label: label(el), kind};
      if (op === 'look') descriptor.value = state.filled.has(el) ? '(filled by the vault)' :
        (kind === 'button' || kind === 'password' ? '' : bounded(el.value || '', 1024));
      return descriptor;
    });
    if (op === 'scan') return {token: state.token, fields};
    const headings = [...document.querySelectorAll('h1,h2,h3,h4,h5,h6,[role=heading]')].slice(0, 16)
      .filter(visible).map(el => bounded(normalize(el.innerText || el.textContent), 512));
    return {token: state.token, fields, headings, title: bounded(document.title, 512), text: bounded(root?.innerText || '', 16000)};
  }

  if (state.token !== token) return fail('page changed; look again');
  const el = controls().find(candidate => state.keys.get(candidate) === id);
  if (!el) return fail('page changed; look again');
  if (op === 'click') {
    if (el.matches(':disabled')) return fail('field unavailable');
    el.click();
    return {ok: true};
  }
  if (!editable(el)) return fail('field unavailable');
  if (op !== 'type') {
    if (field === 'password' && el.type !== 'password') return fail('not a password field');
    const form = el.form;
    if (form) {
      const actions = [form.action, ...Array.from(form.elements).filter(b =>
        ['submit', 'image'].includes(b.type) && b.hasAttribute('formaction')).map(b => b.formAction)];
      if (actions.some(action => {
        const url = new URL(action, location.href);
        return url.origin !== pin || url.username || url.password;
      })) return fail('unsafe form destination');
    }
    if (op === 'prepare') return {ready: true};
    state.filled.add(el);
    if (field === 'one-time-code') state.code.add(el);
  }

  el.focus();
  if (!el.isConnected || el.ownerDocument !== document || !editable(el) ||
      (field === 'password' && el.type !== 'password')) return fail('page changed; look again');
  // Multi-box widgets commonly handle paste on the first box. If the site
  // cancels the paste, leave its own distribution alone. Otherwise fill one field.
  if (field === 'one-time-code') {
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', value);
    if (!el.dispatchEvent(new ClipboardEvent('paste', {clipboardData, bubbles: true, cancelable: true}))) return {ok: true};
  }
  const proto = el.localName === 'input' ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
  el.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true, inputType: 'insertReplacementText'}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {ok: true};
}
