// Serialized into Chromium's isolated world with documentCommand. Only the
// boolean result leaves the document; do not return field values for finish.
export function hasCodeInBoxes(values, codes) {
  const boxes = values.map(value => value.replace(/[\s-]/g, ''));
  return codes.some(raw => {
    const code = raw.replace(/[\s-]/g, '');
    if (!code) return false;
    const width = Math.min(3, code.length);
    const fragments = new Set(Array.from({length: code.length - width + 1}, (_, i) => code.slice(i, i + width)));
    let tail = '';
    for (const box of boxes) {
      for (let i = 0; i + width <= box.length; i++) {
        if (fragments.has(box.slice(i, i + width))) return true;
      }
      // Only a full code can match across boxes. Keep just enough of the
      // preceding run to check the boundary, and stop at empty boxes.
      if (!box) tail = '';
      else if (code.length > 1) {
        const joined = tail + box.slice(0, code.length - 1);
        if (joined.includes(code)) return true;
        tail = (tail + box).slice(1 - code.length);
      }
    }
    return false;
  });
}

// Serialized into Chromium's isolated world. Its state is scoped to this
// execution context/document and not visible to scripts in the page world.
export function documentCommand({op, pin, token, id, field, value, guarded, codes, passwords}, codeInBoxes) {
  const fail = error => ({error});
  try {
    if (origin !== pin || location.origin !== pin || top.origin !== pin || top.location.origin !== pin) {
      return fail('not the approved site');
    }
  } catch { return fail('not the approved site'); }

  const hidden = '(filled by the vault)';
  const state = globalThis.vaultDocument ??= {token, keys: new WeakMap(), filled: new WeakSet(), next: 0, challenges: new WeakSet(), typed: new WeakMap()};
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
  // Only the worker can establish provenance, before releasing a credential
  // anywhere in this top-level document. New or replaced elements have no entry.
  if (op === 'remember') {
    state.beforeFill ??= new WeakMap(controls().map(el => [el, el.value]));
    return {ok: true};
  }
  const privateValue = (el, value) => {
    if (state.typed.has(el) && state.typed.get(el) === value) return false;
    return state.filled.has(el) || (guarded && Boolean(value) && state.beforeFill?.get(el) !== value);
  };

  const label = el => {
    const cited = (el.getAttribute('aria-labelledby') || '').split(/\s+/).slice(0, 8)
      .map(key => document.getElementById(key)?.textContent || '').join(' ');
    const labels = Array.from(el.labels || []).map(label => label.textContent).join(' ');
    const fallback = isButton(el) ? el.innerText ||
      (el.value && privateValue(el, el.value) ? hidden : el.value) || el.getAttribute('alt') : el.placeholder;
    return bounded(normalize(cited.trim() || el.getAttribute('aria-label') || labels.trim() || fallback || ''), 256);
  };
  const textInput = el => el.localName === 'textarea' || (el.localName === 'input' &&
    ['text', 'password', 'email', 'tel', 'search', 'url', 'number'].includes(el.type));
  const editable = el => textInput(el) && !el.matches(':disabled, [readonly], [role=button]');
  const isCode = el => el.autocomplete.toLowerCase().trim().split(/\s+/).at(-1) === 'one-time-code' ||
    [el.name, label(el)].some(text => {
      const words = text.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ');
      return /\b(?:otp\d*|totp\d*|2fa|mfa|(?:one\s*time|sign\s*in|login|verification|security|authentication|authenticator|confirmation|access)\s+(?:code|pin)\d*)\b/i.test(words);
    });

  if (op === 'scan' || op === 'look' || op === 'challenge') {
    const elements = controls();
    if (op === 'challenge') {
      if (elements.some(el => editable(el) && (el.type === 'password' || state.challenges.has(el) || isCode(el)))) {
        return {challenge: true};
      }
      const values = elements.filter(textInput).map(el => el.value);
      return {challenge: passwords.some(password => values.some(value => value.includes(password))) ||
        (codes.length > 0 && codeInBoxes(values, codes))};
    }
    const fields = elements.slice(0, 60).map(el => {
      if (!state.keys.has(el)) state.keys.set(el, ++state.next);
      const kind = isButton(el) ? 'button' : el.type || el.localName;
      const descriptor = {id: state.keys.get(el), label: label(el), kind};
      if (op === 'look') {
        const value = el.value || '';
        descriptor.value = kind === 'button' ? '' : privateValue(el, value) ? hidden :
          kind === 'password' ? '' : bounded(value, 1024);
      }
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
  function fillRefusal() {
    if (field === 'password' && el.type !== 'password') return 'not a password field';
    if (!el.form) return;
    const actions = [el.form.action, ...Array.from(el.form.elements).filter(b =>
      ['submit', 'image'].includes(b.type) && b.hasAttribute('formaction')).map(b => b.formAction)];
    if (actions.some(action => {
      const url = new URL(action, location.href);
      return url.origin !== pin || url.username || url.password;
    })) return 'unsafe form destination';
  }
  if (op !== 'type') {
    const error = fillRefusal();
    if (error) return fail(error);
    if (op === 'prepare') return {ready: true};
  }
  el.focus();
  if (!el.isConnected || el.ownerDocument !== document || !editable(el) || location.origin !== pin || top.location.origin !== pin) {
    return fail('page changed; look again');
  }
  if (op === 'fill') {
    // Focus handlers can change the input or its form before it receives the value.
    const error = fillRefusal();
    if (error) return fail(error);
    state.filled.add(el);
    state.typed.delete(el);
    if (field === 'password' || field === 'one-time-code') state.challenges.add(el);
  }

  // Multi-box widgets commonly handle paste on the first box. If the site
  // cancels the paste, leave its own distribution alone. Otherwise fill one field.
  if (field === 'one-time-code') {
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', value);
    const nativePaste = el.dispatchEvent(new ClipboardEvent('paste', {clipboardData, bubbles: true, cancelable: true}));
    if (!nativePaste) return {ok: true};
    if (!el.isConnected || !editable(el)) return fail('page changed; look again');
  }
  const proto = el.localName === 'input' ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
  if (op === 'type') state.typed.set(el, value);
  el.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true, inputType: 'insertReplacementText'}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {ok: true};
}
