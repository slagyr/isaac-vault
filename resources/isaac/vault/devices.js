'use strict';
const statusLine = document.querySelector('#status');
const add = document.querySelector('#add-device');
let busy = false;

async function post(path, body) {
  const reply = await fetch(path, {method: 'POST', cache: 'no-store', credentials: 'omit', redirect: 'error',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  if (!reply.ok) throw new Error('Vault refused');
  return reply.json();
}

async function confirmDevice(intent, options) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const proof = await navigator.credentials.get({publicKey});
  if (!proof) throw new Error('Passkey prompt cancelled');
  return post('/devices/confirm', {...intent, challenge: options.publicKey.challenge, proof: proof.toJSON()});
}

if (add) {
  const button = add.querySelector('button');
  const input = add.querySelector('input');
  const transfer = document.querySelector('#device-code');
  const code = document.querySelector('#registration-code');
  let timer;
  function clearCode() {
    clearTimeout(timer);
    transfer.hidden = true;
    code.textContent = '';
  }
  add.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy) return;
    busy = button.disabled = input.disabled = true;
    clearCode();
    const intent = {purpose: 'add', label: input.value};
    statusLine.textContent = 'Confirm with a registered passkey…';
    try {
      const options = await post('/devices/options', intent);
      const result = await confirmDevice(intent, options);
      if (result.status !== 'issued') throw new Error('Vault refused');
      code.textContent = result.code;
      transfer.hidden = false;
      timer = setTimeout(clearCode, 300000);
      statusLine.textContent = 'Registration code ready.';
      input.value = '';
    } catch (_) {
      statusLine.textContent = 'Could not add the device. Check that its name is new and try again.';
    } finally {
      busy = button.disabled = input.disabled = false;
    }
  });
}

for (const card of document.querySelectorAll('[data-device]')) {
  const remove = card.querySelector('[data-remove]');
  if (!remove) continue;
  const group = card.querySelector('[data-removal]');
  const warning = group.querySelector('[data-warning]');
  const confirm = group.querySelector('[data-confirm-remove]');
  const keep = group.querySelector('[data-keep-device]');
  const intent = {purpose: 'remove', label: card.dataset.device};
  let options;
  function close() {
    group.hidden = true;
    remove.setAttribute('aria-expanded', 'false');
    remove.focus();
  }
  remove.addEventListener('click', async () => {
    if (busy || !group.hidden) return;
    busy = remove.disabled = true;
    statusLine.textContent = '';
    try {
      options = await post('/devices/options', intent);
      const count = options.approvals;
      warning.textContent = `Removing this device ends ${count} ${count === 1 ? 'approval' : 'approvals'}.`;
      group.hidden = false;
      remove.setAttribute('aria-expanded', 'true');
      keep.focus();
    } catch (_) {
      statusLine.textContent = 'Could not prepare removal. Reload to see the current devices.';
    } finally {
      busy = remove.disabled = false;
    }
  });
  keep.addEventListener('click', close);
  group.addEventListener('keydown', event => { if (event.key === 'Escape' && !busy) close(); });
  confirm.addEventListener('click', async () => {
    if (busy) return;
    busy = confirm.disabled = keep.disabled = true;
    statusLine.textContent = 'Confirm with a registered passkey…';
    try {
      const result = await confirmDevice(intent, options);
      if (result.status !== 'removed') throw new Error('Vault refused');
      location.reload();
    } catch (_) {
      statusLine.textContent = 'Could not remove the device. Choose Remove to review its approvals and try again.';
      close();
    } finally {
      busy = confirm.disabled = keep.disabled = false;
    }
  });
}
