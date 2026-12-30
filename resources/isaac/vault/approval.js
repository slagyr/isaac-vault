'use strict';
const approve = document.querySelector('#approve');
const deny = document.querySelector('#deny');
const status = document.querySelector('#status');
const id = document.querySelector('#request-id').textContent;

class VaultRefusal extends Error {}

async function api(path, options = {}) {
  // Use Fetch's default mode: same-origin mode plus no-referrer sends Origin: null in WebKit.
  const response = await fetch(path, {
    ...options, cache: 'no-store', credentials: 'omit', redirect: 'error'
  });
  if (response.status === 403) throw new VaultRefusal();
  if (!response.ok) throw new Error('Vault unavailable');
  return response.json();
}

function enableActions(enabled) {
  approve.disabled = !enabled;
  deny.disabled = !enabled;
}

approve.addEventListener('click', async () => {
  enableActions(false);
  try {
    const options = await api(`/challenge/${id}`);
    let credential;
    try {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
      credential = await navigator.credentials.get({publicKey});
      if (!credential) throw new Error();
    } catch (_) {
      status.textContent = 'The passkey prompt did not finish.';
      enableActions(true);
      return;
    }
    const result = await api(`/approve/${id}`, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(credential.toJSON())
    });
    if (result.status !== 'approved') throw new Error('Approval refused');
    status.textContent = 'Approval accepted. Check the action status for the result.';
  } catch (error) {
    status.textContent = error instanceof VaultRefusal ? 'The request was refused by the vault.' :
      'Approval did not complete. Check whether the request is still waiting.';
    enableActions(true);
  }
});
deny.addEventListener('click', async () => {
  enableActions(false);
  try {
    const result = await api(`/deny/${id}`, {method: 'POST'});
    if (result.status !== 'denied') throw new Error('Denial refused');
    status.textContent = 'Request denied.';
  } catch (error) {
    status.textContent = error instanceof VaultRefusal ? 'The request was refused by the vault.' :
      'Denial did not complete. Check whether the request is still waiting.';
    enableActions(true);
  }
});
enableActions(true);
