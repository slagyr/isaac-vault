'use strict';
const button = document.querySelector('#approve');
const status = document.querySelector('#status');
const id = document.querySelector('#request-id').textContent;

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options, mode: 'same-origin', cache: 'no-store', credentials: 'omit', redirect: 'error'
  });
  if (!response.ok) throw new Error('Approval unavailable');
  return response.json();
}

button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    const options = await api(`/challenge/${id}`);
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
    const credential = await navigator.credentials.get({publicKey});
    const result = await api(`/approve/${id}`, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(credential.toJSON())
    });
    if (result.status !== 'approved') throw new Error('Approval refused');
    status.textContent = 'Approval accepted. Check the action status for the result.';
  } catch (_) {
    status.textContent = 'Approval did not complete. Verify the request is still pending and try again with a current browser.';
    button.disabled = false;
  }
});
button.disabled = false;
