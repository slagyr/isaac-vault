'use strict';
const form = document.querySelector('#enroll');
const status = document.querySelector('#status');
const codeInput = document.querySelector('#code');
const button = form.querySelector('button');

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    cache: 'no-store', credentials: 'omit', redirect: 'error', body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error('Registration refused');
  return response.json();
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  button.disabled = true;
  const code = codeInput.value;
  codeInput.value = '';
  try {
    const label = document.querySelector('#label').value;
    const options = await post('/register/options', label ? {code, label} : {code});
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
    const credential = await navigator.credentials.create({publicKey});
    const result = await post('/register', {code, proof: credential.toJSON()});
    if (result.status !== 'registered') throw new Error('Registration refused');
    status.textContent = 'Passkey registered.';
    form.hidden = true;
  } catch (_) {
    status.textContent = 'Registration did not complete. Check the code and try again with a current browser.';
  } finally {
    button.disabled = false;
  }
});
