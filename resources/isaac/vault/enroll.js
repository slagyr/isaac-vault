'use strict';
const form = document.querySelector('#enroll');
const status = document.querySelector('#status');
const codeInput = document.querySelector('#code');
const nameField = document.querySelector('#name-field');
const nameInput = document.querySelector('#label');
const button = form.querySelector('button');

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    cache: 'no-store', credentials: 'omit', redirect: 'error', body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error('Registration refused');
  return response.json();
}

function showName(show) {
  nameField.hidden = !show;
  nameInput.disabled = !show;
  nameInput.required = show;
  button.textContent = show ? 'Register passkey' : 'Continue';
  if (!show) nameInput.value = '';
}

codeInput.addEventListener('input', () => showName(false));
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = codeInput.readOnly = true;
  status.textContent = '';
  const code = codeInput.value;
  try {
    const options = await post('/register/options', nameInput.disabled ? {code} : {code, label: nameInput.value});
    if (options.status === 'name-required') {
      showName(true);
      nameInput.focus();
      return;
    }
    codeInput.value = '';
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
    const credential = await navigator.credentials.create({publicKey});
    const result = await post('/register', {code, proof: credential.toJSON()});
    if (result.status !== 'registered') throw new Error('Registration refused');
    status.textContent = 'Passkey registered.';
    form.hidden = true;
  } catch (_) {
    showName(false);
    status.textContent = 'Registration did not complete. Check the code and try again with a current browser.';
  } finally {
    button.disabled = codeInput.readOnly = false;
  }
});
