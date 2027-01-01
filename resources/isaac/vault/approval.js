'use strict';
const statusLine = document.querySelector('#status');
const form = document.querySelector('form[data-request]');
const started = performance.now();

class VaultRefusal extends Error {}

async function api(path, body, method = 'POST') {
  // WebKit can send Origin: null with Fetch's explicit same-origin mode and no-referrer.
  const options = {method, cache: 'no-store', credentials: 'omit', redirect: 'error'};
  if (body !== undefined) {
    options.headers = {'Content-Type': 'application/json'};
    options.body = JSON.stringify(body);
  }
  const reply = await fetch(path, options);
  if (reply.status === 403) throw new VaultRefusal();
  if (!reply.ok) throw new Error('Vault unavailable');
  return reply.json();
}

function brief(ms) {
  const seconds = Math.floor(Math.max(0, ms) / 1000);
  const days = Math.floor(seconds / 86400);
  if (days) return days === 1 ? '1 day' : `${days} days`;
  if (seconds >= 3600) return `${Math.floor(seconds / 3600)} hr`;
  if (seconds >= 60) return `${Math.floor(seconds / 60)} min`;
  return `${seconds} sec`;
}

function tick() {
  const elapsed = performance.now() - started;
  document.querySelectorAll('[data-age]').forEach(node => {
    const age = Number(node.dataset.age) + elapsed;
    const by = node.dataset.askBy;
    node.textContent = `${by ? `${by} asked ` : ''}${age < 60000 ? 'just now' : `${brief(age)} ago`}`;
  });
  document.querySelectorAll('[data-left]').forEach(node => {
    const left = Math.max(0, Number(node.dataset.left) - elapsed);
    node.textContent = `${node.dataset.prefix || ''}${brief(left)} left`;
    const card = node.closest('li');
    const progress = card?.querySelector('progress');
    if (progress) progress.value = left;
    if (card && left === 0) {
      card.remove();
      if (statusLine && !document.querySelector('[data-approval]')) statusLine.textContent = 'No agent can use anything';
      if (!statusLine) {
        const count = document.querySelector('.tabs .count');
        const waiting = document.querySelectorAll('[data-waiting]').length;
        if (waiting && count) count.textContent = waiting;
        else {
          count?.remove();
          document.querySelector('[data-empty-waiting]')?.removeAttribute('hidden');
        }
      }
    }
  });
}
setInterval(tick, 1000);

if (form) {
  const id = form.dataset.request;
  const approve = form.querySelector('#approve');
  const deny = form.querySelector('#deny');
  const radios = [...form.querySelectorAll('input[name=length]')];
  let busy = false;
  let closed = false;
  let controller;

  function setBusy(value) {
    busy = value;
    for (const control of [approve, deny, ...radios]) control.disabled = value || closed;
    form.classList.toggle('busy', value);
  }

  async function checkAnswered() {
    if (closed) return true;
    try {
      const {state} = await api(`/approval/${id}/state`, undefined, 'GET');
      if (state && state !== 'open') {
        closed = true;
        controller?.abort();
        setBusy(false);
        form.querySelector('[data-request-actions]').hidden = true;
        statusLine.textContent = state === 'expired' ? 'Too late. The agent has to ask again.' :
          'This request was already answered elsewhere.';
        return true;
      }
    } catch (_) { /* A temporary connection failure does not change the request. */ }
    return false;
  }

  const poll = setInterval(async () => {
    if (await checkAnswered()) clearInterval(poll);
  }, 3000);
  form.addEventListener('submit', event => event.preventDefault());

  approve.addEventListener('click', async () => {
    if (busy || closed) return;
    const length = radios.find(input => input.checked)?.value;
    if (!length) return;
    setBusy(true);
    statusLine.textContent = 'Waiting for your passkey…';
    try {
      const {publicKey: options} = await api(`/challenge/${id}`, {length});
      let credential;
      try {
        controller = new AbortController();
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
        credential = await navigator.credentials.get({publicKey, signal: controller.signal});
        if (!credential) throw new Error();
      } catch (_) {
        if (!closed) {
          statusLine.textContent = 'The passkey prompt did not finish.';
          form.classList.add('cancelled');
          approve.focus();
        }
        return;
      } finally { controller = undefined; }
      if (closed) return;
      const result = await api(`/approve/${id}`, {length, proof: credential.toJSON()});
      if (result.status !== 'approved') throw new VaultRefusal();
      clearInterval(poll);
      location.reload();
    } catch (error) {
      if (!await checkAnswered()) statusLine.textContent = error instanceof VaultRefusal ?
        'The request was refused by the vault.' : 'Approval did not complete. Check whether the request is still waiting.';
    } finally { setBusy(false); }
  });

  deny.addEventListener('click', async () => {
    if (busy || closed) return;
    setBusy(true);
    try {
      const result = await api(`/deny/${id}`);
      if (result.status !== 'denied') throw new VaultRefusal();
      clearInterval(poll);
      location.reload();
    } catch (_) {
      if (!await checkAnswered()) statusLine.textContent = 'Denial did not complete. Check whether the request is still waiting.';
    } finally { setBusy(false); }
  });
}

for (const card of document.querySelectorAll('[data-approval]')) {
  const end = card.querySelector('[data-end]');
  const confirm = card.querySelector('[data-confirm]');
  const keep = card.querySelector('[data-keep]');
  const group = confirm.parentElement;
  const toggle = open => {
    end.hidden = open;
    end.setAttribute('aria-expanded', String(open));
    group.hidden = !open;
    (open ? keep : end).focus();
  };
  end.addEventListener('click', () => toggle(true));
  keep.addEventListener('click', () => toggle(false));
  group.addEventListener('keydown', event => { if (event.key === 'Escape' && !confirm.disabled) toggle(false); });
  confirm.addEventListener('click', async () => {
    confirm.disabled = keep.disabled = true;
    try {
      const next = card.nextElementSibling?.querySelector('[data-end]') || card.previousElementSibling?.querySelector('[data-end]');
      await api(`/end/${card.dataset.approval}`);
      card.remove();
      statusLine.textContent = document.querySelector('[data-approval]') ? 'Approval ended.' : 'Approval ended. No agent can use anything.';
      if (next && !next.hidden) next.focus();
      else { statusLine.tabIndex = -1; statusLine.focus(); }
    } catch (_) {
      statusLine.textContent = 'Could not end this approval. Try again.';
      confirm.disabled = keep.disabled = false;
      confirm.focus();
    }
  });
}
