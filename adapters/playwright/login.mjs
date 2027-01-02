import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {documentCommand, hasCodeInBoxes} from './document.mjs';
import {redactor} from './redact.mjs';

export function urlOrigin(url) {
  try { return new URL(url).origin; } catch { return 'null'; }
}

const LABEL = '(filled by the vault)';
const MAX_FRAMES = 12;
const MAX_CONTROLS = 60;
const FINISH_CODE_QUIET_MS = 500;
const fail = (error, extra) => ({error, ...extra});
const OFFSITE = 'not the approved site';
const CHANGED = 'page changed; look again';

function flatten(tree) { return [tree.frame, ...(tree.childFrames || []).flatMap(flatten)]; }

export async function login(page, context, pin, origins, stop, policy) {
  const cdp = await context.newCDPSession(page);
  const secrets = redactor();
  const exportGuard = redactor();
  const shown = new Map();
  const guardedDocuments = new Map();
  let prepared;
  let passwordFills = 0;
  const filledPasswords = new Set();
  let offsite = false;
  let navigation = 0;
  let lastLook = -1;
  let activity = Date.now();
  const requests = new Set();
  const touch = () => { activity = Date.now(); };
  page.on('request', request => {
    requests.add(request);
    touch();
    if (request.isNavigationRequest() && !origins.includes(urlOrigin(request.url()))) {
      // A redirect can arrive without going through Playwright routing.
      try { if (request.frame() === page.mainFrame()) closeOffsite(); } catch { /* frame not available */ }
    }
  });
  for (const event of ['requestfinished', 'requestfailed']) {
    page.on(event, request => { requests.delete(request); touch(); });
  }
  page.on('domcontentloaded', touch);

  async function waitForQuiet(quietMs) {
    // Give active requests time to finish without waiting forever for polling sites.
    const deadline = Date.now() + 2500;
    while (!offsite && Date.now() < deadline && (requests.size || Date.now() - activity < quietMs)) await delay(20);
  }

  async function settle() {
    // A click may start a form navigation, fetch, or same-document update.
    touch();
    await waitForQuiet(160);
  }

  function closeOffsite() {
    if (!offsite) {
      offsite = true;
      stop();
    }
  }
  page.on('framenavigated', frame => {
    if (frame !== page.mainFrame()) return;
    navigation++;
    touch();
    if (!origins.includes(urlOrigin(frame.url()))) closeOffsite();
  });
  // No secondary pages or direct download flow are made available to the agent.
  context.on('page', popup => { if (popup !== page) void popup.close().catch(() => {}); });

  async function inFrame(frameId, command) {
    try {
      const {executionContextId} = await cdp.send('Page.createIsolatedWorld', {frameId, worldName: 'vault-sign-in'});
      const {result, exceptionDetails} = await cdp.send('Runtime.evaluate', {
        contextId: executionContextId,
        expression: `(${documentCommand})(${JSON.stringify({...command, pin, token: command.token || randomUUID()})}, ${hasCodeInBoxes})`,
        returnByValue: true,
      });
      if (!exceptionDetails && result.value) return result.value;
    } catch { /* the document disappeared */ }
    return fail(offsite ? OFFSITE : CHANGED);
  }

  async function documents(op, frameTree) {
    const tree = flatten(frameTree ?? (await cdp.send('Page.getFrameTree')).frameTree);
    const guard = guardedDocuments.get(tree[0].loaderId);
    const command = {op, guarded: Boolean(guard)};
    if (op === 'challenge') {
      command.codes = [...(guard?.codes ?? [])];
      command.passwords = command.codes.length ? [...filledPasswords] : [];
    }
    const pinned = tree.filter(frame => urlOrigin(frame.url) === pin).slice(0, MAX_FRAMES);
    const snapshots = await Promise.all(pinned.map(async ({id}) => ({frameId: id, ...await inFrame(id, command)})));
    const fields = snapshots.flatMap(({frameId, token, fields = []}) => fields.map(field => ({frameId, token, ...field})));
    const exposed = fields.slice(0, MAX_CONTROLS);
    const labels = secrets.blankLines(exposed.map(field => field.label));
    exposed.forEach((field, i) => { field.label = labels[i]; });
    return {snapshots, fields: exposed, incomplete: pinned.length !== tree.filter(f => urlOrigin(f.url) === pin).length,
      foreign: page.frames().some(frame => !origins.includes(urlOrigin(frame.url())))};
  }

  function summary(field, number) {
    return {number, label: field.label || field.kind, kind: field.kind};
  }

  async function look() {
    const address = page.url();
    const before = navigation;
    const {snapshots, fields} = await documents('look');
    if (navigation !== before || address !== page.url() || !snapshots[0]?.token) return fail(CHANGED);
    const {title, text, headings} = snapshots[0];
    shown.clear();
    lastLook = before;
    const publicFields = fields.map((field, idx) => {
      const number = idx + 1;
      const descriptor = summary(field, number);
      shown.set(number, {...field, generation: before});
      return {...descriptor, value: field.value === LABEL ? LABEL : secrets.blank(field.value)};
    });
    // Cap only already-redacted strings; returned JSON is also byte-capped at the pipe.
    return {page: {address: secrets.blank(address), title: secrets.blank(title).slice(0, 512),
      text: secrets.blank(text).slice(0, 6000), headings: secrets.blankLines(headings).map(text => text.slice(0, 256)),
      fields: publicFields.map(field => ({...field, value: field.value.slice(0, 300)}))}};
  }

  async function target(on, accepts) {
    const {fields, foreign} = await documents('scan');
    if (typeof on === 'number') {
      const prior = shown.get(on);
      if (!prior || prior.generation !== navigation) return fail('look again for numbers');
      const field = fields.find(f => f.frameId === prior.frameId && f.token === prior.token && f.id === prior.id);
      return field && accepts(field) ? {field} : fail(CHANGED);
    }
    const label = str => str.replace(/\s+/g, ' ').trim().toLowerCase();
    const choices = fields.flatMap(field => {
      if (!accepts(field) || label(summary(field).label) !== label(on)) return [];
      const number = lastLook === navigation && [...shown].find(([, prior]) =>
        prior.frameId === field.frameId && prior.token === field.token && prior.id === field.id)?.[0];
      return [{field, choice: summary(field, number || undefined)}];
    });
    if (choices.length !== 1) return choices.length ? fail('ambiguous target', {choices: choices.map(x => x.choice)}) :
      fail(foreign ? OFFSITE : 'target not found');
    return {field: choices[0].field};
  }

  async function interact({op, on, value}) {
    if (op === 'prepare' && value === 'password' && passwordFills >= 3) return fail('password fill limit reached');
    const {field, ...error} = await target(on, f => op === 'click' || f.kind !== 'button');
    if (!field) return error;
    const audit = {label: summary(field).label || '(unlabeled)'};
    const {frameId, token, id} = field;
    const before = navigation;
    const result = await inFrame(frameId, {op, token, id, field: value, value});
    if (result.ready) prepared = {frameId, token, id, field: value, before, audit};
    if ((op === 'click' || op === 'type') && result.ok) await settle();
    return {...result, ...audit};
  }

  async function fill(value) {
    const intent = prepared;
    prepared = undefined;
    if (!intent || intent.before !== navigation) return fail(CHANGED);
    const {frameId, token, id, field, audit} = intent;
    if (typeof value !== 'string' || !value.length || value.length > 4096) return fail('vault field unavailable', audit);
    const {frameTree} = await cdp.send('Page.getFrameTree');
    const {loaderId} = frameTree.frame;
    let guard = guardedDocuments.get(loaderId);
    if (!guard) {
      await documents('remember', frameTree);
      guard = {codes: new Set()};
      guardedDocuments.set(loaderId, guard);
    }
    if (intent.before !== navigation) return fail(CHANGED);
    const isCode = field === 'one-time-code';
    if (isCode) guard.codes.add(value);
    secrets.add(value, {spacedCode: isCode});
    policy.add(field, value);
    if (field !== 'username') exportGuard.add(value, {token: isCode});
    if (field === 'password') {
      passwordFills++;
      filledPasswords.add(value);
    }
    // Audit labels from before the fill are scrubbed again with the newly read value.
    const result = await inFrame(frameId, {op: 'fill', token, id, field, value});
    if (result.ok) await settle();
    return {...result, label: secrets.blank(audit.label)};
  }

  async function finish() {
    const address = page.url();
    const before = navigation;
    const {frameTree} = await cdp.send('Page.getFrameTree');
    if (guardedDocuments.get(frameTree.frame.loaderId)?.codes.size) {
      // A same-document Verify click can replace its controls on a timer,
      // after network activity stops. Scan the current frames after a quiet window.
      await waitForQuiet(FINISH_CODE_QUIET_MS);
    }
    const {snapshots, incomplete} = await documents('challenge');
    if (incomplete || !snapshots.length || snapshots.some(doc => doc.challenge !== false)) return fail('not signed in');
    const state = await context.storageState();
    const host = new URL(pin).hostname;
    const session = {
      cookies: state.cookies.filter(cookie => cookie.domain === host && cookie.secure && !('partitionKey' in cookie)),
      origins: state.origins.filter(entry => entry.origin === pin && entry.localStorage?.length),
    };
    if (navigation !== before || page.url() !== address) return fail(offsite ? OFFSITE : CHANGED);
    if (!session.cookies.length && !session.origins.length) return fail('not signed in');
    if (exportGuard.contains(session) || exportGuard.contains(address)) return fail('session contains a vault value', {closed: true});
    return {session, address};
  }

  async function operate(message) {
    if (offsite) return fail(OFFSITE, {closed: true});
    if (urlOrigin(page.url()) !== pin) return fail(OFFSITE);
    if (message.op !== 'fill') prepared = undefined;
    try {
      let response;
      switch (message.op) {
        case 'look': response = await look(); break;
        case 'click': case 'type': case 'prepare': response = await interact(message); break;
        case 'fill': response = await fill(message.value); break;
        case 'finish': response = await finish(); break;
        default: return fail('invalid request');
      }
      return offsite ? fail(OFFSITE, {closed: true, label: response.label}) : response;
    } catch { return fail(offsite ? OFFSITE : CHANGED, offsite ? {closed: true} : {}); }
  }

  return {operate, closeOffsite, get offsite() { return offsite; }};
}
