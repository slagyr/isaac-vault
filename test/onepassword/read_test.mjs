import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';

const auth = 'fake-auth-marker';
const value = 'fake-value-marker';
const ref = 'op://sample-vault/sample-item/field';
const message = `${auth} ${value} ${ref}`;

function sidecar(t, sdkBody, fields = {password: ref}) {
  const dir = mkdtempSync(join(tmpdir(), 'vault-adapter-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const sdk = join(dir, 'node_modules', '@1password', 'sdk');
  mkdirSync(sdk, {recursive: true});
  writeFileSync(join(sdk, 'package.json'), '{"main":"index.cjs"}');
  writeFileSync(join(sdk, 'index.cjs'), `
    class RateLimitExceededError extends Error {}
    class AuthExpiredError extends Error {}
    class DesktopSessionExpiredError extends Error {}
    const message = ${JSON.stringify(message)};
    module.exports = {RateLimitExceededError, AuthExpiredError, DesktopSessionExpiredError, ${sdkBody}};
  `);
  const script = join(dir, 'read.mjs');
  copyFileSync(new URL('../../adapters/onepassword/read.mjs', import.meta.url), script);
  const result = spawnSync(process.execPath, [script], {input: JSON.stringify({auth, fields}), encoding: 'utf8', timeout: 5000});
  assert.equal(result.status, 0);
  assert.equal(result.stderr, '');
  return JSON.parse(result.stdout);
}

for (const [name, category, thrown] of [
  ['SDK rate limit', 'rate-limited', 'new RateLimitExceededError(message)'],
  ['expired authorization', 'refused', 'new AuthExpiredError(message)'],
  ['network failure', 'network', 'Object.assign(new Error(message), {cause: {code: "ECONNRESET"}})'],
  ['transport timeout', 'timeout', 'Object.assign(new Error(message), {code: "ETIMEDOUT"})'],
  ['unrecognized error', 'other', 'new Error(message + " not found 429 timeout refused")'],
]) {
  test(`writes only the fixed category for ${name} and no SDK message`, t => {
    assert.deepEqual(sidecar(t, `async createClient() { throw ${thrown}; }`), {
      password: {category},
    });
  });
}

test('reports a missing field and an empty value without discarding a successful sibling field', t => {
  const fields = {password: ref, username: 'op://sample-vault/sample-item/username', 'one-time-code': 'op://sample-vault/sample-item/code'};
  const sdk = `async createClient() {
    return {secrets: {async resolveAll(refs) {
      const [password, username, code] = refs;
      return {individualResponses: {
        [password]: {error: {type: 'fieldNotFound', message}},
        [username]: {content: {secret: 'bibelot', itemId: 'no-item-id', vaultId: 'no-vault-id'}},
        [code]: {content: {secret: ''}},
      }};
    }}};
  }`;
  assert.deepEqual(sidecar(t, sdk, fields), {
    password: {category: 'not-found'}, username: {value: 'bibelot'}, 'one-time-code': {category: 'no-value'},
  });
});
