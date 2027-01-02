import assert from 'node:assert/strict';
import test from 'node:test';
import {hasCodeInBoxes} from '../../adapters/playwright/document.mjs';

const CODE = '424242';

test('a full code can be embedded in a box', () => {
  assert.equal(hasCodeInBoxes(['reference 424242!'], [CODE]), true);
});

test('spaces and dashes do not hide the code in a box', () => {
  assert.equal(hasCodeInBoxes(['424 242'], [CODE]), true);
  assert.equal(hasCodeInBoxes(['4-2-4-2-4-2'], [CODE]), true);
});

test('three consecutive code characters in a box block finish', () => {
  assert.equal(hasCodeInBoxes(['prefix 8-9-0 suffix'], ['678901']), true);
  assert.equal(hasCodeInBoxes(['prefix 8-0-9 suffix'], ['678901']), false);
});

test('one or two matching characters in a single box do not block finish', () => {
  assert.equal(hasCodeInBoxes(['1'], ['678901']), false);
  assert.equal(hasCodeInBoxes(['01'], ['678901']), false);
  assert.equal(hasCodeInBoxes(['01'], ['01']), true);
});

test('neighboring boxes must contain the whole code in order', () => {
  assert.equal(hasCodeInBoxes([...CODE], [CODE]), true);
  assert.equal(hasCodeInBoxes(['6', '7', '8'], ['678901']), false);
  assert.equal(hasCodeInBoxes(['6', '7', '9', '8', '0', '1'], ['678901']), false);
  assert.equal(hasCodeInBoxes(['6', '7', '8', '', '9', '0', '1'], ['678901']), false);
});

test('a complete code can cross box boundaries with other text around it', () => {
  assert.equal(hasCodeInBoxes(['order 42', '42', '42 units'], [CODE]), true);
});

test('a previous code still present in a box blocks finish', () => {
  assert.equal(hasCodeInBoxes(['424 242'], ['123456', CODE]), true);
});

test('there is no code to detect before a fill', () => {
  assert.equal(hasCodeInBoxes([CODE], []), false);
});
