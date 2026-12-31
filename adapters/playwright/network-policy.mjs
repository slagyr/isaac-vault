import {lookup} from 'node:dns/promises';
import {isIP} from 'node:net';
import ipaddr from 'ipaddr.js';
import {redactor} from './redact.mjs';

export const hostname = url => url.hostname.replace(/^\[|\]$/g, '');
const resolve = host => lookup(host, {all: true});

function publicAddress(address) {
  const ip = ipaddr.process(address);
  // Only globally routed unicast, not IPv6 transition/local address ranges.
  return ip.range() === 'unicast' && (ip.kind() === 'ipv4' || ip.match(ipaddr.parse('2000::'), 3));
}

export function addresses(pin, lookupAll = resolve) {
  async function candidates(url) {
    const host = hostname(url);
    const family = isIP(host);
    const entries = family ? [{address: host, family}] : await lookupAll(host);
    return entries.filter(entry => entry.family !== 0 && isIP(entry.address) === entry.family);
  }
  // Freeze the exact primary origin's answer for this sign-in. A public
  // endpoint must not acquire the private-address exception by changing DNS.
  const pinned = candidates(new URL(pin));
  pinned.catch(() => {});
  return async url => {
    const entries = url.origin === pin ? await pinned : await candidates(url);
    const permitted = entries.filter(entry => publicAddress(entry.address));
    return permitted.length || url.origin !== pin ? permitted : entries.filter(entry =>
      ['private', 'loopback', 'linkLocal', 'uniqueLocal', 'carrierGradeNat'].includes(ipaddr.process(entry.address).range()));
  };
}

const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

export function credentials(origins) {
  const protectedValues = redactor();
  const allValues = redactor();
  const blocked = new Set();
  let active = false;
  const applies = origin => active && !origins.includes(origin);
  return {
    add(field, value) {
      allValues.add(value);
      if (field === 'username') return;
      protectedValues.add(value);
      active = true;
    },
    permits(origin, url, headers = [], body = Buffer.alloc(0), inspectable = true) {
      if (!applies(origin)) return true;
      let text;
      try { text = decoder.decode(body); } catch { inspectable = false; }
      // Raw headers are Latin-1 strings in Node. Inspect both that view and
      // the UTF-8 view of their wire bytes.
      const fields = Array.isArray(headers) ? headers : Object.entries(headers);
      if (protectedValues.contains(url) || protectedValues.contains(fields) ||
          protectedValues.contains(fields.flat(Infinity).map(value => Buffer.from(String(value), 'latin1').toString('utf8'))) ||
          protectedValues.contains(text) || protectedValues.contains(body.toString('latin1'))) {
        if (blocked.size < 12) blocked.add(origin);
        return false;
      }
      return inspectable;
    },
    takeBlocks() {
      const safe = [...blocked].filter(origin => !allValues.contains(origin));
      const hidden = safe.length < blocked.size;
      const report = {...(safe.length ? {blocked: safe} : {}), ...(hidden ? {blockedDestinationRedacted: true} : {})};
      blocked.clear();
      return report;
    },
  };
}
