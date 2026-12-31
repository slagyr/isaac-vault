const HIDDEN = '(filled by the vault)';

function variants(value) {
  const bytes = Buffer.from(value);
  const url = encodeURIComponent(value);
  const form = new URLSearchParams([['v', value]]).toString().slice(2);
  const escape = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
  const chars = [...value];
  const percent = [...bytes].map(n => `%${n.toString(16).padStart(2, '0').toUpperCase()}`).join('');
  return [value, url, form, percent, encodeURIComponent(url),
    chars.map(c => escape[c] ?? c).join(''), chars.map(c => `&#${c.codePointAt(0)};`).join(''),
    chars.map(c => `&#x${c.codePointAt(0).toString(16)};`).join(''),
    bytes.toString('base64'), bytes.toString('base64url')].flatMap(v => [v, v.replace(/%[\dA-F]{2}/g, h => h.toLowerCase()), v.replace(/=+$/, '')]);
}

// Never include a fragment of a secret by clipping before redaction. Drop
// overlong source strings instead. One regex avoids reprocessing replacements.
export function redactor() {
  let pattern;
  const values = new Set();
  function add(value) {
    for (const variant of variants(value)) if (variant) values.add(variant);
    const escaped = [...values].sort((a, b) => b.length - a.length).map(v => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    pattern = new RegExp(escaped.join('|'), 'g');
  }
  function contains(value) {
    if (typeof value === 'string') return pattern ? value.search(pattern) !== -1 : false;
    return value !== null && typeof value === 'object' && Object.entries(value).some(entry => entry.some(contains));
  }
  return {add, contains, blank: text => pattern ? text.replace(pattern, HIDDEN) : text};
}
