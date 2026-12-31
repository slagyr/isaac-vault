const HIDDEN = '(filled by the vault)';

function variants(value) {
  const bytes = Buffer.from(value);
  const url = encodeURIComponent(value);
  const form = new URLSearchParams([['v', value]]).toString().slice(2);
  const escape = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
  const chars = [...value];
  const percent = [...bytes].map(n => `%${n.toString(16).padStart(2, '0').toUpperCase()}`).join('');
  const json = text => JSON.stringify(text).slice(1, -1);
  return [value, json(value), json(json(value)), url, form, percent, encodeURIComponent(url),
    chars.map(c => escape[c] ?? c).join(''), chars.map(c => `&#${c.codePointAt(0)};`).join(''),
    chars.map(c => `&#x${c.codePointAt(0).toString(16)};`).join(''),
    bytes.toString('base64'), bytes.toString('base64url')].flatMap(v => [v, v.replace(/=+$/, '')]);
}

// Never include a fragment of a secret by clipping before redaction. Drop
// overlong source strings instead. One regex avoids reprocessing replacements.
export function redactor() {
  const values = new Map();
  const spacedCodes = new Set();
  let pattern;
  function add(value, {token = false, spacedCode = false} = {}) {
    if (spacedCode && /^[0-9]+$/.test(value)) spacedCodes.add(value);
    for (const text of new Set([value, value.toUpperCase(), value.toLowerCase()])) {
      for (const variant of variants(text)) {
        if (variant && !(variant === value && spacedCodes.has(value))) {
          values.set(variant, (values.get(variant) ?? true) && token);
        }
      }
    }
    const escaped = [...values].sort(([a], [b]) => b.length - a.length).map(([text, whole]) => {
      const literal = text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return whole ? `(?<![\\p{L}\\p{N}_])${literal}(?![\\p{L}\\p{N}_])` : literal;
    });
    const spaced = [...spacedCodes].sort((a, b) => b.length - a.length).map(code =>
      `(?<![0-9])${[...code].join('\\s*')}(?![0-9])`);
    pattern = new RegExp([...spaced, ...escaped].join('|'), 'giu');
  }
  function contains(value) {
    if (typeof value === 'string') return pattern ? value.search(pattern) !== -1 : false;
    return value !== null && typeof value === 'object' && Object.entries(value).some(entry => entry.some(contains));
  }
  const blank = text => pattern ? text.replace(pattern, HIDDEN) : text;
  // Labels and headings are normalized to single lines. Keep one result per
  // element even when a match crosses boundaries in the public projection.
  const blankLines = lines => !pattern || !lines.length ? lines :
    lines.join('\n').replace(pattern, match => match.replace(/[^\n]+/g, HIDDEN)).split('\n');
  return {add, contains, blank, blankLines};
}
