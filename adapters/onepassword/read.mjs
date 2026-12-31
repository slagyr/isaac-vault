import sdk from '@1password/sdk';

const missing = new Set(['fieldNotFound', 'vaultNotFound', 'itemNotFound', 'noMatchingSections']);
const network = new Set(['ECONNRESET', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'UND_ERR_SOCKET']);
const timeouts = new Set(['ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);

function category(error) {
  if (error instanceof sdk.RateLimitExceededError) return 'rate-limited';
  if (error instanceof sdk.AuthExpiredError || error instanceof sdk.DesktopSessionExpiredError) return 'refused';
  const code = error?.code ?? error?.cause?.code;
  if (timeouts.has(code)) return 'timeout';
  if (network.has(code)) return 'network';
  return 'other';
}

function result(reply) {
  if (reply?.error) {
    if (missing.has(reply.error.type)) return {category: 'not-found'};
    if (reply.error.type === 'unableToGenerateTotpCode') return {category: 'no-value'};
    return {category: 'other'};
  }
  if (!reply) return {category: 'adapter-failed'};
  const value = reply.content?.secret;
  return typeof value === 'string' && value.length ? {value} : {category: 'no-value'};
}

// Private pipe protocol. Never print SDK errors, references, or the auth input.
try {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 65536) throw new Error();
    chunks.push(chunk);
  }
  const {auth, fields} = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (typeof auth !== 'string' || !auth || !fields || typeof fields !== 'object') throw new Error();
  const entries = Object.entries(fields);
  let results;
  try {
    const client = await sdk.createClient({auth, integrationName: 'Isaac Vault', integrationVersion: 'v0.1.0'});
    const {individualResponses} = await client.secrets.resolveAll([...new Set(entries.map(([, ref]) => ref))]);
    results = entries.map(([field, ref]) => [field, result(individualResponses?.[ref])]);
  } catch (error) {
    const fixed = category(error);
    results = entries.map(([field]) => [field, {category: fixed}]);
  }
  process.stdout.write(JSON.stringify(Object.fromEntries(results)));
} catch {
  process.exitCode = 1;
}
