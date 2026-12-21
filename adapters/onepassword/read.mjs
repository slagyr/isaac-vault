import sdk from '@1password/sdk';

// Private pipe protocol. Never print SDK errors, references, or the auth input.
try {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 65536) throw new Error();
    chunks.push(chunk);
  }
  const { auth, fields } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (typeof auth !== 'string' || !auth || !fields || typeof fields !== 'object') throw new Error();
  const client = await sdk.createClient({ auth, integrationName: 'Isaac Vault', integrationVersion: 'v0.1.0' });
  const entries = await Promise.all(Object.entries(fields).map(async ([field, ref]) => [field, await client.secrets.resolve(ref)]));
  process.stdout.write(JSON.stringify(Object.fromEntries(entries)));
} catch {
  process.exitCode = 1;
}
