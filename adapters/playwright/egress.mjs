import {execFile} from 'node:child_process';
import {createHash, randomBytes, X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {request} from 'node:https';
import {isIP} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {checkServerIdentity, createSecureContext, TLSSocket} from 'node:tls';
import {promisify} from 'node:util';
import WebSocket, {WebSocketServer} from 'ws';
import {addresses, hostname} from './network-policy.mjs';

const MAX_BODY = 2 * 1024 * 1024;
const NETWORK_TIMEOUT = 12_000;
const HOP = ['connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive',
  'transfer-encoding', 'te', 'trailer', 'upgrade', 'alt-svc', 'expect'];
const refused = socket => socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');

async function identity() {
  // A fresh local proxy identity. Chromium's exception is scoped to this
  // public key; upstream TLS always uses normal trust and hostname checks.
  const scratch = await mkdtemp(join(tmpdir(), 'vault-egress-'));
  try {
    const keyPath = join(scratch, 'identity.key');
    const {stdout: cert} = await promisify(execFile)('/usr/bin/openssl', ['req', '-x509', '-newkey', 'rsa:2048',
      '-nodes', '-days', '1', '-subj', '/CN=Vault HTTPS inspection', '-keyout', keyPath], {timeout: 5000});
    const key = await readFile(keyPath);
    const spki = new X509Certificate(cert).publicKey.export({type: 'spki', format: 'der'});
    return {secureContext: createSecureContext({cert, key}), spki: createHash('sha256').update(spki).digest('base64')};
  } finally {
    await rm(scratch, {recursive: true, force: true});
  }
}

function destination(authority) {
  if (!/^(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+):[0-9]+$/i.test(authority)) throw new Error('invalid CONNECT');
  return new URL(`https://${authority}`);
}

function requestUrl(req, target) {
  if (!req.url.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\') ||
      new URL(`https://${req.headers.host}`).origin !== target.origin) throw new Error('invalid request target');
  const url = new URL(req.url, target);
  if (url.origin !== target.origin || url.hash) throw new Error('invalid request target');
  return url;
}

function endToEnd(headers) {
  const skip = new Set([...HOP, ...(headers.connection || '').toLowerCase().split(',').map(value => value.trim())]);
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !skip.has(name)));
}

function upstreamOptions(target, entries, ca, dial) {
  const host = hostname(target);
  const lookup = (_name, options, callback) => {
    // Connect to the checked address(es), never resolve the hostname twice.
    const allowed = entries.map(dial).filter(entry => !options.family || entry.family === options.family);
    if (!allowed.length) return callback(new Error('address unavailable'));
    return options.all ? callback(null, allowed) : callback(null, allowed[0].address, allowed[0].family);
  };
  // An IP literal bypasses the lookup callback in Node.
  return {hostname: isIP(host) ? dial(entries[0]).address : host,
    ...(isIP(host) ? {} : {servername: host}), lookup, ca, checkServerIdentity: (_name, cert) => checkServerIdentity(host, cert),
    rejectUnauthorized: true, port: target.port || 443, ALPNProtocols: ['http/1.1']};
}

async function collect(req) {
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    length += chunk.length;
    if (length > MAX_BODY) throw new Error('body too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function forwardHTTP(req, res, upstream, body) {
  const headers = endToEnd(req.headers);
  if (body && (body.length || 'content-length' in headers)) headers['content-length'] = body.length;
  const outgoing = request({...upstream, path: req.url, agent: false, method: req.method, headers}, incoming => {
    res.writeHead(incoming.statusCode, endToEnd(incoming.headers));
    incoming.on('error', () => res.destroy());
    incoming.pipe(res);
  });
  outgoing.setTimeout(NETWORK_TIMEOUT, () => outgoing.destroy());
  outgoing.on('error', () => { if (!res.headersSent) res.writeHead(502).end(); else res.destroy(); });
  res.on('close', () => { if (!res.writableFinished) outgoing.destroy(); });
  if (body) outgoing.end(body);
  else req.pipe(outgoing);
}

function forwardWebSocket(wss, req, socket, head, url, upstream, policy) {
  const headers = endToEnd(req.headers);
  for (const name of Object.keys(headers)) if (name.startsWith('sec-websocket-')) delete headers[name];
  const protocols = (req.headers['sec-websocket-protocol'] || '').split(',').map(value => value.trim()).filter(Boolean);
  const remote = new WebSocket(url.href.replace(/^https:/, 'wss:'), protocols, {...upstream, headers,
    perMessageDeflate: false, followRedirects: false, maxPayload: MAX_BODY, handshakeTimeout: NETWORK_TIMEOUT});
  socket.once('close', () => remote.terminate());
  remote.on('error', () => socket.destroy());
  remote.once('open', () => {
    // Do not offer the browser a subprotocol that the upstream didn't accept.
    if (protocols.length && !remote.protocol) { socket.destroy(); return; }
    if (remote.protocol) req.headers['sec-websocket-protocol'] = remote.protocol;
    else delete req.headers['sec-websocket-protocol'];
    try {
      wss.handleUpgrade(req, socket, head, client => {
        const relay = (to, data, binary) => {
          if (to.readyState !== WebSocket.OPEN || to.bufferedAmount > MAX_BODY) return socket.destroy();
          to.send(data, {binary}, error => { if (error) socket.destroy(); });
        };
        remote.on('message', (data, binary) => relay(client, data, binary));
        client.on('message', (data, binary) => {
          if (policy.permits(url.origin, url.href, [], data)) relay(remote, data, binary);
        });
        client.on('error', () => remote.terminate());
        client.on('close', () => remote.terminate());
        remote.on('close', () => client.terminate());
      });
    } catch { socket.destroy(); }
  });
}

export async function egress(pin, origins, policy, {ca, resolve, dial = entry => entry, fixtureOnly = false} = {}) {
  const {secureContext, spki} = await identity();
  const username = 'vault';
  const password = randomBytes(24).toString('base64url');
  const authorization = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
  const resolveTarget = fixtureOnly ? async () => [] : addresses(pin, resolve);
  const sockets = new Set();
  const track = socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
    return socket;
  };
  const wss = new WebSocketServer({noServer: true, clientTracking: false, maxPayload: MAX_BODY, perMessageDeflate: false});
  const inner = createServer({requestTimeout: NETWORK_TIMEOUT, headersTimeout: NETWORK_TIMEOUT});
  const targetFor = new WeakMap();
  inner.on('request', async (req, res) => {
    try {
      const {target, upstream} = targetFor.get(req.socket);
      const url = requestUrl(req, target);
      if (origins.includes(url.origin)) return forwardHTTP(req, res, upstream);
      // Do not start an untrusted upload before all bytes can be checked.
      // The policy is read after buffering, including requests begun pre-fill.
      const body = await collect(req);
      if (!policy.permits(url.origin, [url.href, req.url], [...req.rawHeaders, ...req.rawTrailers], body,
        !req.headers['content-encoding'] || req.headers['content-encoding'] === 'identity')) {
        return res.writeHead(403, {'connection': 'close'}).end();
      }
      forwardHTTP(req, res, upstream, body);
    } catch { if (!res.headersSent && !res.destroyed) res.writeHead(403, {'connection': 'close'}).end(); else res.destroy(); }
  });
  inner.on('upgrade', (req, socket, head) => {
    try {
      const {target, upstream} = targetFor.get(socket);
      const url = requestUrl(req, target);
      if (req.headers.upgrade?.toLowerCase() !== 'websocket' || req.headers['transfer-encoding'] ||
          Number(req.headers['content-length'] || 0) !== 0 || !policy.permits(url.origin, [url.href, req.url], req.rawHeaders)) return refused(socket);
      forwardWebSocket(wss, req, socket, head, url, upstream, policy);
    } catch { socket.destroy(); }
  });
  inner.on('connect', (_req, socket) => refused(socket));
  inner.on('checkContinue', (_req, res) => res.writeHead(417).end());
  inner.on('checkExpectation', (_req, res) => res.writeHead(417).end());
  const server = createServer((_req, res) => res.writeHead(403).end());
  server.on('connection', track);
  server.on('connect', async (req, client, head) => {
    if (req.headers['proxy-authorization'] !== authorization) {
      return client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Vault"\r\n' +
        'Connection: close\r\nContent-Length: 0\r\n\r\n');
    }
    client.pause();
    try {
      const target = destination(req.url);
      // Even a DNS lookup would expose a credential in the destination name.
      if (!policy.permits(target.origin, target.origin)) return refused(client);
      const entries = await resolveTarget(target);
      if (!entries.length) return refused(client);
      if (client.destroyed) return;
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) client.unshift(head);
      const tls = track(new TLSSocket(client, {isServer: true, secureContext, ALPNProtocols: ['http/1.1']}));
      tls.setTimeout(NETWORK_TIMEOUT, () => tls.destroy());
      targetFor.set(tls, {target, upstream: upstreamOptions(target, entries, ca, dial)});
      inner.emit('connection', tls);
      client.resume();
    } catch { refused(client); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {server: `http://127.0.0.1:${server.address().port}`, bypass: '<-loopback>', username, password, spki, close() {
    for (const socket of sockets) socket.destroy();
    wss.close();
    inner.close();
    server.close();
  }};
}
