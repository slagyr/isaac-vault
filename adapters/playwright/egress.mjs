import {createServer} from 'node:http';
import {connect} from 'node:net';
import {once} from 'node:events';

// Chromium is not allowed direct egress. Only CONNECT to explicitly approved
// TLS origins is supported; redirects and traffic invisible to page.route
// are subject to the same rule. The tunnel does not terminate or inspect TLS.
export async function egress(origins) {
  const allowed = new Map(origins.map(origin => {
    const url = new URL(origin);
    const port = Number(url.port || 443);
    return [`${url.hostname}:${port}`, {host: url.hostname.replace(/^\[|\]$/g, ''), port}];
  }));
  const sockets = new Set();
  const track = socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
  };
  const server = createServer((_req, res) => res.writeHead(403).end());
  server.on('connection', track);
  server.on('connect', (req, client, head) => {
    const target = allowed.get(req.url);
    if (!target) { client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); return; }
    const upstream = connect(target);
    track(upstream);
    upstream.once('close', () => client.destroy());
    client.once('close', () => upstream.destroy());
    upstream.once('connect', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      client.pipe(upstream).pipe(client);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {server: `http://127.0.0.1:${server.address().port}`, bypass: '<-loopback>', close() {
    for (const socket of sockets) socket.destroy();
    server.close();
  }};
}
