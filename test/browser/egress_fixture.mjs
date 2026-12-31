import {run} from '../../adapters/playwright/browser.mjs';

// A test-only network: the named public peers are backed by local TLS servers.
// Unrecognized names resolve to loopback and still go through address policy.
const {ca, peers} = JSON.parse(process.argv[2]);
const addresses = new Map(peers.map((name, i) => [name, `8.8.4.${i + 1}`]));
await run({networkFixture: {
  ca,
  resolve: async host => [{address: addresses.get(host) || '127.0.0.1', family: 4}],
  dial: entry => [...addresses.values()].includes(entry.address) ? {address: '127.0.0.1', family: 4} : entry,
}});
