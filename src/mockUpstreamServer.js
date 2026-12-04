import { createMockUpstream } from './services/mockUpstream.js';

const port = Number(process.env.PORT ?? 3000);
if (!Number.isInteger(port) || port <= 0 || port > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535');
}

const server = createMockUpstream().listen(port, '0.0.0.0', () => {
  console.info(`Mock upstream listening on port ${port}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => server.close());
}
