import express from 'express';

export function createMockUpstream() {
  const app = express();
  app.use(express.raw({ type: '*/*', limit: '2mb' }));
  app.use((req, res) => {
    res.json({
      service: 'mock-upstream',
      method: req.method,
      path: req.originalUrl,
      body: req.body?.length ? req.body.toString('utf8') : null
    });
  });
  return app;
}
