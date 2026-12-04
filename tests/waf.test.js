import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createWafMiddleware, inspectRequest } from '../src/middleware/waf.js';

function requestShape({ path = '/', query = {}, headers = {}, body } = {}) {
  return {
    path,
    url: path,
    query,
    headers: { 'user-agent': 'Mozilla/5.0', ...headers },
    get(name) {
      return this.headers[name.toLowerCase()];
    },
    body
  };
}

describe('WAF inspection', () => {
  it('detects encoded SQL injection in query parameters', () => {
    const result = inspectRequest(requestShape({ query: { q: "' OR 1=1 --" } }));
    expect(result.blocked).toBe(true);
    expect(result.findings[0].category).toBe('sql_injection');
  });

  it('detects XSS payloads in JSON and form inputs', () => {
    const jsonResult = inspectRequest(requestShape({ body: { comment: '<script>alert(1)</script>' } }));
    const formResult = inspectRequest(requestShape({ body: { next: 'javascript:alert(1)' } }));
    expect(jsonResult.findings[0].category).toBe('cross_site_scripting');
    expect(formResult.blocked).toBe(true);
  });

  it('detects command injection, traversal, and scanner fingerprints', () => {
    expect(inspectRequest(requestShape({ query: { file: 'report; cat /etc/passwd' } })).blocked).toBe(true);
    expect(inspectRequest(requestShape({ headers: { 'x-file': '../../etc/passwd' } })).blocked).toBe(true);
    expect(inspectRequest(requestShape({
      headers: { 'user-agent': 'sqlmap/1.8' }
    })).findings[0].category).toBe('bot_scanner');
  });

  it('blocks HTTP requests and publishes structured threat telemetry', async () => {
    const telemetry = { recordWafBlock: vi.fn() };
    const anomalyScorer = { record: vi.fn().mockResolvedValue({ score: 5 }) };
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
      req.id = 'test-request';
      next();
    });
    app.use(createWafMiddleware({ anomalyScorer, telemetry }));
    app.all('/inspect', (_req, res) => res.status(200).end());

    const response = await request(app)
      .post('/inspect')
      .send({ comment: '<script>alert(1)</script>' });

    expect(response.status).toBe(403);
    expect(response.body.threat.findings[0].category).toBe('cross_site_scripting');
    expect(telemetry.recordWafBlock).toHaveBeenCalledOnce();
    expect(anomalyScorer.record).toHaveBeenCalledOnce();
  });

  it('does not block ordinary input', () => {
    expect(inspectRequest(requestShape({ path: '/search', query: { q: 'a safe search' } })).blocked).toBe(false);
  });
});
