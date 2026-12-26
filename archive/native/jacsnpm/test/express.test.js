/**
 * Tests for JACS Express Middleware
 *
 * Uses mock req/res/next objects and a stubbed JacsClient.
 * Some tests start a real Express server.
 */

const { expect } = require('chai');
const sinon = require('sinon');
const express = require('express');
const http = require('http');
const { signedResult } = require('./helpers/signed-document');

// The compiled middleware — skip entire suite if not compiled yet.
let expressModule;
try {
  expressModule = require('../express.js');
} catch (e) {
  expressModule = null;
}

// ---------------------------------------------------------------------------
// Mock helpers
// ---------------------------------------------------------------------------

function mockReq(overrides = {}) {
  return {
    method: 'GET',
    body: undefined,
    headers: {},
    ...overrides,
  };
}

function mockRes() {
  const res = {
    statusCode: 200,
    _headers: {},
    _body: undefined,
    _jsonBody: undefined,
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(body) {
      res._jsonBody = body;
      return res;
    },
    send(body) {
      res._body = body;
      return res;
    },
    set(key, val) {
      res._headers[key.toLowerCase()] = val;
      return res;
    },
    type(val) {
      res._headers['content-type'] = val;
      return res;
    },
    headersSent: false,
  };
  return res;
}

function mockNext() {
  const fn = sinon.stub();
  return fn;
}

/** Create a stubbed JacsClient with configurable behavior. */
function createMockClient(options = {}) {
  const verifyResult = options.verifyResult || {
    valid: true,
    data: { message: 'hello' },
    signerId: 'agent-123',
    timestamp: '2025-01-01T00:00:00Z',
    attachments: [],
    errors: [],
  };

  return {
    signMessage: sinon.stub().resolves(signedResult(
      options.signContent || { signed: true },
      {
        documentId: 'mock-doc-id',
        agentId: 'mock-agent',
        timestamp: '2025-01-01T00:00:00Z',
      },
    )),
    verify: sinon.stub().resolves(verifyResult),
    agentId: 'mock-agent',
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('JACS Express Middleware', function () {
  this.timeout(10000);

  const available = expressModule !== null;

  before(function () {
    if (!available) {
      console.log('  Skipping Express middleware tests - express.js not compiled');
      this.skip();
    }
  });

  // ---- 1. Factory returns a function ----

  describe('factory', () => {
    (available ? it : it.skip)('jacsMiddleware() returns a function', () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });
      expect(mw).to.be.a('function');
    });

    (available ? it : it.skip)('returned middleware has arity 3 (req, res, next)', () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });
      // Async functions still have a .length reflecting declared params
      expect(mw.length).to.equal(3);
    });
  });

  // ---- 2. req.jacsClient is set ----

  describe('req.jacsClient', () => {
    (available ? it : it.skip)('should attach jacsClient to req on GET', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(req.jacsClient).to.equal(client);
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should attach jacsClient to req on POST', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, verify: false });

      const req = mockReq({ method: 'POST', body: 'some body' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(req.jacsClient).to.equal(client);
      expect(next.calledOnce).to.be.true;
    });
  });

  // ---- 3. verify: true verifies incoming signed POST body ----

  describe('verify: true (default)', () => {
    (available ? it : it.skip)('should verify incoming POST body and set req.jacsPayload', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { action: 'approve', amount: 100 },
          signerId: 'agent-abc',
          timestamp: '2025-06-01T00:00:00Z',
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, verify: true });

      const signedBody = JSON.stringify({ jacsId: 'x', jacsSignature: {}, content: {} });
      const req = mockReq({ method: 'POST', body: signedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
      expect(client.verify.firstCall.args[0]).to.equal(signedBody);
      expect(req.jacsPayload).to.deep.equal({ action: 'approve', amount: 100 });
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should verify parsed JSON object bodies', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { from: 'parsed-body' },
          signerId: 'agent-abc',
          timestamp: '2025-06-01T00:00:00Z',
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, verify: true });

      const parsedBody = { jacsId: 'x', jacsSignature: {}, content: { ok: true } };
      const req = mockReq({ method: 'POST', body: parsedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
      expect(client.verify.firstCall.args[0]).to.equal(JSON.stringify(parsedBody));
      expect(req.jacsPayload).to.deep.equal({ from: 'parsed-body' });
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should verify PUT requests too', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      const signedBody = '{"jacsId":"x"}';
      const req = mockReq({ method: 'PUT', body: signedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should verify PATCH requests too', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      const req = mockReq({ method: 'PATCH', body: '{"data":1}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should NOT verify GET requests', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.called).to.be.false;
      expect(next.calledOnce).to.be.true;
    });
  });

  // ---- 4. 401 on invalid signature when optional: false ----

  describe('invalid signature handling', () => {
    (available ? it : it.skip)('should return 401 for invalid signature when optional is false', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: false,
          signerId: '',
          timestamp: '',
          attachments: [],
          errors: ['Signature mismatch'],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, optional: false });

      const req = mockReq({ method: 'POST', body: '{"bad":"data"}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(res.statusCode).to.equal(401);
      expect(res._jsonBody).to.have.property('error', 'JACS verification failed');
      expect(res._jsonBody.details).to.include('Signature mismatch');
      expect(next.called).to.be.false;
    });

    (available ? it : it.skip)('should return 401 for invalid parsed object body when optional is false', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: false,
          signerId: '',
          timestamp: '',
          attachments: [],
          errors: ['Signature mismatch'],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, optional: false });

      const parsedBody = { bad: 'data' };
      const req = mockReq({ method: 'POST', body: parsedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
      expect(client.verify.firstCall.args[0]).to.equal(JSON.stringify(parsedBody));
      expect(res.statusCode).to.equal(401);
      expect(res._jsonBody).to.have.property('error', 'JACS verification failed');
      expect(next.called).to.be.false;
    });

    for (const malformedValid of ['false', 1, {}, null, undefined]) {
      (available ? it : it.skip)(
        `should reject non-boolean valid=${JSON.stringify(malformedValid)}`,
        async () => {
          const client = createMockClient({
            verifyResult: {
              valid: malformedValid,
              data: { role: 'admin' },
              errors: [],
            },
          });
          const mw = expressModule.jacsMiddleware({ client });
          const req = mockReq({ method: 'POST', body: '{"jacsSignature":{}}' });
          const res = mockRes();
          const next = mockNext();

          await mw(req, res, next);

          expect(res.statusCode).to.equal(401);
          expect(req.jacsPayload).to.be.undefined;
          expect(next.called).to.be.false;
        },
      );
    }

    (available ? it : it.skip)('should return 401 when verify() throws', async () => {
      const client = createMockClient();
      client.verify = sinon.stub().rejects(new Error('Crypto failure'));
      const mw = expressModule.jacsMiddleware({ client, optional: false });

      const req = mockReq({ method: 'POST', body: '{"data":1}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(res.statusCode).to.equal(401);
      expect(next.called).to.be.false;
    });
  });

  // ---- 5. optional: true passes through unsigned requests ----

  describe('optional: true', () => {
    (available ? it : it.skip)('should pass through when verification fails and optional is true', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: false,
          signerId: '',
          timestamp: '',
          attachments: [],
          errors: ['Invalid signature'],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, optional: true });

      const req = mockReq({ method: 'POST', body: '{"unsigned":"data"}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(req.jacsPayload).to.be.undefined;
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should pass through when verify() throws and optional is true', async () => {
      const client = createMockClient();
      client.verify = sinon.stub().rejects(new Error('Boom'));
      const mw = expressModule.jacsMiddleware({ client, optional: true });

      const req = mockReq({ method: 'POST', body: '{"data":1}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(req.jacsPayload).to.be.undefined;
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should still set jacsPayload when verification succeeds and optional is true', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { ok: true },
          signerId: 'agent-x',
          timestamp: '',
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, optional: true });

      const req = mockReq({ method: 'POST', body: '{"signed":"data"}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(req.jacsPayload).to.deep.equal({ ok: true });
      expect(next.calledOnce).to.be.true;
    });
  });

  // ---- Auth replay protection (opt-in) ----

  describe('authReplay', () => {
    (available ? it : it.skip)('should reject replayed signed requests when enabled', async () => {
      const nowIso = new Date().toISOString();
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { action: 'pay', amount: 100 },
          signerId: 'agent-replay',
          timestamp: nowIso,
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({
        client,
        authReplay: { enabled: true, maxAgeSeconds: 360000, clockSkewSeconds: 5 },
      });

      const replayBody = JSON.stringify({
        jacsId: 'doc-replay:1',
        jacsSignature: {
          agentID: 'agent-replay',
          date: nowIso,
          signature: 'same-signature',
        },
        content: { action: 'pay', amount: 100 },
      });

      const req1 = mockReq({ method: 'POST', body: replayBody });
      const res1 = mockRes();
      const next1 = mockNext();

      await mw(req1, res1, next1);
      expect(res1.statusCode).to.equal(200);
      expect(next1.calledOnce).to.be.true;

      const req2 = mockReq({ method: 'POST', body: replayBody });
      const res2 = mockRes();
      const next2 = mockNext();

      await mw(req2, res2, next2);
      expect(res2.statusCode).to.equal(401);
      expect(res2._jsonBody).to.have.property('error', 'JACS verification failed');
      expect(String(res2._jsonBody.details?.[0] || '')).to.include('replay');
      expect(next2.called).to.be.false;
    });

    (available ? it : it.skip)('should reject expired timestamps when enabled', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { action: 'expired' },
          signerId: 'agent-expired',
          timestamp: '2020-01-01T00:00:00Z',
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({
        client,
        authReplay: { enabled: true, maxAgeSeconds: 30, clockSkewSeconds: 0 },
      });

      const expiredBody = JSON.stringify({
        jacsId: 'doc-expired:1',
        jacsSignature: {
          agentID: 'agent-expired',
          date: '2020-01-01T00:00:00Z',
          signature: 'expired-signature',
        },
        content: { action: 'expired' },
      });

      const req = mockReq({ method: 'POST', body: expiredBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);
      expect(res.statusCode).to.equal(401);
      expect(String(res._jsonBody?.details?.[0] || '')).to.include('expired');
      expect(next.called).to.be.false;
    });

    (available ? it : it.skip)('should reject future timestamps beyond skew when enabled', async () => {
      const futureIso = new Date(Date.now() + 60_000).toISOString();
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { action: 'future' },
          signerId: 'agent-future',
          timestamp: futureIso,
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({
        client,
        authReplay: { enabled: true, maxAgeSeconds: 60, clockSkewSeconds: 0 },
      });

      const body = JSON.stringify({
        jacsId: 'doc-future:1',
        jacsSignature: {
          agentID: 'agent-future',
          date: futureIso,
          signature: 'future-signature',
        },
        content: { action: 'future' },
      });

      const req = mockReq({ method: 'POST', body });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(res.statusCode).to.equal(401);
      expect(String(res._jsonBody?.details?.[0] || '')).to.include('future');
      expect(next.called).to.be.false;
    });

    (available ? it : it.skip)('should allow duplicate signed requests when disabled', async () => {
      const client = createMockClient({
        verifyResult: {
          valid: true,
          data: { action: 'duplicate-ok' },
          signerId: 'agent-dup',
          timestamp: '2025-06-01T00:00:00Z',
          attachments: [],
          errors: [],
        },
      });
      const mw = expressModule.jacsMiddleware({ client, authReplay: false });

      const body = JSON.stringify({
        jacsId: 'doc-dup:1',
        jacsSignature: {
          agentID: 'agent-dup',
          date: '2025-06-01T00:00:00Z',
          signature: 'dup-signature',
        },
        content: { action: 'duplicate-ok' },
      });

      const req1 = mockReq({ method: 'POST', body });
      const res1 = mockRes();
      const next1 = mockNext();
      await mw(req1, res1, next1);

      const req2 = mockReq({ method: 'POST', body });
      const res2 = mockRes();
      const next2 = mockNext();
      await mw(req2, res2, next2);

      expect(res1.statusCode).to.equal(200);
      expect(res2.statusCode).to.equal(200);
      expect(next1.calledOnce).to.be.true;
      expect(next2.calledOnce).to.be.true;
    });
  });

  // ---- 6. verify: false skips verification ----

  describe('verify: false', () => {
    (available ? it : it.skip)('should skip verification entirely', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, verify: false });

      const req = mockReq({ method: 'POST', body: '{"anything":"here"}' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.called).to.be.false;
      expect(req.jacsPayload).to.be.undefined;
      expect(next.calledOnce).to.be.true;
    });
  });

  // ---- 7. sign: true auto-signs JSON responses ----

  describe('sign: true (auto-sign)', () => {
    (available ? it : it.skip)('should override res.json to auto-sign', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, verify: false, sign: true });

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      const originalJson = res.json;
      const next = mockNext();

      await mw(req, res, next);

      // res.json should be replaced
      expect(res.json).to.not.equal(originalJson);
      expect(res.json).to.be.a('function');
    });

    (available ? it : it.skip)('auto-signed res.json should call client.signMessage', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, verify: false, sign: true });

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      // Capture what gets passed to the original json
      const sentBodies = [];
      const origJson = res.json.bind(res);
      res.json = function (b) { return origJson(b); };
      const next = mockNext();

      await mw(req, res, next);

      // Now call the overridden res.json
      const result = res.json({ status: 'ok' });

      // Should return res for chaining
      expect(result).to.equal(res);

      // Wait for async signing to complete
      await new Promise((resolve) => setTimeout(resolve, 50));

      expect(client.signMessage.calledOnce).to.be.true;
      expect(client.signMessage.firstCall.args[0]).to.deep.equal({ status: 'ok' });
    });

    for (const scalar of ['plain text response', 42, true, null]) {
      (available ? it : it.skip)(`should sign scalar JSON response ${JSON.stringify(scalar)}`, async () => {
        const client = createMockClient();
        const mw = expressModule.jacsMiddleware({ client, verify: false, sign: true });
        const res = mockRes();

        await mw(mockReq({ method: 'GET' }), res, mockNext());
        res.json(scalar);
        await new Promise((resolve) => setTimeout(resolve, 20));

        expect(client.signMessage.calledOnce).to.be.true;
        expect(client.signMessage.firstCall.args[0]).to.equal(scalar);
        expect(res._jsonBody).to.be.an('object').and.have.property('jacsSignature');
      });
    }

    (available ? it : it.skip)('should withhold the original response when signing fails by default', async () => {
      const client = createMockClient();
      client.signMessage.rejects(new Error('private key unavailable'));
      const mw = expressModule.jacsMiddleware({ client, verify: false, sign: true });
      const res = mockRes();
      const originalBody = { secret: 'unsigned output' };

      await mw(mockReq({ method: 'GET' }), res, mockNext());
      res.json(originalBody);
      await new Promise((resolve) => setTimeout(resolve, 20));

      expect(res.statusCode).to.equal(500);
      expect(res._jsonBody).to.not.equal(originalBody);
      expect(String(res._body)).to.include('JACS response signing failed');
    });

    (available ? it : it.skip)('should permit unsigned output only with an explicit dangerous opt-in', async () => {
      const client = createMockClient();
      client.signMessage.rejects(new Error('private key unavailable'));
      const mw = expressModule.jacsMiddleware({
        client,
        verify: false,
        sign: true,
        allowUnsignedOutput: true,
      });
      const res = mockRes();
      const originalBody = { intentionally: 'unsigned' };

      await mw(mockReq({ method: 'GET' }), res, mockNext());
      res.json(originalBody);
      await new Promise((resolve) => setTimeout(resolve, 20));

      expect(res.statusCode).to.equal(200);
      expect(res._jsonBody).to.equal(originalBody);
    });

    (available ? it : it.skip)('should let strict mode override unsigned-output opt-in', async () => {
      const client = createMockClient();
      client.signMessage.rejects(new Error('private key unavailable'));
      const mw = expressModule.jacsMiddleware({
        client,
        verify: false,
        sign: true,
        allowUnsignedOutput: true,
        strict: true,
      });
      const res = mockRes();
      const originalBody = { secret: 'unsigned output' };

      await mw(mockReq({ method: 'GET' }), res, mockNext());
      res.json(originalBody);
      await new Promise((resolve) => setTimeout(resolve, 20));

      expect(res.statusCode).to.equal(500);
      expect(res._jsonBody).to.not.equal(originalBody);
    });

    (available ? it : it.skip)('should fail closed when signing returns no portable raw document', async () => {
      const client = createMockClient();
      client.signMessage.resolves({ documentId: 'missing-raw' });
      const mw = expressModule.jacsMiddleware({ client, verify: false, sign: true });
      const res = mockRes();

      await mw(mockReq({ method: 'GET' }), res, mockNext());
      res.json({ secret: 'unsigned output' });
      await new Promise((resolve) => setTimeout(resolve, 20));

      expect(res.statusCode).to.equal(500);
      expect(res._jsonBody).to.be.undefined;
    });

    (available ? it : it.skip)('should NOT override res.json when sign is false (default)', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, verify: false }); // sign defaults to false

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      const originalJson = res.json;
      const next = mockNext();

      await mw(req, res, next);

      expect(res.json).to.equal(originalJson);
    });
  });

  // ---- 8. Works with pre-initialized JacsClient ----

  describe('pre-initialized client', () => {
    (available ? it : it.skip)('should use the provided client instance directly', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      const signedBody = '{"jacsId":"x","content":"hello"}';
      const req = mockReq({ method: 'POST', body: signedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      // Should use the exact same client instance
      expect(req.jacsClient).to.equal(client);
      expect(client.verify.calledOnce).to.be.true;
    });
  });

  // ---- 9. JACS initialization failure ----

  describe('initialization failure', () => {
    (available ? it : it.skip)('should return 500 if client resolution fails', async () => {
      // Provide no client and a bad configPath that will fail
      // We simulate this by providing a broken configPath option and mocking the import
      // Instead, we create a middleware with a configPath but the client module will fail
      // For this test, we directly test the error branch by patching the promise

      const mw = expressModule.jacsMiddleware({ client: undefined, configPath: '/nonexistent/config.json' });

      const req = mockReq({ method: 'GET' });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(res.statusCode).to.equal(500);
      expect(res._jsonBody).to.have.property('error', 'JACS initialization failed');
      expect(next.called).to.be.false;
    });
  });

  // ---- 10. Non-string body on POST ----

  describe('non-string body', () => {
    (available ? it : it.skip)('should verify parsed object bodies on POST', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client, optional: false });

      const parsedBody = { parsed: true };
      const req = mockReq({ method: 'POST', body: parsedBody });
      const res = mockRes();
      const next = mockNext();

      await mw(req, res, next);

      expect(client.verify.calledOnce).to.be.true;
      expect(client.verify.firstCall.args[0]).to.equal(JSON.stringify(parsedBody));
      expect(next.calledOnce).to.be.true;
    });

    (available ? it : it.skip)('should refuse a request without a parsed body', async () => {
      const client = createMockClient();
      const mw = expressModule.jacsMiddleware({ client });

      for (const method of ['POST', 'PUT', 'PATCH']) {
        // Without a parsed body, Express 4 has `{}` here and Express 5 nothing.
        for (const body of [undefined, null, '', Buffer.alloc(0), {}]) {
          const res = mockRes();
          const next = mockNext();

          await mw(mockReq({ method, body }), res, next);

          expect(next.called, method).to.be.false;
          expect(res.statusCode).to.equal(401);
          expect(res._jsonBody.error).to.equal('JACS verification failed');
          expect(res._jsonBody.details[0]).to.include('No request body to verify').and.include('body parser');
          expect(res._jsonBody.details[1]).to.include('unsignedPaths')
            .and.include('optional: true').and.include('verify: false');
        }
      }
      expect(client.verify.called).to.be.false;
    });

    // HTTP/2 passes on the name of the method as the client wrote it.
    (available ? it : it.skip)('should verify a method in lower case', async () => {
      for (const method of ['post', 'Put', 'patch']) {
        const client = createMockClient();
        const mw = expressModule.jacsMiddleware({ client });
        const res = mockRes();
        const next = mockNext();
        await mw(mockReq({ method }), res, next);
        expect(res.statusCode, method).to.equal(401);
        expect(next.called, method).to.be.false;

        await mw(mockReq({ method, body: '{"jacsId":"x"}' }), mockRes(), next);
        expect(client.verify.calledOnce, method).to.be.true;
        expect(next.calledOnce, method).to.be.true;
      }
    });

    (available ? it : it.skip)('should call next without a parsed body when verification is optional or off', async () => {
      const client = createMockClient();
      for (const options of [{ optional: true }, { verify: false }]) {
        const next = mockNext();
        await expressModule.jacsMiddleware({ client, ...options })(mockReq({ method: 'POST' }), mockRes(), next);
        expect(next.calledOnce).to.be.true;
      }
    });

    (available ? it : it.skip)('should refuse bodies that no parser of a real app handled', async () => {
      const app = express();
      app.use(express.text({ type: 'application/json' }));
      app.use(expressModule.jacsMiddleware({ client: createMockClient() }));
      app.post('/', (req, res) => res.json({ payload: req.jacsPayload }));
      const server = await new Promise((resolve) => {
        const listening = app.listen(0, () => resolve(listening));
      });
      try {
        const post = (body, type) => fetch(`http://localhost:${server.address().port}/`, {
          method: 'POST', body, headers: type ? { 'content-type': type } : {},
        });
        expect((await post('<order/>', 'text/xml')).status).to.equal(401);
        expect((await post(Buffer.from('{}'))).status).to.equal(401);
        expect((await post(undefined, 'application/json')).status).to.equal(401);
        const signed = await post('{"jacsId":"x"}', 'application/json');
        expect(signed.status).to.equal(200);
        expect(await signed.json()).to.deep.equal({ payload: { message: 'hello' } });
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    });

    (available ? it : it.skip)('should say why a body that is no document cannot be verified', async () => {
      const cyclic = {};
      cyclic.self = cyclic;
      for (const body of [cyclic, 0, false]) {
        const res = mockRes();
        await expressModule.jacsMiddleware({ client: createMockClient() })(mockReq({ method: 'POST', body }), res, mockNext());
        expect(res.statusCode).to.equal(401);
        expect(res._jsonBody.details[0]).to.include('could not be serialized');
      }
    });
  });

  describe('unsignedPaths', () => {
    const signedBody = '{"jacsId":"x"}';
    let server;

    /** Sends `path` as it is: `fetch` would resolve `..` first. */
    function post(path, body, type) {
      return new Promise((resolve, reject) => {
        const request = http.request({
          port: server.address().port, method: 'POST', path, headers: type ? { 'content-type': type } : {},
        }, (response) => {
          let text = '';
          response.on('data', (chunk) => { text += chunk; });
          response.on('end', () => resolve({ status: response.statusCode, text }));
        });
        request.on('error', reject);
        request.end(body);
      });
    }

    async function serve(unsignedPaths, { mount = '/', client = createMockClient() } = {}) {
      const app = express();
      const router = express.Router();
      router.use(express.text({ type: 'application/json' }));
      router.use(expressModule.jacsMiddleware({ client, unsignedPaths }));
      router.post('/webhooks/raw', express.raw({ type: '*/*' }), (req, res) => {
        res.json({ handler: 'webhook', payload: req.jacsPayload, bytes: req.body.length });
      });
      router.post('/form', express.urlencoded({ extended: false }), (req, res) => {
        res.json({ handler: 'form', payload: req.jacsPayload, name: req.body.name });
      });
      router.use((req, res) => res.json({ handler: 'signed', payload: req.jacsPayload }));
      app.use(mount, router);
      server = await new Promise((resolve) => {
        const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
      });
    }

    afterEach(async () => {
      if (server) await new Promise((resolve) => server.close(resolve));
      server = undefined;
    });

    (available ? it : it.skip)('should accept unsigned requests below the named paths only', async () => {
      const client = createMockClient();
      await serve(['/webhooks', '/form/', '/logout'], { client });
      const accepted = async (...args) => {
        const { status, text } = await post(...args);
        expect(status, args[0]).to.equal(200);
        return JSON.parse(text);
      };
      expect(await accepted('/webhooks/raw?a=1', 'raw', 'text/xml')).to.deep.equal({ handler: 'webhook', bytes: 3 });
      expect(await accepted('/form', 'name=Bob', 'application/x-www-form-urlencoded')).to.deep.equal({ handler: 'form', name: 'Bob' });
      for (const path of ['/logout', '/logout/', '/logout/all', '/webhooks/caf%C3%A9', '/webhooks/100%25', '/webhooks/v1..2']) {
        expect(await accepted(path), path).to.deep.equal({ handler: 'signed' });
      }
      // Nobody checked a document on such a path, so there is no payload.
      expect(await accepted('/logout', signedBody, 'application/json')).to.deep.equal({ handler: 'signed' });
      expect(client.verify.called).to.be.false;
      expect(await accepted('/orders', signedBody, 'application/json')).to.deep.equal({
        handler: 'signed', payload: { message: 'hello' },
      });
    });

    (available ? it : it.skip)('should check a request when the path leaves room for doubt', async () => {
      await serve(['/webhooks', '/logout']);
      for (const path of [
        '/', '/orders', '/orders?next=/webhooks/raw', '/orders/webhooks/raw',
        '/webhooks-old', '/webhooks.json', '/webhooks;a=1/raw', '/Webhooks/raw', '//webhooks/raw',
        '/%77ebhooks/raw', '/webhooks%2Fraw',
        '/webhooks/../orders', '/webhooks/./raw', '/webhooks/%2e%2e/orders', '/webhooks/.%2E%2Forders',
        '/webhooks/%252e%252e/orders', '/webhooks/%25zz/%252e%252e/orders', '/webhooks/%25%32%65%252E/orders',
        `/webhooks/%${'25'.repeat(7000)}/orders`, '/webhooks/..\\orders', '/webhooks/..%5Corders', '/webhooks/%zz',
        '/logout/..',
      ]) {
        const { status, text } = await post(path);
        expect(status, path).to.equal(401);
        expect(JSON.parse(text).details[1], path).to.include('unsignedPaths');
      }
    });

    (available ? it : it.skip)('should start paths where the middleware is mounted', async () => {
      await serve(['/logout'], { mount: '/api' });
      expect((await post('/api/logout')).status).to.equal(200);
      expect((await post('/api/orders')).status).to.equal(401);
      expect((await post('/api/api/logout')).status).to.equal(401);
      await new Promise((resolve) => server.close(resolve));
      await serve(['/api/logout'], { mount: '/api' });
      expect((await post('/api/logout')).status).to.equal(401);
    });

    (available ? it : it.skip)('should take a function that returns true', async () => {
      const failure = sinon.stub(console, 'error');
      try {
        for (const [unsignedPaths, status] of [
          [(req) => req.path.toLowerCase() === '/logout', 200],
          [async (req) => req.headers['content-type'] === undefined, 200],
          [() => false, 401],
          [async () => false, 401],
          [() => 'yes', 401],
          [() => { throw new Error('broken'); }, 401],
        ]) {
          await serve(unsignedPaths);
          expect((await post('/Logout')).status, String(unsignedPaths)).to.equal(status);
          await new Promise((resolve) => server.close(resolve));
          server = undefined;
        }
        expect(failure.calledOnce).to.be.true;
      } finally {
        failure.restore();
      }
    });

    (available ? it : it.skip)('should refuse a list that would not do what it says', () => {
      for (const unsignedPaths of [['/'], [''], ['webhooks'], ['/a?b'], ['/a/../b'], [/x/], [undefined], '/webhooks', {}, true]) {
        expect(() => expressModule.jacsMiddleware({ client: createMockClient(), unsignedPaths }), String(unsignedPaths))
          .to.throw(TypeError, 'unsignedPaths');
      }
      for (const unsignedPaths of [undefined, null, []]) {
        expect(expressModule.jacsMiddleware({ client: createMockClient(), unsignedPaths })).to.be.a('function');
      }
    });
  });
});
