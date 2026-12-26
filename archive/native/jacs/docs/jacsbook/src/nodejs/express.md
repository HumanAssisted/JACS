# Express Middleware

{{#include ../_snippets/node-registry-status.md}}

**Sign it. Prove it.** -- in your Express app.

JACS provides `jacsMiddleware` for Express v4/v5 that verifies incoming signed request bodies and optionally auto-signs JSON responses. Response signing intercepts `res.json()` when enabled.

## 5-Minute Quickstart

### 1. Install

```bash
npm install @hai.ai/jacs express
```

### 2. Create a JACS client

```typescript
import { JacsClient } from '@hai.ai/jacs/client';

const client = await JacsClient.quickstart({
  name: 'my-agent',
  domain: 'my-agent.example.com',
});
```

### 3. Add signing middleware

```typescript
import express from 'express';
import { jacsMiddleware } from '@hai.ai/jacs/express';

const app = express();
app.use(express.text({ type: 'application/json' }));
app.use(jacsMiddleware({ client, verify: true }));

app.post('/api/data', (req, res) => {
  console.log(req.jacsPayload); // verified payload
  res.json({ status: 'ok' });
});

app.listen(3000);
```

---

## Quick Start

```typescript
import express from 'express';
import { JacsClient } from '@hai.ai/jacs/client';
import { jacsMiddleware } from '@hai.ai/jacs/express';

const client = await JacsClient.quickstart({
  name: 'my-agent',
  domain: 'my-agent.example.com',
});
const app = express();

app.use(express.text({ type: 'application/json' }));
app.use(jacsMiddleware({ client, verify: true }));

app.post('/api/data', (req, res) => {
  console.log(req.jacsPayload); // verified payload
  res.json({ status: 'ok' });
});

app.listen(3000);
```

## Options

```typescript
interface JacsMiddlewareOptions {
  client?: JacsClient;      // Pre-initialized client (preferred)
  configPath?: string;       // Path to jacs.config.json (if no client)
  sign?: boolean;            // Auto-sign res.json() responses (default: false)
  verify?: boolean;          // Verify incoming POST/PUT/PATCH bodies (default: true)
  optional?: boolean;        // Allow unsigned/invalid bodies through (default: false)
  unsignedPaths?: string[] | ((req) => boolean); // Paths that need no signature (default: none)
  authReplay?: boolean | {   // Signed-body freshness/deduplication (default: false)
    enabled?: boolean;
    maxAgeSeconds?: number;    // default: 30
    clockSkewSeconds?: number; // default: 5
    cacheTtlSeconds?: number;  // default: maxAge + skew
  };
}
```

If neither `client` nor `configPath` is provided, the middleware initializes a client with `JacsClient.quickstart({ name: 'jacs-express', domain: 'localhost' })` on first request.

## What the Middleware Does

**Every request** gets `req.jacsClient` -- a `JacsClient` instance you can use for manual signing/verification in route handlers.

**POST/PUT/PATCH with `verify: true`** (default): A supplied body is verified as a JACS document. On success, `req.jacsPayload` contains the extracted payload. On failure, a 401 is returned (unless `optional: true`). A request without a parsed body also gets a 401, even if it is empty, because the handlers behind the middleware count on the check. So a body parser that accepts its content type must run first, or `unsignedPaths` must name the path.

**With `sign: true`**: `res.json()` is intercepted to auto-sign the response body before sending.

## Verify Incoming Requests

```typescript
app.use(express.text({ type: 'application/json' }));
app.use(jacsMiddleware({ client }));

app.post('/api/process', (req, res) => {
  if (!req.jacsPayload) {
    return res.status(400).json({ error: 'Missing payload' });
  }

  const { action, data } = req.jacsPayload;
  res.json({ processed: true, action });
});
```

With `optional: true`, unsigned requests pass through with `req.jacsPayload` unset:

```typescript
app.use(jacsMiddleware({ client, optional: true }));

app.post('/api/mixed', (req, res) => {
  if (req.jacsPayload) {
    // Verified JACS request
    res.json({ verified: true, data: req.jacsPayload });
  } else {
    // Unsigned request -- handle accordingly
    res.json({ verified: false });
  }
});
```

## Unsigned Requests in the Same App

Uploads, webhooks, forms and a logout usually come without a JACS document. Name their paths in `unsignedPaths`, and put their own parser on the route:

```typescript
app.use(express.text({ type: 'application/json' }));
app.use(jacsMiddleware({ client, unsignedPaths: ['/webhooks', '/upload', '/logout'] }));

app.post('/upload', multer().single('file'), (req, res) => {
  // Nobody verified this request: req.jacsPayload is undefined
  res.json({ size: req.file.size });
});
```

- A prefix stands for that path and all paths below it: `'/webhooks'` matches `/webhooks`, `/webhooks/` and `/webhooks/stripe`, not `/webhooks-old`.
- It is compared with `req.path`, which starts where the middleware is mounted: with `app.use('/api', jacsMiddleware(...))`, `'/logout'` is `/api/logout`.
- Upper and lower case count, although Express routes ignore them by default. A path with `.` or `..` segments, encoded or not, always needs a signature.
- For other rules, pass a function: `unsignedPaths: (req) => req.path.endsWith('/upload')`. It must return `true`, or a promise of it.

The middleware does not look at the body of such a request, and `req.jacsPayload` stays unset even if it is a valid JACS document. Use another check there, such as the signature that a webhook sender adds.

To accept unsigned requests on every path, use `optional: true`, which still verifies the documents that it finds, or `verify: false`.

## Signed-body replay checks

This option adds freshness and deduplication to signed bodies. It does not authorize a route or bind the HTTP method, URL, body bytes, and audience. Use [request-bound authorization](http.md) and a configured signer policy for that boundary:

```typescript
app.use(
  jacsMiddleware({
    client,
    verify: true,
    authReplay: { enabled: true, maxAgeSeconds: 30, clockSkewSeconds: 5 },
  })
);
```

When enabled, middleware enforces:

- signature timestamp freshness (`maxAgeSeconds` + `clockSkewSeconds`)
- single-use `(signerId, signature)` dedupe inside a TTL cache

Notes:

- Keep this mode scoped to auth-style endpoints.
- Cache is in-memory per process; use a shared cache for multi-instance deployments.

Response signing fails closed by default: errors withhold the unsigned body.
The explicit `allowUnsignedOutput: true` compatibility option relaxes this;
`strict: true` overrides that option. Routes requiring a signed body should
also reject a missing payload, since body verification is not route authorization.

## Auto-Sign Responses

Enable `sign: true` to intercept `res.json()` calls. `verify: false` accepts unsigned requests:

```typescript
app.use(jacsMiddleware({ client, sign: true, verify: false }));

app.post('/api/data', (req, res) => {
  // This response will be JACS-signed automatically
  res.json({ result: 42, timestamp: new Date().toISOString() });
});
```

## Manual Signing in Routes

Use `req.jacsClient` for fine-grained control:

```typescript
app.use(express.text({ type: 'application/json' }));
app.use(jacsMiddleware({ client }));

app.post('/api/custom', async (req, res) => {
  const result = processData(req.jacsPayload);

  // Sign manually
  const signed = await req.jacsClient.signMessage(result);
  res.type('application/json').send(signed.raw);
});
```

## Per-Route Middleware

Apply JACS to specific routes only:

```typescript
const app = express();
const jacs = jacsMiddleware({ client });

// Public routes -- no JACS
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Routes requiring signed document bodies
app.use('/api', express.text({ type: 'application/json' }), jacs);

app.post('/api/secure', (req, res) => {
  res.json({ data: req.jacsPayload });
});
```

## Multiple Agents

Use different `JacsClient` instances and separate config directories per route group. Quickstart loads an existing config before creating an identity; changing `name` alone does not create another agent:

```typescript
const adminClient = await JacsClient.quickstart({
  name: 'admin-agent',
  domain: 'admin.example.com',
  configPath: './admin/jacs.config.json',
  algorithm: 'pq2025',
});
const userClient = await JacsClient.quickstart({
  name: 'user-agent',
  domain: 'user.example.com',
  configPath: './user/jacs.config.json',
  algorithm: 'pq2025',
});

app.use('/admin', express.text({ type: 'application/json' }));
app.use('/admin', jacsMiddleware({ client: adminClient }));

app.use('/user', express.text({ type: 'application/json' }));
app.use('/user', jacsMiddleware({ client: userClient }));
```

## Migration from JACSExpressMiddleware

The legacy `@hai.ai/jacs/http` adapter calls removed root-module helpers. Migrate to the maintained adapter:

| Old | New |
|-----|-----|
| `import { JACSExpressMiddleware } from '@hai.ai/jacs/http'` | `import { jacsMiddleware } from '@hai.ai/jacs/express'` |
| `JACSExpressMiddleware({ configPath: '...' })` | `jacsMiddleware({ configPath: '...' })` |
| Per-request agent init | Shared client, lazy-loaded once |
| `res.send()` monkey-patch | `res.json()` interception (opt-in) |

The new middleware is simpler, faster (no per-request init), and gives you `req.jacsClient` for manual operations.

## Next Steps

- [Koa Middleware](koa.md) - Same pattern for Koa
- [HTTP Server](http.md) - Core HTTP integration concepts
- [Vercel AI SDK](vercel-ai.md) - AI model provenance signing
- [API Reference](api.md) - Complete API documentation
