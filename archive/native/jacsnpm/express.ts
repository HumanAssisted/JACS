/**
 * JACS Express Middleware
 *
 * Factory-based middleware for Express v4/v5 that verifies incoming
 * JACS-signed request bodies and optionally auto-signs JSON responses.
 *
 * @example
 * ```typescript
 * import express from 'express';
 * import { JacsClient } from './client';
 * import { jacsMiddleware } from './express';
 *
 * const client = await JacsClient.quickstart({
 *   name: 'express-agent',
 *   domain: 'express.local',
 * });
 * const app = express();
 * app.use(express.text({ type: 'application/json' }));
 * app.use(jacsMiddleware({ client, verify: true }));
 *
 * app.post('/api/data', (req, res) => {
 *   console.log(req.jacsPayload); // verified payload
 *   res.json({ status: 'ok' });
 * });
 * ```
 */

import type { JacsClient } from './client.js';
import {
  checkAuthReplay,
  InMemoryReplayCache,
  normalizeAuthReplayOptions,
  type AuthReplayOptions,
} from './auth-replay.js';
import { allowUnsignedOutput, requireSignedRaw } from './output-policy.js';
import {
  isMissingBody,
  unsignedPathMatcher,
  unverifiableBodyDetails,
  type UnsignedPaths,
} from './unsigned-paths.js';

// =============================================================================
// Express-compatible types (avoids requiring @types/express as a dependency)
// =============================================================================

/** Minimal Express-like request shape. */
export interface ExpressRequest {
  method: string;
  body?: any;
  headers: Record<string, any>;
  [key: string]: any;
}

/** Minimal Express-like response shape. */
export interface ExpressResponse {
  status(code: number): ExpressResponse;
  json(body: any): ExpressResponse;
  send(body: any): ExpressResponse;
  type(val: string): ExpressResponse;
  headersSent: boolean;
  [key: string]: any;
}

/** Express next function. */
export type ExpressNextFunction = (err?: any) => void;

// =============================================================================
// Public types
// =============================================================================

export interface JacsMiddlewareOptions {
  /** Pre-initialized JacsClient instance (preferred). */
  client?: JacsClient;
  /** Path to jacs config file. Used only if `client` is not provided. */
  configPath?: string;
  /** Auto-sign JSON responses via res.json() interception. Default: false (opt-in). */
  sign?: boolean;
  /**
   * DANGEROUS: send the original JSON body when response signing fails.
   * Enabled only by literal `true`; default is fail closed.
   */
  allowUnsignedOutput?: boolean;
  /** Force fail-closed output even if allowUnsignedOutput is true. */
  strict?: boolean;
  /**
   * Verify incoming POST/PUT/PATCH bodies as JACS documents. Default: true.
   * A body parser must run before this middleware. A request without a body
   * is refused, too: use `unsignedPaths` for uploads, webhooks, forms or a logout.
   */
  verify?: boolean;
  /** Allow unsigned/invalid requests to pass through instead of returning 401. Default: false. */
  optional?: boolean;
  /**
   * Paths whose requests need no signature, for uploads, webhooks, forms or a
   * logout beside signed routes. Their body is not verified, and `req.jacsPayload`
   * stays unset. Every other request is checked as usual.
   *
   * A prefix such as `'/webhooks'` stands for that path and all paths below it.
   * It is compared with `req.path`, which starts where the middleware is mounted;
   * upper and lower case count. A function gets the request and returns `true`.
   */
  unsignedPaths?: UnsignedPaths<JacsRequest>;
  /** Enable A2A discovery endpoints at /.well-known/*. Default: false. */
  a2a?: boolean;
  /** Must match the skills in the signed agent card; other skills make discovery unavailable. */
  a2aSkills?: Array<{ id: string; name: string; description: string; tags: string[] }>;
  /** Base URL / domain for the A2A agent card. */
  a2aUrl?: string;
  /**
   * Enable replay protection when using JACS documents as auth artifacts.
   * Default: disabled (backward compatible).
   */
  authReplay?: boolean | AuthReplayOptions;
}

export interface JacsRequest extends ExpressRequest {
  /** Verified JACS payload content (set when verify succeeds). */
  jacsPayload?: any;
  /** JacsClient instance for manual sign/verify in route handlers. */
  jacsClient?: JacsClient;
}

// =============================================================================
// Internal helpers
// =============================================================================

/** Methods that carry a request body. */
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

async function resolveClient(options: JacsMiddlewareOptions): Promise<JacsClient> {
  if (options.client) {
    return options.client;
  }

  // Lazy-import to avoid hard dependency on client.ts at module level
  const { JacsClient: ClientCtor } = await import('./client.js');

  if (options.configPath) {
    const client = new ClientCtor();
    await client.load(options.configPath);
    return client;
  }

  return ClientCtor.quickstart({
    name: 'jacs-express',
    domain: 'localhost',
    description: 'JACS Express middleware agent',
  });
}

// =============================================================================
// Middleware factory
// =============================================================================

/**
 * Create JACS Express middleware.
 *
 * The returned middleware attaches `req.jacsClient` on every request.
 * When `verify` is true (default), POST/PUT/PATCH bodies are verified as
 * JACS-signed documents and the extracted payload is set on `req.jacsPayload`.
 * `unsignedPaths` names the paths where other requests are accepted, too.
 * When `sign` is true, `res.json()` is intercepted to auto-sign the response.
 */
export function jacsMiddleware(options: JacsMiddlewareOptions = {}) {
  const shouldVerify = options.verify !== false;
  const shouldSign = options.sign === true;
  const unsignedOutputAllowed = allowUnsignedOutput(
    options.allowUnsignedOutput,
    options.strict,
  );
  const isOptional = options.optional === true;
  const needsNoSignature = unsignedPathMatcher(options.unsignedPaths, (req: JacsRequest) => req.path);
  const enableA2A = options.a2a === true;
  const authReplay = normalizeAuthReplayOptions(options.authReplay);
  const replayCache = new InMemoryReplayCache();

  // Client is resolved once (lazy, on first request) then cached.
  let clientPromise: Promise<JacsClient> | null = null;

  function getClient(): Promise<JacsClient> {
    if (!clientPromise) {
      clientPromise = resolveClient(options);
    }
    return clientPromise;
  }

  // Pre-resolve immediately if a client is already provided (avoids first-request latency).
  if (options.client) {
    clientPromise = Promise.resolve(options.client);
  }

  // A2A well-known documents are built once and cached. A failed build must not
  // stop the server or its other routes; it is tried again after a minute.
  let a2aDocuments: Record<string, any> | null = null;
  let a2aRetryAt = 0;
  const A2A_CORS: Record<string, string> = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept',
    'Access-Control-Max-Age': '86400',
  };

  function getA2ADocuments(client: JacsClient): Record<string, any> | null {
    if (!a2aDocuments && Date.now() >= a2aRetryAt) {
      const { buildWellKnownDocuments } = require('./src/a2a-server');
      try {
        a2aDocuments = buildWellKnownDocuments(client, {
          skills: options.a2aSkills,
          url: options.a2aUrl,
        });
      } catch (error) {
        a2aRetryAt = Date.now() + 60_000;
        console.error(
          `[jacs/express] A2A discovery is unavailable: ${error instanceof Error ? error.message : error}`,
        );
      }
    }
    return a2aDocuments;
  }

  return async function jacsExpressMiddleware(
    req: JacsRequest,
    res: ExpressResponse,
    next: ExpressNextFunction,
  ): Promise<void> {
    let client: JacsClient;
    try {
      client = await getClient();
    } catch (err: any) {
      res.status(500).json({ error: 'JACS initialization failed' });
      return;
    }

    // Always expose the client on the request for manual use in route handlers.
    req.jacsClient = client;

    // ----- A2A well-known endpoints -----
    if (enableA2A && req.path && req.path.startsWith('/.well-known/')) {
      const documents = getA2ADocuments(client);
      const document = documents?.[req.path];

      if (
        !documents && (req.method === 'GET' || req.method === 'OPTIONS')
        && require('./src/a2a-server').WELL_KNOWN_PATHS.includes(req.path)
      ) {
        res.status(500).json({ error: 'A2A discovery unavailable' });
        return;
      }

      if (req.method === 'OPTIONS' && document) {
        for (const [key, value] of Object.entries(A2A_CORS)) {
          res.set(key, value);
        }
        res.status(204).send('');
        return;
      }

      if (req.method === 'GET' && document) {
        for (const [key, value] of Object.entries(A2A_CORS)) {
          res.set(key, value);
        }
        res.json(document);
        return;
      }
    }

    // ----- Verify incoming body -----
    if (shouldVerify && BODY_METHODS.has(req.method) && !(await needsNoSignature(req))) {
      const rawBody =
        typeof req.body === 'string'
          ? req.body
          : Buffer.isBuffer(req.body)
            ? req.body.toString('utf8')
            : typeof req.body === 'object' && !isMissingBody(req.body)
              ? (() => {
                  try {
                    return JSON.stringify(req.body);
                  } catch {
                    return null;
                  }
                })()
              : null;

      if (rawBody) {
        try {
          const result = await client.verify(rawBody);
          if (result.valid === true) {
            req.jacsPayload = result.data;
            if (authReplay.enabled) {
              const replayError = checkAuthReplay(rawBody, result, replayCache, authReplay);
              if (replayError) {
                res.status(401).json({
                  error: 'JACS verification failed',
                  details: [replayError],
                });
                return;
              }
            }
          } else if (!isOptional) {
            res.status(401).json({ error: 'JACS verification failed', details: result.errors });
            return;
          }
          // When optional and invalid, just continue without jacsPayload.
        } catch (err: any) {
          if (!isOptional) {
            res.status(401).json({ error: 'JACS verification failed', details: [String(err)] });
            return;
          }
        }
      } else if (!isOptional) {
        // Without a parsed body, Express 4 has `{}` here and Express 5 nothing.
        res.status(401).json({
          error: 'JACS verification failed',
          details: unverifiableBodyDetails(req.body),
        });
        return;
      }
    }

    // ----- Auto-sign responses -----
    if (shouldSign) {
      const originalJson = res.json.bind(res);

      res.json = function jacsSignedJson(body: any): ExpressResponse {
        // Express response methods are synchronous, so signing finishes in the
        // background while the original body remains withheld.
        client
          .signMessage(body)
          .then((signed) => {
            const raw = requireSignedRaw(signed, 'JACS Express response signing');
            // res.json() must receive the document object. Passing raw directly
            // would double-encode it as a JSON string on the wire.
            originalJson(JSON.parse(raw));
          })
          .catch((error) => {
            console.error('[jacs/express] response signing failed; unsigned output withheld:', error);
            if (unsignedOutputAllowed) {
              originalJson(body);
              return;
            }

            if (!res.headersSent) {
              res.status(500).type('text/plain').send('JACS response signing failed');
            } else if (typeof res.destroy === 'function') {
              res.destroy(error instanceof Error ? error : new Error(String(error)));
            }
          });
        return res;
      };
    }

    next();
  };
}
