/**
 * JACS Koa Middleware
 *
 * Factory-based middleware for Koa that verifies incoming JACS-signed
 * request bodies and optionally auto-signs JSON responses.
 *
 * @example
 * ```typescript
 * import Koa from 'koa';
 * import bodyParser from 'koa-bodyparser';
 * import { JacsClient } from './client';
 * import { jacsKoaMiddleware } from './koa';
 *
 * const client = await JacsClient.quickstart({
 *   name: 'koa-agent',
 *   domain: 'koa.local',
 * });
 * const app = new Koa();
 * app.use(bodyParser({ enableTypes: ['text'] }));
 * app.use(jacsKoaMiddleware({ client, verify: true }));
 *
 * app.use(async (ctx) => {
 *   console.log(ctx.state.jacsPayload); // verified payload
 *   ctx.body = { status: 'ok' };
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

// =============================================================================
// Types
// =============================================================================

export interface JacsKoaMiddlewareOptions {
  /** Pre-initialized JacsClient instance (preferred). */
  client?: JacsClient;
  /** Path to jacs config file. Used only if `client` is not provided. */
  configPath?: string;
  /** Auto-sign JSON response bodies after next(). Default: false (opt-in). */
  sign?: boolean;
  /**
   * DANGEROUS: keep the original JSON body when response signing fails.
   * Enabled only by literal `true`; default is fail closed.
   */
  allowUnsignedOutput?: boolean;
  /** Force fail-closed output even if allowUnsignedOutput is true. */
  strict?: boolean;
  /**
   * Verify incoming POST/PUT/PATCH bodies as JACS documents. Default: true.
   * A body parser must run before this middleware.
   */
  verify?: boolean;
  /** Allow unsigned/invalid requests to pass through instead of returning 401. Default: false. */
  optional?: boolean;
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

// Minimal Koa context shape so we don't force a koa dependency.
interface KoaContext {
  request: { method: string; body?: any };
  state: Record<string, any>;
  body: any;
  status: number;
  method: string;
  path: string;
  type: string;
  set(field: string, value: string): void;
  [key: string]: any;
}

// =============================================================================
// Internal helpers
// =============================================================================

const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

async function resolveClient(options: JacsKoaMiddlewareOptions): Promise<JacsClient> {
  if (options.client) {
    return options.client;
  }

  const { JacsClient: ClientCtor } = await import('./client.js');

  if (options.configPath) {
    const client = new ClientCtor();
    await client.load(options.configPath);
    return client;
  }

  return ClientCtor.quickstart({
    name: 'jacs-koa',
    domain: 'localhost',
    description: 'JACS Koa middleware agent',
  });
}

// =============================================================================
// Middleware factory
// =============================================================================

/**
 * Create JACS Koa middleware.
 *
 * Attaches `ctx.state.jacsClient` on every request.
 * When `verify` is true (default), POST/PUT/PATCH bodies are verified and
 * extracted payload is set on `ctx.state.jacsPayload`.
 * When `sign` is true, `ctx.body` is auto-signed after downstream middleware runs.
 */
export function jacsKoaMiddleware(options: JacsKoaMiddlewareOptions = {}) {
  const shouldVerify = options.verify !== false;
  const shouldSign = options.sign === true;
  const unsignedOutputAllowed = allowUnsignedOutput(
    options.allowUnsignedOutput,
    options.strict,
  );
  const isOptional = options.optional === true;
  const enableA2A = options.a2a === true;
  const authReplay = normalizeAuthReplayOptions(options.authReplay);
  const replayCache = new InMemoryReplayCache();

  let clientPromise: Promise<JacsClient> | null = null;

  function getClient(): Promise<JacsClient> {
    if (!clientPromise) {
      clientPromise = resolveClient(options);
    }
    return clientPromise;
  }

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
          `[jacs/koa] A2A discovery is unavailable: ${error instanceof Error ? error.message : error}`,
        );
      }
    }
    return a2aDocuments;
  }

  return async function jacsKoaMiddlewareHandler(ctx: KoaContext, next: () => Promise<void>): Promise<void> {
    let client: JacsClient;
    try {
      client = await getClient();
    } catch {
      ctx.status = 500;
      ctx.body = { error: 'JACS initialization failed' };
      return;
    }

    // Expose client on context state for manual use in route handlers.
    ctx.state.jacsClient = client;

    // ----- A2A well-known endpoints -----
    if (enableA2A && ctx.path && ctx.path.startsWith('/.well-known/')) {
      const documents = getA2ADocuments(client);
      const document = documents?.[ctx.path];

      if (
        !documents && (ctx.method === 'GET' || ctx.method === 'OPTIONS')
        && require('./src/a2a-server').WELL_KNOWN_PATHS.includes(ctx.path)
      ) {
        ctx.status = 500;
        ctx.body = { error: 'A2A discovery unavailable' };
        return;
      }

      if (ctx.method === 'OPTIONS' && document) {
        for (const [key, value] of Object.entries(A2A_CORS)) {
          ctx.set(key, value);
        }
        ctx.status = 204;
        ctx.body = '';
        return;
      }

      if (ctx.method === 'GET' && document) {
        for (const [key, value] of Object.entries(A2A_CORS)) {
          ctx.set(key, value);
        }
        ctx.type = 'application/json';
        ctx.body = document;
        return;
      }
    }

    // ----- Verify incoming body -----
    if (shouldVerify && BODY_METHODS.has(ctx.method)) {
      // koa-bodyparser puts parsed body on ctx.request.body
      const verificationInput =
        ctx.request.body !== undefined
          ? ctx.request.body
          : typeof (ctx as any).body !== 'undefined' && ctx.method !== 'GET'
            ? (ctx as any).body
            : undefined;
      const rawBody =
        typeof verificationInput === 'string'
          ? verificationInput
          : Buffer.isBuffer(verificationInput)
            ? verificationInput.toString('utf8')
            : verificationInput && typeof verificationInput === 'object'
              ? (() => {
                  try {
                    return JSON.stringify(verificationInput);
                  } catch {
                    return null;
                  }
                })()
              : null;

      if (rawBody) {
        try {
          const result = await client.verify(rawBody);
          if (result.valid === true) {
            ctx.state.jacsPayload = result.data;
            if (authReplay.enabled) {
              const replayError = checkAuthReplay(rawBody, result, replayCache, authReplay);
              if (replayError) {
                ctx.status = 401;
                ctx.body = {
                  error: 'JACS verification failed',
                  details: [replayError],
                };
                return;
              }
            }
          } else if (!isOptional) {
            ctx.status = 401;
            ctx.body = { error: 'JACS verification failed', details: result.errors };
            return;
          }
        } catch (err: any) {
          if (!isOptional) {
            ctx.status = 401;
            ctx.body = { error: 'JACS verification failed', details: [String(err)] };
            return;
          }
        }
      } else if (!isOptional) {
        ctx.status = 401;
        ctx.body = {
          error: 'JACS verification failed',
          details: [
            verificationInput === undefined || verificationInput === null
              ? 'No request body to verify. A body parser that accepts its content type must run before the JACS middleware'
              : 'Request body could not be serialized for verification',
          ],
        };
        return;
      }
    }

    await next();

    // ----- Auto-sign response -----
    if (shouldSign && typeof ctx.body !== 'undefined' && !Buffer.isBuffer(ctx.body)) {
      const originalBody = ctx.body;
      try {
        const signed = await client.signMessage(ctx.body);
        ctx.body = requireSignedRaw(signed, 'JACS Koa response signing');
        ctx.type = 'application/json';
      } catch (error) {
        console.error('[jacs/koa] response signing failed; unsigned output withheld:', error);
        if (unsignedOutputAllowed) {
          ctx.body = originalBody;
        } else {
          ctx.status = 500;
          ctx.type = 'application/json';
          ctx.body = JSON.stringify({ error: 'JACS response signing failed' });
        }
      }
    }
  };
}
