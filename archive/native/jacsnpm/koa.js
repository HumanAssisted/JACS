"use strict";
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
Object.defineProperty(exports, "__esModule", { value: true });
exports.jacsKoaMiddleware = jacsKoaMiddleware;
const auth_replay_js_1 = require("./auth-replay.js");
const output_policy_js_1 = require("./output-policy.js");
const unsigned_paths_js_1 = require("./unsigned-paths.js");
// =============================================================================
// Internal helpers
// =============================================================================
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);
async function resolveClient(options) {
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
 * extracted payload is set on `ctx.state.jacsPayload`. `unsignedPaths` names the
 * paths where other requests are accepted, too.
 * When `sign` is true, `ctx.body` is auto-signed after downstream middleware runs.
 */
function jacsKoaMiddleware(options = {}) {
    const shouldVerify = options.verify !== false;
    const shouldSign = options.sign === true;
    const unsignedOutputAllowed = (0, output_policy_js_1.allowUnsignedOutput)(options.allowUnsignedOutput, options.strict);
    const isOptional = options.optional === true;
    const needsNoSignature = (0, unsigned_paths_js_1.unsignedPathMatcher)(options.unsignedPaths, (ctx) => ctx.path);
    const enableA2A = options.a2a === true;
    const authReplay = (0, auth_replay_js_1.normalizeAuthReplayOptions)(options.authReplay);
    const replayCache = new auth_replay_js_1.InMemoryReplayCache();
    let clientPromise = null;
    function getClient() {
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
    let a2aDocuments = null;
    let a2aRetryAt = 0;
    const A2A_CORS = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Accept',
        'Access-Control-Max-Age': '86400',
    };
    function getA2ADocuments(client) {
        if (!a2aDocuments && Date.now() >= a2aRetryAt) {
            const { buildWellKnownDocuments } = require('./src/a2a-server');
            try {
                a2aDocuments = buildWellKnownDocuments(client, {
                    skills: options.a2aSkills,
                    url: options.a2aUrl,
                });
            }
            catch (error) {
                a2aRetryAt = Date.now() + 60000;
                console.error(`[jacs/koa] A2A discovery is unavailable: ${error instanceof Error ? error.message : error}`);
            }
        }
        return a2aDocuments;
    }
    return async function jacsKoaMiddlewareHandler(ctx, next) {
        let client;
        try {
            client = await getClient();
        }
        catch {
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
            if (!documents && (ctx.method === 'GET' || ctx.method === 'OPTIONS')
                && require('./src/a2a-server').WELL_KNOWN_PATHS.includes(ctx.path)) {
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
        if (shouldVerify && BODY_METHODS.has(ctx.method) && !(await needsNoSignature(ctx))) {
            // koa-bodyparser puts parsed body on ctx.request.body
            const verificationInput = ctx.request.body !== undefined
                ? ctx.request.body
                : typeof ctx.body !== 'undefined' && ctx.method !== 'GET'
                    ? ctx.body
                    : undefined;
            const rawBody = typeof verificationInput === 'string'
                ? verificationInput
                : Buffer.isBuffer(verificationInput)
                    ? verificationInput.toString('utf8')
                    : typeof verificationInput === 'object' && !(0, unsigned_paths_js_1.isMissingBody)(verificationInput)
                        ? (() => {
                            try {
                                return JSON.stringify(verificationInput);
                            }
                            catch {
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
                            const replayError = (0, auth_replay_js_1.checkAuthReplay)(rawBody, result, replayCache, authReplay);
                            if (replayError) {
                                ctx.status = 401;
                                ctx.body = {
                                    error: 'JACS verification failed',
                                    details: [replayError],
                                };
                                return;
                            }
                        }
                    }
                    else if (!isOptional) {
                        ctx.status = 401;
                        ctx.body = { error: 'JACS verification failed', details: result.errors };
                        return;
                    }
                }
                catch (err) {
                    if (!isOptional) {
                        ctx.status = 401;
                        ctx.body = { error: 'JACS verification failed', details: [String(err)] };
                        return;
                    }
                }
            }
            else if (!isOptional) {
                ctx.status = 401;
                ctx.body = {
                    error: 'JACS verification failed',
                    details: (0, unsigned_paths_js_1.unverifiableBodyDetails)(verificationInput),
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
                ctx.body = (0, output_policy_js_1.requireSignedRaw)(signed, 'JACS Koa response signing');
                ctx.type = 'application/json';
            }
            catch (error) {
                console.error('[jacs/koa] response signing failed; unsigned output withheld:', error);
                if (unsignedOutputAllowed) {
                    ctx.body = originalBody;
                }
                else {
                    ctx.status = 500;
                    ctx.type = 'application/json';
                    ctx.body = JSON.stringify({ error: 'JACS response signing failed' });
                }
            }
        }
    };
}
//# sourceMappingURL=koa.js.map