"use strict";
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
Object.defineProperty(exports, "__esModule", { value: true });
exports.jacsMiddleware = jacsMiddleware;
const auth_replay_js_1 = require("./auth-replay.js");
const output_policy_js_1 = require("./output-policy.js");
const unsigned_paths_js_1 = require("./unsigned-paths.js");
// =============================================================================
// Internal helpers
// =============================================================================
/** Methods that carry a request body. */
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);
async function resolveClient(options) {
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
function jacsMiddleware(options = {}) {
    const shouldVerify = options.verify !== false;
    const shouldSign = options.sign === true;
    const unsignedOutputAllowed = (0, output_policy_js_1.allowUnsignedOutput)(options.allowUnsignedOutput, options.strict);
    const isOptional = options.optional === true;
    const needsNoSignature = (0, unsigned_paths_js_1.unsignedPathMatcher)(options.unsignedPaths, (req) => req.path);
    const enableA2A = options.a2a === true;
    const authReplay = (0, auth_replay_js_1.normalizeAuthReplayOptions)(options.authReplay);
    const replayCache = new auth_replay_js_1.InMemoryReplayCache();
    // Client is resolved once (lazy, on first request) then cached.
    let clientPromise = null;
    function getClient() {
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
                console.error(`[jacs/express] A2A discovery is unavailable: ${error instanceof Error ? error.message : error}`);
            }
        }
        return a2aDocuments;
    }
    return async function jacsExpressMiddleware(req, res, next) {
        let client;
        try {
            client = await getClient();
        }
        catch (err) {
            res.status(500).json({ error: 'JACS initialization failed' });
            return;
        }
        // Always expose the client on the request for manual use in route handlers.
        req.jacsClient = client;
        // ----- A2A well-known endpoints -----
        if (enableA2A && req.path && req.path.startsWith('/.well-known/')) {
            const documents = getA2ADocuments(client);
            const document = documents?.[req.path];
            if (!documents && (req.method === 'GET' || req.method === 'OPTIONS')
                && require('./src/a2a-server').WELL_KNOWN_PATHS.includes(req.path)) {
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
            const rawBody = typeof req.body === 'string'
                ? req.body
                : Buffer.isBuffer(req.body)
                    ? req.body.toString('utf8')
                    : typeof req.body === 'object' && !(0, unsigned_paths_js_1.isMissingBody)(req.body)
                        ? (() => {
                            try {
                                return JSON.stringify(req.body);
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
                        req.jacsPayload = result.data;
                        if (authReplay.enabled) {
                            const replayError = (0, auth_replay_js_1.checkAuthReplay)(rawBody, result, replayCache, authReplay);
                            if (replayError) {
                                res.status(401).json({
                                    error: 'JACS verification failed',
                                    details: [replayError],
                                });
                                return;
                            }
                        }
                    }
                    else if (!isOptional) {
                        res.status(401).json({ error: 'JACS verification failed', details: result.errors });
                        return;
                    }
                    // When optional and invalid, just continue without jacsPayload.
                }
                catch (err) {
                    if (!isOptional) {
                        res.status(401).json({ error: 'JACS verification failed', details: [String(err)] });
                        return;
                    }
                }
            }
            else if (!isOptional) {
                // Without a parsed body, Express 4 has `{}` here and Express 5 nothing.
                res.status(401).json({
                    error: 'JACS verification failed',
                    details: (0, unsigned_paths_js_1.unverifiableBodyDetails)(req.body),
                });
                return;
            }
        }
        // ----- Auto-sign responses -----
        if (shouldSign) {
            const originalJson = res.json.bind(res);
            res.json = function jacsSignedJson(body) {
                // Express response methods are synchronous, so signing finishes in the
                // background while the original body remains withheld.
                client
                    .signMessage(body)
                    .then((signed) => {
                    const raw = (0, output_policy_js_1.requireSignedRaw)(signed, 'JACS Express response signing');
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
                    }
                    else if (typeof res.destroy === 'function') {
                        res.destroy(error instanceof Error ? error : new Error(String(error)));
                    }
                });
                return res;
            };
        }
        next();
    };
}
//# sourceMappingURL=express.js.map