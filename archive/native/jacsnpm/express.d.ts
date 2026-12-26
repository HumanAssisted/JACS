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
import { type AuthReplayOptions } from './auth-replay.js';
import { type UnsignedPaths } from './unsigned-paths.js';
/** Minimal Express-like request shape. */
export interface ExpressRequest {
    method: string;
    path?: string;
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
    a2aSkills?: Array<{
        id: string;
        name: string;
        description: string;
        tags: string[];
    }>;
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
/**
 * Create JACS Express middleware.
 *
 * The returned middleware attaches `req.jacsClient` on every request.
 * When `verify` is true (default), POST/PUT/PATCH bodies are verified as
 * JACS-signed documents and the extracted payload is set on `req.jacsPayload`.
 * `unsignedPaths` names the paths where other requests are accepted, too.
 * When `sign` is true, `res.json()` is intercepted to auto-sign the response.
 */
export declare function jacsMiddleware(options?: JacsMiddlewareOptions): (req: JacsRequest, res: ExpressResponse, next: ExpressNextFunction) => Promise<void>;
