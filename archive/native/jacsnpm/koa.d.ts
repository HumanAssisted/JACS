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
import { type AuthReplayOptions } from './auth-replay.js';
import { type UnsignedPaths } from './unsigned-paths.js';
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
     * A body parser must run before this middleware. A request without a body
     * is refused, too: use `unsignedPaths` for uploads, webhooks, forms or a logout.
     */
    verify?: boolean;
    /** Allow unsigned/invalid requests to pass through instead of returning 401. Default: false. */
    optional?: boolean;
    /**
     * Paths whose requests need no signature, for uploads, webhooks, forms or a
     * logout beside signed routes. Their body is not verified, and `ctx.state.jacsPayload`
     * stays unset. Every other request is checked as usual.
     *
     * A prefix such as `'/webhooks'` stands for that path and all paths below it.
     * It is compared with `ctx.path`, which starts where the middleware is mounted;
     * upper and lower case count. A function gets the context and returns `true`.
     */
    unsignedPaths?: UnsignedPaths<KoaContext>;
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
/** Minimal Koa context shape so we don't force a koa dependency. */
export interface KoaContext {
    request: {
        method: string;
        body?: any;
    };
    state: Record<string, any>;
    body: any;
    status: number;
    method: string;
    path: string;
    type: string;
    set(field: string, value: string): void;
    [key: string]: any;
}
/**
 * Create JACS Koa middleware.
 *
 * Attaches `ctx.state.jacsClient` on every request.
 * When `verify` is true (default), POST/PUT/PATCH bodies are verified and
 * extracted payload is set on `ctx.state.jacsPayload`. `unsignedPaths` names the
 * paths where other requests are accepted, too.
 * When `sign` is true, `ctx.body` is auto-signed after downstream middleware runs.
 */
export declare function jacsKoaMiddleware(options?: JacsKoaMiddlewareOptions): (ctx: KoaContext, next: () => Promise<void>) => Promise<void>;
