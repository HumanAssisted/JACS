/**
 * Requests that the Express and Koa middleware lets through without a signature.
 *
 * A handler behind the middleware counts on the check, so every doubt about a
 * path means that the request needs a signature.
 */
/**
 * Path prefixes such as `'/webhooks'`, or a function that returns `true` for a
 * request that needs no signature.
 */
export type UnsignedPaths<Request> = readonly string[] | UnsignedTest<Request>['test'];
/**
 * As a method, so that TypeScript also takes a function for the request type of
 * a framework, which has more than `Request`.
 */
interface UnsignedTest<Request> {
    test(request: Request): boolean | Promise<boolean>;
}
/**
 * Tell which requests need no signature. `pathOf` returns the path that the
 * router matches, which starts where the middleware is mounted.
 *
 * A prefix stands for the path itself and all paths below it, compared exactly:
 * `/webhooks` matches `/webhooks/` and `/webhooks/a`, not `/webhooks-old` or
 * `/Webhooks`.
 */
export declare function unsignedPathMatcher<Request>(unsignedPaths: UnsignedPaths<Request> | undefined | null, pathOf: (request: Request) => unknown): (request: Request) => Promise<boolean>;
/**
 * True for a method whose body the middleware verifies. HTTP/2 passes on a name
 * in lower case, and some routers match that as well.
 */
export declare function carriesBody(method: string): boolean;
/** True if a body parser found nothing. Some leave `{}` then. */
export declare function isMissingBody(body: unknown): boolean;
/** Why a request without a verifiable body is refused, and what allows it. */
export declare function unverifiableBodyDetails(body: unknown): string[];
export {};
