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

const HINT =
  'To accept requests without a signature, set unsignedPaths for some paths, '
  + 'or optional: true or verify: false for all, in the options of the JACS middleware';

/**
 * True if a path has a `.` or `..` segment, however it is encoded, or if that
 * cannot be told.
 */
function hasDotSegments(path: string): boolean {
  try {
    decodeURIComponent(path);
  } catch {
    return true;
  }
  // A proxy behind the application may decode the path again.
  let decoded = path;
  for (let round = 0; round < 5; round += 1) {
    const before = decoded;
    decoded = before.replace(/%([0-7][0-9a-f])/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    if (decoded === before) {
      return decoded.split(/[\\/]/).some((part) => part === '.' || part === '..');
    }
  }
  return true;
}

function checkedPrefix(prefix: unknown): string {
  const trimmed = typeof prefix === 'string' ? prefix.replace(/\/+$/, '') : '';
  if (!trimmed.startsWith('/') || /[?#]/.test(trimmed) || hasDotSegments(trimmed)) {
    throw new TypeError(
      `unsignedPaths: ${JSON.stringify(prefix)} is not a path prefix such as '/webhooks'. `
      + 'Use verify: false to accept every request without a signature',
    );
  }
  return trimmed;
}

/**
 * Tell which requests need no signature. `pathOf` returns the path that the
 * router matches, which starts where the middleware is mounted.
 *
 * A prefix stands for the path itself and all paths below it, compared exactly:
 * `/webhooks` matches `/webhooks/` and `/webhooks/a`, not `/webhooks-old` or
 * `/Webhooks`.
 */
export function unsignedPathMatcher<Request>(
  unsignedPaths: UnsignedPaths<Request> | undefined | null,
  pathOf: (request: Request) => unknown,
): (request: Request) => Promise<boolean> {
  if (unsignedPaths === undefined || unsignedPaths === null) return async () => false;
  if (typeof unsignedPaths === 'function') {
    return async (request) => {
      try {
        return (await unsignedPaths(request)) === true;
      } catch (error) {
        console.error('[jacs] unsignedPaths failed, so the request needs a signature:', error);
        return false;
      }
    };
  }
  if (!Array.isArray(unsignedPaths)) {
    throw new TypeError('unsignedPaths must be a list of path prefixes or a function');
  }
  const prefixes = unsignedPaths.map(checkedPrefix);
  return async (request) => {
    const path = pathOf(request);
    return typeof path === 'string'
      && prefixes.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))
      && !hasDotSegments(path);
  };
}

const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

/**
 * True for a method whose body the middleware verifies. HTTP/2 passes on a name
 * in lower case, and some routers match that as well.
 */
export function carriesBody(method: string): boolean {
  return BODY_METHODS.has(method.toUpperCase());
}

/** True if a body parser found nothing. Some leave `{}` then. */
export function isMissingBody(body: unknown): boolean {
  if (body === undefined || body === null || body === '') return true;
  if (Buffer.isBuffer(body)) return body.length === 0;
  if (typeof body !== 'object' || Array.isArray(body)) return false;
  try {
    if (typeof (body as { toJSON?: unknown }).toJSON === 'function') return false;
  } catch {
    return false;
  }
  return Object.keys(body).length === 0;
}

/** Why a request without a verifiable body is refused, and what allows it. */
export function unverifiableBodyDetails(body: unknown): string[] {
  return [
    isMissingBody(body)
      ? 'No request body to verify: it is empty, or no body parser before the JACS middleware accepts its content type'
      : 'Request body could not be serialized for verification',
    HINT,
  ];
}
