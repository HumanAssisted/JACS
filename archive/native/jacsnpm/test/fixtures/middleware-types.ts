// Compiled by index-types.test.js with the options of a strict application.
import { jacsMiddleware, type JacsRequest } from '../../express.js';
import { jacsKoaMiddleware, type KoaContext } from '../../koa.js';

// The types of a framework or an application have more than the middleware needs.
interface AppRequest extends JacsRequest {
  params: Record<string, string>;
}
interface AppContext extends KoaContext {
  params: Record<string, string>;
}

jacsMiddleware({ unsignedPaths: (req: AppRequest): boolean => req.params.kind === 'webhook' });
jacsMiddleware({ unsignedPaths: async (req: AppRequest): Promise<boolean> => 'kind' in req.params });
jacsMiddleware({ unsignedPaths: (req) => req.path === '/upload' });
jacsMiddleware({ unsignedPaths: ['/webhooks'] as const });

jacsKoaMiddleware({ unsignedPaths: (ctx: AppContext): boolean => ctx.params.kind === 'webhook' });
jacsKoaMiddleware({ unsignedPaths: (ctx) => ctx.path === '/upload' });

// @ts-expect-error The function gets a request, not a path.
jacsMiddleware({ unsignedPaths: (path: string): boolean => path === '/upload' });
// @ts-expect-error A list holds path prefixes.
jacsKoaMiddleware({ unsignedPaths: [/upload/] });
