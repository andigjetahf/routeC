import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db, redis } from '../lib/clients.js';

export async function healthRoutes(app: FastifyInstance): Promise<void> {
  app.get(
    '/healthz',
    {
      schema: {
        tags: ['Health'],
        summary: 'Liveness probe',
        response: {
          200: z.object({ status: z.literal('ok'), service: z.literal('routeC') }),
        },
      },
    },
    async () => ({ status: 'ok' as const, service: 'routeC' as const }),
  );

  app.get('/readyz', { schema: { tags: ['Health'], summary: 'Readiness probe (DB, Redis)' } }, async (_req, reply) => {
    const checks: Record<string, { ok: boolean; error?: string }> = {};

    try {
      await db.query('SELECT 1');
      checks.postgres = { ok: true };
    } catch (err) {
      checks.postgres = { ok: false, error: err instanceof Error ? err.message : 'DB error' };
    }

    try {
      if (redis.status === 'wait') {
        await redis.connect();
      }
      checks.redis = { ok: (await redis.ping()) === 'PONG' };
    } catch (err) {
      checks.redis = { ok: false, error: err instanceof Error ? err.message : 'Redis error' };
    }

    const allOk = Object.values(checks).every((c) => c.ok);
    return reply.code(allOk ? 200 : 503).send({
      status: allOk ? 'ready' : 'degraded',
      service: 'routeC',
      checks,
    });
  });
}
