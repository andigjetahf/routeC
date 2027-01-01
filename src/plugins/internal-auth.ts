import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { env } from '../config/env.js';

export async function verifyInternalServiceToken(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const provided = request.headers['x-internal-service-token'];
  if (typeof provided !== 'string' || provided.length === 0) {
    return reply.code(401).send({
      code: 'UNAUTHORIZED_INTERNAL',
      message: 'Missing X-Internal-Service-Token header.',
      trace_id: request.id,
    });
  }

  const expectedBuf = Buffer.from(env.INTERNAL_SERVICE_TOKEN, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');

  const valid =
    expectedBuf.length === providedBuf.length &&
    crypto.timingSafeEqual(expectedBuf, providedBuf);

  if (!valid) {
    return reply.code(403).send({
      code: 'FORBIDDEN_INTERNAL',
      message: 'Invalid internal service token.',
      trace_id: request.id,
    });
  }
}
