import type { FastifyInstance } from 'fastify';
import { hasZodFastifySchemaValidationErrors } from 'fastify-type-provider-zod';
import { AppError } from '../lib/errors.js';

export function registerErrorHandler(app: FastifyInstance): void {
  app.setNotFoundHandler((request, reply) => {
    reply.code(404).send({
      code: 'NOT_FOUND',
      message: `Route ${request.method} ${request.url} not found.`,
      trace_id: request.id,
    });
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof AppError) {
      return reply.code(error.statusCode).send({
        code: error.code,
        message: error.message,
        ...(error.details !== undefined ? { details: error.details } : {}),
        trace_id: request.id,
      });
    }

    if (hasZodFastifySchemaValidationErrors(error)) {
      return reply.code(400).send({
        code: 'VALIDATION_ERROR',
        message: 'Request validation failed.',
        details: error.validation,
        trace_id: request.id,
      });
    }

    const errObj =
      typeof error === 'object' && error !== null ? (error as Record<string, unknown>) : null;
    const statusCode = typeof errObj?.statusCode === 'number' ? errObj.statusCode : 500;
    const errorCode = typeof errObj?.code === 'string' ? errObj.code : undefined;
    const errorMessage =
      error instanceof Error
        ? error.message
        : typeof errObj?.message === 'string'
          ? errObj.message
          : 'Request error.';

    if (statusCode >= 500) {
      request.log.error({ err: error }, 'Unhandled server error');
    }

    // Pastro kodet e paperpunuara PostgreSQL SQLSTATE (p.sh. 23505, 42P01) nga pergjigja publike
    const isRawPgCode = errorCode !== undefined && /^[0-9A-Z]{5}$/.test(errorCode);
    if (isRawPgCode) {
      request.log.error({ err: error, pgCode: errorCode }, 'Unhandled PostgreSQL error');
    }

    return reply.code(statusCode).send({
      code:
        errorCode !== undefined && !isRawPgCode
          ? errorCode
          : isRawPgCode
            ? 'DATABASE_ERROR'
            : statusCode >= 500
              ? 'INTERNAL_ERROR'
              : 'REQUEST_ERROR',
      message: statusCode >= 500 || isRawPgCode ? 'Internal server error.' : errorMessage,
      trace_id: request.id,
    });
  });
}
