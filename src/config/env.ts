import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('production'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().default(4002),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
  ENABLE_SWAGGER: z
    .string()
    .default('true')
    .transform((v) => v === 'true'),

  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  RBAC_CACHE_TTL_SECONDS: z.coerce.number().int().positive().default(120),
  INTERNAL_SERVICE_TOKEN: z.string().min(16),
});

export type Env = z.infer<typeof envSchema>;
export const env: Env = envSchema.parse(process.env);
