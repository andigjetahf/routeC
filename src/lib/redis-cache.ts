import type { FastifyBaseLogger } from 'fastify';
import { env } from '../config/env.js';
import { redis } from './clients.js';

export type PolicyVersions = {
  global: number;
  club: number;
  user: number;
  combined: number;
};

export type CachedClubProfile = {
  roleCode:
    | 'Mesues_Primar'
    | 'Mesues_Mentor'
    | 'Koordinator_Klubi'
    | 'Leader_Projekti'
    | 'Mesues'
    | 'Nxenes'
    | null;
  basePermissions: string[];
  allowOverrides: string[];
  denyOverrides: string[];
};

const VER_GLOBAL_KEY = 'rbac:ver:global';
const verClubKey = (clubId: string) => `rbac:ver:club:${clubId}`;
const verUserKey = (userId: string) => `rbac:ver:user:${userId}`;

async function ensureConnected(): Promise<void> {
  if (redis.status === 'wait') {
    await redis.connect();
  }
}

export async function getPolicyVersions(
  userId: string,
  clubId: string | null | undefined,
  log: FastifyBaseLogger,
): Promise<{ versions: PolicyVersions; cacheAvailable: boolean }> {
  try {
    await ensureConnected();
    const keys = clubId
      ? [VER_GLOBAL_KEY, verClubKey(clubId), verUserKey(userId)]
      : [VER_GLOBAL_KEY, verUserKey(userId)];
    const values = await redis.mget(...keys);
    const globalVer = values[0] ? Math.max(1, Number(values[0])) : 1;
    const clubVer = clubId ? (values[1] ? Math.max(1, Number(values[1])) : 1) : 0;
    const userVer = clubId
      ? values[2]
        ? Math.max(1, Number(values[2]))
        : 1
      : values[1]
        ? Math.max(1, Number(values[1]))
        : 1;

    return {
      versions: {
        global: globalVer,
        club: clubVer,
        user: userVer,
        combined: globalVer + clubVer + userVer,
      },
      cacheAvailable: true,
    };
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 unavailable; falling back to PostgreSQL for RBAC versions.');
    return {
      versions: { global: 0, club: 0, user: 0, combined: 0 },
      cacheAvailable: false,
    };
  }
}

export async function getCachedClubProfile(
  versions: PolicyVersions,
  clubId: string,
  userId: string,
  log: FastifyBaseLogger,
): Promise<CachedClubProfile | null> {
  const key = `rbac:profile:g${versions.global}:c${versions.club}:u${versions.user}:${clubId}:${userId}`;
  try {
    await ensureConnected();
    const raw = await redis.get(key);
    return raw ? (JSON.parse(raw) as CachedClubProfile) : null;
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 read failed; falling back to PostgreSQL for club RBAC profile.');
    return null;
  }
}

export async function setCachedClubProfile(
  versions: PolicyVersions,
  clubId: string,
  userId: string,
  profile: CachedClubProfile,
  log: FastifyBaseLogger,
): Promise<void> {
  const key = `rbac:profile:g${versions.global}:c${versions.club}:u${versions.user}:${clubId}:${userId}`;
  try {
    await ensureConnected();
    await redis.set(key, JSON.stringify(profile), 'EX', env.RBAC_CACHE_TTL_SECONDS);
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 write failed; continuing without caching RBAC profile.');
  }
}

export async function getCachedRolePermissions(
  globalVer: number,
  roleCode: string,
  log: FastifyBaseLogger,
): Promise<string[] | null> {
  const key = `rbac:role_perms:g${globalVer}:${roleCode}`;
  try {
    await ensureConnected();
    const raw = await redis.get(key);
    return raw ? (JSON.parse(raw) as string[]) : null;
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 read failed; falling back to PostgreSQL for role permissions.');
    return null;
  }
}

export async function setCachedRolePermissions(
  globalVer: number,
  roleCode: string,
  permissions: string[],
  log: FastifyBaseLogger,
): Promise<void> {
  const key = `rbac:role_perms:g${globalVer}:${roleCode}`;
  try {
    await ensureConnected();
    await redis.set(key, JSON.stringify(permissions), 'EX', env.RBAC_CACHE_TTL_SECONDS);
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 write failed; continuing without caching role permissions.');
  }
}

/**
 * Invalidim O(1) me rritje versioni (pa KEYS/SCAN qe bllokojne Redis).
 */
export async function invalidateRbacCache(
  input: { userId?: string; clubId?: string; flushAllRbac?: boolean },
  log: FastifyBaseLogger,
): Promise<{ invalidated: boolean; degraded: boolean; bumped: string[] }> {
  const bumped: string[] = [];
  try {
    await ensureConnected();
    const pipeline = redis.pipeline();
    if (input.flushAllRbac) {
      pipeline.incr(VER_GLOBAL_KEY);
      bumped.push('global');
    }
    if (input.clubId) {
      pipeline.incr(verClubKey(input.clubId));
      bumped.push(`club:${input.clubId}`);
    }
    if (input.userId) {
      pipeline.incr(verUserKey(input.userId));
      bumped.push(`user:${input.userId}`);
    }
    if (bumped.length === 0) {
      pipeline.incr(VER_GLOBAL_KEY);
      bumped.push('global');
    }
    await pipeline.exec();
    return { invalidated: true, degraded: false, bumped };
  } catch (err) {
    log.warn({ err }, 'Redis DB 1 unavailable during RBAC cache invalidation.');
    return { invalidated: false, degraded: true, bumped };
  }
}
