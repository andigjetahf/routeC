import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { AppError } from '../lib/errors.js';
import { evaluateRbacPolicy } from '../lib/policy-engine.js';
import {
  listClubAssignments,
  revokeClubAssignment,
  upsertClubAssignment,
} from '../lib/rbac-repository.js';
import { invalidateRbacCache } from '../lib/redis-cache.js';
import { verifyInternalServiceToken } from '../plugins/internal-auth.js';
import {
  ClubRoleSchema,
  ErrorEnvelopeSchema,
  OverrideEffectSchema,
  SchoolRoleSchema,
} from '../schemas/common.js';

const RbacCheckRequestSchema = z.object({
  user_id: z.string().uuid(),
  school_role: SchoolRoleSchema,
  action: z.string().min(1).max(96),
  resource_type: z.enum([
    'system',
    'academic_year',
    'club',
    'module',
    'material',
    'school_material',
    'equipment',
    'quiz',
    'level',
    'project',
    'submission',
    'file',
    'report',
    'purchase_order',
    'equipment_reservation',
    'catalog_topic',
    'catalog_match',
    'project_gate',
    'project_commission',
    'department',
  ]),
  resource_id: z.string().uuid().nullable().optional(),
  club_id: z.string().uuid().nullable().optional(),
  club_status: z
    .enum(['draft', 'pending_approval', 'active', 'rejected', 'archived'])
    .nullable()
    .optional(),
  visibility: z.enum(['club_only', 'school_public', 'draft', 'scheduled']).nullable().optional(),
  is_team_member: z.boolean().optional(),
  // Flamur konteksti qe clubC kalon nga club.departments.head_user_id
  is_department_head: z.boolean().optional(),
});

const RbacCheckResponseSchema = z.object({
  allowed: z.boolean(),
  reason: z.string(),
  policy_version: z.number().int(),
  effective_club_role: ClubRoleSchema.nullable(),
});

const OverrideViewSchema = z.object({
  permission_code: z.string(),
  effect: OverrideEffectSchema,
  is_delegable: z.boolean(),
  granted_by: z.string().uuid(),
  created_at: z.string(),
});

const AssignmentViewSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string().uuid(),
  club_id: z.string().uuid(),
  role_code: ClubRoleSchema,
  granted_by: z.string().uuid().nullable(),
  expires_at: z.string().nullable(),
  created_at: z.string(),
  overrides: z.array(OverrideViewSchema),
});

const AssignmentBodySchema = z.object({
  role_code: ClubRoleSchema,
  granted_by: z.string().uuid(),
  expires_at: z.string().datetime().nullable().optional(),
  overrides: z
    .array(
      z.object({
        permission_code: z.string().min(1).max(96),
        effect: OverrideEffectSchema,
      }),
    )
    .optional(),
});

export async function rbacRoutes(app: FastifyInstance): Promise<void> {
  const r = app.withTypeProvider<ZodTypeProvider>();

  // Te gjitha rruget /internal/rbac/* mbrohen rreptesisht me X-Internal-Service-Token
  r.addHook('preHandler', verifyInternalServiceToken);

  r.post(
    '/internal/rbac/check',
    {
      schema: {
        tags: ['RBAC PDP'],
        summary: 'Evaluate a single authorization decision',
        body: RbacCheckRequestSchema,
        response: { 200: RbacCheckResponseSchema },
      },
    },
    async (req) => evaluateRbacPolicy(req.body, req.log),
  );

  r.post(
    '/internal/rbac/batch-check',
    {
      schema: {
        tags: ['RBAC PDP'],
        summary: 'Evaluate up to 50 authorization decisions in one request',
        body: z.object({ checks: z.array(RbacCheckRequestSchema).min(1).max(50) }),
        response: {
          200: z.object({ results: z.array(RbacCheckResponseSchema) }),
        },
      },
    },
    async (req) => {
      const results = await Promise.all(
        req.body.checks.map((check) => evaluateRbacPolicy(check, req.log)),
      );
      return { results };
    },
  );

  r.get(
    '/internal/rbac/clubs/:clubId/assignments',
    {
      schema: {
        tags: ['Assignments'],
        summary: 'List active club role assignments and delegated permission overrides',
        params: z.object({ clubId: z.string().uuid() }),
        response: {
          200: z.object({ assignments: z.array(AssignmentViewSchema) }),
        },
      },
    },
    async (req) => {
      const assignments = await listClubAssignments(req.params.clubId);
      return { assignments };
    },
  );

  r.put(
    '/internal/rbac/clubs/:clubId/assignments/:userId',
    {
      schema: {
        tags: ['Assignments'],
        summary: 'Assign or update a club role and optional delegable overrides',
        params: z.object({ clubId: z.string().uuid(), userId: z.string().uuid() }),
        body: AssignmentBodySchema,
        response: {
          200: z.object({
            assignment: AssignmentViewSchema,
            cache_invalidated: z.boolean(),
          }),
          400: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const { clubId, userId } = req.params;
      const assignment = await upsertClubAssignment({
        clubId,
        userId,
        roleCode: req.body.role_code,
        grantedBy: req.body.granted_by,
        expiresAt: req.body.expires_at ?? null,
        overrides: req.body.overrides,
      });

      const cacheResult = await invalidateRbacCache({ clubId, userId }, req.log);
      return {
        assignment,
        cache_invalidated: cacheResult.invalidated,
      };
    },
  );

  r.delete(
    '/internal/rbac/clubs/:clubId/assignments/:userId',
    {
      schema: {
        tags: ['Assignments'],
        summary: 'Revoke active club role assignment and invalidate Redis cache',
        params: z.object({ clubId: z.string().uuid(), userId: z.string().uuid() }),
        querystring: z.object({ actor_id: z.string().uuid().optional() }),
        response: {
          200: z.object({
            ok: z.literal(true),
            cache_invalidated: z.boolean(),
          }),
          404: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const { clubId, userId } = req.params;
      const headerActor =
        typeof req.headers['x-actor-id'] === 'string' ? req.headers['x-actor-id'] : null;
      const actorId = req.query?.actor_id ?? (headerActor && z.string().uuid().safeParse(headerActor).success ? headerActor : null);

      const revoked = await revokeClubAssignment({ clubId, userId, actorId });
      if (!revoked) {
        throw new AppError(404, 'ASSIGNMENT_NOT_FOUND', 'No active role assignment found for this user and club.');
      }

      const cacheResult = await invalidateRbacCache({ clubId, userId }, req.log);
      return {
        ok: true as const,
        cache_invalidated: cacheResult.invalidated,
      };
    },
  );

  r.post(
    '/internal/rbac/cache/invalidate',
    {
      schema: {
        tags: ['Cache'],
        summary: 'Invalidate cached RBAC decisions via O(1) version bump',
        body: z.object({
          user_id: z.string().uuid().optional(),
          club_id: z.string().uuid().optional(),
          flush_all_rbac: z.boolean().optional(),
        }),
        response: {
          200: z.object({
            invalidated: z.boolean(),
            degraded: z.boolean(),
            bumped: z.array(z.string()),
          }),
        },
      },
    },
    async (req) =>
      invalidateRbacCache(
        {
          userId: req.body.user_id,
          clubId: req.body.club_id,
          flushAllRbac: req.body.flush_all_rbac,
        },
        req.log,
      ),
  );
}
