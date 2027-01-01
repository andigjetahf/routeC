import { db } from './clients.js';
import { AppError } from './errors.js';
import type { CachedClubProfile } from './redis-cache.js';

export type ClubRoleCode =
  | 'Mesues_Primar'
  | 'Mesues_Mentor'
  | 'Koordinator_Klubi'
  | 'Leader_Projekti'
  | 'Mesues'
  | 'Nxenes';
export type OverrideEffect = 'allow' | 'deny';

export type OverrideRow = {
  permission_code: string;
  effect: OverrideEffect;
  is_delegable: boolean;
  granted_by: string;
  created_at: string;
};

export type ClubAssignmentView = {
  id: string;
  user_id: string;
  club_id: string;
  role_code: ClubRoleCode;
  granted_by: string | null;
  expires_at: string | null;
  created_at: string;
  overrides: OverrideRow[];
};

type RoleRow = { id: string; code: string; scope: string };
type PermissionRow = { id: string; code: string; is_delegable: boolean };
type ActiveAssignmentRow = {
  id: string;
  user_id: string;
  club_id: string;
  role_code: ClubRoleCode;
  granted_by: string | null;
  expires_at: string | null;
  created_at: string;
};

export async function fetchRolePermissionsFromDb(roleCode: string): Promise<string[]> {
  const { rows } = await db.query<{ code: string }>(
    `SELECT p.code
     FROM route.role_permissions rp
     JOIN route.roles r ON r.id = rp.role_id
     JOIN route.permissions p ON p.id = rp.permission_id
     WHERE r.code = $1`,
    [roleCode],
  );
  return rows.map((r) => r.code);
}

export async function fetchUserClubProfileFromDb(
  clubId: string,
  userId: string,
): Promise<CachedClubProfile> {
  const assignmentRes = await db.query<{ id: string; role_code: ClubRoleCode }>(
    `SELECT a.id, r.code AS role_code
     FROM route.club_role_assignments a
     JOIN route.roles r ON r.id = a.role_id
     WHERE a.club_id = $1
       AND a.user_id = $2
       AND a.is_active = TRUE
       AND a.revoked_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at > NOW())
     LIMIT 1`,
    [clubId, userId],
  );

  if (assignmentRes.rows.length === 0) {
    return {
      roleCode: null,
      basePermissions: [],
      allowOverrides: [],
      denyOverrides: [],
    };
  }

  const { id: assignmentId, role_code: roleCode } = assignmentRes.rows[0];

  const [basePerms, overridesRes] = await Promise.all([
    fetchRolePermissionsFromDb(roleCode),
    db.query<{ code: string; effect: OverrideEffect; is_delegable: boolean }>(
      `SELECT p.code, o.effect, p.is_delegable
       FROM route.user_club_permission_overrides o
       JOIN route.permissions p ON p.id = o.permission_id
       WHERE o.assignment_id = $1`,
      [assignmentId],
    ),
  ]);

  const allowOverrides: string[] = [];
  const denyOverrides: string[] = [];
  for (const row of overridesRes.rows) {
    if (row.effect === 'deny') {
      denyOverrides.push(row.code);
    } else if (row.effect === 'allow' && row.is_delegable) {
      // Mbrojtje e dyfishte: override allow zbatohet vetem per leje is_delegable=true
      allowOverrides.push(row.code);
    }
  }

  return {
    roleCode,
    basePermissions: basePerms,
    allowOverrides,
    denyOverrides,
  };
}

export async function listClubAssignments(clubId: string): Promise<ClubAssignmentView[]> {
  const { rows: assignments } = await db.query<ActiveAssignmentRow>(
    `SELECT a.id, a.user_id, a.club_id, r.code AS role_code, a.granted_by, a.expires_at, a.created_at
     FROM route.club_role_assignments a
     JOIN route.roles r ON r.id = a.role_id
     WHERE a.club_id = $1
       AND a.is_active = TRUE
       AND a.revoked_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at > NOW())
     ORDER BY
       CASE r.code
         WHEN 'Mesues_Primar' THEN 1
         WHEN 'Mesues' THEN 1
         WHEN 'Mesues_Mentor' THEN 2
         WHEN 'Koordinator_Klubi' THEN 3
         WHEN 'Leader_Projekti' THEN 4
         ELSE 5
       END,
       a.created_at ASC`,
    [clubId],
  );

  if (assignments.length === 0) {
    return [];
  }

  const ids = assignments.map((a) => a.id);
  const { rows: overrideRows } = await db.query<OverrideRow & { assignment_id: string }>(
    `SELECT o.assignment_id, p.code AS permission_code, o.effect, p.is_delegable, o.granted_by, o.created_at
     FROM route.user_club_permission_overrides o
     JOIN route.permissions p ON p.id = o.permission_id
     WHERE o.assignment_id = ANY($1::uuid[])
     ORDER BY p.code ASC`,
    [ids],
  );

  const byAssignment = new Map<string, OverrideRow[]>();
  for (const row of overrideRows) {
    const list = byAssignment.get(row.assignment_id) ?? [];
    list.push({
      permission_code: row.permission_code,
      effect: row.effect,
      is_delegable: row.is_delegable,
      granted_by: row.granted_by,
      created_at: new Date(row.created_at).toISOString(),
    });
    byAssignment.set(row.assignment_id, list);
  }

  return assignments.map((a) => ({
    id: a.id,
    user_id: a.user_id,
    club_id: a.club_id,
    role_code: a.role_code,
    granted_by: a.granted_by,
    expires_at: a.expires_at ? new Date(a.expires_at).toISOString() : null,
    created_at: new Date(a.created_at).toISOString(),
    overrides: byAssignment.get(a.id) ?? [],
  }));
}

export async function upsertClubAssignment(input: {
  clubId: string;
  userId: string;
  roleCode: ClubRoleCode;
  grantedBy: string;
  expiresAt: string | null;
  overrides?: Array<{ permission_code: string; effect: OverrideEffect }>;
}): Promise<ClubAssignmentView> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');

    // 1. Verifiko qe roli eshte i vlefshem per nivel klubi
    const roleRes = await client.query<RoleRow>(
      `SELECT id, code, scope FROM route.roles WHERE code = $1`,
      [input.roleCode],
    );
    if (roleRes.rows.length === 0 || roleRes.rows[0].scope !== 'club') {
      throw new AppError(400, 'INVALID_CLUB_ROLE', `Role '${input.roleCode}' is not a valid club role.`);
    }
    const roleRow = roleRes.rows[0];

    // 2. Valido overrides: ekzistenca dhe is_delegable = TRUE
    const requestedOverrides = input.overrides ?? [];
    const uniquePermCodes = Array.from(new Set(requestedOverrides.map((o) => o.permission_code)));
    if (uniquePermCodes.length !== requestedOverrides.length) {
      throw new AppError(400, 'DUPLICATE_OVERRIDE', 'Duplicate permission_code entries in overrides.');
    }

    const permMap = new Map<string, PermissionRow>();
    if (uniquePermCodes.length > 0) {
      const permRes = await client.query<PermissionRow>(
        `SELECT id, code, is_delegable FROM route.permissions WHERE code = ANY($1::text[])`,
        [uniquePermCodes],
      );
      for (const row of permRes.rows) {
        permMap.set(row.code, row);
      }

      const missing = uniquePermCodes.filter((code) => !permMap.has(code));
      if (missing.length > 0) {
        throw new AppError(400, 'UNKNOWN_PERMISSION', 'One or more permission codes do not exist.', { missing });
      }

      const nonDelegable = uniquePermCodes.filter((code) => !permMap.get(code)!.is_delegable);
      if (nonDelegable.length > 0) {
        throw new AppError(
          400,
          'PERMISSION_NOT_DELEGABLE',
          'Overrides are only allowed for delegable permissions (is_delegable = true).',
          { non_delegable: nonDelegable },
        );
      }
    }

    // 3. Merr caktimin aktual aktiv (FOR UPDATE) per historik dhe audit
    const existingRes = await client.query<ActiveAssignmentRow>(
      `SELECT a.id, a.user_id, a.club_id, r.code AS role_code, a.granted_by, a.expires_at, a.created_at
       FROM route.club_role_assignments a
       JOIN route.roles r ON r.id = a.role_id
       WHERE a.club_id = $1 AND a.user_id = $2 AND a.is_active = TRUE AND a.revoked_at IS NULL
       FOR UPDATE OF a`,
      [input.clubId, input.userId],
    );

    let oldValue: Record<string, unknown> | null = null;
    if (existingRes.rows.length > 0) {
      const prev = existingRes.rows[0];
      const prevOv = await client.query<{ permission_code: string; effect: OverrideEffect }>(
        `SELECT p.code AS permission_code, o.effect
         FROM route.user_club_permission_overrides o
         JOIN route.permissions p ON p.id = o.permission_id
         WHERE o.assignment_id = $1`,
        [prev.id],
      );
      oldValue = {
        assignment_id: prev.id,
        role_code: prev.role_code,
        expires_at: prev.expires_at,
        overrides: prevOv.rows,
      };

      // Caktivizo caktimin e vjeter per te ruajtur historikun e sakte
      await client.query(
        `UPDATE route.club_role_assignments
         SET is_active = FALSE, revoked_at = NOW()
         WHERE id = $1`,
        [prev.id],
      );
    }

    // 4. Krijo caktimin e ri aktiv
    const insertedRes = await client.query<{
      id: string;
      user_id: string;
      club_id: string;
      granted_by: string | null;
      expires_at: string | null;
      created_at: string;
    }>(
      `INSERT INTO route.club_role_assignments
         (user_id, club_id, role_id, granted_by, expires_at, is_active)
       VALUES ($1, $2, $3, $4, $5, TRUE)
       RETURNING id, user_id, club_id, granted_by, expires_at, created_at`,
      [input.userId, input.clubId, roleRow.id, input.grantedBy, input.expiresAt],
    );
    const created = insertedRes.rows[0];

    const savedOverrides: OverrideRow[] = [];
    for (const ov of requestedOverrides) {
      const perm = permMap.get(ov.permission_code)!;
      const ovIns = await client.query<{ created_at: string }>(
        `INSERT INTO route.user_club_permission_overrides
           (assignment_id, permission_id, effect, granted_by)
         VALUES ($1, $2, $3, $4)
         RETURNING created_at`,
        [created.id, perm.id, ov.effect, input.grantedBy],
      );
      savedOverrides.push({
        permission_code: perm.code,
        effect: ov.effect,
        is_delegable: perm.is_delegable,
        granted_by: input.grantedBy,
        created_at: new Date(ovIns.rows[0].created_at).toISOString(),
      });
    }

    // 5. Shkruaj policy_audit_logs ne te njejtin transaksion
    const newValue = {
      assignment_id: created.id,
      role_code: input.roleCode,
      expires_at: created.expires_at,
      overrides: requestedOverrides,
    };
    await client.query(
      `INSERT INTO route.policy_audit_logs
         (actor_id, target_user_id, club_id, action, old_value, new_value)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb)`,
      [
        input.grantedBy,
        input.userId,
        input.clubId,
        oldValue ? 'assignment_updated' : 'assignment_created',
        oldValue ? JSON.stringify(oldValue) : null,
        JSON.stringify(newValue),
      ],
    );

    await client.query('COMMIT');
    return {
      id: created.id,
      user_id: created.user_id,
      club_id: created.club_id,
      role_code: input.roleCode,
      granted_by: created.granted_by,
      expires_at: created.expires_at ? new Date(created.expires_at).toISOString() : null,
      created_at: new Date(created.created_at).toISOString(),
      overrides: savedOverrides,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function revokeClubAssignment(input: {
  clubId: string;
  userId: string;
  actorId: string | null;
}): Promise<boolean> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');

    const existingRes = await client.query<ActiveAssignmentRow>(
      `SELECT a.id, a.user_id, a.club_id, r.code AS role_code, a.granted_by, a.expires_at, a.created_at
       FROM route.club_role_assignments a
       JOIN route.roles r ON r.id = a.role_id
       WHERE a.club_id = $1 AND a.user_id = $2 AND a.is_active = TRUE AND a.revoked_at IS NULL
       FOR UPDATE OF a`,
      [input.clubId, input.userId],
    );

    if (existingRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return false;
    }

    const prev = existingRes.rows[0];
    await client.query(
      `UPDATE route.club_role_assignments
       SET is_active = FALSE, revoked_at = NOW()
       WHERE id = $1`,
      [prev.id],
    );

    await client.query(
      `INSERT INTO route.policy_audit_logs
         (actor_id, target_user_id, club_id, action, old_value, new_value)
       VALUES ($1, $2, $3, 'assignment_revoked', $4::jsonb, NULL)`,
      [
        input.actorId,
        input.userId,
        input.clubId,
        JSON.stringify({ assignment_id: prev.id, role_code: prev.role_code }),
      ],
    );

    await client.query('COMMIT');
    return true;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
