import type { FastifyBaseLogger } from 'fastify';
import {
  fetchRolePermissionsFromDb,
  fetchUserClubProfileFromDb,
  type ClubRoleCode,
} from './rbac-repository.js';
import {
  getCachedClubProfile,
  getCachedRolePermissions,
  getPolicyVersions,
  setCachedClubProfile,
  setCachedRolePermissions,
  type CachedClubProfile,
} from './redis-cache.js';

export type SchoolRole =
  | 'Admin'
  | 'Drejtoria'
  | 'Zyra_Mesimore'
  | 'Shef_Departamenti'
  | 'Mesues'
  | 'Nxenes';
export type ResourceType =
  | 'system'
  | 'academic_year'
  | 'club'
  | 'module'
  | 'material'
  | 'school_material'
  | 'equipment'
  | 'quiz'
  | 'level'
  | 'project'
  | 'submission'
  | 'file'
  | 'report'
  | 'purchase_order'
  | 'equipment_reservation'
  | 'catalog_topic'
  | 'catalog_match'
  | 'project_gate'
  | 'project_commission'
  | 'department';
export type ClubStatus = 'draft' | 'pending_approval' | 'active' | 'rejected' | 'archived';
export type Visibility = 'club_only' | 'school_public' | 'draft' | 'scheduled';

export type RbacCheckInput = {
  user_id: string;
  school_role: SchoolRole;
  action: string;
  resource_type: ResourceType;
  resource_id?: string | null;
  club_id?: string | null;
  club_status?: ClubStatus | null;
  visibility?: Visibility | null;
  is_team_member?: boolean;
  // Flamur konteksti qe clubC kalon nga club.departments.head_user_id (izolimi nder-skema)
  is_department_head?: boolean;
};

export type RbacCheckDecision = {
  allowed: boolean;
  reason: string;
  policy_version: number;
  effective_club_role: ClubRoleCode | null;
};

const READ_ONLY_ACTIONS = new Set([
  'club.read',
  'club.read_all',
  'material.read',
  'material.read_draft',
  'project.read',
  'project.read_all',
  'report.read',
  'audit.read',
  'backup.read',
  'year.read',
  'file.read',
  'file.download',
  'material_progress.read_all',
  'level.read_all',
]);

const WRITE_SUFFIX_REGEX =
  /\.(create|update|edit|modify|delete|remove|manage|upload|publish|submit|evaluate|join|approve|reject|assign|archive|write|configure|activate)$/;

const DREJTORIA_GLOBAL_READ_ACTIONS = new Set([
  'report.read',
  'audit.read',
  'club.read',
  'club.read_all',
  'project.read_all',
  'year.read',
  'material.read',
  'material_progress.read_all',
  'level.read_all',
  'project.read',
  'file.read',
  'file.download',
]);

// Rolet e reja Zyra_Mesimore dhe Shef_Departamenti kane lexim/raporte globale
const GLOBAL_OVERSIGHT_READ_ACTIONS = new Set([
  'report.read',
  'club.read',
  'club.read_all',
  'project.read_all',
  'year.read',
  'material.read',
  'material_progress.read_all',
  'level.read_all',
  'project.read',
  'file.read',
  'file.download',
]);

const SCHOOL_PUBLIC_READ_ACTIONS = new Set([
  'club.read',
  'material.read',
  'project.read',
  'file.read',
  'file.download',
]);

export function isWriteAction(action: string): boolean {
  if (READ_ONLY_ACTIONS.has(action)) {
    return false;
  }
  return WRITE_SUFFIX_REGEX.test(action) || !action.endsWith('.read');
}

async function resolveClubProfile(
  userId: string,
  clubId: string,
  versions: { global: number; club: number; user: number; combined: number },
  cacheAvailable: boolean,
  log: FastifyBaseLogger,
): Promise<CachedClubProfile> {
  if (cacheAvailable) {
    const cached = await getCachedClubProfile(versions, clubId, userId, log);
    if (cached) {
      return cached;
    }
  }

  const profile = await fetchUserClubProfileFromDb(clubId, userId);
  if (cacheAvailable) {
    await setCachedClubProfile(versions, clubId, userId, profile, log);
  }
  return profile;
}

async function resolveGlobalRolePerms(
  schoolRole: SchoolRole,
  globalVer: number,
  cacheAvailable: boolean,
  log: FastifyBaseLogger,
): Promise<Set<string>> {
  if (cacheAvailable) {
    const cached = await getCachedRolePermissions(globalVer, schoolRole, log);
    if (cached) {
      return new Set(cached);
    }
  }

  const perms = await fetchRolePermissionsFromDb(schoolRole);
  if (cacheAvailable) {
    await setCachedRolePermissions(globalVer, schoolRole, perms, log);
  }
  return new Set(perms);
}

/**
 * Evaluimi 5-hapesh PDP (Policy Decision Point):
 *   1. Archived Guard (prioritet absolut per veprime shkrimi)
 *   2. Global Role (Admin = akses i plote, Drejtoria = lexim/raporte)
 *   3. Rregullat publike (school_public) / global actions pa club_id
 *   4. Club Role (route.club_role_assignments) + Delegated Overrides (allow/deny; deny fiton)
 *   5. Visibility (club_only / school_public / draft / scheduled) & Ownership (is_team_member)
 */
export async function evaluateRbacPolicy(
  input: RbacCheckInput,
  log: FastifyBaseLogger,
): Promise<RbacCheckDecision> {
  const { versions, cacheAvailable } = await getPolicyVersions(
    input.user_id,
    input.club_id,
    log,
  );
  const policyVersion = versions.combined;
  const writeOp = isWriteAction(input.action);

  // Hapi 1 (Rregull absolut): Archived Guard bllokon cdo shkrim edhe per Admin & Mesues.
  // Perjashtime te kontrolluara:
  //  - 'report' (raportet e mbylljes/fillimit te vitit)
  //  - 'club.rollover' (vetem lexon klubin e arkivuar dhe krijon klub te ri ne vitin planned)
  //  - 'project.dept_approve' (lejon Shef_Departamenti/Admin te mbylle miratimin departamental
  //    te nje projekti Hard/Legendary te vleresuar perpara se klubi te arkivohej)
  //  - 'purchase_order.order' & 'purchase_order.confirm_delivery' (mbyllja e porosive te aprovuara)
  //  - 'equipment.reservation_return' (kthimi i pajisjes se marre ne perdorim para arkivimit)
  //  - 'project.commission_evaluate' (mbyllja e procesverbalit nga Komisioni edhe pas arkivimit ne fund viti)
  if (
    input.club_status === 'archived' &&
    writeOp &&
    input.resource_type !== 'system' &&
    input.resource_type !== 'report' &&
    input.action !== 'club.rollover' &&
    input.action !== 'project.dept_approve' &&
    input.action !== 'purchase_order.order' &&
    input.action !== 'purchase_order.confirm_delivery' &&
    input.action !== 'equipment.reservation_return' &&
    input.action !== 'project.commission_evaluate'
  ) {
    return {
      allowed: false,
      reason: 'CLUB_ARCHIVED',
      policy_version: policyVersion,
      effective_club_role: null,
    };
  }

  // Hapi 2: Global Role — Admin ka akses te plote (pasi kaloi Archived Guard)
  if (input.school_role === 'Admin') {
    return {
      allowed: true,
      reason: 'GLOBAL_ADMIN',
      policy_version: policyVersion,
      effective_club_role: null,
    };
  }

  // Lexime globale per Drejtoria (pervec draft/scheduled ku varet nga roli ne klub)
  if (input.school_role === 'Drejtoria' && DREJTORIA_GLOBAL_READ_ACTIONS.has(input.action)) {
    const isHiddenDraft =
      (input.action === 'material.read' || input.action === 'file.read' || input.action === 'file.download') &&
      (input.visibility === 'draft' || input.visibility === 'scheduled');
    if (!isHiddenDraft) {
      return {
        allowed: true,
        reason: 'GLOBAL_DREJTORIA_READ',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }
  }

  // Shef_Departamenti:
  //  - Shtresa 1 (school_material.manage, school_quiz.manage) dhe leximi global mbeten globale.
  //  - Veprimet e miratimit/buxhetit/G3/katalogut kufizohen rreptesisht kur is_department_head === true
  //    (ose undefined vetem ne thirrjet globale/listuese ku clubC ben filtrimin SQL).
  //    Kur clubC kalon is_department_head === false, nuk miratohet ketu por bie te hapi 4
  //    (ne menyre qe nese perdoruesi eshte edhe Mesues_Primar/Mentor ne ate klub, te ruaje rolin e tij).
  if (input.school_role === 'Shef_Departamenti') {
    const isGlobalDeptAction =
      input.action === 'school_material.manage' ||
      input.action === 'school_quiz.manage';
    const isDeptScopedAction =
      input.action === 'club.approve' ||
      input.action === 'material.approve' ||
      input.action === 'project.dept_approve' ||
      input.action === 'club_report.review' ||
      input.action === 'purchase_order.dept_approve' ||
      input.action === 'purchase_order.order' ||
      input.action === 'purchase_order.confirm_delivery' ||
      input.action === 'catalog.publish' ||
      input.action === 'catalog.propose' ||
      input.action === 'catalog.match_approve' ||
      input.action === 'project.gate_review' ||
      input.action === 'project.commission_manage' ||
      input.action === 'project.commission_evaluate';

    if (isGlobalDeptAction) {
      return {
        allowed: true,
        reason: 'DEPARTMENT_HEAD_GLOBAL_LAYER1',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }
    if (isDeptScopedAction && input.is_department_head !== false) {
      return {
        allowed: true,
        reason: 'DEPARTMENT_HEAD_APPROVE',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }
    if (GLOBAL_OVERSIGHT_READ_ACTIONS.has(input.action)) {
      const isHiddenDraft =
        (input.action === 'material.read' || input.action === 'file.read' || input.action === 'file.download') &&
        (input.visibility === 'draft' || input.visibility === 'scheduled');
      if (!isHiddenDraft) {
        return {
          allowed: true,
          reason: 'GLOBAL_DEPARTMENT_HEAD_READ',
          policy_version: policyVersion,
          effective_club_role: null,
        };
      }
    }
  }

  // Zyra_Mesimore: politikat/kuotat + Shtresa 1 (materiale & kuize) + lexim/raporte globale
  if (input.school_role === 'Zyra_Mesimore') {
    if (
      input.action === 'student.policy_manage' ||
      input.action === 'school_material.manage' ||
      input.action === 'school_quiz.manage'
    ) {
      return {
        allowed: true,
        reason: 'ZYRA_MESIMORE_POLICY_MANAGE',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }
    if (GLOBAL_OVERSIGHT_READ_ACTIONS.has(input.action)) {
      const isHiddenDraft =
        (input.action === 'material.read' || input.action === 'file.read' || input.action === 'file.download') &&
        (input.visibility === 'draft' || input.visibility === 'scheduled');
      if (!isHiddenDraft) {
        return {
          allowed: true,
          reason: 'GLOBAL_ZYRA_MESIMORE_READ',
          policy_version: policyVersion,
          effective_club_role: null,
        };
      }
    }
  }

  // Hapi 3: Kontekst pa club_id (veprime globale si club.create, year.read, school_public)
  if (!input.club_id) {
    if (input.action === 'year.read') {
      return {
        allowed: true,
        reason: 'AUTHENTICATED_READ',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }
    if (SCHOOL_PUBLIC_READ_ACTIONS.has(input.action) && input.visibility === 'school_public') {
      return {
        allowed: true,
        reason: 'SCHOOL_PUBLIC_READ',
        policy_version: policyVersion,
        effective_club_role: null,
      };
    }

    const globalPerms = await resolveGlobalRolePerms(
      input.school_role,
      versions.global,
      cacheAvailable,
      log,
    );
    const allowedGlobal = globalPerms.has(input.action);
    return {
      allowed: allowedGlobal,
      reason: allowedGlobal ? 'GLOBAL_ROLE_ALLOWED' : 'DENIED_GLOBAL_ROLE',
      policy_version: policyVersion,
      effective_club_role: null,
    };
  }

  // Hapi 4: Kontekst brenda nje club_id specifik
  const profile = await resolveClubProfile(
    input.user_id,
    input.club_id,
    versions,
    cacheAvailable,
    log,
  );

  // Dukshmeria school_public lejohet per te gjithe rolet e autentikuara
  if (SCHOOL_PUBLIC_READ_ACTIONS.has(input.action) && input.visibility === 'school_public') {
    return {
      allowed: true,
      reason: 'SCHOOL_PUBLIC_READ',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  // Rasti i veteregjistrimit / kerkeses per anetaresim (vetem Nxenes qe nuk eshte ende anetar)
  if (input.action === 'member.join') {
    if (input.club_status && input.club_status !== 'active') {
      return {
        allowed: false,
        reason: 'CLUB_NOT_ACTIVE',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    if (profile.roleCode !== null) {
      return {
        allowed: false,
        reason: 'ALREADY_MEMBER',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    const canJoin = input.school_role === 'Nxenes';
    return {
      allowed: canJoin,
      reason: canJoin ? 'STUDENT_CAN_JOIN' : 'ONLY_STUDENTS_JOIN',
      policy_version: policyVersion,
      effective_club_role: null,
    };
  }

  // Nese perdoruesi nuk ka rol aktiv ne klub -> refuzo
  if (profile.roleCode === null) {
    return {
      allowed: false,
      reason: 'NOT_CLUB_MEMBER',
      policy_version: policyVersion,
      effective_club_role: null,
    };
  }

  // Llogarit lejet efektive: base + allowOverrides - denyOverrides (deny ka perparesi)
  const baseSet = new Set(profile.basePermissions);
  const allowSet = new Set(profile.allowOverrides);
  const denySet = new Set(profile.denyOverrides);

  const hasPerm = (code: string): boolean => {
    if (denySet.has(code)) return false;
    return allowSet.has(code) || baseSet.has(code);
  };

  // Explicit deny mbi veprimin e kerkuar ka perparesi absolute
  if (denySet.has(input.action)) {
    return {
      allowed: false,
      reason: 'EXPLICIT_DENY_OVERRIDE',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  // Hapi 5: Rregullat e dukshmerise (club_only, draft, scheduled) dhe pronesise (is_team_member)
  if (input.action === 'club.read') {
    return {
      allowed: true,
      reason: 'CLUB_MEMBER_READ',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  if (
    input.action === 'material.read' ||
    (input.resource_type === 'material' && (input.action === 'file.read' || input.action === 'file.download'))
  ) {
    if (input.visibility === 'draft' || input.visibility === 'scheduled') {
      const canReadDraft =
        hasPerm('material.read_draft') || hasPerm('material.upload') || hasPerm('material.publish');
      return {
        allowed: canReadDraft,
        reason: canReadDraft ? 'DRAFT_READ_ALLOWED' : 'HIDDEN_DRAFT_OR_SCHEDULED',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    return {
      allowed: true,
      reason: 'CLUB_MEMBER_READ',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  if (
    input.action === 'project.read' ||
    (input.resource_type === 'project' && (input.action === 'file.read' || input.action === 'file.download')) ||
    (input.resource_type === 'submission' && (input.action === 'file.read' || input.action === 'file.download'))
  ) {
    if (hasPerm('project.read_all')) {
      return {
        allowed: true,
        reason: 'CLUB_PROJECT_READ_ALL',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    if (input.is_team_member === false) {
      return {
        allowed: false,
        reason: 'NOT_TEAM_MEMBER',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    return {
      allowed: true,
      reason: input.is_team_member ? 'TEAM_MEMBER_READ' : 'CLUB_MEMBER_READ',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  if (
    input.action === 'project.submit' ||
    input.action === 'project.update' ||
    input.action === 'project.manage_team'
  ) {
    if (!hasPerm('project.submit')) {
      return {
        allowed: false,
        reason: 'MISSING_PERMISSION',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    if (input.is_team_member === false) {
      return {
        allowed: false,
        reason: 'NOT_TEAM_MEMBER',
        policy_version: policyVersion,
        effective_club_role: profile.roleCode,
      };
    }
    return {
      allowed: true,
      reason: 'TEAM_MEMBER_WRITE',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  // Kontroll standard i lejes atomike ne effectivePermissions
  if (allowSet.has(input.action)) {
    return {
      allowed: true,
      reason: 'ALLOW_OVERRIDE',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }
  if (baseSet.has(input.action)) {
    return {
      allowed: true,
      reason: 'CLUB_ROLE_ALLOWED',
      policy_version: policyVersion,
      effective_club_role: profile.roleCode,
    };
  }

  return {
    allowed: false,
    reason: 'MISSING_PERMISSION',
    policy_version: policyVersion,
    effective_club_role: profile.roleCode,
  };
}
