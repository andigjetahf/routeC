import { z } from 'zod';

// Rolet globale dhe te klubit/projektit (sinkronizuar me dbC migracionin 007)
export const SchoolRoleSchema = z.enum([
  'Admin',
  'Drejtoria',
  'Zyra_Mesimore',
  'Shef_Departamenti',
  'Mesues',
  'Nxenes',
]);
export const ClubRoleSchema = z.enum([
  'Mesues_Primar',
  'Mesues_Mentor',
  'Koordinator_Klubi',
  'Leader_Projekti',
  'Mesues',
  'Nxenes',
]);
export const OverrideEffectSchema = z.enum(['allow', 'deny']);

export const ErrorEnvelopeSchema = z.object({
  code: z.string(),
  message: z.string(),
  details: z.unknown().optional(),
  trace_id: z.string(),
});
