import type { UserProfile } from '../shared/types/audit.ts';

export function canAccessMission(
  mission: { createdByUserId?: string; clientOrganization?: string },
  user: UserProfile,
): boolean {
  if (user.role === 'admin') return true;
  if (user.role === 'consultant') return mission.createdByUserId === user.id;
  if (user.role !== 'client_readonly') return false;
  return Boolean(
    mission.clientOrganization &&
    mission.clientOrganization.trim().toLowerCase() === user.organization.trim().toLowerCase(),
  );
}
