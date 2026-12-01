import type { UserProfile } from '@shared/types/audit';

export function canAccessMission(
  mission: { createdByUserId?: string; assignedUserIds?: string[]; clientOrganization?: string },
  user: UserProfile,
): boolean {
  if (user.role === 'admin') return true;
  if (mission.assignedUserIds?.includes(user.id)) return true;
  if (user.role === 'consultant') return mission.createdByUserId === user.id;
  if (user.role !== 'client_readonly') return false;
  return Boolean(
    mission.clientOrganization &&
    mission.clientOrganization.trim().toLowerCase() === user.organization.trim().toLowerCase(),
  );
}
