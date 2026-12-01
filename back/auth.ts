import crypto from 'node:crypto';
import type { UserProfile, UserRole, UserSession } from '@shared/types/audit';
import { signSessionToken } from './crypto.ts';

const DEMO_PROFILES: UserProfile[] = [
  {
    id: 'usr-admin-001',
    name: 'Administrateur VigieAudit',
    email: 'admin@vigieaudit.local',
    role: 'admin',
    organization: 'VigieAudit (démo)',
  },
  {
    id: 'usr-consultant-001',
    name: 'Consultant cybersécurité',
    email: 'consultant@vigieaudit.local',
    role: 'consultant',
    organization: 'VigieAudit (démo)',
  },
  {
    id: 'usr-client-001',
    name: 'Contact client',
    email: 'client@vigieaudit.local',
    role: 'client_readonly',
    organization: 'Lycée Midongy Sud (démo)',
  },
];

export function getAuthProfiles(): UserProfile[] {
  return DEMO_PROFILES;
}

export function createAuthSession(userId: string): UserSession {
  const user = DEMO_PROFILES.find((p) => p.id === userId);
  if (!user) {
    throw new Error('Profil utilisateur introuvable.');
  }
  const token = signSessionToken(user);
  return { token, user };
}
