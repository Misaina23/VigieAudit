import assert from 'node:assert/strict';
import test from 'node:test';
import type { UserProfile } from '@shared/types/audit';
import { canAccessMission } from './missionAccess.ts';

const admin: UserProfile = {
  id: 'admin-1',
  name: 'Admin',
  email: 'admin@example.org',
  role: 'admin',
  organization: 'Audit',
};

const consultant: UserProfile = {
  id: 'consultant-1',
  name: 'Consultant',
  email: 'consultant@example.org',
  role: 'consultant',
  organization: 'Audit',
};

const client: UserProfile = {
  id: 'client-1',
  name: 'Client',
  email: 'client@example.org',
  role: 'client_readonly',
  organization: 'Example Client',
};

test('mission access requires an administrator, assigned consultant, or matching client organization', () => {
  const mission = {
    createdByUserId: 'consultant-1',
    clientOrganization: 'Example Client',
  };

  assert.equal(canAccessMission(mission, admin), true);
  assert.equal(canAccessMission(mission, consultant), true);
  assert.equal(canAccessMission(mission, client), true);
  assert.equal(
    canAccessMission(mission, { ...consultant, id: 'other-consultant' }),
    false,
  );
  assert.equal(
    canAccessMission(mission, { ...client, organization: 'Other Client' }),
    false,
  );
  assert.equal(
    canAccessMission({ ...mission, assignedUserIds: ['other-consultant'] }, { ...consultant, id: 'other-consultant' }),
    true,
  );
  assert.equal(canAccessMission({}, client), false);
});

