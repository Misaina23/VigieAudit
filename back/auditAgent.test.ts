import assert from 'node:assert/strict';
import test from 'node:test';
import type { AuditMission, RawScanFinding, UserProfile } from '@shared/types/audit';
import {
  buildAgentToolDeclarations,
  createAgentToolbox,
  runAuditAgent,
  type AgentGenerate,
} from './auditAgent.ts';

const actor: UserProfile = {
  id: 'usr-test',
  name: 'Agent Test',
  email: 'agent@test.local',
  role: 'consultant',
  organization: 'SecLab',
};

function makeMission(overrides: Partial<AuditMission> = {}): AuditMission {
  const now = new Date().toISOString();
  return {
    id: 'msn-test',
    refMission: 'AUD-2026-001',
    clientName: 'Client Test',
    consultantName: 'Agent Test',
    targetUrl: 'https://app.example.test',
    targetHostname: 'app.example.test',
    authorizedDomains: ['app.example.test'],
    exclusions: [],
    authorizationRigor: 'signed_document',
    authorizationRef: 'REF-1',
    authorizationStartDate: '2026-01-01',
    authorizationEndDate: '2026-12-31',
    proofSummary: 'masked',
    proofEncryptedFingerprint: 'fp',
    scopeValidation: {
      valid: true,
      reason: 'ok',
      resolvedIps: ['203.0.113.10'],
      checkedAt: now,
    },
    status: 'planifiee',
    createdAt: now,
    updatedAt: now,
    scans: [],
    rawImportedFindings: [],
    ...overrides,
  };
}

function makeFinding(id: string): RawScanFinding {
  return {
    id,
    sourceTool: 'passive_recon',
    title: `Finding ${id}`,
    category: 'Configuration',
    rawSeverity: 'Medium',
    portOrPath: '/',
    evidence: 'evidence',
  };
}

const validScope = (async () => ({
  valid: true,
  reason: 'ok',
  resolvedIps: ['203.0.113.10'],
  checkedAt: new Date().toISOString(),
})) as never;

test('agent tool declarations expose the expected tools', () => {
  const names = buildAgentToolDeclarations().map((tool) => tool.name);
  assert.deepEqual(names, [
    'get_mission_overview',
    'run_passive_recon',
    'run_safe_checks',
    'interpret_findings',
    'propose_plan',
  ]);
});

test('run_safe_checks is blocked without an approved authorization window', async () => {
  const mission = makeMission({ authorizationReview: { status: 'pending' } });
  const toolbox = createAgentToolbox({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    runSafeChecksFn: (async () => {
      throw new Error('should not run');
    }) as never,
    validateScopeFn: validScope,
  });

  const result = await toolbox.run_safe_checks({ profileId: 'active_light' });
  assert.equal(result.status, 'blocked');
  assert.match(result.summary, /approuv/i);
});

test('run_passive_recon merges passive findings into the mission', async () => {
  const mission = makeMission();
  const passive = makeFinding('PASSIVE-1');
  const toolbox = createAgentToolbox({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    runPassiveReconFn: (async () => ({
      result: {} as never,
      findings: [passive],
    })) as never,
    validateScopeFn: validScope,
  });

  const result = await toolbox.run_passive_recon({});
  assert.equal(result.status, 'completed');
  assert.equal(mission.rawImportedFindings.length, 1);
  assert.equal(mission.rawImportedFindings[0]!.id, 'PASSIVE-1');
});

test('interpret_findings is blocked when no findings exist', async () => {
  const mission = makeMission();
  const toolbox = createAgentToolbox({ mission, actor, persist: () => {}, log: () => {} });
  const result = await toolbox.interpret_findings({});
  assert.equal(result.status, 'blocked');
});

function scriptedGenerate(script: Array<{ call?: { name: string; args?: Record<string, unknown> }; text?: string }>): AgentGenerate {
  let index = 0;
  return async () => {
    const step = script[index] ?? { text: 'done' };
    index += 1;
    if (step.call) {
      return { functionCalls: [step.call], model: 'gemini-test' };
    }
    return { text: step.text ?? '', model: 'gemini-test' };
  };
}

test('runAuditAgent executes a tool then summarizes', async () => {
  const mission = makeMission();
  const passive = makeFinding('PASSIVE-1');
  const toolbox = createAgentToolbox({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    runPassiveReconFn: (async () => ({ result: {} as never, findings: [passive] })) as never,
    validateScopeFn: validScope,
  });

  const run = await runAuditAgent({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    toolbox,
    generate: scriptedGenerate([
      { call: { name: 'run_passive_recon' } },
      { text: 'Audit terminé.' },
    ]),
  });

  assert.equal(run.status, 'completed');
  assert.equal(run.steps.length, 1);
  assert.equal(run.steps[0]!.name, 'run_passive_recon');
  assert.equal(run.pendingApproval, false);
  assert.match(run.summary, /Audit terminé/);
  assert.equal(mission.rawImportedFindings.length, 1);
});

test('runAuditAgent proposes a plan and waits for approval', async () => {
  const mission = makeMission({ authorizationReview: { status: 'pending' } });
  const run = await runAuditAgent({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    generate: scriptedGenerate([
      { call: { name: 'propose_plan', args: { plan: ['Recon passive', 'Vérifications actives'] } } },
      { text: 'Plan soumis pour approbation.' },
    ]),
  });

  assert.equal(run.status, 'blocked');
  assert.equal(run.pendingApproval, true);
  assert.deepEqual(run.plan, ['Recon passive', 'Vérifications actives']);
});

test('runAuditAgent stops after the maximum number of steps', async () => {
  const mission = makeMission();
  const toolbox = createAgentToolbox({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    runPassiveReconFn: (async () => ({ result: {} as never, findings: [] })) as never,
  });

  const run = await runAuditAgent({
    mission,
    actor,
    persist: () => {},
    log: () => {},
    toolbox,
    maxSteps: 3,
    generate: scriptedGenerate([
      { call: { name: 'get_mission_overview' } },
      { call: { name: 'get_mission_overview' } },
      { call: { name: 'get_mission_overview' } },
      { call: { name: 'get_mission_overview' } },
    ]),
  });

  assert.equal(run.steps.length, 3);
});