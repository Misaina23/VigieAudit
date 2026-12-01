export type UserRole = 'admin' | 'consultant' | 'client_readonly';

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  organization: string;
}

export interface UserSession {
  token: string;
  user: UserProfile;
}

export interface AuthStatusResponse {
  requiresSetup: boolean;
  hasEnvAdminPasscode: boolean;
}

export interface ManagedUserSummary extends UserProfile {
  createdAt: string;
  active: boolean;
}

export interface DirectoryUserSummary {
  id: string;
  name: string;
  role: UserRole;
  organization: string;
  active: boolean;
}

export type AuthorizationRigor =
  | 'signed_document'
  | 'owner_email'
  | 'honor_attestation';

export type MissionStatus =
  | 'planifiee'
  | 'en_attente_validation'
  | 'en_cours'
  | 'terminee'
  | 'bloquee'
  | 'autorisation_refusee'
  | 'autorisation_inactive';

export interface AuthorizationReview {
  status: 'pending' | 'approved' | 'rejected';
  proofViewedBy?: string;
  proofViewedAt?: string;
  reviewerId?: string;
  reviewerName?: string;
  reviewedAt?: string;
  reviewNote?: string;
}

export type ScanProfileId =
  | 'passive_deep'
  | 'active_light'
  | 'active_full';

export type AuditFindingSeverity =
  | 'Critique'
  | 'Élevé'
  | 'Moyen'
  | 'Faible'
  | 'Informatif';

export interface ScanProfileDefinition {
  id: ScanProfileId;
  label: string;
  tools: string[];
  riskLevel: 'Nul' | 'Faible' | 'Modéré';
  estimatedDuration: string;
  requiresConfirmation: boolean;
  defaultRateLimitRps: number;
  maxRateLimitRps: number;
  description: string;
}

export interface SecurityHeaderAssessment {
  present: boolean;
  value?: string;
  assessment: 'ok' | 'warning' | 'missing';
}

export interface PassiveReconResult {
  executedAt: string;
  targetHost: string;
  resolvedIps: string[];
  dnsRecords: {
    A: string[];
    AAAA: string[];
    MX: string[];
    TXT: string[];
    NS: string[];
    CNAME: string[];
  };
  tls: {
    valid: boolean;
    protocol?: string;
    cipher?: string;
    subjectCN?: string;
    issuerOrg?: string;
    validFrom?: string;
    validTo?: string;
    daysRemaining?: number;
    subjectAltNames?: string[];
    error?: string;
  };
  http: {
    statusCode?: number;
    finalUrl?: string;
    serverHeader?: string;
    optionsStatusCode?: number;
    advertisedMethods?: string[];
    optionsError?: string;
    securityHeaders: Record<string, SecurityHeaderAssessment>;
    cookiesSummary: Array<{
      name: string;
      httpOnly: boolean;
      secure: boolean;
      sameSite?: string;
    }>;
    detectedTechnologies: Array<{
      name: string;
      category: string;
      evidence: string;
    }>;
    error?: string;
  };
}

export interface RawScanFinding {
  id: string;
  sourceTool:
    | 'passive_recon'
    | 'safe_checks'
    | 'manual'
    | 'nmap'
    | 'owasp_zap'
    | 'nikto'
    | 'testssl'
    | 'sarif'
    | 'nuclei'
    | 'burp';
  title: string;
  category: string;
  rawSeverity: string;
  portOrPath: string;
  evidence: string;
  cveOrCwe?: string;
  confidence?: string;
  sourceRecommendation?: string;
  references?: string[];
  affectedLocations?: string[];
  cvssScore?: number;
  cvssVector?: string;
  owaspCategory?: string;
  remediationAdvice?: string;
  createdBy?: string;
  createdAt?: string;
}

export interface FindingComment {
  id: string;
  findingId: string;
  authorId: string;
  authorName: string;
  authorRole: UserRole;
  content: string;
  createdAt: string;
}

export type WstgTestStatus = 'not_tested' | 'passed' | 'issue_found' | 'not_applicable';

export interface WstgChecklistRecord {
  status: WstgTestStatus;
  note?: string;
  updatedBy?: string;
  updatedAt: string;
}

export interface PostureSnapshot {
  recordedAt: string;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'E';
  activeFindings: number;
  fixedFindings: number;
}

export interface ScanExecution {
  id: string;
  profileId: ScanProfileId;
  profileLabel: string;
  status: 'running' | 'completed' | 'aborted' | 'blocked';
  startedAt: string;
  finishedAt?: string;
  confirmedBy: string;
  confirmationTimestamp: string;
  rateLimitRps: number;
  progress: number;
  currentStep: string;
  containerSandboxId: string;
  toolAvailability: {
    nmap: boolean;
    owaspZap: boolean;
    nikto: boolean;
    testssl: boolean;
  };
  findings: RawScanFinding[];
  rawOutputSummary: string;
}

export type FindingRemediationStatus = 'open' | 'in_progress' | 'fixed' | 'accepted_risk';

export interface FindingRemediationRecord {
  status: FindingRemediationStatus;
  note?: string;
  updatedBy?: string;
  updatedAt: string;
}

export interface AiDeltaComparison {
  previousGeneratedAt: string;
  previousOverallRiskLevel: AuditFindingSeverity;
  resolvedFindings: string[];
  newFindings: string[];
  persistentFindings: string[];
  summaryText: string;
}

export interface AiInterpretationSnapshot {
  generatedAt: string;
  overallRiskLevel: AuditFindingSeverity;
  findingsCount: number;
  findingEntries: Array<{
    fingerprint: string;
    title: string;
    severity: AuditFindingSeverity;
  }>;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  authorName?: string;
  content: string;
  createdAt: string;
}

export interface AiInterpretedFinding {
  findingId: string;
  title: string;
  riskType?: 'Injection' | 'Authentification' | 'Controle_acces' | 'Fuite_information' | 'Mauvaise_configuration' | 'Chiffrement' | 'Autre';
  severity: AuditFindingSeverity;
  cvssEstimate: number;
  justification: string;
  plainLanguageImpact: string;
  isLikelyFalsePositive: boolean;
  falsePositiveReason?: string;
  defensiveRemediation: string;
  configurationExample?: string;
}

export interface AiInterpretation {
  generatedAt: string;
  modelUsed: string;
  executiveSummary: string;
  overallRiskLevel: AuditFindingSeverity;
  keyPriorities: string[];
  verificationPlan?: string[];
  findings: AiInterpretedFinding[];
  complianceNote: string;
  batchCount?: number;
  processedFindingsCount?: number;
  omittedFindingsCount?: number;
  deltaComparison?: AiDeltaComparison;
}

export interface ScopeValidationResult {
  valid: boolean;
  matchedRule?: string;
  reason: string;
  resolvedIps: string[];
  checkedAt: string;
}

export type OwaspControlStatus =
  | 'not_evaluated'
  | 'compliant'
  | 'partial'
  | 'non_compliant'
  | 'not_applicable';

export interface OwaspControlRecord {
  status: OwaspControlStatus;
  note?: string;
  updatedBy?: string;
  updatedAt: string;
}

export type ReadinessChecklistKey =
  | 'scope_signed'
  | 'test_accounts_synthetic'
  | 'maintenance_window'
  | 'emergency_contact'
  | 'backup_verified'
  | 'waf_allowlist_notified';

export interface ReadinessChecklistItem {
  checked: boolean;
  note?: string;
  updatedBy?: string;
  updatedAt: string;
}

export interface MissionSecurityPosture {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'E';
  totalFindings: number;
  activeFindings: number;
  fixedFindings: number;
  acceptedRiskFindings: number;
  falsePositiveCount: number;
  remediationRatePercent: number;
  owaspEvaluatedCount: number;
  owaspTotalCount: number;
  severityCounts: Record<AuditFindingSeverity, number>;
}

export type AgentStepStatus = 'completed' | 'blocked' | 'error';

export interface AgentToolStep {
  id: string;
  name: string;
  args: Record<string, unknown>;
  status: AgentStepStatus;
  resultSummary: string;
  executedAt: string;
}

export interface AgentRun {
  id: string;
  startedAt: string;
  finishedAt: string;
  status: 'completed' | 'blocked' | 'error';
  modelUsed: string;
  objective: string;
  plan: string[];
  steps: AgentToolStep[];
  summary: string;
  pendingApproval: boolean;
}

export interface AuditMission {
  id: string;
  refMission: string;
  createdByUserId?: string;
  assignedUserIds?: string[];
  clientOrganization?: string;
  clientName: string;
  consultantName: string;
  targetUrl: string;
  targetHostname: string;
  authorizedDomains: string[];
  exclusions: string[];
  authorizationRigor: AuthorizationRigor;
  authorizationRef: string;
  authorizationStartDate?: string;
  authorizationEndDate?: string;
  proofSummary: string;
  proofEncryptedFingerprint: string;
  proofAttachmentName?: string;
  proofAttachmentMime?: string;
  proofAttachmentFingerprint?: string;
  authorizationReview?: AuthorizationReview;
  scopeValidation: ScopeValidationResult;
  status: MissionStatus;
  createdAt: string;
  updatedAt: string;
  passiveRecon?: PassiveReconResult;
  scans: ScanExecution[];
  rawImportedFindings: RawScanFinding[];
  remediations?: Record<string, FindingRemediationRecord>;
  findingComments?: Record<string, FindingComment[]>;
  owaspControls?: Record<string, OwaspControlRecord>;
  wstgChecklist?: Record<string, WstgChecklistRecord>;
  readinessChecklist?: Partial<Record<ReadinessChecklistKey, ReadinessChecklistItem>>;
  postureHistory?: PostureSnapshot[];
  aiInterpretation?: AiInterpretation;
  aiInterpretationHistory?: AiInterpretationSnapshot[];
  aiChatHistory?: AiChatMessage[];
  agentRuns?: AgentRun[];
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  timestamp: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  missionId?: string;
  target: string;
  authorizationRef?: string;
  details: string;
  prevHash: string;
  hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq?: number;
  latestHash: string;
  verifiedAt: string;
}
