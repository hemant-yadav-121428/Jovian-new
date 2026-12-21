// Friendly names for the generated OpenAPI types (schema.d.ts is generated: `npm run gen:api`).
import type { components } from './schema';

type S = components['schemas'];

export type User = S['UserOut'];
export type Me = S['MeOut'];
export type Membership = S['MembershipOut'];
export type Organization = S['OrganizationOut'];
export type Project = S['ProjectOut'];
export type ProjectIn = S['ProjectIn'];
export type ProjectUpdate = S['ProjectUpdate'];
export type Scan = S['ScanOut'];
export type ScanIn = S['ScanIn'];
export type RetestInfo = S['RetestInfo'];
export type Finding = S['FindingOut'];
export type FindingUpdate = S['FindingUpdate'];
export type Upload = S['UploadOut'];
export type Domain = S['DomainOut'];
export type ThreatModelView = S['ThreatModelOut'];
export type ThreatModelVerification = S['ThreatModelVerification'];
export type ThreatCheck = S['ThreatCheck'];
export type ThreatModelVersion = S['ThreatModelVersionOut'];
export type Member = S['MemberOut'];
export type Invite = S['InviteOut'];
export type InviteCreated = S['InviteCreated'];
export type PriorityIssue = S['PriorityIssue'];
export type PriorityReason = S['PriorityReason'];
export type Priorities = S['PrioritiesOut'];

export type Severity = S['Severity'];
export type Engine = S['Engine'];
export type FindingStatus = S['FindingStatus'];
export type ScanStatus = S['ScanStatus'];
export type Role = S['Role'];

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
export const FINDING_STATUSES: FindingStatus[] = ['open', 'triaged', 'false_positive', 'accepted_risk', 'fixed'];

export const ENGINE_LABEL: Record<Engine, string> = {
  sast: 'Code (SAST)',
  sca: 'Dependencies (SCA)',
  dast: 'Web app (DAST)',
  threat_model: 'Threat model',
  logic: 'Logic review',
  demo: 'Demo',
};

export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: 'Open',
  triaged: 'Triaged',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  fixed: 'Fixed',
};

/** Event pushed over SSE while a scan runs. */
export interface ScanEvent {
  scan_id: string;
  status: ScanStatus;
  progress: number;
  message: string | null;
  summary?: Record<string, unknown>;
  error?: string | null;
}
