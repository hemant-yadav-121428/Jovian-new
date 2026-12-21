import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, map } from 'rxjs';

import {
  Domain, Engine, Finding, FindingUpdate, Invite, InviteCreated, Member, Organization, Page, Project, ProjectIn,
  Priorities, ProjectUpdate, RetestInfo, Role, Scan, ScanEvent, ThreatModelVerification, ThreatModelVersion,
  ThreatModelView, Upload,
} from './types';

export const API = '/api/v1';

export interface FindingQuery {
  status?: string[];
  severity?: string[];
  engine?: string[];
  scan_id?: string;
  new_only?: boolean;
  kev?: boolean;
  ai_verdict?: string[];
  hide_ai_dismissed?: boolean;
  q?: string;
  page?: number;
  size?: number;
}

function params(query: object): HttpParams {
  let p = new HttpParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) value.forEach((v) => (p = p.append(key, String(v))));
    else p = p.set(key, String(value));
  }
  return p;
}

/** Typed access to the platform API. */
@Injectable({ providedIn: 'root' })
export class Api {
  private http = inject(HttpClient);

  organizations(): Observable<Organization[]> {
    return this.http.get<Organization[]>(`${API}/organizations`);
  }

  engines(): Observable<Engine[]> {
    return this.http.get<Engine[]>(`${API}/engines`);
  }

  // ---------------------------------------------------------------- projects
  projects(organizationId?: string, page = 1): Observable<Page<Project>> {
    return this.http.get<Page<Project>>(`${API}/projects`, {
      params: params({ organization_id: organizationId, page, size: 100 }),
    });
  }

  project(id: string): Observable<Project> {
    return this.http.get<Project>(`${API}/projects/${id}`);
  }

  createProject(body: ProjectIn): Observable<Project> {
    return this.http.post<Project>(`${API}/projects`, body);
  }

  updateProject(id: string, body: ProjectUpdate): Observable<Project> {
    return this.http.patch<Project>(`${API}/projects/${id}`, body);
  }

  deleteProject(id: string): Observable<void> {
    return this.http.delete<void>(`${API}/projects/${id}`);
  }

  // ---------------------------------------------------------------- scans
  scans(projectId: string): Observable<Page<Scan>> {
    return this.http.get<Page<Scan>>(`${API}/projects/${projectId}/scans`, { params: params({ size: 100 }) });
  }

  scan(id: string): Observable<Scan> {
    return this.http.get<Scan>(`${API}/scans/${id}`);
  }

  startScan(
    projectId: string,
    engine: Engine,
    config: Record<string, unknown>,
    secrets: { access_token?: string; auth_headers?: Record<string, string> } = {},
  ): Observable<Scan> {
    return this.http.post<Scan>(`${API}/projects/${projectId}/scans`, { engine, config, ...secrets });
  }

  /** Whether a finding can be retested, what has to be given again, and earlier answers. */
  retestInfo(findingId: string): Observable<RetestInfo> {
    return this.http.get<RetestInfo>(`${API}/findings/${findingId}/retests`);
  }

  retest(findingId: string, body: { upload_id?: string; access_token?: string; auth_headers?: Record<string, string> }): Observable<Scan> {
    return this.http.post<Scan>(`${API}/findings/${findingId}/retest`, body);
  }

  cancelScan(id: string): Observable<Scan> {
    return this.http.post<Scan>(`${API}/scans/${id}/cancel`, {});
  }

  upload(projectId: string, file: File): Observable<Upload> {
    const form = new FormData();
    form.append('file', file, file.name);
    return this.http.post<Upload>(`${API}/projects/${projectId}/uploads`, form);
  }

  sbomUrl(scanId: string): string {
    return `${API}/scans/${scanId}/sbom`;
  }

  /** Live progress over server-sent events (cookie auth is sent automatically: same origin). */
  scanEvents(scanId: string): Observable<ScanEvent> {
    return new Observable<ScanEvent>((subscriber) => {
      const source = new EventSource(`${API}/scans/${scanId}/events`, { withCredentials: true });
      source.addEventListener('scan', (e) => {
        const event = JSON.parse((e as MessageEvent).data) as ScanEvent;
        subscriber.next(event);
        if (['succeeded', 'failed', 'cancelled'].includes(event.status)) {
          source.close();
          subscriber.complete();
        }
      });
      source.onerror = () => {
        source.close();
        subscriber.error(new Error('Lost connection to scan progress'));
      };
      return () => source.close();
    });
  }

  // ---------------------------------------------------------------- findings
  findings(projectId: string, query: FindingQuery = {}): Observable<Page<Finding>> {
    return this.http.get<Page<Finding>>(`${API}/projects/${projectId}/findings`, { params: params(query) });
  }

  finding(id: string): Observable<Finding> {
    return this.http.get<Finding>(`${API}/findings/${id}`);
  }

  /** Open findings merged into issues and ranked: "fix these first, and here's why". */
  priorities(projectId: string, limit = 20): Observable<Priorities> {
    return this.http.get<Priorities>(`${API}/projects/${projectId}/priorities`, { params: params({ limit }) });
  }

  updateFinding(id: string, body: FindingUpdate): Observable<Finding> {
    return this.http.patch<Finding>(`${API}/findings/${id}`, body);
  }

  // ---------------------------------------------------------------- threat model
  threatModel(projectId: string, version?: number): Observable<ThreatModelView> {
    return this.http.get<ThreatModelView>(`${API}/projects/${projectId}/threat-model`, { params: params({ version }) });
  }

  threatModelVersions(projectId: string): Observable<ThreatModelVersion[]> {
    return this.http.get<ThreatModelVersion[]>(`${API}/projects/${projectId}/threat-model/versions`);
  }

  /** Each open threat against what the scans found, plus the model's statements we can check. */
  threatModelVerification(projectId: string): Observable<ThreatModelVerification> {
    return this.http.get<ThreatModelVerification>(`${API}/projects/${projectId}/threat-model/verification`);
  }

  testPlanUrl(projectId: string): string {
    return `${API}/projects/${projectId}/threat-model/test-plan.md`;
  }

  saveThreatModel(projectId: string, model: unknown, note?: string): Observable<ThreatModelView> {
    return this.http.put<ThreatModelView>(`${API}/projects/${projectId}/threat-model`, { model, note });
  }

  // ---------------------------------------------------------------- exports
  /** Same filters as the findings list; default scope is open + triaged. */
  exportUrl(projectId: string, kind: 'csv' | 'sarif' | 'pdf' | 'html', query: FindingQuery = {}): string {
    const path = kind === 'csv' || kind === 'sarif' ? `findings/export.${kind}` : `report.${kind}`;
    const { page: _p, size: _s, ...filters } = query;
    const qs = params(filters).toString();
    return `${API}/projects/${projectId}/${path}${qs ? `?${qs}` : ''}`;
  }

  /** The short report: summary, scope and the issue list, without details. */
  summaryReportUrl(projectId: string): string {
    return `${API}/projects/${projectId}/report.pdf?summary_only=true`;
  }

  /** Download through HttpClient so an expired session is refreshed first (a plain link can't). */
  download(url: string): Observable<void> {
    return this.http.get(url, { responseType: 'blob', observe: 'response' }).pipe(
      map((resp) => {
        const disposition = resp.headers.get('Content-Disposition') ?? '';
        const name = /filename="?([^"]+)"?/.exec(disposition)?.[1] ?? 'jovian-export';
        const href = URL.createObjectURL(resp.body as Blob);
        const a = document.createElement('a');
        a.href = href;
        a.download = name;
        a.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
      }),
    );
  }

  findingsTrend(projectId: string, days = 90): Observable<TrendPoint[]> {
    return this.http.get<TrendPoint[]>(`${API}/projects/${projectId}/findings/trend`, { params: params({ days }) });
  }

  scaRecheck(projectId: string): Observable<Recheck> {
    return this.http.get<Recheck>(`${API}/projects/${projectId}/sca/recheck`);
  }

  // ---------------------------------------------------------------- team
  members(organizationId: string): Observable<Member[]> {
    return this.http.get<Member[]>(`${API}/organizations/${organizationId}/members`);
  }

  changeRole(organizationId: string, userId: string, role: Role): Observable<Member> {
    return this.http.patch<Member>(`${API}/organizations/${organizationId}/members/${userId}`, { role });
  }

  removeMember(organizationId: string, userId: string): Observable<void> {
    return this.http.delete<void>(`${API}/organizations/${organizationId}/members/${userId}`);
  }

  invites(organizationId: string): Observable<Invite[]> {
    return this.http.get<Invite[]>(`${API}/organizations/${organizationId}/invites`);
  }

  invite(organizationId: string, email: string, role: Role): Observable<InviteCreated> {
    return this.http.post<InviteCreated>(`${API}/organizations/${organizationId}/invites`, { email, role });
  }

  revokeInvite(id: string): Observable<void> {
    return this.http.delete<void>(`${API}/invites/${id}`);
  }

  acceptInvite(token: string): Observable<Organization> {
    return this.http.post<Organization>(`${API}/invites/accept`, { token });
  }

  // ---------------------------------------------------------------- domains
  domains(organizationId: string): Observable<Domain[]> {
    return this.http.get<Domain[]>(`${API}/organizations/${organizationId}/domains`);
  }

  addDomain(organizationId: string, domain: string): Observable<Domain> {
    return this.http.post<Domain>(`${API}/organizations/${organizationId}/domains`, { domain });
  }

  verifyDomain(id: string, method?: 'dns' | 'http'): Observable<Domain> {
    return this.http.post<Domain>(`${API}/domains/${id}/verify`, { method: method ?? null });
  }

  removeDomain(id: string): Observable<void> {
    return this.http.delete<void>(`${API}/domains/${id}`);
  }
}

/** Human-readable message from an API error. */
export interface TrendPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Advisory {
  id: string;
  package: string;
  version: string;
  ecosystem: string;
  malicious: boolean;
  url: string;
}

export interface Recheck {
  status: 'ok' | 'incomplete' | 'no_sbom' | 'no_baseline';
  packages?: number;
  new: Advisory[];
  new_count?: number;
  malicious_count?: number;
}

export function errorMessage(err: unknown): string {
  const e = err as { error?: { detail?: unknown }; status?: number; message?: string };
  const detail = e?.error?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg ?? '').filter(Boolean).join('; ');
  if (detail && typeof detail === 'object') {
    const d = detail as { message?: string; problems?: string[] };
    return [d.message, ...(d.problems ?? [])].filter(Boolean).join(' — ');
  }
  if (e?.status === 0) return 'Cannot reach the server.';
  if (typeof Blob !== 'undefined' && (e as { error?: unknown })?.error instanceof Blob) {
    return `The server could not create the file (HTTP ${e.status}). Please try again.`;
  }
  return e?.message ?? 'Something went wrong.';
}
