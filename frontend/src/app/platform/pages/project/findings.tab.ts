import { DatePipe, DecimalPipe, JsonPipe } from '@angular/common';
import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';

import { Api, FindingQuery, errorMessage } from '../../api/api.service';
import { ENGINE_LABEL, Engine, FINDING_STATUSES, Finding, FindingStatus, SEVERITIES, STATUS_LABEL, Severity } from '../../api/types';
import { SeverityBadge, StatusPill } from '../../shared/badges';
import { ProjectContext } from './project.page';

interface Proof {
  request: { headers: string; body: string };
  response: { headers: string; body: string };
}

@Component({
  selector: 'j-findings',
  imports: [FormsModule, SeverityBadge, StatusPill, DatePipe, DecimalPipe, JsonPipe],
  template: `
    <div class="j-card mb-4 flex flex-wrap items-end gap-3 p-4">
      <div class="min-w-48 flex-1">
        <label class="j-label" for="q">Search</label>
        <input id="q" class="j-input" placeholder="Title or rule" [(ngModel)]="q" (keyup.enter)="apply()" />
      </div>
      <div>
        <span class="j-label">Severity</span>
        <div class="flex gap-1">
          @for (s of severities; track s) {
            <button type="button" (click)="toggle(severity, s)" class="rounded-md px-2 py-1 text-xs font-medium uppercase ring-1"
              [class]="severity().includes(s) ? 'bg-indigo-600 text-white ring-indigo-600' : 'ring-slate-300 dark:ring-slate-700'">{{ s }}</button>
          }
        </div>
      </div>
      <div>
        <label class="j-label" for="status">Status</label>
        <select id="status" class="j-input" [ngModel]="statusChoice()" (ngModelChange)="statusChoice.set($event); apply()">
          <option value="active">Open + triaged</option>
          @for (s of statuses; track s) { <option [value]="s">{{ statusLabel[s] }}</option> }
          <option value="all">All</option>
        </select>
      </div>
      <div>
        <label class="j-label" for="engine">Scanner</label>
        <select id="engine" class="j-input" [ngModel]="engine()" (ngModelChange)="engine.set($event); apply()">
          <option value="">All</option>
          @for (e of engines; track e) { <option [value]="e">{{ engineLabel[e] }}</option> }
        </select>
      </div>
      <label class="flex items-center gap-2 pb-2 text-sm"><input type="checkbox" [ngModel]="kevOnly()" (ngModelChange)="kevOnly.set($event); apply()" /> Known exploited</label>
      <label class="flex items-center gap-2 pb-2 text-sm" title="Issues the AI reviewed and judged false alarms. Turn off to see them.">
        <input type="checkbox" [ngModel]="hideAiDismissed()" (ngModelChange)="hideAiDismissed.set($event); apply()" />
        Hide AI-dismissed{{ aiDismissed() ? ' (' + aiDismissed() + ')' : '' }}</label>
      <button class="j-btn-secondary" (click)="apply()">Apply</button>
      @if (scanId()) { <button class="j-btn-secondary" (click)="clearScan()">Only this scan ✕</button> }
      <span class="ml-auto flex items-center gap-2">
        <span class="j-muted">Export these issues:</span>
        <button class="j-btn-secondary py-1" (click)="exportAs('csv')">CSV</button>
        <button class="j-btn-secondary py-1" (click)="exportAs('sarif')" title="For GitHub / Azure DevOps code scanning">SARIF</button>
        <button class="j-btn-secondary py-1" (click)="exportAs('pdf')">PDF</button>
      </span>
    </div>
    @if (exportError()) { <div class="j-error mb-4">{{ exportError() }}</div> }

    <div class="j-card overflow-hidden">
      <table class="w-full text-sm">
        <thead class="bg-slate-50 text-left text-xs uppercase tracking-wide text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
          <tr><th class="px-4 py-3">Severity</th><th class="px-4 py-3">Issue</th><th class="px-4 py-3">Where</th>
              <th class="px-4 py-3">Scanner</th><th class="px-4 py-3">Status</th><th class="px-4 py-3">Last seen</th></tr>
        </thead>
        <tbody>
          @for (f of findings(); track f.id) {
            <tr class="cursor-pointer border-t border-slate-100 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
                (click)="open(f)" tabindex="0" (keyup.enter)="open(f)">
              <td class="px-4 py-3"><j-severity [value]="f.severity" /></td>
              <td class="px-4 py-3">
                <div class="font-medium">{{ f.title }}</div>
                <div class="j-muted text-xs">{{ f.rule_id }}
                  @if (f.extra['kev']) { <span class="ml-1 rounded bg-red-600 px-1 text-white">KEV</span> }
                  @if (f.extra['malicious']) { <span class="ml-1 rounded bg-red-600 px-1 text-white">Malicious</span> }
                  @if (f.extra['proved'] === true) { <span class="ml-1 rounded bg-emerald-600 px-1 text-white">Proved</span> }
                  @if (f.extra['suspected'] === true) { <span class="ml-1 rounded bg-amber-500 px-1 text-white">Suspected</span> }
                  @if (f.extra['reachable'] === 'not_imported') { <span class="ml-1 rounded bg-slate-200 px-1 text-slate-600 dark:bg-slate-700 dark:text-slate-300">Unused</span> }
                  @if (aiVerdict(f); as v) { <span class="ml-1 rounded px-1" [class]="v === 'false_positive' ? 'bg-slate-200 dark:bg-slate-700' : 'bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300'">AI: {{ v.replace('_', ' ') }}</span> }
                </div>
              </td>
              <td class="max-w-xs truncate px-4 py-3 font-mono text-xs">{{ where(f) }}</td>
              <td class="px-4 py-3">{{ engineLabel[f.engine] }}</td>
              <td class="px-4 py-3"><j-status [value]="f.status" /></td>
              <td class="px-4 py-3 j-muted">{{ f.last_seen_at | date: 'shortDate' }}</td>
            </tr>
          } @empty {
            <tr><td colspan="6" class="px-4 py-10 text-center j-muted">{{ loading() ? 'Loading…' : 'No issues match these filters.' }}</td></tr>
          }
        </tbody>
      </table>
      @if (total() > size) {
        <div class="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-sm dark:border-slate-800">
          <span class="j-muted">{{ total() }} issues</span>
          <span class="flex gap-2">
            <button class="j-btn-secondary py-1" [disabled]="page() === 1" (click)="go(page() - 1)">Previous</button>
            <button class="j-btn-secondary py-1" [disabled]="page() * size >= total()" (click)="go(page() + 1)">Next</button>
          </span>
        </div>
      }
    </div>

    @if (selected(); as f) {
      <div class="fixed inset-0 z-40 bg-slate-900/40" (click)="selected.set(null)" aria-hidden="true"></div>
      <aside class="fixed inset-y-0 right-0 z-50 w-full max-w-2xl overflow-y-auto bg-white p-6 shadow-xl dark:bg-slate-900" role="dialog" aria-modal="true" [attr.aria-label]="f.title">
        <div class="flex items-start justify-between gap-4">
          <div><span class="flex items-center gap-2"><j-severity [value]="f.severity" /><j-status [value]="f.status" /></span>
            <h2 class="mt-2 text-lg font-semibold">{{ f.title }}</h2>
            <div class="j-muted text-xs">{{ f.rule_id }} · {{ engineLabel[f.engine] }} · first seen {{ f.first_seen_at | date: 'mediumDate' }}</div></div>
          <button class="j-btn-secondary" (click)="selected.set(null)">Close</button>
        </div>

        <section class="mt-5 space-y-4 text-sm">
          <div><h3 class="j-label">Where</h3><code class="block break-all rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{{ where(f) }}</code></div>
          @if (f.description) { <div><h3 class="j-label">What is wrong</h3><p class="whitespace-pre-line">{{ f.description }}</p></div> }
          @if (f.evidence) { <div><h3 class="j-label">Evidence</h3><pre class="overflow-x-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{{ f.evidence }}</pre></div> }
          @if (f.extra['proved'] !== undefined) {
            <div class="rounded-lg border p-3"
                 [class]="f.extra['proved'] ? 'border-emerald-200 bg-emerald-50 dark:border-emerald-900 dark:bg-emerald-950/40' : 'border-amber-200 bg-amber-50 dark:border-amber-900 dark:bg-amber-950/40'">
              <h3 class="j-label flex items-center gap-2">
                @if (f.extra['proved']) {
                  <span class="rounded bg-emerald-600 px-1.5 py-0.5 text-xs font-semibold text-white">Proved</span>
                  Confirmed on the running app
                } @else {
                  <span class="rounded bg-amber-500 px-1.5 py-0.5 text-xs font-semibold text-white">Unconfirmed</span>
                  Reported but not confirmed with a captured exchange
                }
              </h3>
              @if (proof(f); as p) {
                <p class="j-muted mt-1 text-xs">The attack request and the response that confirmed it. Credentials and cookies are redacted.</p>
                <div class="mt-2">
                  <div class="text-xs font-semibold">Request</div>
                  <pre class="overflow-x-auto rounded bg-white p-2 text-xs dark:bg-slate-900">{{ p.request.headers }}{{ p.request.body ? '\n\n' + p.request.body : '' }}</pre>
                  <div class="mt-2 text-xs font-semibold">Response</div>
                  <pre class="overflow-x-auto rounded bg-white p-2 text-xs dark:bg-slate-900">{{ p.response.headers }}{{ p.response.body ? '\n\n' + p.response.body : '' }}</pre>
                </div>
              }
            </div>
          }
          @if (f.extra['attack'] && !proof(f)) { <div><h3 class="j-label">Attack sent</h3><pre class="overflow-x-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{{ f.extra['attack'] }}</pre></div> }
          @if (f.extra['review'] === 'ai-logic') {
            <div class="rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950/40">
              <h3 class="j-label flex items-center gap-2"><span class="rounded bg-amber-500 px-1.5 py-0.5 text-xs font-semibold text-white">Suspected</span> AI logic review{{ f.extra['confidence'] ? ' · ' + f.extra['confidence'] + ' confidence' : '' }}</h3>
              <p class="mt-1 text-sm">Found by reading the code for logic and access-control bugs, not by a fixed pattern. Confirm it against the code before fixing.</p>
            </div>
          }
          @if (f.remediation) { <div><h3 class="j-label">How to fix</h3><p class="whitespace-pre-line">{{ f.remediation }}</p></div> }
          @if (f.extra['ai_triage']; as ai) {
            <div class="rounded-lg border border-violet-200 bg-violet-50 p-3 dark:border-violet-900 dark:bg-violet-950/40">
              <h3 class="j-label">AI review</h3>
              <p><b>{{ asAny(ai).verdict.replace('_', ' ') }}</b> ({{ asAny(ai).confidence * 100 | number: '1.0-0' }}% confident)</p>
              <p class="mt-1">{{ asAny(ai).explanation }}</p>
              @if (asAny(ai).fix) { <pre class="mt-2 overflow-x-auto rounded bg-white p-2 text-xs dark:bg-slate-900">{{ asAny(ai).fix }}</pre> }
            </div>
          }
          @if (f.extra['epss'] !== undefined || f.extra['kev'] !== undefined) {
            <div class="flex gap-6">
              @if (f.extra['epss'] !== undefined) { <div><h3 class="j-label">Exploit probability (EPSS)</h3>{{ asNum(f.extra['epss']) * 100 | number: '1.1-1' }}%</div> }
              @if (f.extra['kev'] !== undefined) { <div><h3 class="j-label">Known exploited (CISA)</h3>{{ f.extra['kev'] ? 'Yes — fix urgently' : 'No' }}</div> }
              @if (f.cvss) { <div><h3 class="j-label">CVSS</h3>{{ f.cvss }}</div> }
            </div>
          }
          @if (f.extra['malicious']) {
            <div class="rounded-lg border border-red-300 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/40">
              <h3 class="j-label flex items-center gap-2"><span class="rounded bg-red-600 px-1.5 py-0.5 text-xs font-semibold text-white">Malicious</span> Flagged by OSV</h3>
              <p class="mt-1 text-sm">Remove this package now and check anywhere it may have run. Advisories:
                @for (id of asArray(f.extra['osv_ids']); track id) {
                  <a class="text-indigo-600 hover:underline" [href]="'https://osv.dev/vulnerability/' + id" target="_blank" rel="noopener">{{ id }}</a>
                }
              </p>
            </div>
          }
          @if (f.engine === 'sca' && f.extra['reachable']; as r) {
            <div><h3 class="j-label">Used in your code</h3>
              @switch (r) {
                @case ('imported') { <span class="text-amber-700 dark:text-amber-300">Yes — this package is imported by your code.</span> }
                @case ('not_imported') { <span class="text-emerald-700 dark:text-emerald-300">Not imported anywhere in your code — likely lower risk.</span> }
                @default { <span class="j-muted">Couldn't tell from imports (the import name may differ from the package name).</span> }
              }
            </div>
          }
          @if (f.extra['license']) { <div><h3 class="j-label">Licence</h3>{{ f.extra['license'] }} ({{ f.extra['license_category'] }})</div> }
          @if (f.cwe.length) { <div><h3 class="j-label">Weakness</h3>{{ f.cwe.join(', ') }}</div> }
          <details><summary class="cursor-pointer j-muted">Technical details</summary>
            <pre class="mt-2 overflow-x-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{{ f.extra | json }}</pre></details>
        </section>

        <form class="mt-6 space-y-3 border-t border-slate-200 pt-5 dark:border-slate-800" (ngSubmit)="saveTriage(f)">
          <h3 class="font-semibold">Triage</h3>
          @if (triageError()) { <div class="j-error" role="alert">{{ triageError() }}</div> }
          @if (triageSaved()) { <div class="rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300" role="status">Saved.</div> }
          <div class="flex flex-wrap items-end gap-3">
            <div>
              <label class="j-label" for="tstatus">Status</label>
              <select id="tstatus" class="j-input" name="tstatus" [(ngModel)]="triageStatus">
                @for (s of triageStatuses; track s) { <option [value]="s">{{ statusLabel[s] }}</option> }
              </select>
            </div>
            <div class="min-w-64 flex-1">
              <label class="j-label" for="treason">Reason {{ needsReason() ? '(required)' : '(optional)' }}</label>
              <input id="treason" class="j-input" name="treason" [(ngModel)]="triageReason" />
            </div>
            <button class="j-btn-primary" type="submit">Save</button>
          </div>
          <p class="j-muted">“Fixed” is set automatically when a later scan no longer finds the issue.</p>
        </form>
      </aside>
    }
  `,
})
export class FindingsTab implements OnInit {
  private api = inject(Api);
  private ctx = inject(ProjectContext);
  private route = inject(ActivatedRoute);
  private router = inject(Router);

  protected severities: Severity[] = SEVERITIES;
  protected statuses: FindingStatus[] = FINDING_STATUSES;
  protected triageStatuses: FindingStatus[] = ['open', 'triaged', 'false_positive', 'accepted_risk'];
  protected engines: Engine[] = ['sast', 'sca', 'dast', 'threat_model', 'logic'];
  protected engineLabel = ENGINE_LABEL;
  protected statusLabel = STATUS_LABEL;
  protected size = 50;

  protected findings = signal<Finding[]>([]);
  protected total = signal(0);
  protected page = signal(1);
  protected loading = signal(true);
  protected severity = signal<Severity[]>([]);
  protected statusChoice = signal('active');
  protected engine = signal('');
  protected kevOnly = signal(false);
  // On by default: in the accuracy benchmark the AI never dismissed a real issue (docs/vapt-review.md §5).
  protected hideAiDismissed = signal(true);
  protected aiDismissed = computed(() => this.ctx.summary()?.ai_dismissed ?? 0);
  protected scanId = signal<string | null>(null);
  protected selected = signal<Finding | null>(null);
  protected triageError = signal<string | null>(null);
  protected triageSaved = signal(false);
  q = '';
  triageStatus: FindingStatus = 'open';
  triageReason = '';

  ngOnInit(): void {
    const qp = this.route.snapshot.queryParamMap;
    if (qp.get('severity')) this.severity.set(qp.getAll('severity') as Severity[]);
    if (qp.get('scan_id')) { this.scanId.set(qp.get('scan_id')); this.statusChoice.set('all'); }
    this.load();
    const findingId = qp.get('finding'); // linked from "Fix these first"
    if (findingId) this.api.finding(findingId).subscribe({ next: (f) => this.open(f) });
  }

  toggle(list: typeof this.severity, value: Severity): void {
    list.update((v) => (v.includes(value) ? v.filter((x) => x !== value) : [...v, value]));
    this.apply();
  }

  apply(): void {
    this.page.set(1);
    this.load();
  }

  go(page: number): void {
    this.page.set(page);
    this.load();
  }

  clearScan(): void {
    this.scanId.set(null);
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
    this.apply();
  }

  protected exportError = signal<string | null>(null);

  exportAs(kind: 'csv' | 'sarif' | 'pdf'): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.exportError.set(null);
    this.api.download(this.api.exportUrl(id, kind, this.query())).subscribe({
      error: (err) => this.exportError.set(errorMessage(err)),
    });
  }

  private query(): FindingQuery {
    const choice = this.statusChoice();
    return {
      severity: this.severity(),
      status: choice === 'all' ? undefined : choice === 'active' ? ['open', 'triaged'] : [choice],
      engine: this.engine() ? [this.engine()] : undefined,
      kev: this.kevOnly() || undefined,
      hide_ai_dismissed: this.hideAiDismissed() || undefined,
      scan_id: this.scanId() ?? undefined,
      q: this.q.trim() || undefined,
      page: this.page(),
      size: this.size,
    };
  }

  load(): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    const query = this.query();
    this.loading.set(true);
    this.api.findings(id, query).subscribe({
      next: (p) => { this.findings.set(p.items); this.total.set(p.total); this.loading.set(false); },
      error: () => this.loading.set(false),
    });
  }

  open(f: Finding): void {
    this.selected.set(f);
    this.triageStatus = f.status === 'fixed' ? 'open' : f.status;
    this.triageReason = f.status_reason ?? '';
    this.triageError.set(null);
    this.triageSaved.set(false);
  }

  saveTriage(f: Finding): void {
    this.triageError.set(null);
    this.triageSaved.set(false);
    if (this.needsReason() && !this.triageReason.trim()) {
      this.triageError.set('Please give a reason for this status.');
      return;
    }
    this.api.updateFinding(f.id, { status: this.triageStatus, status_reason: this.triageReason.trim() || null }).subscribe({
      next: (updated) => {
        this.findings.update((list) => list.map((x) => (x.id === updated.id ? updated : x)));
        this.selected.set(updated);
        this.triageSaved.set(true);
        this.ctx.refreshSummary();
      },
      error: (err) => this.triageError.set(errorMessage(err)),
    });
  }

  where(f: Finding): string {
    const l = f.location as Record<string, unknown>;
    switch (l['kind']) {
      case 'file': return `${l['path']}:${l['line_start'] ?? ''}`;
      case 'url': return `${l['method'] ?? 'GET'} ${l['url']}${l['parameter'] ? ` [${l['parameter']}]` : ''}`;
      case 'package': return `${l['name']}@${l['version']}  (${l['manifest'] ?? l['ecosystem']})`;
      case 'component': return String(l['name']);
      default: return JSON.stringify(l);
    }
  }

  aiVerdict(f: Finding): string | null {
    const ai = f.extra['ai_triage'] as { verdict?: string } | undefined;
    return ai?.verdict ?? null;
  }

  proof(f: Finding): Proof | null {
    return (f.extra['proof'] as Proof | undefined) ?? null;
  }

  asArray(value: unknown): string[] {
    return Array.isArray(value) ? (value as string[]) : [];
  }

  asAny(value: unknown): { verdict: string; confidence: number; explanation: string; fix: string } {
    return value as { verdict: string; confidence: number; explanation: string; fix: string };
  }

  needsReason(): boolean {
    return this.triageStatus === 'false_positive' || this.triageStatus === 'accepted_risk';
  }

  asNum(value: unknown): number {
    return Number(value);
  }
}
