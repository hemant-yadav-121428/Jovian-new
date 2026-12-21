import { DatePipe } from '@angular/common';
import { Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';

import { Api, TrendPoint, errorMessage } from '../../api/api.service';
import { ENGINE_LABEL, Engine, Priorities, SEVERITIES, Scan, Severity } from '../../api/types';
import { SeverityBadge, StatusPill } from '../../shared/badges';
import { PriorityList } from '../../shared/priority-list';
import { TrendChart } from '../../shared/trend-chart';
import { ProjectContext } from './project.page';

@Component({
  selector: 'j-overview',
  imports: [RouterLink, SeverityBadge, StatusPill, DatePipe, TrendChart, PriorityList],
  template: `
    @if (ctx.summary(); as s) {
      <div class="relative">
      @if (scansLoaded() && !hasResults()) {
        <!-- No results yet: everything below would read 0, so say what to do instead. -->
        <div class="absolute inset-0 z-10 flex items-start justify-center rounded-xl bg-white/70 pt-24 backdrop-blur-sm dark:bg-slate-950/70">
          <div class="j-card w-full max-w-md p-6 text-center shadow-lg" role="status">
            @if (running(); as r) {
              <div class="mx-auto mb-3 h-8 w-8 animate-spin rounded-full border-4 border-indigo-200 border-t-indigo-600"></div>
              <p class="text-lg font-semibold">Your first scan is running</p>
              <p class="j-muted mt-1">{{ engineLabel[r.engine] }} · {{ r.progress }}%{{ r.status_message ? ' · ' + r.status_message : '' }}</p>
              <p class="j-muted mt-1 text-sm">Results will appear here when it finishes.</p>
              <a class="j-btn-secondary mt-4 inline-flex" routerLink="../scans">Watch progress</a>
            } @else {
              <p class="text-lg font-semibold">Start by running a scan</p>
              @if (lastFailed(); as f) {
                <p class="mt-2 text-sm text-red-600 dark:text-red-400">The last scan ({{ engineLabel[f.engine] }}) failed{{ f.error ? ': ' + f.error : '.' }}</p>
              } @else {
                <p class="j-muted mt-1">Scans run when you start them. Pick what to check — code, dependencies, the website or a threat model —
                  and the issues, trends and reports will show up here.</p>
              }
              <a class="j-btn-primary mt-4 inline-flex" routerLink="../scans" [queryParams]="{ new: 1 }">Start a scan</a>
            }
          </div>
        </div>
      }
      <div class="grid gap-4 md:grid-cols-4">
        <div class="j-card p-5">
          <div class="j-muted">Open issues</div>
          <div class="mt-1 text-3xl font-semibold">{{ s.active_total }}</div>
          <div class="j-muted mt-1">{{ s.by_status['fixed'] ?? 0 }} fixed so far</div>
          @if (s.ai_dismissed) {
            <div class="j-muted mt-1 text-xs">{{ s.ai_dismissed }} of these the AI judged false alarms</div>
          }
        </div>
        <div class="j-card p-5 md:col-span-2">
          <div class="j-muted mb-3">Open issues by severity</div>
          <div class="flex flex-wrap gap-4">
            @for (sev of severities; track sev) {
              <a [routerLink]="['../findings']" [queryParams]="{ severity: sev }" class="flex items-center gap-2 hover:opacity-80">
                <j-severity [value]="sev" /><span class="text-lg font-semibold">{{ s.active_by_severity[sev] ?? 0 }}</span>
              </a>
            }
          </div>
        </div>
        <div class="j-card p-5" [class.ring-2]="s.known_exploited > 0" [class.ring-red-500]="s.known_exploited > 0">
          <div class="j-muted">Known exploited (CISA KEV)</div>
          <div class="mt-1 text-3xl font-semibold" [class.text-red-600]="s.known_exploited > 0">{{ s.known_exploited }}</div>
          <div class="j-muted mt-1">Always near the top of Fix first</div>
        </div>
      </div>

      @if (priorities(); as p) {
        @if (p.total_issues) {
          <div class="j-card mt-4 p-5">
            <div class="mb-4 flex flex-wrap items-center gap-3">
              <div>
                <div class="font-medium">Fix these first</div>
                <div class="j-muted text-xs">{{ p.total_findings }} open findings merged into {{ p.total_issues }} issues, ranked by risk</div>
              </div>
              <a routerLink="../fix-first" class="ml-auto text-sm text-indigo-600 hover:underline">See the full list →</a>
            </div>
            <j-priority-list [issues]="p.issues" [projectId]="ctx.project()?.id ?? ''" [compact]="true" />
          </div>
        }
      }

      <div class="j-card mt-4 p-5">
        <div class="mb-3 flex flex-wrap items-center gap-3">
          <div><div class="font-medium">Open issues over time</div><div class="j-muted text-xs">Last 90 days, end of each week</div></div>
          <span class="ml-auto flex gap-2">
            <button class="j-btn-secondary py-1" (click)="report(true)" [disabled]="busy()" title="Summary, scope and the issue list">Summary PDF</button>
            <button class="j-btn-secondary py-1" (click)="report(false)" [disabled]="busy()" title="Everything, with evidence and how to check each issue">{{ busy() ? 'Preparing…' : 'Full report PDF' }}</button>
            <a class="j-btn-secondary py-1" [href]="htmlReport()" target="_blank" rel="noopener">Printable view</a>
          </span>
        </div>
        @if (reportError()) { <div class="j-error mb-3">{{ reportError() }}</div> }
        @if (trend().length) { <j-trend-chart [points]="trend()" /> } @else { <p class="j-muted">Loading…</p> }
      </div>

      <div class="mt-4 grid gap-4 md:grid-cols-2">
        <div class="j-card p-5">
          <div class="j-muted mb-3">Open issues by scanner</div>
          @for (row of engineRows(); track row.engine) {
            <div class="mb-2">
              <div class="flex justify-between text-sm"><span>{{ engineLabel[row.engine] }}</span><span>{{ row.count }}</span></div>
              <div class="mt-1 h-2 rounded bg-slate-100 dark:bg-slate-800">
                <div class="h-2 rounded bg-indigo-500" [style.width.%]="row.pct"></div>
              </div>
            </div>
          } @empty { <p class="j-muted">No open issues. Run a scan from the Scans tab.</p> }
        </div>
        <div class="j-card p-5">
          <div class="mb-3 flex items-center justify-between">
            <span class="j-muted">Recent scans</span>
            <a routerLink="../scans" class="text-sm text-indigo-600 hover:underline">All scans →</a>
          </div>
          @for (scan of recent(); track scan.id) {
            <div class="flex items-center justify-between border-t border-slate-100 py-2 text-sm first:border-0 dark:border-slate-800">
              <span>{{ engineLabel[scan.engine] }}</span>
              <span class="flex items-center gap-3">
                <span class="j-muted">{{ scan.created_at | date: 'short' }}</span><j-status [value]="scan.status" />
              </span>
            </div>
          } @empty {
            @if (scansError()) { <p class="text-sm text-red-600 dark:text-red-400">Couldn't load scans. Reload the page to try again.</p> }
            @else { <p class="j-muted">No scans yet.</p> }
          }
        </div>
      </div>
      </div>
    } @else {
      <p class="j-muted">Loading…</p>
    }
  `,
})
export class OverviewTab implements OnInit {
  protected ctx = inject(ProjectContext);
  private api = inject(Api);
  protected severities: Severity[] = SEVERITIES;
  protected engineLabel = ENGINE_LABEL;
  private destroyRef = inject(DestroyRef);
  protected recent = signal<Scan[]>([]);
  protected scansLoaded = signal(false);
  protected scansError = signal(false);
  /** Results exist once any scan has succeeded (even one that found nothing). */
  protected hasResults = computed(() => this.recent().some((s) => s.status === 'succeeded'));
  protected running = computed(() => this.recent().find((s) => s.status === 'running' || s.status === 'queued') ?? null);
  protected lastFailed = computed(() => {
    const last = this.recent()[0];
    return last && last.status === 'failed' ? last : null;
  });
  private watching = new Set<string>();
  protected trend = signal<TrendPoint[]>([]);
  protected priorities = signal<Priorities | null>(null);
  protected busy = signal(false);
  protected reportError = signal<string | null>(null);
  protected htmlReport = computed(() => this.api.exportUrl(this.ctx.project()?.id ?? '', 'html'));

  protected engineRows = computed(() => {
    const byEngine = this.ctx.summary()?.active_by_engine ?? {};
    const counts = Object.entries(byEngine).map(([engine, count]) => ({ engine: engine as Engine, count: count ?? 0 }));
    const max = Math.max(1, ...counts.map((c) => c.count));
    return counts
      .map((c) => ({ ...c, pct: (c.count / max) * 100 }))
      .sort((a, b) => b.count - a.count);
  });

  ngOnInit(): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.ctx.refreshSummary(id);
    this.loadScans(id);
    this.api.findingsTrend(id).subscribe((t) => this.trend.set(t));
    this.loadPriorities(id);
  }

  private loadPriorities(id: string): void {
    this.api.priorities(id, 5).subscribe({ next: (p) => this.priorities.set(p), error: () => this.priorities.set(null) });
  }

  private loadScans(id: string): void {
    this.api.scans(id).subscribe({
      next: (page) => {
        this.recent.set(page.items.slice(0, 6));
        this.scansError.set(false);
        this.scansLoaded.set(true);
        // Keep the overlay's progress live, and refresh the page data when a scan finishes.
        page.items.filter((s) => s.status === 'running' || s.status === 'queued').forEach((s) => this.watch(id, s.id));
      },
      error: () => this.scansError.set(true), // not "no scans": the overlay stays hidden too
    });
  }

  private watch(projectId: string, scanId: string): void {
    if (this.watching.has(scanId)) return;
    this.watching.add(scanId);
    const done = () => {
      this.watching.delete(scanId);
      this.ctx.refreshSummary(projectId);
      this.loadScans(projectId);
      this.api.findingsTrend(projectId).subscribe((t) => this.trend.set(t));
      this.loadPriorities(projectId);
    };
    this.api.scanEvents(scanId).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (ev) => this.recent.update((list) =>
        list.map((s) => (s.id === scanId ? { ...s, status: ev.status, progress: ev.progress, status_message: ev.message } : s))),
      complete: done,
      error: done,
    });
  }

  report(summary: boolean): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.busy.set(true);
    this.reportError.set(null);
    this.api.download(summary ? this.api.summaryReportUrl(id) : this.api.exportUrl(id, 'pdf')).subscribe({
      next: () => this.busy.set(false),
      error: (err) => { this.busy.set(false); this.reportError.set(errorMessage(err)); },
    });
  }
}
