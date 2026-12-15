import { DatePipe } from '@angular/common';
import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api } from '../../api/api.service';
import { ENGINE_LABEL, Engine, SEVERITIES, Scan, Severity } from '../../api/types';
import { SeverityBadge, StatusPill } from '../../shared/badges';
import { ProjectContext } from './project.page';

@Component({
  selector: 'j-overview',
  imports: [RouterLink, SeverityBadge, StatusPill, DatePipe],
  template: `
    @if (ctx.summary(); as s) {
      <div class="grid gap-4 md:grid-cols-4">
        <div class="j-card p-5">
          <div class="j-muted">Open issues</div>
          <div class="mt-1 text-3xl font-semibold">{{ s.active_total }}</div>
          <div class="j-muted mt-1">{{ s.by_status['fixed'] ?? 0 }} fixed so far</div>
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
          <div class="j-muted mt-1">Fix these first</div>
        </div>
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
          } @empty { <p class="j-muted">No scans yet.</p> }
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
  protected recent = signal<Scan[]>([]);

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
    this.api.scans(id).subscribe((page) => this.recent.set(page.items.slice(0, 6)));
  }
}
