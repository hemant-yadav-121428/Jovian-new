import { DatePipe } from '@angular/common';
import { Component, DestroyRef, OnInit, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ActivatedRoute, RouterLink } from '@angular/router';

import { Api, errorMessage } from '../../api/api.service';
import { ENGINE_LABEL, Scan } from '../../api/types';
import { StatusPill } from '../../shared/badges';
import { RETEST_LABEL } from '../../shared/retest-panel';
import { NewScanComponent } from './new-scan.component';
import { ProjectContext } from './project.page';

@Component({
  selector: 'j-scans',
  imports: [StatusPill, DatePipe, NewScanComponent, RouterLink],
  template: `
    <div class="mb-4 flex items-center justify-between">
      <p class="j-muted">Scans run in the background; progress updates live.</p>
      @if (!showNew()) { <button class="j-btn-primary" (click)="showNew.set(true)">New scan</button> }
    </div>
    @if (showNew()) {
      <div class="mb-6"><j-new-scan (started)="onStarted($event)" (closed)="showNew.set(false)" /></div>
    }
    @if (error()) { <div class="j-error mb-4">{{ error() }}</div> }

    <div class="j-card overflow-hidden">
      <table class="w-full text-sm">
        <thead class="bg-slate-50 text-left text-xs uppercase tracking-wide text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
          <tr><th class="px-4 py-3">Scanner</th><th class="px-4 py-3">Status</th><th class="px-4 py-3">Result</th>
              <th class="px-4 py-3">Started</th><th class="px-4 py-3"></th></tr>
        </thead>
        <tbody>
          @for (s of scans(); track s.id) {
            <tr class="border-t border-slate-100 align-top dark:border-slate-800">
              <td class="px-4 py-3 font-medium">{{ label[s.engine] }}
                @if (s.config['retest_of']) { <span class="ml-1 rounded bg-indigo-100 px-1.5 text-xs text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">retest</span> }
                @if (s.config['mode'] === 'active') { <span class="ml-1 rounded bg-red-100 px-1.5 text-xs text-red-700 dark:bg-red-950 dark:text-red-300">active</span> }
              </td>
              <td class="px-4 py-3">
                <j-status [value]="s.status" />
                @if (s.status === 'running' || s.status === 'queued') {
                  <div class="mt-2 h-1.5 w-40 rounded bg-slate-100 dark:bg-slate-800">
                    <div class="h-1.5 rounded bg-indigo-500 transition-all" [style.width.%]="s.progress"></div>
                  </div>
                  <div class="j-muted mt-1 max-w-xs text-xs">{{ s.status_message }}</div>
                }
                @if (s.status === 'failed' && s.error) { <div class="mt-1 max-w-sm text-xs text-red-600">{{ s.error }}</div> }
              </td>
              <td class="px-4 py-3">
                @if (s.status === 'succeeded') {
                  <a [routerLink]="['../findings']" [queryParams]="{ scan_id: s.id }" class="hover:underline">
                    {{ s.summary['total'] ?? 0 }} issues
                    @if (s.summary['new']) { <span class="text-red-600">· {{ s.summary['new'] }} new</span> }
                    @if (s.summary['fixed']) { <span class="text-emerald-600">· {{ s.summary['fixed'] }} fixed</span> }
                  </a>
                  @if (retest(s); as r) {
                    <div class="mt-1 max-w-sm text-xs"><a class="font-semibold hover:underline" [routerLink]="['../findings']"
                      [queryParams]="{ finding: r.finding_id }">Retest: {{ retestLabel[r.result] }}</a></div>
                  }
                  @for (w of warnings(s); track w) {
                    <div class="mt-1 max-w-sm text-xs text-amber-700 dark:text-amber-300">⚠ {{ w }}</div>
                  }
                }
              </td>
              <td class="px-4 py-3 j-muted">{{ s.created_at | date: 'short' }}</td>
              <td class="px-4 py-3 text-right">
                @if (s.status === 'running' || s.status === 'queued') {
                  <button class="j-btn-secondary py-1" (click)="cancel(s)">Cancel</button>
                }
                @if (s.engine === 'sca' && s.status === 'succeeded') {
                  <a class="j-btn-secondary py-1" [href]="api.sbomUrl(s.id)" download>SBOM</a>
                }
              </td>
            </tr>
          } @empty {
            <tr><td colspan="5" class="px-4 py-10 text-center j-muted">No scans yet. Start one with “New scan”.</td></tr>
          }
        </tbody>
      </table>
    </div>
  `,
})
export class ScansTab implements OnInit {
  protected api = inject(Api);
  private ctx = inject(ProjectContext);
  private destroyRef = inject(DestroyRef);
  private route = inject(ActivatedRoute);
  protected label = ENGINE_LABEL;
  protected scans = signal<Scan[]>([]);
  protected showNew = signal(false);
  protected error = signal<string | null>(null);
  private watching = new Set<string>();

  ngOnInit(): void {
    this.load();
    // "Start a scan" on the overview links here with ?new=1: open the form straight away.
    if (this.route.snapshot.queryParamMap.get('new')) this.showNew.set(true);
  }

  load(): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.api.scans(id).subscribe((page) => {
      this.scans.set(page.items);
      page.items.filter((s) => s.status === 'running' || s.status === 'queued').forEach((s) => this.watch(s.id));
    });
  }

  protected retestLabel = RETEST_LABEL;

  retest(s: Scan): { finding_id: string; result: string } | null {
    return (s.summary['retest'] as { finding_id: string; result: string } | undefined) ?? null;
  }

  warnings(s: Scan): string[] {
    const w = s.summary['warnings'];
    return Array.isArray(w) ? (w as string[]) : [];
  }

  onStarted(scan: Scan): void {
    this.showNew.set(false);
    this.scans.update((list) => [scan, ...list]);
    this.watch(scan.id);
  }

  cancel(scan: Scan): void {
    this.api.cancelScan(scan.id).subscribe({
      next: (s) => this.replace(s),
      error: (err) => this.error.set(errorMessage(err)),
    });
  }

  private watch(id: string): void {
    if (this.watching.has(id)) return;
    this.watching.add(id);
    this.api.scanEvents(id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (ev) => this.scans.update((list) =>
        list.map((s) => (s.id === id ? { ...s, status: ev.status, progress: ev.progress, status_message: ev.message } : s))),
      complete: () => this.finish(id),
      error: () => this.finish(id),
    });
  }

  private finish(id: string): void {
    this.watching.delete(id);
    this.api.scan(id).subscribe((s) => this.replace(s));
    this.ctx.refreshSummary();
  }

  private replace(scan: Scan): void {
    this.scans.update((list) => list.map((s) => (s.id === scan.id ? scan : s)));
  }
}
