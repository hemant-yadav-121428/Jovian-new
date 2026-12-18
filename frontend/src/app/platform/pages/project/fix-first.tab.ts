import { Component, OnInit, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api, errorMessage } from '../../api/api.service';
import { Priorities } from '../../api/types';
import { PriorityList } from '../../shared/priority-list';
import { ProjectContext } from './project.page';

const PAGE = 50;

@Component({
  selector: 'j-fix-first',
  imports: [PriorityList, RouterLink],
  template: `
    <div class="j-card p-5">
      <div class="mb-4 flex flex-wrap items-start gap-3">
        <div class="max-w-3xl">
          <h2 class="text-lg font-semibold">Fix these first</h2>
          <p class="j-muted mt-1 text-sm">
            Open issues from every scanner, merged and ranked by risk. Findings fixed by the same change are one issue:
            all the vulnerabilities in a package, the same code problem in one file, the same website check across pages,
            and a code issue the website scan confirmed. The score (0–100) comes from severity, known exploitation (CISA KEV),
            how likely an exploit is (EPSS), whether a fix exists, how sure the scanners are, and whether another scanner
            backs it up. Each issue lists what raised (▲) or lowered (▼) its score.
          </p>
        </div>
        @if (data(); as d) {
          <div class="j-muted ml-auto text-sm">{{ d.total_issues }} issues from {{ d.total_findings }} open findings</div>
        }
      </div>
      @if (error()) {
        <div class="j-error">{{ error() }}</div>
      }
      @if (!error() && data(); as d) {
        @if (d.total_findings === 0) {
          <p class="j-muted">No open issues. <a class="text-indigo-600 hover:underline" routerLink="../scans" [queryParams]="{ new: 1 }">Run a scan</a>
            to see what to fix first.</p>
        } @else {
          <j-priority-list [issues]="d.issues" [projectId]="ctx.project()?.id ?? ''" />
          @if (d.issues.length < d.total_issues) {
            <button class="j-btn-secondary mt-4" (click)="more()" [disabled]="loading()">{{ loading() ? 'Loading…' : 'Show more' }}</button>
          }
        }
      } @else if (!error()) {
        <p class="j-muted">Loading…</p>
      }
    </div>
  `,
})
export class FixFirstTab implements OnInit {
  protected ctx = inject(ProjectContext);
  private api = inject(Api);
  protected data = signal<Priorities | null>(null);
  protected error = signal<string | null>(null);
  protected loading = signal(false);
  private limit = PAGE;

  ngOnInit(): void {
    this.load();
  }

  more(): void {
    this.limit += PAGE;
    this.load();
  }

  private load(): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.loading.set(true);
    this.api.priorities(id, this.limit).subscribe({
      next: (d) => { this.data.set(d); this.error.set(null); this.loading.set(false); },
      error: (err) => { this.error.set(errorMessage(err)); this.loading.set(false); },
    });
  }
}
