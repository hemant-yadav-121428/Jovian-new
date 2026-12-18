import { Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';

import { ENGINE_LABEL, PriorityIssue } from '../api/types';
import { SeverityBadge } from './badges';

/** The ranked "fix these first" issues, each with its score and the reasons behind it. */
@Component({
  selector: 'j-priority-list',
  imports: [RouterLink, SeverityBadge],
  template: `
    <ol class="divide-y divide-slate-100 dark:divide-slate-800">
      @for (issue of shown(); track issue.id; let i = $index) {
        <li class="flex gap-4 py-4 first:pt-0 last:pb-0">
          <div class="w-12 shrink-0 text-center" [attr.aria-label]="'Rank ' + (i + 1) + ', score ' + issue.score + ' of 100'">
            <div class="j-muted text-xs">#{{ i + 1 }}</div>
            <div class="text-xl font-semibold tabular-nums">{{ issue.score }}</div>
            <div class="mt-1 h-1.5 rounded bg-slate-100 dark:bg-slate-800" aria-hidden="true">
              <div class="h-1.5 rounded bg-indigo-500" [style.width.%]="issue.score"></div>
            </div>
          </div>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-2">
              <j-severity [value]="issue.severity" />
              @if (issue.kev) {
                <span class="rounded-md bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-700 ring-1 ring-inset ring-red-200 dark:bg-red-950 dark:text-red-300 dark:ring-red-900">Known exploited</span>
              }
              @for (e of issue.engines; track e) {
                <span class="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300">{{ engineLabel[e] }}</span>
              }
            </div>
            <a class="mt-1 block font-medium hover:underline" [routerLink]="['/app/projects', projectId(), 'findings']"
               [queryParams]="{ finding: issue.id }">{{ issue.title }}</a>
            @if (issue.action) { <div class="mt-0.5 text-sm font-medium text-indigo-700 dark:text-indigo-300">{{ issue.action }}</div> }
            <div class="j-muted mt-0.5 truncate text-xs" [title]="issue.locations.join('\\n')">
              {{ issue.where }}@if (issue.locations.length > 1) { · and {{ issue.locations.length - 1 }} more }
            </div>
            <ul class="mt-2 space-y-0.5 text-sm">
              @for (r of reasonsOf(issue); track r.text) {
                <li class="flex gap-2">
                  <span class="w-3 shrink-0 text-center" [class]="effectClass[r.effect]" aria-hidden="true">{{ effectIcon[r.effect] }}</span>
                  <span class="sr-only">{{ effectLabel[r.effect] }}:</span>
                  <span>{{ r.text }}</span>
                </li>
              }
              @if (compact() && issue.reasons.length > maxReasons) {
                <li class="j-muted text-xs">+ {{ issue.reasons.length - maxReasons }} more reasons</li>
              }
            </ul>
          </div>
        </li>
      } @empty {
        <li class="j-muted py-2">No open issues.</li>
      }
    </ol>
  `,
})
export class PriorityList {
  readonly issues = input.required<PriorityIssue[]>();
  readonly projectId = input.required<string>();
  /** Short form for the overview: fewer issues and reasons. */
  readonly compact = input(false);
  protected readonly maxReasons = 3;
  protected engineLabel = ENGINE_LABEL;
  protected effectIcon = { up: '▲', down: '▼', info: '•' } as const;
  protected effectLabel = { up: 'Raises priority', down: 'Lowers priority', info: 'Note' } as const;
  protected effectClass = {
    up: 'text-red-600 dark:text-red-400',
    down: 'text-emerald-600 dark:text-emerald-400',
    info: 'text-slate-400',
  } as const;
  protected shown = computed(() => (this.compact() ? this.issues().slice(0, 5) : this.issues()));

  protected reasonsOf(issue: PriorityIssue) {
    if (!this.compact()) return issue.reasons;
    // The overview shows what moved the score most: raising reasons first, then lowering ones.
    const order = { up: 0, down: 1, info: 2 } as const;
    return [...issue.reasons].sort((a, b) => order[a.effect] - order[b.effect]).slice(0, this.maxReasons);
  }
}
