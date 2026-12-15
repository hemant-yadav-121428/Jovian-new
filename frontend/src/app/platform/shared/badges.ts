import { Component, computed, input } from '@angular/core';

import { FindingStatus, STATUS_LABEL, ScanStatus, Severity } from '../api/types';

const SEVERITY_CLASS: Record<Severity, string> = {
  critical: 'bg-red-600 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-amber-400 text-amber-950',
  low: 'bg-sky-100 text-sky-800 dark:bg-sky-900 dark:text-sky-200',
  info: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
};

@Component({
  selector: 'j-severity',
  template: `<span class="inline-flex rounded-md px-2 py-0.5 text-xs font-semibold uppercase tracking-wide"
    [class]="cls()">{{ value() }}</span>`,
})
export class SeverityBadge {
  readonly value = input.required<Severity>();
  protected cls = computed(() => SEVERITY_CLASS[this.value()]);
}

const STATUS_CLASS: Record<string, string> = {
  open: 'bg-red-50 text-red-700 ring-red-200 dark:bg-red-950 dark:text-red-300 dark:ring-red-900',
  triaged: 'bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950 dark:text-amber-300 dark:ring-amber-900',
  false_positive: 'bg-slate-50 text-slate-600 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700',
  accepted_risk: 'bg-violet-50 text-violet-700 ring-violet-200 dark:bg-violet-950 dark:text-violet-300 dark:ring-violet-900',
  fixed: 'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-950 dark:text-emerald-300 dark:ring-emerald-900',
  queued: 'bg-slate-50 text-slate-600 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700',
  running: 'bg-indigo-50 text-indigo-700 ring-indigo-200 dark:bg-indigo-950 dark:text-indigo-300 dark:ring-indigo-900',
  succeeded: 'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-950 dark:text-emerald-300 dark:ring-emerald-900',
  failed: 'bg-red-50 text-red-700 ring-red-200 dark:bg-red-950 dark:text-red-300 dark:ring-red-900',
  cancelled: 'bg-slate-50 text-slate-600 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700',
};

@Component({
  selector: 'j-status',
  template: `<span class="inline-flex rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset"
    [class]="cls()">{{ label() }}</span>`,
})
export class StatusPill {
  readonly value = input.required<FindingStatus | ScanStatus>();
  protected cls = computed(() => STATUS_CLASS[this.value()] ?? STATUS_CLASS['queued']);
  protected label = computed(() => STATUS_LABEL[this.value() as FindingStatus] ?? this.value());
}
