import { Component, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api, errorMessage } from '../api/api.service';
import { ENGINE_LABEL, Engine, ThreatCheck, ThreatModelVerification } from '../api/types';
import { SeverityBadge } from './badges';

type State = ThreatCheck['state'];

const STATE: Record<State, { label: string; help: string; cls: string }> = {
  found: { label: 'Issue found', help: 'A scanner found this kind of issue in the project.', cls: 'bg-red-600 text-white' },
  suspected: { label: 'Suspected', help: 'The AI logic review points to it. Confirm it in the code.', cls: 'bg-amber-500 text-white' },
  not_tested: { label: 'Not tested yet', help: 'No scan that can see this has run.', cls: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-200' },
  manual: { label: 'Needs a person', help: 'No scan can tell. Use the test below.', cls: 'bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200' },
  not_found: { label: 'Nothing found', help: 'A scan that can see this ran and found nothing. That is not a guarantee.', cls: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200' },
};
const STATES: State[] = ['found', 'suspected', 'not_tested', 'manual', 'not_found'];

/** Threats against scan results, with requirements and tests, and the model's checkable statements. */
@Component({
  selector: 'j-threat-verification',
  imports: [RouterLink, SeverityBadge],
  template: `
    @if (data().threats.length) {
      <section class="j-card mt-4 p-5">
        <div class="flex flex-wrap items-start gap-3">
          <div class="max-w-3xl">
            <h3 class="font-semibold">Do the threats hold up?</h3>
            <p class="j-muted mt-1 text-sm">Each open threat compared with what the scans found. The match is by kind of issue
              within this project, so check that a finding really belongs to the part the threat names.</p>
          </div>
          <button class="j-btn-secondary ml-auto" (click)="download()">Download test plan</button>
        </div>
        @if (error()) { <div class="j-error mt-3">{{ error() }}</div> }
        <div class="mt-3 flex flex-wrap gap-2" role="group" aria-label="Filter by state">
          @for (s of counts(); track s.state) {
            <button class="rounded-md px-2 py-1 text-xs font-semibold" [class]="state[s.state].cls" [title]="state[s.state].help"
              [class.opacity-40]="filter() && filter() !== s.state" [attr.aria-pressed]="filter() === s.state"
              (click)="filter.set(filter() === s.state ? null : s.state)">{{ state[s.state].label }} · {{ s.count }}</button>
          }
        </div>
        <ul class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
          @for (t of shown(); track t.id) {
            <li class="py-3">
              <details>
                <summary class="flex cursor-pointer flex-wrap items-center gap-2">
                  <span class="rounded-md px-2 py-0.5 text-xs font-semibold" [class]="state[t.state].cls">{{ state[t.state].label }}</span>
                  <j-severity [value]="t.severity" />
                  <span class="font-medium">{{ t.title }}</span>
                </summary>
                <div class="mt-3 space-y-3 pl-1 text-sm">
                  <p class="j-muted">{{ state[t.state].help }}
                    @if (t.state === 'not_tested') { Run: {{ names(t.could_be_tested_by) }}. }
                    @if (t.state === 'not_found') { Checked by: {{ names(t.tested_by) }}. }
                  </p>
                  @if (t.evidence.length) {
                    <div><h4 class="j-label">Evidence</h4>
                      <ul class="space-y-1">
                        @for (e of t.evidence; track e.id) {
                          <li><a class="text-indigo-600 hover:underline dark:text-indigo-300" [routerLink]="['/app/projects', projectId(), 'findings']"
                              [queryParams]="{ finding: e.id }">{{ e.title }}</a>
                            <span class="j-muted break-all text-xs"> · {{ engineLabel[e.engine] }} · {{ e.where }}{{ e.suspected ? ' · suspected' : '' }}</span></li>
                        }
                        @if (t.evidence_count > t.evidence.length) { <li class="j-muted text-xs">and {{ t.evidence_count - t.evidence.length }} more</li> }
                      </ul></div>
                  }
                  <div><h4 class="j-label">How to test it</h4><p>{{ t.test }}</p></div>
                  <div><h4 class="j-label">Requirements (OWASP ASVS {{ data().asvs_version }})</h4>
                    <ul>@for (r of t.requirements; track r.id) { <li><span class="font-mono text-xs">{{ r.id }}</span> {{ r.text }} <span class="j-muted text-xs">level {{ r.level }}</span></li> }</ul></div>
                </div>
              </details>
            </li>
          }
        </ul>
      </section>
    }
    <section class="j-card mt-4 p-5">
      <h3 class="font-semibold">Does the model match reality?</h3>
      <p class="j-muted mt-1 text-sm">Statements in the latest model (v{{ data().version }}) that can be checked against the dependency list and the scanned address.</p>
      <ul class="mt-3 space-y-2 text-sm">
        @for (f of data().facts; track $index) {
          <li class="flex gap-2">
            <span class="w-28 shrink-0 text-xs font-semibold" [class]="factCls[f.result]">{{ factLabel[f.result] }}</span>
            <span>{{ f.text }} <span class="j-muted text-xs">({{ f.source }})</span></span>
          </li>
        } @empty { <li class="j-muted">Nothing to compare yet.</li> }
      </ul>
      @if (!data().has_sbom || !data().has_website_scan) {
        <p class="j-muted mt-3 text-xs">To check more, run
          {{ !data().has_sbom && !data().has_website_scan ? 'a dependency scan and a website scan' : !data().has_sbom ? 'a dependency scan' : 'a website scan' }}.</p>
      }
    </section>
  `,
})
export class ThreatVerification {
  private api = inject(Api);
  readonly data = input.required<ThreatModelVerification>();
  readonly projectId = input.required<string>();
  protected state = STATE;
  protected engineLabel = ENGINE_LABEL;
  protected filter = signal<State | null>(null);
  protected error = signal<string | null>(null);
  protected factLabel = { mismatch: 'Doesn\u2019t match', missing: 'Missing', confirmed: 'Confirmed' } as const;
  protected factCls = {
    mismatch: 'text-red-700 dark:text-red-300', missing: 'text-amber-700 dark:text-amber-300',
    confirmed: 'text-emerald-700 dark:text-emerald-300',
  } as const;
  protected counts = computed(() => STATES
    .map((s) => ({ state: s, count: this.data().threats.filter((t) => t.state === s).length }))
    .filter((s) => s.count));
  protected shown = computed(() => {
    const f = this.filter();
    return f ? this.data().threats.filter((t) => t.state === f) : this.data().threats;
  });

  protected names(engines: string[]): string {
    return engines.map((e) => (e === 'dast_active' ? 'an active website scan' : ENGINE_LABEL[e as Engine])).join(' or ');
  }

  protected download(): void {
    this.error.set(null);
    this.api.download(this.api.testPlanUrl(this.projectId())).subscribe({ error: (e) => this.error.set(errorMessage(e)) });
  }
}
