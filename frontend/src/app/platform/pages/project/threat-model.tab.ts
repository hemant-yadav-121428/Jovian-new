import { DatePipe } from '@angular/common';
import { Component, ElementRef, OnInit, effect, inject, signal, viewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';

import { Api, errorMessage } from '../../api/api.service';
import { ThreatModelVerification, ThreatModelVersion, ThreatModelView } from '../../api/types';
import { ThreatVerification } from '../../shared/threat-verification';
import { ThemeService } from '../../shared/theme.service';
import { ProjectContext } from './project.page';

let renderCount = 0;

@Component({
  selector: 'j-threat-model',
  imports: [FormsModule, DatePipe, ThreatVerification],
  template: `
    @if (error() && !view()) {
      <div class="j-error">{{ error() }}</div>
    } @else if (missing()) {
      <div class="j-card p-10 text-center">
        <p class="text-lg font-medium">No threat model yet</p>
        <p class="j-muted mt-1">Run a “Threat model” scan from the Scans tab. The AI reads the code, draws the architecture
          and lists STRIDE threats. You can then correct the model here and re-run.</p>
      </div>
    } @else {
    @if (view(); as v) {
      <div class="mb-4 flex flex-wrap items-center gap-3">
        <label class="j-label mb-0" for="ver">Version</label>
        <select id="ver" class="j-input w-auto" [ngModel]="v.version" (ngModelChange)="load($event)">
          @for (ver of versions(); track ver.version) {
            <option [ngValue]="ver.version">v{{ ver.version }} · {{ ver.source === 'ai' ? 'from code' : 'edited' }} · {{ ver.created_at | date: 'short' }}</option>
          }
        </select>
        @if (v.note) { <span class="j-muted">“{{ v.note }}”</span> }
        <span class="ml-auto flex gap-2">
          <button class="j-btn-secondary" (click)="toggleEdit()">{{ editing() ? 'Cancel edit' : 'Edit model' }}</button>
          <button class="j-btn-primary" (click)="rerun(v.version)" [disabled]="busy()">Re-run threats on v{{ v.version }}</button>
        </span>
      </div>
      @if (message()) { <div class="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300">{{ message() }}</div> }
      @if (error()) { <div class="j-error mb-4">{{ error() }}</div> }

      @if (editing()) {
        <div class="j-card p-4">
          <p class="j-muted mb-2">Edit the JSON: components, flows (set <code>authenticated</code> / <code>encrypted</code>) and trust
            boundaries. Saving creates a new version; then re-run threats on it.</p>
          <textarea class="j-input h-96 font-mono text-xs" [(ngModel)]="draft" spellcheck="false" aria-label="Model JSON"></textarea>
          <div class="mt-3 flex items-center gap-3">
            <input class="j-input max-w-sm" placeholder="What changed? (optional)" [(ngModel)]="note" aria-label="Change note" />
            <button class="j-btn-primary" (click)="save()" [disabled]="busy()">Save as new version</button>
          </div>
        </div>
      } @else {
        <div class="grid gap-4 lg:grid-cols-3">
          <div class="j-card overflow-x-auto p-4 lg:col-span-2">
            <div #diagram class="min-h-64 [&_svg]:mx-auto [&_svg]:max-w-full"></div>
            <p class="j-muted mt-2 text-xs">Red arrows: data flows that are unauthenticated or unencrypted.</p>
          </div>
          <div class="j-card p-4 text-sm">
            <h3 class="font-semibold">{{ model(v)['name'] }}</h3>
            <p class="j-muted mt-1">{{ model(v)['summary'] }}</p>
            <dl class="mt-3 grid grid-cols-3 gap-2 text-center">
              <div class="rounded bg-slate-50 p-2 dark:bg-slate-800"><dt class="j-muted text-xs">Components</dt><dd class="text-lg font-semibold">{{ count(v, 'components') }}</dd></div>
              <div class="rounded bg-slate-50 p-2 dark:bg-slate-800"><dt class="j-muted text-xs">Data flows</dt><dd class="text-lg font-semibold">{{ count(v, 'flows') }}</dd></div>
              <div class="rounded bg-slate-50 p-2 dark:bg-slate-800"><dt class="j-muted text-xs">Boundaries</dt><dd class="text-lg font-semibold">{{ count(v, 'boundaries') }}</dd></div>
            </dl>
            <button class="j-btn-secondary mt-4 w-full" (click)="showThreats()">See threats in Findings</button>
          </div>
        </div>
        @if (verification(); as check) {
          <j-threat-verification [data]="check" [projectId]="projectId()" />
        } @else if (verificationError()) { <div class="j-error mt-4">{{ verificationError() }}</div> }
      }
    } @else {
      <p class="j-muted">Loading…</p>
    }
    }
  `,
})
export class ThreatModelTab implements OnInit {
  private api = inject(Api);
  private ctx = inject(ProjectContext);
  private router = inject(Router);
  private theme = inject(ThemeService);
  private diagramEl = viewChild<ElementRef<HTMLDivElement>>('diagram');

  protected view = signal<ThreatModelView | null>(null);
  protected verification = signal<ThreatModelVerification | null>(null);
  protected verificationError = signal<string | null>(null);
  protected versions = signal<ThreatModelVersion[]>([]);
  protected missing = signal(false);
  protected editing = signal(false);
  protected busy = signal(false);
  protected error = signal<string | null>(null);
  protected message = signal<string | null>(null);
  draft = '';
  note = '';

  constructor() {
    // Draw whenever a model is shown and its container exists (also redraws on theme change).
    effect(() => {
      const v = this.view();
      const host = this.diagramEl()?.nativeElement;
      const dark = this.theme.dark();
      if (v && host && !this.editing()) void this.render(v, host, dark);
    });
  }

  ngOnInit(): void {
    this.load();
  }

  load(version?: number): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.api.threatModelVersions(id).subscribe((v) => this.versions.set(v));
    this.api.threatModel(id, version).subscribe({
      next: (v) => {
        this.view.set(v);
        this.missing.set(false);
        this.editing.set(false);
        this.api.threatModelVerification(id).subscribe({
          next: (check) => { this.verification.set(check); this.verificationError.set(null); },
          error: (err) => this.verificationError.set(errorMessage(err)),
        });
      },
      error: (err) => { if (err.status === 404) this.missing.set(true); else this.error.set(errorMessage(err)); },
    });
  }

  protected projectId(): string {
    return this.ctx.project()?.id ?? '';
  }

  private async render(v: ThreatModelView, host: HTMLElement, dark: boolean): Promise<void> {
    const mermaid = (await import('mermaid')).default;  // loaded only on this page
    mermaid.initialize({ startOnLoad: false, securityLevel: 'strict', theme: dark ? 'dark' : 'default' });
    try {
      const { svg } = await mermaid.render(`tm-${++renderCount}`, v.diagram_mermaid);
      host.innerHTML = svg;  // Mermaid output with securityLevel 'strict' (labels sanitised)
    } catch {
      host.textContent = 'The diagram could not be drawn.';
    }
  }

  toggleEdit(): void {
    const v = this.view();
    if (!v) return;
    this.editing.update((e) => !e);
    this.draft = JSON.stringify(v.model, null, 2);
    this.error.set(null);
  }

  save(): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    let model: unknown;
    try {
      model = JSON.parse(this.draft);
    } catch (e) {
      this.error.set(`Not valid JSON: ${(e as Error).message}`);
      return;
    }
    this.busy.set(true);
    this.api.saveThreatModel(id, model, this.note || undefined).subscribe({
      next: (v) => {
        this.busy.set(false);
        this.note = '';
        this.message.set(`Saved as version ${v.version}. Re-run threats to update the findings.`);
        this.load(v.version);
      },
      error: (err) => { this.busy.set(false); this.error.set(errorMessage(err)); },
    });
  }

  rerun(version: number): void {
    const id = this.ctx.project()?.id;
    if (!id) return;
    this.busy.set(true);
    this.api.startScan(id, 'threat_model', { model_version: version }).subscribe({
      next: () => this.router.navigate(['/app/projects', id, 'scans']),
      error: (err) => { this.busy.set(false); this.error.set(errorMessage(err)); },
    });
  }

  showThreats(): void {
    this.router.navigate(['/app/projects', this.ctx.project()?.id, 'findings'], { queryParams: {} });
  }

  model(v: ThreatModelView): Record<string, unknown> {
    return v.model as Record<string, unknown>;
  }

  count(v: ThreatModelView, key: string): number {
    const list = (v.model as Record<string, unknown>)[key];
    return Array.isArray(list) ? list.length : 0;
  }
}
