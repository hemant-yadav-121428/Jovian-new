import { Component, computed, inject, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Observable, of, switchMap } from 'rxjs';

import { Api, errorMessage } from '../../api/api.service';
import { ENGINE_LABEL, Engine, Scan, Upload } from '../../api/types';
import { ProjectContext } from './project.page';

const DESCRIPTIONS: Partial<Record<Engine, string>> = {
  sast: 'Finds vulnerable code patterns and hardcoded secrets (OpenGrep + gitleaks, optional AI review).',
  sca: 'Finds known vulnerabilities in your dependencies (Trivy), with exploit data and an SBOM.',
  dast: 'Tests the running website (ZAP + nuclei). Only verified domains can be scanned.',
  threat_model: 'AI builds an architecture model from the code and lists STRIDE threats.',
  logic: 'AI reviews the code for logic and access-control bugs scanners miss (IDOR, missing authorization, mass assignment). Findings are marked “suspected” to confirm.',
  demo: 'Sample findings, for trying the platform out.',
};

@Component({
  selector: 'j-new-scan',
  imports: [FormsModule],
  template: `
    <form class="j-card space-y-5 p-5" (ngSubmit)="start()">
      <div class="flex items-center justify-between">
        <h2 class="text-lg font-semibold">New scan</h2>
        <button type="button" class="j-btn-secondary" (click)="closed.emit()">Close</button>
      </div>
      @if (error()) { <div class="j-error" role="alert">{{ error() }}</div> }

      <fieldset>
        <legend class="j-label">What to scan</legend>
        <div class="grid gap-2 md:grid-cols-2">
          @for (e of ctx.engines(); track e) {
            <label class="flex cursor-pointer gap-3 rounded-lg border p-3 text-sm"
                   [class]="engine() === e ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-950/40' : 'border-slate-200 dark:border-slate-700'">
              <input type="radio" name="engine" [value]="e" [ngModel]="engine()" (ngModelChange)="engine.set($event)" class="mt-0.5" />
              <span><span class="font-medium">{{ label[e] }}</span><br /><span class="j-muted">{{ descriptions[e] }}</span></span>
            </label>
          }
        </div>
      </fieldset>

      @if (needsCode()) {
        <fieldset class="space-y-3">
          <legend class="j-label">Source code</legend>
          <div class="flex gap-4 text-sm">
            <label class="flex items-center gap-2"><input type="radio" name="src" value="repo" [(ngModel)]="sourceType" /> Git repository</label>
            <label class="flex items-center gap-2"><input type="radio" name="src" value="upload" [(ngModel)]="sourceType" /> Upload a ZIP</label>
          </div>
          @if (sourceType === 'repo') {
            <div class="grid gap-3 md:grid-cols-3">
              <div class="md:col-span-2">
                <label class="j-label" for="repo">Repository URL</label>
                <input id="repo" class="j-input" name="repo" [(ngModel)]="repoUrl" [placeholder]="ctx.project()?.repo_url || 'https://github.com/org/app'" />
              </div>
              <div>
                <label class="j-label" for="branch">Branch</label>
                <input id="branch" class="j-input" name="branch" [(ngModel)]="branch" [placeholder]="ctx.project()?.default_branch || 'default branch'" />
              </div>
              <div class="md:col-span-3">
                <label class="j-label" for="token">Access token <span class="font-normal text-slate-400">(private repositories only — used once, never stored)</span></label>
                <input id="token" class="j-input" name="token" type="password" autocomplete="off" [(ngModel)]="accessToken" />
              </div>
            </div>
          } @else {
            <input type="file" accept=".zip,application/zip" (change)="pickFile($event)" class="text-sm" />
          }
        </fieldset>
      }

      @if (engine() === 'dast') {
        <fieldset class="grid gap-3 md:grid-cols-3">
          <div class="md:col-span-2">
            <label class="j-label" for="target">Website</label>
            <input id="target" class="j-input" name="target" [(ngModel)]="targetUrl" [placeholder]="ctx.project()?.target_url || 'https://app.example.com'" />
          </div>
          <div>
            <label class="j-label" for="minutes">Time limit (minutes)</label>
            <input id="minutes" class="j-input" name="minutes" type="number" min="1" max="60" [(ngModel)]="maxMinutes" />
          </div>
          <div class="md:col-span-3 space-y-2 text-sm">
            <label class="flex items-start gap-2"><input type="radio" name="mode" value="passive" [(ngModel)]="mode" class="mt-1" />
              <span><b>Passive</b> — crawl and observe only. Safe for production.</span></label>
            <label class="flex items-start gap-2"><input type="radio" name="mode" value="active" [(ngModel)]="mode" class="mt-1" />
              <span><b>Active</b> — sends attack payloads (SQL injection, XSS…). Can slow down or crash the site. Admins only; use on test environments.</span></label>
            <label class="flex items-center gap-2"><input type="checkbox" name="ajax" [(ngModel)]="ajaxSpider" /> Crawl with a headless browser (recommended for JavaScript apps)</label>
          </div>
          <div>
            <label class="j-label" for="hname">Login header <span class="font-normal text-slate-400">(optional)</span></label>
            <input id="hname" class="j-input" name="hname" [(ngModel)]="headerName" placeholder="Authorization" />
          </div>
          <div class="md:col-span-2">
            <label class="j-label" for="hvalue">Header value <span class="font-normal text-slate-400">(used once, never stored)</span></label>
            <input id="hvalue" class="j-input" name="hvalue" type="password" autocomplete="off" [(ngModel)]="headerValue" placeholder="Bearer …" />
          </div>

          <div class="md:col-span-3">
            <button type="button" class="text-sm text-indigo-600 hover:underline" (click)="showAdvanced = !showAdvanced">
              {{ showAdvanced ? 'Hide' : 'Show' }} advanced options (API definitions, login check)
            </button>
          </div>
          @if (showAdvanced) {
            @if (mode !== 'active') {
              <p class="j-muted text-sm md:col-span-3">API definitions need an <b>Active</b> scan: importing one calls every endpoint in it,
                including ones that create, change or delete data.</p>
            } @else {
            <p class="text-sm text-amber-700 dark:text-amber-300 md:col-span-3">Importing calls every endpoint in the definition, including
              ones that create, change or delete data. Use a test environment.</p>
            <div class="md:col-span-3">
              <label class="j-label" for="openapi">OpenAPI / Swagger URL <span class="font-normal text-slate-400">(optional — tests API endpoints the crawler can't see)</span></label>
              <input id="openapi" class="j-input" name="openapi" [(ngModel)]="openapiUrl" placeholder="https://app.example.com/openapi.json" />
            </div>
            <div class="md:col-span-3">
              <label class="j-label" for="graphql">GraphQL endpoint <span class="font-normal text-slate-400">(optional — introspects and tests the schema)</span></label>
              <input id="graphql" class="j-input" name="graphql" [(ngModel)]="graphqlUrl" placeholder="https://app.example.com/graphql" />
            </div>
            }
            <div class="md:col-span-3">
              <label class="j-label" for="loggedin">“Logged in” text or pattern <span class="font-normal text-slate-400">(optional — with a login header, checks the session is valid)</span></label>
              <input id="loggedin" class="j-input" name="loggedin" [(ngModel)]="loggedInRegex" placeholder="Sign out" />
              <p class="j-muted mt-1 text-xs">Text or a regular expression that only appears when logged in. The scan warns if it isn't found.</p>
            </div>
          }
        </fieldset>
      }

      @if (engine() === 'threat_model') {
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" name="fromModel" [(ngModel)]="fromModel" /> Use an existing model version instead of reading the code
        </label>
        @if (fromModel) {
          <input class="j-input w-40" name="mv" type="number" min="1" [(ngModel)]="modelVersion" placeholder="Version" />
        }
      }

      <button class="j-btn-primary" type="submit" [disabled]="busy() || !engine()">{{ busy() ? 'Starting…' : 'Start scan' }}</button>
    </form>
  `,
})
export class NewScanComponent {
  protected ctx = inject(ProjectContext);
  private api = inject(Api);
  readonly started = output<Scan>();
  readonly closed = output<void>();

  protected label = ENGINE_LABEL;
  protected descriptions = DESCRIPTIONS;
  protected engine = signal<Engine | null>(null);
  protected busy = signal(false);
  protected error = signal<string | null>(null);
  protected needsCode = computed(() => {
    const e = this.engine();
    return e === 'sast' || e === 'sca' || e === 'logic' || (e === 'threat_model' && !this.fromModel);
  });

  sourceType: 'repo' | 'upload' = 'repo';
  repoUrl = '';
  branch = '';
  accessToken = '';
  file: File | null = null;
  targetUrl = '';
  mode: 'passive' | 'active' = 'passive';
  maxMinutes = 20;
  ajaxSpider = true;
  headerName = '';
  headerValue = '';
  showAdvanced = false;
  openapiUrl = '';
  graphqlUrl = '';
  loggedInRegex = '';
  fromModel = false;
  modelVersion: number | null = null;

  pickFile(event: Event): void {
    this.file = (event.target as HTMLInputElement).files?.[0] ?? null;
  }

  start(): void {
    const project = this.ctx.project();
    const engine = this.engine();
    if (!project || !engine) return;
    this.busy.set(true);
    this.error.set(null);

    const secrets: { access_token?: string; auth_headers?: Record<string, string> } = {};
    const config: Record<string, unknown> = {};
    if (engine === 'dast') {
      Object.assign(config, { mode: this.mode, max_minutes: this.maxMinutes, ajax_spider: this.ajaxSpider });
      if (this.targetUrl.trim()) config['target_url'] = this.targetUrl.trim();
      if (this.headerName.trim() && this.headerValue) secrets.auth_headers = { [this.headerName.trim()]: this.headerValue };
      if (this.mode === 'active' && this.openapiUrl.trim()) config['openapi_url'] = this.openapiUrl.trim();
      if (this.mode === 'active' && this.graphqlUrl.trim()) config['graphql_url'] = this.graphqlUrl.trim();
      if (this.loggedInRegex.trim()) config['logged_in_regex'] = this.loggedInRegex.trim();
    }
    if (engine === 'threat_model' && this.fromModel && this.modelVersion) config['model_version'] = this.modelVersion;

    const uploadFirst = this.needsCode() && this.sourceType === 'upload';
    if (this.needsCode() && this.sourceType === 'repo') {
      config['source'] = { type: 'repo', url: this.repoUrl.trim() || undefined, branch: this.branch.trim() || undefined };
      if (this.accessToken) secrets.access_token = this.accessToken;
    }
    if (uploadFirst && !this.file) {
      this.error.set('Choose a ZIP file first.');
      this.busy.set(false);
      return;
    }

    const upload$: Observable<Upload | null> = uploadFirst ? this.api.upload(project.id, this.file!) : of(null);
    upload$.pipe(
      switchMap((up) => {
        if (up) config['source'] = { type: 'upload', upload_id: up.id };
        return this.api.startScan(project.id, engine, config, secrets);
      }),
    ).subscribe({
      next: (scan) => {
        this.accessToken = '';
        this.headerValue = '';
        this.busy.set(false);
        this.started.emit(scan);
      },
      error: (err) => { this.error.set(errorMessage(err)); this.busy.set(false); },
    });
  }
}
