import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';

import { Api, Recheck, errorMessage } from '../../api/api.service';
import { ProjectContext } from './project.page';

@Component({
  selector: 'j-project-settings',
  imports: [FormsModule],
  template: `
    <form class="j-card max-w-2xl space-y-4 p-5" (ngSubmit)="save()">
      <h2 class="font-semibold">Project settings</h2>
      @if (error()) { <div class="j-error">{{ error() }}</div> }
      @if (saved()) { <div class="rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300">Saved.</div> }
      <div><label class="j-label" for="n">Name</label><input id="n" class="j-input" name="n" [(ngModel)]="form.name" required /></div>
      <div><label class="j-label" for="d">Description</label><input id="d" class="j-input" name="d" [(ngModel)]="form.description" /></div>
      <div class="grid gap-4 md:grid-cols-3">
        <div class="md:col-span-2"><label class="j-label" for="r">Repository URL</label><input id="r" class="j-input" name="r" [(ngModel)]="form.repo_url" /></div>
        <div><label class="j-label" for="b">Default branch</label><input id="b" class="j-input" name="b" [(ngModel)]="form.default_branch" /></div>
      </div>
      <div><label class="j-label" for="t">Website URL (DAST target)</label><input id="t" class="j-input" name="t" [(ngModel)]="form.target_url" />
        <p class="j-muted mt-1">The domain must be verified under Domains before it can be scanned.</p></div>
      <fieldset class="border-t border-slate-200 pt-4 dark:border-slate-800">
        <legend class="j-label">Dependency licence policy</legend>
        <p class="j-muted mb-2 text-sm">Flag dependencies whose licence breaks your policy during dependency scans. Leave off to only list licences.</p>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" name="copyleft" [(ngModel)]="denyCopyleft" />
          Disallow copyleft / restricted licences (GPL, AGPL, …) — common for proprietary products
        </label>
        <div class="mt-2">
          <label class="j-label" for="denied">Also disallow specific licences <span class="font-normal text-slate-400">(SPDX ids, comma-separated)</span></label>
          <input id="denied" class="j-input" name="denied" [(ngModel)]="deniedLicenses" placeholder="e.g. BUSL-1.1, SSPL-1.0" />
        </div>
      </fieldset>
      <button class="j-btn-primary" type="submit" [disabled]="busy()">Save</button>
    </form>

    <div class="j-card mt-6 max-w-2xl p-5">
      <div class="flex items-center justify-between gap-3">
        <div>
          <h2 class="font-semibold">Re-check dependencies for new advisories</h2>
          <p class="j-muted mt-1 text-sm">Re-checks the latest dependency scan's packages against OSV — new CVEs and newly-flagged malicious packages — without a full rescan. Dependency scans and this check send package names and versions to osv.dev, private package names included; an administrator can turn that off (JOVIAN_ENABLE_OSV=false).</p>
        </div>
        <button class="j-btn-secondary" (click)="recheck()" [disabled]="rechecking()">{{ rechecking() ? 'Checking…' : 'Re-check now' }}</button>
      </div>
      @if (recheckResult(); as r) {
        @if (r.status === 'no_sbom') {
          <p class="j-muted mt-3 text-sm">No dependency scan with an SBOM yet. Run a dependency scan first.</p>
        } @else if (r.status === 'no_baseline') {
          <p class="j-muted mt-3 text-sm">The last dependency scan has nothing to compare with yet. Run one new dependency scan, then re-check any time.</p>
        } @else if (r.status === 'incomplete') {
          <p class="mt-3 text-sm text-amber-700 dark:text-amber-300">osv.dev couldn't be checked completely, so there may be new advisories we don't know about. Try again later.</p>
        } @else if (r.new_count === 0) {
          <p class="mt-3 text-sm text-emerald-700 dark:text-emerald-300">No new advisories since the last scan. Checked {{ r.packages }} packages.</p>
        } @else {
          <p class="mt-3 text-sm">{{ r.new_count }} new advisor{{ r.new_count === 1 ? 'y' : 'ies' }}@if (r.malicious_count) { , including <b class="text-red-600">{{ r.malicious_count }} malicious</b>} — rescan to pull them into findings.</p>
          <ul class="mt-2 max-h-64 space-y-1 overflow-y-auto text-sm">
            @for (a of r.new; track a.id) {
              <li class="flex items-center gap-2">
                @if (a.malicious) { <span class="rounded bg-red-600 px-1 text-xs text-white">Malicious</span> }
                <a class="text-indigo-600 hover:underline" [href]="a.url" target="_blank" rel="noopener">{{ a.id }}</a>
                <span class="j-muted">{{ a.package }} {{ a.version }}</span>
              </li>
            }
          </ul>
        }
      }
      @if (recheckError()) { <div class="j-error mt-3">{{ recheckError() }}</div> }
    </div>

    <div class="j-card mt-6 max-w-2xl border-red-200 p-5 dark:border-red-900">
      <h2 class="font-semibold text-red-700 dark:text-red-400">Delete project</h2>
      <p class="j-muted mt-1">Deletes the project with all its scans, findings and threat models. Admins only. This cannot be undone.</p>
      <div class="mt-3 flex items-center gap-3">
        <input class="j-input max-w-xs" [placeholder]="'Type ' + (ctx.project()?.name ?? '') + ' to confirm'" [(ngModel)]="confirmName" aria-label="Confirm project name" />
        <button class="j-btn-danger" [disabled]="confirmName !== ctx.project()?.name" (click)="remove()">Delete</button>
      </div>
    </div>
  `,
})
export class SettingsTab implements OnInit {
  protected ctx = inject(ProjectContext);
  private api = inject(Api);
  private router = inject(Router);
  protected busy = signal(false);
  protected saved = signal(false);
  protected error = signal<string | null>(null);
  form = { name: '', description: '', repo_url: '', default_branch: '', target_url: '' };
  denyCopyleft = false;
  deniedLicenses = '';
  confirmName = '';
  protected rechecking = signal(false);
  protected recheckResult = signal<Recheck | null>(null);
  protected recheckError = signal<string | null>(null);

  ngOnInit(): void {
    const p = this.ctx.project();
    if (p) {
      this.form = { name: p.name, description: p.description ?? '', repo_url: p.repo_url ?? '',
                    default_branch: p.default_branch ?? '', target_url: p.target_url ?? '' };
      const policy = (p.license_policy ?? {}) as { denied_categories?: string[]; denied_licenses?: string[] };
      this.denyCopyleft = (policy.denied_categories ?? []).includes('restricted');
      this.deniedLicenses = (policy.denied_licenses ?? []).join(', ');
    }
  }

  save(): void {
    const p = this.ctx.project();
    if (!p) return;
    this.busy.set(true);
    this.saved.set(false);
    this.error.set(null);
    const licenses = this.deniedLicenses.split(',').map((s) => s.trim()).filter(Boolean);
    const license_policy = this.denyCopyleft || licenses.length
      ? { denied_categories: this.denyCopyleft ? ['forbidden', 'restricted'] : [], denied_licenses: licenses }
      : null;
    this.api.updateProject(p.id, {
      name: this.form.name.trim(),
      description: this.form.description.trim() || null,
      repo_url: this.form.repo_url.trim() || null,
      default_branch: this.form.default_branch.trim() || null,
      target_url: this.form.target_url.trim() || null,
      license_policy,
    }).subscribe({
      next: (updated) => { this.ctx.project.set(updated); this.saved.set(true); this.busy.set(false); },
      error: (err) => { this.error.set(errorMessage(err)); this.busy.set(false); },
    });
  }

  recheck(): void {
    const p = this.ctx.project();
    if (!p) return;
    this.rechecking.set(true);
    this.recheckError.set(null);
    this.api.scaRecheck(p.id).subscribe({
      next: (r) => { this.recheckResult.set(r); this.rechecking.set(false); },
      error: (err) => { this.recheckError.set(errorMessage(err)); this.rechecking.set(false); },
    });
  }

  remove(): void {
    const p = this.ctx.project();
    if (!p) return;
    this.api.deleteProject(p.id).subscribe({
      next: () => this.router.navigate(['/app/projects']),
      error: (err) => this.error.set(errorMessage(err)),
    });
  }
}
