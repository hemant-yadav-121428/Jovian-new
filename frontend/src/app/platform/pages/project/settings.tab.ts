import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';

import { Api, errorMessage } from '../../api/api.service';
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
      <button class="j-btn-primary" type="submit" [disabled]="busy()">Save</button>
    </form>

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
  confirmName = '';

  ngOnInit(): void {
    const p = this.ctx.project();
    if (p) {
      this.form = { name: p.name, description: p.description ?? '', repo_url: p.repo_url ?? '',
                    default_branch: p.default_branch ?? '', target_url: p.target_url ?? '' };
    }
  }

  save(): void {
    const p = this.ctx.project();
    if (!p) return;
    this.busy.set(true);
    this.saved.set(false);
    this.error.set(null);
    this.api.updateProject(p.id, {
      name: this.form.name.trim(),
      description: this.form.description.trim() || null,
      repo_url: this.form.repo_url.trim() || null,
      default_branch: this.form.default_branch.trim() || null,
      target_url: this.form.target_url.trim() || null,
    }).subscribe({
      next: (updated) => { this.ctx.project.set(updated); this.saved.set(true); this.busy.set(false); },
      error: (err) => { this.error.set(errorMessage(err)); this.busy.set(false); },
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
