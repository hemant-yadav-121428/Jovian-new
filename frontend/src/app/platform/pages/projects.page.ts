import { DatePipe } from '@angular/common';
import { Component, OnInit, effect, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';

import { Api, errorMessage } from '../api/api.service';
import { Project } from '../api/types';
import { AuthService } from '../auth/auth.service';

@Component({
  selector: 'j-projects',
  imports: [RouterLink, FormsModule, DatePipe],
  template: `
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold">Projects</h1>
        <p class="j-muted">Each project is one application: its code, its dependencies and its running site.</p>
      </div>
      <button class="j-btn-primary" (click)="creating.set(!creating())">{{ creating() ? 'Cancel' : 'New project' }}</button>
    </div>

    @if (creating()) {
      <form class="j-card mb-6 grid gap-4 p-5 md:grid-cols-2" (ngSubmit)="create()">
        @if (error()) { <div class="j-error md:col-span-2">{{ error() }}</div> }
        <div>
          <label class="j-label" for="pname">Name</label>
          <input id="pname" class="j-input" name="name" required [(ngModel)]="form.name" placeholder="e.g. Customer portal" />
        </div>
        <div>
          <label class="j-label" for="prepo">Repository URL <span class="font-normal text-slate-400">(optional)</span></label>
          <input id="prepo" class="j-input" name="repo" [(ngModel)]="form.repo_url" placeholder="https://github.com/org/app" />
        </div>
        <div>
          <label class="j-label" for="ptarget">Website URL <span class="font-normal text-slate-400">(optional, for DAST)</span></label>
          <input id="ptarget" class="j-input" name="target" [(ngModel)]="form.target_url" placeholder="https://app.example.com" />
        </div>
        <div>
          <label class="j-label" for="pdesc">Description <span class="font-normal text-slate-400">(optional)</span></label>
          <input id="pdesc" class="j-input" name="desc" [(ngModel)]="form.description" />
        </div>
        <div class="md:col-span-2">
          <button class="j-btn-primary" type="submit" [disabled]="busy() || !form.name.trim()">Create project</button>
        </div>
      </form>
    }

    @if (loading()) {
      <p class="j-muted">Loading…</p>
    } @else if (projects().length === 0) {
      <div class="j-card p-10 text-center">
        <p class="text-lg font-medium">No projects yet</p>
        <p class="j-muted mt-1">Create one to start scanning code, dependencies or a website.</p>
      </div>
    } @else {
      <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        @for (p of projects(); track p.id) {
          <a [routerLink]="['/app/projects', p.id]" class="j-card block p-5 transition hover:border-indigo-400 hover:shadow">
            <div class="font-semibold">{{ p.name }}</div>
            @if (p.description) { <p class="j-muted mt-1 line-clamp-2">{{ p.description }}</p> }
            <dl class="mt-3 space-y-1 text-xs text-slate-500 dark:text-slate-400">
              @if (p.repo_url) { <div class="truncate">⌥ {{ p.repo_url }}</div> }
              @if (p.target_url) { <div class="truncate">🌐 {{ p.target_url }}</div> }
              <div>Updated {{ p.updated_at | date: 'mediumDate' }}</div>
            </dl>
          </a>
        }
      </div>
    }
  `,
})
export class ProjectsPage implements OnInit {
  private api = inject(Api);
  private auth = inject(AuthService);
  private router = inject(Router);

  protected projects = signal<Project[]>([]);
  protected loading = signal(true);
  protected creating = signal(false);
  protected busy = signal(false);
  protected error = signal<string | null>(null);
  form = { name: '', repo_url: '', target_url: '', description: '' };

  constructor() {
    effect(() => {
      this.auth.org(); // reload when the organization changes
      this.load();
    });
  }

  ngOnInit(): void {
    this.load();
  }

  load(): void {
    const org = this.auth.org();
    if (!org) return;
    this.loading.set(true);
    this.api.projects(org.organization_id).subscribe({
      next: (page) => { this.projects.set(page.items); this.loading.set(false); },
      error: () => this.loading.set(false),
    });
  }

  create(): void {
    const org = this.auth.org();
    if (!org) return;
    this.busy.set(true);
    this.error.set(null);
    this.api.createProject({
      organization_id: org.organization_id,
      name: this.form.name.trim(),
      repo_url: this.form.repo_url.trim() || null,
      target_url: this.form.target_url.trim() || null,
      description: this.form.description.trim() || null,
    }).subscribe({
      next: (p) => this.router.navigate(['/app/projects', p.id]),
      error: (err) => { this.error.set(errorMessage(err)); this.busy.set(false); },
    });
  }
}
