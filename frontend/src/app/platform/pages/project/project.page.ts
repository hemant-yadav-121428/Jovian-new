import { HttpClient } from '@angular/common/http';
import { Component, Injectable, OnInit, inject, input, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

import { API, Api } from '../../api/api.service';
import { AuthService } from '../../auth/auth.service';
import { Engine, Project } from '../../api/types';

export interface FindingsSummary {
  active_by_severity: Partial<Record<string, number>>;
  active_by_engine: Partial<Record<string, number>>;
  by_status: Partial<Record<string, number>>;
  active_total: number;
  known_exploited: number;
  ai_dismissed: number;
}

/** Shared state for the project's tabs. */
@Injectable()
export class ProjectContext {
  private api = inject(Api);
  private http = inject(HttpClient);
  private auth = inject(AuthService);
  readonly project = signal<Project | null>(null);
  readonly engines = signal<Engine[]>([]);
  readonly summary = signal<FindingsSummary | null>(null);
  readonly error = signal<string | null>(null);

  load(id: string): void {
    this.api.project(id).subscribe({
      next: (p) => {
        this.project.set(p);
        // Opened from a link into another of the user's workspaces: make that the current one.
        if (this.auth.org()?.organization_id !== p.organization_id) this.auth.selectOrg(p.organization_id);
      },
      error: () => this.error.set('Project not found or you no longer have access.'),
    });
    this.api.engines().subscribe((e) => this.engines.set(e));
    this.refreshSummary(id);
  }

  refreshSummary(id = this.project()?.id): void {
    if (!id) return;
    this.http.get<FindingsSummary>(`${API}/projects/${id}/findings/summary`).subscribe((s) => this.summary.set(s));
  }
}

@Component({
  selector: 'j-project',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  providers: [ProjectContext],
  template: `
    @if (ctx.error()) {
      <div class="j-error">{{ ctx.error() }} <a routerLink="/app/projects" class="underline">Back to projects</a></div>
    } @else {
    @if (ctx.project(); as p) {
      <div class="mb-1 text-sm"><a routerLink="/app/projects" class="text-slate-500 hover:underline">Projects</a> /</div>
      <h1 class="text-2xl font-semibold">{{ p.name }}</h1>
      <div class="j-muted mt-1 flex flex-wrap gap-x-4">
        @if (p.repo_url) { <span>⌥ {{ p.repo_url }}</span> }
        @if (p.target_url) { <span>🌐 {{ p.target_url }}</span> }
      </div>
      <nav class="mt-5 flex gap-1 border-b border-slate-200 text-sm dark:border-slate-800">
        @for (tab of tabs; track tab.path) {
          <a [routerLink]="tab.path" routerLinkActive="!border-indigo-600 !text-indigo-600 dark:!text-indigo-400"
             class="-mb-px border-b-2 border-transparent px-3 py-2 text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white">
            {{ tab.label }}
          </a>
        }
      </nav>
      <div class="pt-6"><router-outlet /></div>
    } @else {
      <p class="j-muted">Loading…</p>
    }
    }
  `,
})
export class ProjectPage implements OnInit {
  readonly id = input.required<string>();
  protected ctx = inject(ProjectContext);
  protected tabs = [
    { path: 'overview', label: 'Overview' },
    { path: 'fix-first', label: 'Fix first' },
    { path: 'scans', label: 'Scans' },
    { path: 'findings', label: 'Findings' },
    { path: 'threat-model', label: 'Threat model' },
    { path: 'settings', label: 'Settings' },
  ];

  ngOnInit(): void {
    this.ctx.load(this.id());
  }
}
