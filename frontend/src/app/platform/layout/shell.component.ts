import { Component, OnDestroy, OnInit, inject } from '@angular/core';
import { Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

import { AuthService } from '../auth/auth.service';
import { ThemeService } from '../shared/theme.service';

@Component({
  selector: 'j-shell',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  template: `
    <div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header class="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur dark:border-slate-800 dark:bg-slate-900/90">
        <div class="mx-auto flex h-14 max-w-7xl items-center gap-6 px-4">
          <a routerLink="/app/projects" class="flex items-center gap-2 font-semibold">
            <span class="grid h-7 w-7 place-items-center rounded-lg bg-indigo-600 text-sm text-white">J</span>
            Jovian
          </a>
          <nav class="flex items-center gap-1 text-sm">
            <a routerLink="/app/projects" routerLinkActive="bg-slate-100 dark:bg-slate-800"
               class="rounded-md px-3 py-1.5 text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">Projects</a>
            <a routerLink="/app/domains" routerLinkActive="bg-slate-100 dark:bg-slate-800"
               class="rounded-md px-3 py-1.5 text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">Domains</a>
            <a routerLink="/app/team" routerLinkActive="bg-slate-100 dark:bg-slate-800"
               class="rounded-md px-3 py-1.5 text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">Team</a>
          </nav>
          <div class="ml-auto flex items-center gap-3">
            @if (auth.memberships().length > 1) {
              <!-- [selected] per option, not [value] on the select: the options don't exist yet when a
                   select-level value is applied, and the browser then shows the first one. -->
              <select class="j-input w-auto py-1.5" aria-label="Organization" (change)="switchOrg($event)">
                @for (m of auth.memberships(); track m.organization_id) {
                  <option [value]="m.organization_id" [selected]="m.organization_id === auth.org()?.organization_id">{{ m.organization_name }}</option>
                }
              </select>
            } @else {
              <span class="hidden text-sm text-slate-500 sm:inline dark:text-slate-400">{{ auth.org()?.organization_name }}</span>
            }
            <button class="j-btn-secondary px-2.5" (click)="theme.toggle()" [attr.aria-label]="theme.dark() ? 'Light mode' : 'Dark mode'"
                    [title]="theme.dark() ? 'Light mode' : 'Dark mode'">{{ theme.dark() ? '☀' : '☾' }}</button>
            <span class="hidden text-sm md:inline">{{ auth.user()?.email }}</span>
            <button class="j-btn-secondary" (click)="logout()">Sign out</button>
          </div>
        </div>
      </header>
      <main class="mx-auto max-w-7xl px-4 py-6">
        <router-outlet />
      </main>
    </div>
  `,
})
export class ShellComponent implements OnInit, OnDestroy {
  protected auth = inject(AuthService);
  protected theme = inject(ThemeService);
  private router = inject(Router);

  ngOnInit(): void {
    this.theme.apply();
  }

  ngOnDestroy(): void {
    this.theme.release();
  }

  switchOrg(event: Event): void {
    this.auth.selectOrg((event.target as HTMLSelectElement).value);
    this.router.navigate(['/app/projects']);
  }

  logout(): void {
    this.auth.logout().subscribe(() => this.router.navigate(['/app/login']));
  }
}
