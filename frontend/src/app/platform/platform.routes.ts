import { Routes } from '@angular/router';

import { platformAuthGuard } from './auth/auth.guard';
import { ShellComponent } from './layout/shell.component';

/** New UI on the platform API, mounted at /app. Pages are lazy-loaded. */
export const platformRoutes: Routes = [
  { path: 'login', loadComponent: () => import('./pages/login.page').then((m) => m.LoginPage), data: { mode: 'login' } },
  { path: 'register', loadComponent: () => import('./pages/login.page').then((m) => m.LoginPage), data: { mode: 'register' } },
  {
    path: '',
    component: ShellComponent,
    canActivate: [platformAuthGuard],
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'projects' },
      { path: 'projects', loadComponent: () => import('./pages/projects.page').then((m) => m.ProjectsPage) },
      { path: 'domains', loadComponent: () => import('./pages/domains.page').then((m) => m.DomainsPage) },
      { path: 'team', loadComponent: () => import('./pages/team.page').then((m) => m.TeamPage) },
      { path: 'invite', loadComponent: () => import('./pages/invite.page').then((m) => m.InvitePage) },
      {
        path: 'projects/:id',
        loadComponent: () => import('./pages/project/project.page').then((m) => m.ProjectPage),
        children: [
          { path: '', pathMatch: 'full', redirectTo: 'overview' },
          { path: 'overview', loadComponent: () => import('./pages/project/overview.tab').then((m) => m.OverviewTab) },
          { path: 'fix-first', loadComponent: () => import('./pages/project/fix-first.tab').then((m) => m.FixFirstTab) },
          { path: 'scans', loadComponent: () => import('./pages/project/scans.tab').then((m) => m.ScansTab) },
          { path: 'findings', loadComponent: () => import('./pages/project/findings.tab').then((m) => m.FindingsTab) },
          { path: 'threat-model', loadComponent: () => import('./pages/project/threat-model.tab').then((m) => m.ThreatModelTab) },
          { path: 'settings', loadComponent: () => import('./pages/project/settings.tab').then((m) => m.SettingsTab) },
        ],
      },
    ],
  },
];
