import { Routes } from '@angular/router';
import { LoginComponent } from './features/login/login.component';
import { WelcomeComponent } from './features/welcome/welcome.component';
import { HomeComponent } from './features/home/home.component';
import { ProfileComponent } from './features/profile/profile.component';
import { SettingsComponent } from './features/settings/settings.component';
import { ShellComponent } from './layout/shell.component';
import { DastComponent } from './features/dast/dast.component';
import { SCAComponent } from './features/sca/sca.component';
import { ThreatModlingComponent } from './features/threat-modling/threat-modling.component';
import { SASTComponent } from './features/sast/sast.component';
import { RegistrationComponent } from './features/register/register.component';
import { authGuard } from './core/auth.guard';

export const routes: Routes = [
    // New UI (platform API). The old pages below stay reachable until they are retired.
    { path: 'app', loadChildren: () => import('./platform/platform.routes').then((m) => m.platformRoutes) },
    { path: '', pathMatch: 'full', redirectTo: 'app' },
    { path: 'welcome', component: WelcomeComponent },
    { path: 'login', component: LoginComponent },
    { path: 'register', component: RegistrationComponent },
    {
        path: '',
        component: ShellComponent,
        canActivate: [authGuard],
        canActivateChild: [authGuard],
        children: [
            { path: 'home', component: HomeComponent, data: { sidebar: 'main' } },
            { path: 'settings', component: SettingsComponent, data: { sidebar: 'main' } },
            { path: 'profile', component: ProfileComponent, data: { sidebar: 'main' } },

            { path: 'DAST', component: DastComponent, data: { sidebar: 'detail' } },
            { path: 'DAST/:id', component: DastComponent, data: { sidebar: 'detail' } },
            { path: 'SAST/:id', component: SASTComponent, data: { sidebar: 'detail' } },
            { path: 'threat-modeling/:id', component: ThreatModlingComponent, data: { sidebar: 'detail' } },
            { path: 'SCA/:id', component: SCAComponent, data: { sidebar: 'detail' } },
        ]
    }
];
