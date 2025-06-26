import { Routes } from '@angular/router';
import { LoginComponent } from './features/login/login.component';
import { WelcomeComponent } from './features/welcome/welcome.component';
import { HomeComponent } from './features/home/home.component';
import { ReportsComponent } from './features/reports/reports.component';
import { ProfileComponent } from './features/profile/profile.component';
import { SettingsComponent } from './features/settings/settings.component';
import { ShellComponent } from './layout/shell.component';
import { DASTComponent } from './features/dast/dast.component';
import { SCAComponent } from './features/sca/sca.component';
import { ThreatModlingComponent } from './features/threat-modling/threat-modling.component';
import { SASTComponent } from './features/sast/sast.component';
import { RegistrationComponent } from './features/register/register.component';

export const routes: Routes = [
    { path: '', component: WelcomeComponent },
    { path: 'login', component: LoginComponent },
    { path: 'register', component: RegistrationComponent },
    {
        path: '',
        component: ShellComponent,
        children: [
            { path: 'home', component: HomeComponent, data: { sidebar: 'main' } },
            { path: 'settings', component: SettingsComponent, data: { sidebar: 'main' } },
            { path: 'profile', component: ProfileComponent, data: { sidebar: 'main' } },

            { path: 'report/:id', component: ReportsComponent, data: { sidebar: 'detail' } },
            { path: 'DAST/:id', component: DASTComponent, data: { sidebar: 'detail' } },
            { path: 'SAST/:id', component: SASTComponent, data: { sidebar: 'detail' } },
            { path: 'threat-modeling/:id', component: ThreatModlingComponent, data: { sidebar: 'detail' } },
            { path: 'SCA/:id', component: SCAComponent, data: { sidebar: 'detail' } },
        ]
    }
];
