import { Component, OnInit, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';

import { errorMessage } from '../api/api.service';
import { AuthService } from '../auth/auth.service';
import { ThemeService } from '../shared/theme.service';

/** Sign in and create-account in one page (mode comes from the route data). */
@Component({
  selector: 'j-login',
  imports: [FormsModule, RouterLink],
  template: `
    <div class="grid min-h-screen place-items-center bg-slate-50 px-4 dark:bg-slate-950">
      <div class="w-full max-w-sm">
        <div class="mb-6 flex items-center justify-center gap-2 text-xl font-semibold text-slate-900 dark:text-white">
          <span class="grid h-9 w-9 place-items-center rounded-xl bg-indigo-600 text-white">J</span> Jovian
        </div>
        <form class="j-card space-y-4 p-6" (ngSubmit)="submit()">
          <h1 class="text-lg font-semibold text-slate-900 dark:text-white">
            {{ mode() === 'register' ? 'Create your account' : 'Sign in' }}
          </h1>
          @if (error()) { <div class="j-error" role="alert">{{ error() }}</div> }
          @if (mode() === 'register') {
            <div>
              <label class="j-label" for="name">Full name</label>
              <input id="name" class="j-input" name="name" [(ngModel)]="fullName" autocomplete="name" />
            </div>
          }
          <div>
            <label class="j-label" for="email">Email</label>
            <input id="email" class="j-input" name="email" type="email" required [(ngModel)]="email" autocomplete="email" />
          </div>
          <div>
            <label class="j-label" for="password">Password</label>
            <input id="password" class="j-input" name="password" type="password" required [(ngModel)]="password"
                   [attr.autocomplete]="mode() === 'register' ? 'new-password' : 'current-password'" />
            @if (mode() === 'register') { <p class="j-muted mt-1">At least 10 characters.</p> }
          </div>
          <button class="j-btn-primary w-full" type="submit" [disabled]="busy()">
            {{ busy() ? 'Please wait…' : mode() === 'register' ? 'Create account' : 'Sign in' }}
          </button>
          <p class="j-muted text-center">
            @if (mode() === 'register') {
              Already have an account? <a routerLink="/app/login" queryParamsHandling="preserve" class="text-indigo-600 hover:underline">Sign in</a>
            } @else {
              New here? <a routerLink="/app/register" queryParamsHandling="preserve" class="text-indigo-600 hover:underline">Create an account</a>
            }
          </p>
        </form>
      </div>
    </div>
  `,
})
export class LoginPage implements OnInit {
  readonly mode = input<'login' | 'register'>('login');
  private auth = inject(AuthService);
  private router = inject(Router);
  private route = inject(ActivatedRoute);
  private theme = inject(ThemeService);

  email = '';
  password = '';
  fullName = '';
  protected busy = signal(false);
  protected error = signal<string | null>(null);

  ngOnInit(): void {
    this.theme.apply();
  }

  submit(): void {
    this.busy.set(true);
    this.error.set(null);
    const call = this.mode() === 'register'
      ? this.auth.register(this.email, this.password, this.fullName)
      : this.auth.login(this.email, this.password);
    call.subscribe({
      next: () => {
        const next = this.route.snapshot.queryParamMap.get('next');
        this.router.navigateByUrl(next && next.startsWith('/app') ? next : '/app/projects');
      },
      error: (err) => {
        this.error.set(err.status === 429 ? 'Too many attempts. Please wait and try again.' : errorMessage(err));
        this.busy.set(false);
      },
    });
  }
}
