import { Component, OnInit, inject, signal } from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';

import { Api, errorMessage } from '../api/api.service';
import { AuthService } from '../auth/auth.service';

/** Landing page for invite links. The route guard makes sure the person is signed in first. */
@Component({
  selector: 'j-invite',
  imports: [RouterLink],
  template: `
    <div class="mx-auto max-w-lg">
      <div class="j-card p-6 text-center">
        @if (state() === 'working') {
          <p>Joining the organization…</p>
        } @else if (state() === 'done') {
          <p class="text-lg font-semibold">You joined {{ orgName() }}</p>
          <a routerLink="/app/projects" class="j-btn-primary mt-4">Go to projects</a>
        } @else {
          <p class="text-lg font-semibold">This invite can't be used</p>
          <p class="j-muted mt-2">{{ error() }}</p>
          <p class="j-muted mt-2">Signed in as {{ auth.user()?.email }}.</p>
        }
      </div>
    </div>
  `,
})
export class InvitePage implements OnInit {
  protected auth = inject(AuthService);
  private api = inject(Api);
  private route = inject(ActivatedRoute);
  private router = inject(Router);
  protected state = signal<'working' | 'done' | 'error'>('working');
  protected orgName = signal('');
  protected error = signal<string | null>(null);

  ngOnInit(): void {
    const token = this.route.snapshot.queryParamMap.get('token');
    if (!token) {
      this.state.set('error');
      this.error.set('The link is incomplete.');
      return;
    }
    this.api.acceptInvite(token).subscribe({
      next: (org) => {
        this.orgName.set(org.name);
        this.state.set('done');
        // Reload memberships so the new organization appears, and switch to it.
        this.auth.selectOrg(org.id);
        this.auth.loaded.set(false);
        this.auth.ensureLoaded().subscribe();
        this.router.navigate([], { queryParams: {}, replaceUrl: true });  // drop the token from the address bar
      },
      error: (err) => { this.state.set('error'); this.error.set(errorMessage(err)); },
    });
  }
}
