import { DatePipe } from '@angular/common';
import { Component, computed, effect, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';

import { Api, errorMessage } from '../api/api.service';
import { Invite, InviteCreated, Member, Role } from '../api/types';
import { AuthService } from '../auth/auth.service';

const ROLES: { value: Role; label: string; help: string }[] = [
  { value: 'viewer', label: 'Viewer', help: 'sees projects, scans and findings' },
  { value: 'member', label: 'Member', help: 'also runs scans and triages findings' },
  { value: 'admin', label: 'Admin', help: 'also manages team, domains, active DAST, deletes projects' },
  { value: 'owner', label: 'Owner', help: 'full control, including owners' },
];

@Component({
  selector: 'j-team',
  imports: [FormsModule, DatePipe],
  template: `
    <div class="mb-6">
      <h1 class="text-2xl font-semibold">Team</h1>
      <p class="j-muted">People in {{ auth.org()?.organization_name }}.
        @for (r of roles; track r.value) { <span class="mr-2"><b>{{ r.label }}</b> {{ r.help }}.</span> }</p>
    </div>
    @if (error()) { <div class="j-error mb-4" role="alert">{{ error() }}</div> }

    @if (isAdmin()) {
      <form class="j-card mb-6 grid gap-3 p-4 md:grid-cols-[1fr_auto_auto] md:items-end" (ngSubmit)="sendInvite()">
        <div><label class="j-label" for="iemail">Invite by email</label>
          <input id="iemail" class="j-input" name="iemail" type="email" [(ngModel)]="inviteEmail" placeholder="name@company.com" /></div>
        <div><label class="j-label" for="irole">Role</label>
          <select id="irole" class="j-input" name="irole" [(ngModel)]="inviteRole">
            @for (r of assignable(); track r.value) { <option [value]="r.value">{{ r.label }}</option> }
          </select></div>
        <button class="j-btn-primary" type="submit" [disabled]="!inviteEmail.trim()">Create invite link</button>
      </form>
      @if (created(); as c) {
        <div class="j-card mb-6 border-indigo-300 p-4 dark:border-indigo-800" role="status">
          <p class="font-medium">Invite link for {{ c.email }} ({{ c.role }})</p>
          <p class="j-muted">Send this link to them yourself. It works once, only for {{ c.email }}, until {{ c.expires_at | date: 'mediumDate' }}.
            It won't be shown again.</p>
          <div class="mt-2 flex gap-2">
            <input class="j-input font-mono text-xs" readonly [value]="link(c)" aria-label="Invite link" (focus)="$any($event.target).select()" />
            <button class="j-btn-secondary" type="button" (click)="copy(link(c))">{{ copied() ? 'Copied' : 'Copy' }}</button>
          </div>
        </div>
      }
    }

    <div class="j-card overflow-hidden">
      <table class="w-full text-sm">
        <thead class="bg-slate-50 text-left text-xs uppercase tracking-wide text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
          <tr><th class="px-4 py-3">Person</th><th class="px-4 py-3">Role</th><th class="px-4 py-3">Joined</th><th class="px-4 py-3"></th></tr>
        </thead>
        <tbody>
          @for (m of members(); track m.user_id) {
            <tr class="border-t border-slate-100 dark:border-slate-800">
              <td class="px-4 py-3"><div class="font-medium">{{ m.full_name || m.email }}</div>
                @if (m.full_name) { <div class="j-muted text-xs">{{ m.email }}</div> }</td>
              <td class="px-4 py-3">
                @if (canEdit(m)) {
                  <select class="j-input w-auto py-1" [ngModel]="m.role" (ngModelChange)="setRole(m, $event)" [attr.aria-label]="'Role of ' + m.email">
                    @for (r of assignable(); track r.value) { <option [value]="r.value">{{ r.label }}</option> }
                  </select>
                } @else { <span class="capitalize">{{ m.role }}</span> }
              </td>
              <td class="px-4 py-3 j-muted">{{ m.joined_at | date: 'mediumDate' }}</td>
              <td class="px-4 py-3 text-right">
                @if (m.user_id === auth.user()?.id) {
                  @if (m.role !== 'owner' || owners() > 1) {
                    <button class="j-btn-secondary py-1" (click)="remove(m, true)">Leave</button>
                  }
                } @else if (canEdit(m)) {
                  <button class="j-btn-secondary py-1" (click)="remove(m, false)">Remove</button>
                }
              </td>
            </tr>
          }
        </tbody>
      </table>
    </div>

    @if (isAdmin() && invites().length) {
      <h2 class="mb-2 mt-8 font-semibold">Pending invites</h2>
      <div class="j-card divide-y divide-slate-100 dark:divide-slate-800">
        @for (i of invites(); track i.id) {
          <div class="flex items-center justify-between px-4 py-3 text-sm">
            <span>{{ i.email }} · <span class="capitalize">{{ i.role }}</span> <span class="j-muted">· expires {{ i.expires_at | date: 'mediumDate' }}</span></span>
            <button class="j-btn-secondary py-1" (click)="revoke(i)">Revoke</button>
          </div>
        }
      </div>
    }
  `,
})
export class TeamPage {
  protected auth = inject(AuthService);
  private api = inject(Api);
  private router = inject(Router);
  protected roles = ROLES;
  protected members = signal<Member[]>([]);
  protected invites = signal<Invite[]>([]);
  protected created = signal<InviteCreated | null>(null);
  protected copied = signal(false);
  protected error = signal<string | null>(null);
  protected owners = computed(() => this.members().filter((m) => m.role === 'owner').length);
  protected isAdmin = computed(() => ['admin', 'owner'].includes(this.auth.org()?.role ?? ''));
  protected isOwner = computed(() => this.auth.org()?.role === 'owner');
  protected assignable = computed(() => ROLES.filter((r) => r.value !== 'owner' || this.isOwner()));
  inviteEmail = '';
  inviteRole: Role = 'member';

  constructor() {
    effect(() => { if (this.auth.org()) this.load(); });
  }

  private org(): string {
    return this.auth.org()!.organization_id;
  }

  load(): void {
    this.api.members(this.org()).subscribe((m) => this.members.set(m));
    if (this.isAdmin()) this.api.invites(this.org()).subscribe((i) => this.invites.set(i));
  }

  canEdit(m: Member): boolean {
    if (!this.isAdmin() || m.user_id === this.auth.user()?.id) return false;
    return m.role !== 'owner' || this.isOwner();
  }

  setRole(m: Member, role: Role): void {
    this.error.set(null);
    this.api.changeRole(this.org(), m.user_id, role).subscribe({
      next: (u) => this.members.update((list) => list.map((x) => (x.user_id === u.user_id ? u : x))),
      error: (err) => { this.error.set(errorMessage(err)); this.load(); },
    });
  }

  remove(m: Member, self: boolean): void {
    const question = self ? 'Leave this organization?' : `Remove ${m.email} from the organization?`;
    if (!confirm(question)) return;
    this.api.removeMember(this.org(), m.user_id).subscribe({
      next: () => {
        if (self) {
          this.auth.clear();
          this.router.navigate(['/app/login']);
        } else {
          this.members.update((list) => list.filter((x) => x.user_id !== m.user_id));
        }
      },
      error: (err) => this.error.set(errorMessage(err)),
    });
  }

  sendInvite(): void {
    this.error.set(null);
    this.copied.set(false);
    this.api.invite(this.org(), this.inviteEmail.trim(), this.inviteRole).subscribe({
      next: (c) => { this.created.set(c); this.inviteEmail = ''; this.load(); },
      error: (err) => this.error.set(errorMessage(err)),
    });
  }

  revoke(i: Invite): void {
    this.api.revokeInvite(i.id).subscribe(() => this.invites.update((list) => list.filter((x) => x.id !== i.id)));
  }

  link(c: InviteCreated): string {
    return `${location.origin}/app/invite?token=${encodeURIComponent(c.token)}`;
  }

  copy(text: string): void {
    navigator.clipboard?.writeText(text).then(() => this.copied.set(true));
  }
}
