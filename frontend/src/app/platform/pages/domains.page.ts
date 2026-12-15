import { DatePipe } from '@angular/common';
import { Component, OnInit, computed, effect, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { Api, errorMessage } from '../api/api.service';
import { Domain } from '../api/types';
import { AuthService } from '../auth/auth.service';

@Component({
  selector: 'j-domains',
  imports: [FormsModule, DatePipe],
  template: `
    <div class="mb-6">
      <h1 class="text-2xl font-semibold">Domains</h1>
      <p class="j-muted">Website scans (DAST) only run against domains your organization has proved it controls.
        A DNS proof covers the domain and all its subdomains; a file proof covers that exact host. Proofs last 90 days.</p>
    </div>

    @if (isAdmin()) {
      <form class="j-card mb-6 flex items-end gap-3 p-4" (ngSubmit)="add()">
        <div class="flex-1"><label class="j-label" for="dom">Add a domain</label>
          <input id="dom" class="j-input" name="dom" [(ngModel)]="domain" placeholder="app.example.com" /></div>
        <button class="j-btn-primary" type="submit" [disabled]="!domain.trim()">Add</button>
      </form>
    } @else {
      <p class="j-muted mb-4">Only organization admins can add or verify domains.</p>
    }
    @if (error()) { <div class="j-error mb-4" role="alert">{{ error() }}</div> }

    <div class="space-y-4">
      @for (d of domains(); track d.id) {
        <div class="j-card p-5">
          <div class="flex flex-wrap items-center gap-3">
            <span class="font-mono text-base font-semibold">{{ d.domain }}</span>
            @if (d.verified) {
              <span class="rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-950 dark:text-emerald-300 dark:ring-emerald-900">
                Verified by {{ d.method === 'dns' ? 'DNS (incl. subdomains)' : 'file' }} · {{ d.verified_at | date: 'mediumDate' }}</span>
            } @else {
              <span class="rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800 ring-1 ring-amber-200 dark:bg-amber-950 dark:text-amber-300 dark:ring-amber-900">Not verified</span>
            }
            @if (isAdmin()) {
              <span class="ml-auto flex gap-2">
                <button class="j-btn-primary py-1" (click)="verify(d)" [disabled]="busy() === d.id">{{ busy() === d.id ? 'Checking…' : 'Verify now' }}</button>
                <button class="j-btn-secondary py-1" (click)="remove(d)">Remove</button>
              </span>
            }
          </div>
          @if (d.last_error && !d.verified) { <p class="mt-2 text-sm text-red-600">{{ d.last_error }}</p> }
          @if (isAdmin() && d.instructions && !d.verified) {
            <div class="mt-4 grid gap-4 md:grid-cols-2 text-sm">
              <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800">
                <div class="font-medium">Option 1 — DNS TXT record</div>
                <dl class="mt-2 space-y-1 font-mono text-xs">
                  <div><dt class="inline text-slate-500">Name: </dt><dd class="inline select-all">{{ instr(d).dns.name }}</dd></div>
                  <div><dt class="inline text-slate-500">Value: </dt><dd class="inline select-all break-all">{{ instr(d).dns.value }}</dd></div>
                </dl>
              </div>
              <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800">
                <div class="font-medium">Option 2 — file on the website</div>
                <dl class="mt-2 space-y-1 font-mono text-xs">
                  <div><dt class="inline text-slate-500">URL: </dt><dd class="inline select-all break-all">{{ instr(d).http.url }}</dd></div>
                  <div><dt class="inline text-slate-500">Content: </dt><dd class="inline select-all break-all">{{ instr(d).http.content }}</dd></div>
                </dl>
              </div>
            </div>
          }
        </div>
      } @empty {
        <div class="j-card p-10 text-center j-muted">No domains yet.</div>
      }
    </div>
  `,
})
export class DomainsPage implements OnInit {
  private api = inject(Api);
  private auth = inject(AuthService);
  protected domains = signal<Domain[]>([]);
  protected error = signal<string | null>(null);
  protected busy = signal<string | null>(null);
  protected isAdmin = computed(() => ['admin', 'owner'].includes(this.auth.org()?.role ?? ''));
  domain = '';

  constructor() {
    effect(() => { this.auth.org(); this.load(); });
  }

  ngOnInit(): void {
    this.load();
  }

  private orgId(): string | undefined {
    return this.auth.org()?.organization_id;
  }

  load(): void {
    const org = this.orgId();
    if (org) this.api.domains(org).subscribe((d) => this.domains.set(d));
  }

  add(): void {
    const org = this.orgId();
    if (!org) return;
    this.error.set(null);
    this.api.addDomain(org, this.domain.trim()).subscribe({
      next: (d) => { this.domains.update((list) => [...list, d]); this.domain = ''; },
      error: (err) => this.error.set(errorMessage(err)),
    });
  }

  verify(d: Domain): void {
    this.busy.set(d.id);
    this.error.set(null);
    this.api.verifyDomain(d.id).subscribe({
      next: (updated) => { this.busy.set(null); this.replace(updated); },
      // A failed check is shown on the domain card itself (last_error), so just reload.
      error: (err) => { this.busy.set(null); if (err.status !== 422) this.error.set(errorMessage(err)); this.load(); },
    });
  }

  remove(d: Domain): void {
    this.api.removeDomain(d.id).subscribe({
      next: () => this.domains.update((list) => list.filter((x) => x.id !== d.id)),
      error: (err) => this.error.set(errorMessage(err)),
    });
  }

  instr(d: Domain): { dns: { name: string; value: string }; http: { url: string; content: string } } {
    return d.instructions as never;
  }

  private replace(d: Domain): void {
    this.domains.update((list) => list.map((x) => (x.id === d.id ? d : x)));
  }
}
