import { DatePipe } from '@angular/common';
import { Component, DestroyRef, effect, inject, input, output, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable, Subscription, of, switchMap } from 'rxjs';

import { Api, errorMessage } from '../api/api.service';
import { Finding, RetestInfo, Upload } from '../api/types';

export const RETEST_LABEL: Record<string, string> = {
  still_present: 'Still there',
  changed: 'Changed, still there',
  not_found: 'No longer found',
  inconclusive: 'Can’t tell',
};
const RETEST_CLASS: Record<string, string> = {
  still_present: 'text-red-700 dark:text-red-300',
  changed: 'text-red-700 dark:text-red-300',
  not_found: 'text-emerald-700 dark:text-emerald-300',
  inconclusive: 'text-amber-700 dark:text-amber-300',
};

/** Run the scan that found an issue again and show what it says about that issue. */
@Component({
  selector: 'j-retest-panel',
  imports: [FormsModule, DatePipe],
  template: `
    <section class="mt-6 border-t border-slate-200 pt-5 text-sm dark:border-slate-800">
      <h3 class="text-base font-semibold">Retest</h3>
      @if (error()) { <div class="j-error mt-2" role="alert">{{ error() }}</div> }
      @if (info(); as i) {
        @if (!i.possible) {
          <p class="j-muted mt-1">{{ i.reason }}</p>
        } @else {
          <p class="j-muted mt-1">Runs the scan that found this again, with the same settings, and checks this issue. The other issues
            from that scan are updated too.{{ i.max_minutes ? ' Up to ' + i.max_minutes + ' minutes.' : '' }}</p>
          @if (i.mode === 'active') {
            <p class="mt-1 text-amber-700 dark:text-amber-300">This is an active scan: it sends attack requests to the website again. Admins only.</p>
          }
          <div class="mt-3 flex flex-wrap items-end gap-3">
            @if (i.needs.includes('upload')) {
              <div><label class="j-label" for="rt-zip">Fixed code (ZIP)</label>
                <input id="rt-zip" type="file" accept=".zip,application/zip" (change)="pick($event)" /></div>
            }
            @if (i.needs.includes('login')) {
              <div><label class="j-label" for="rt-hname">Login header</label>
                <input id="rt-hname" class="j-input" [(ngModel)]="headerName" placeholder="Authorization" /></div>
              <div><label class="j-label" for="rt-hvalue">Header value (used once, never stored)</label>
                <input id="rt-hvalue" class="j-input" type="password" autocomplete="off" [(ngModel)]="headerValue" /></div>
            }
            @if (usesRepo() && !i.needs.includes('upload')) {
              <div><label class="j-label" for="rt-token">Access token (private repositories only)</label>
                <input id="rt-token" class="j-input" type="password" autocomplete="off" [(ngModel)]="token" /></div>
            }
            <button class="j-btn-primary" (click)="start()" [disabled]="running() || !ready(i)">{{ running() ? 'Retesting…' : 'Retest now' }}</button>
          </div>
          @if (running()) { <p class="j-muted mt-2" role="status">{{ progress() || 'Waiting to start' }}. You can close this; the scan keeps running.</p> }
        }
        @if (i.history.length) {
          <ul class="mt-3 space-y-2">
            @for (h of i.history; track h.scan_id) {
              <li><b [class]="h.result ? cls[h.result] : ''">{{ h.result ? label[h.result] : 'Scan ' + h.status }}</b>
                <span class="j-muted"> · {{ h.created_at | date: 'medium' }}</span>
                @if (h.detail) { <div>{{ h.detail }}</div> }</li>
            }
          </ul>
        } @else if (i.possible && !running()) { <p class="j-muted mt-3">Not retested yet.</p> }
      }
    </section>
  `,
})
export class RetestPanel {
  private api = inject(Api);
  private destroyRef = inject(DestroyRef);
  readonly finding = input.required<Finding>();
  /** A retest finished: the finding's status may have changed. */
  readonly finished = output<void>();

  protected label = RETEST_LABEL;
  protected cls = RETEST_CLASS;
  protected info = signal<RetestInfo | null>(null);
  protected error = signal<string | null>(null);
  protected running = signal(false);
  protected progress = signal<string | null>(null);
  protected file = signal<File | null>(null);
  protected headerName = 'Authorization';
  protected headerValue = '';
  protected token = '';
  private loadedFor: string | null = null;
  private watching?: Subscription;

  constructor() {
    effect(() => {
      const id = this.finding().id;
      if (id === this.loadedFor) return; // the same finding, refreshed
      this.loadedFor = id;
      this.watching?.unsubscribe();
      this.info.set(null);
      this.error.set(null);
      this.running.set(false);
      this.progress.set(null);
      this.file.set(null);
      this.headerValue = this.token = '';
      this.load(id);
    });
  }

  protected usesRepo(): boolean {
    return ['sast', 'sca', 'logic'].includes(this.finding().engine);
  }

  protected ready(i: RetestInfo): boolean {
    return (!i.needs.includes('upload') || !!this.file()) && (!i.needs.includes('login') || !!this.headerValue);
  }

  protected pick(event: Event): void {
    this.file.set((event.target as HTMLInputElement).files?.[0] ?? null);
  }

  private load(id: string): void {
    this.api.retestInfo(id).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (i) => {
        if (id !== this.loadedFor) return;
        this.info.set(i);
        const open = i.history.find((h) => h.status === 'queued' || h.status === 'running');
        if (open) this.watch(open.scan_id, id);
      },
      error: (e) => this.error.set(errorMessage(e)),
    });
  }

  protected start(): void {
    const f = this.finding();
    const file = this.file();
    this.error.set(null);
    this.running.set(true);
    const upload: Observable<Upload | null> = file ? this.api.upload(f.project_id, file) : of(null);
    upload.pipe(
      switchMap((up) => this.api.retest(f.id, {
        upload_id: up?.id,
        access_token: this.token || undefined,
        auth_headers: this.headerValue ? { [this.headerName.trim()]: this.headerValue } : undefined,
      })),
      takeUntilDestroyed(this.destroyRef),
    ).subscribe({
      next: (scan) => {
        this.headerValue = this.token = '';
        this.watch(scan.id, f.id);
      },
      error: (e) => { this.running.set(false); this.error.set(errorMessage(e)); },
    });
  }

  private watch(scanId: string, findingId: string): void {
    this.running.set(true);
    this.watching?.unsubscribe();
    const done = () => {
      this.running.set(false);
      this.load(findingId);
      this.finished.emit();
    };
    this.watching = this.api.scanEvents(scanId).pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (ev) => this.progress.set(ev.message),
      complete: done,
      error: done,
    });
  }
}
