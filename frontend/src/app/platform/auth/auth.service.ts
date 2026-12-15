import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { Observable, catchError, finalize, map, of, shareReplay, tap } from 'rxjs';

import { API } from '../api/api.service';
import { Me, Membership } from '../api/types';

const ORG_KEY = 'jovian.org';

/** Session state. Tokens live in HTTP-only cookies; nothing secret is stored in the browser. */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private http = inject(HttpClient);

  readonly me = signal<Me | null>(null);
  readonly loaded = signal(false);
  private selectedOrg = signal<string | null>(localStorage.getItem(ORG_KEY));
  private refreshing$: Observable<boolean> | null = null;

  readonly user = computed(() => this.me()?.user ?? null);
  readonly memberships = computed<Membership[]>(() => this.me()?.memberships ?? []);
  readonly org = computed<Membership | null>(() => {
    const all = this.memberships();
    return all.find((m) => m.organization_id === this.selectedOrg()) ?? all[0] ?? null;
  });

  selectOrg(id: string): void {
    this.selectedOrg.set(id);
    localStorage.setItem(ORG_KEY, id);
  }

  /** Load the current user once; false when not signed in. */
  ensureLoaded(): Observable<boolean> {
    if (this.loaded()) return of(this.me() !== null);
    return this.http.get<Me>(`${API}/auth/me`).pipe(
      tap((me) => this.me.set(me)),
      map(() => true),
      catchError(() => of(false)),
      finalize(() => this.loaded.set(true)),
    );
  }

  login(email: string, password: string): Observable<void> {
    return this.http.post(`${API}/auth/login`, { email, password }).pipe(map(() => this.reset()));
  }

  register(email: string, password: string, fullName?: string): Observable<void> {
    return this.http
      .post(`${API}/auth/register`, { email, password, full_name: fullName || null })
      .pipe(map(() => this.reset()));
  }

  logout(): Observable<void> {
    return this.http.post(`${API}/auth/logout`, {}).pipe(
      catchError(() => of(null)),
      map(() => this.clear()),
    );
  }

  /** One shared refresh call, however many requests failed at once. */
  refresh(): Observable<boolean> {
    if (!this.refreshing$) {
      this.refreshing$ = this.http.post(`${API}/auth/refresh`, {}).pipe(
        map(() => true),
        catchError(() => of(false)),
        finalize(() => (this.refreshing$ = null)),
        shareReplay(1),
      );
    }
    return this.refreshing$;
  }

  clear(): void {
    this.me.set(null);
    this.loaded.set(true);
  }

  private reset(): void {
    this.me.set(null);
    this.loaded.set(false);
  }
}
