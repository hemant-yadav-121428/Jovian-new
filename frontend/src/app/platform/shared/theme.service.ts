import { Injectable, signal } from '@angular/core';

const KEY = 'jovian.theme';

/** Light/dark theme for the new UI, stored per browser (defaults to the OS preference). */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  readonly dark = signal<boolean>(
    localStorage.getItem(KEY) ? localStorage.getItem(KEY) === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches,
  );

  apply(): void {
    document.documentElement.classList.toggle('dark', this.dark());
  }

  toggle(): void {
    this.dark.update((d) => !d);
    localStorage.setItem(KEY, this.dark() ? 'dark' : 'light');
    this.apply();
  }

  /** Legacy pages are light-only; remove the class when leaving the new UI. */
  release(): void {
    document.documentElement.classList.remove('dark');
  }
}
