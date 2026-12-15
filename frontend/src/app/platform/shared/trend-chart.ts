import { DatePipe } from '@angular/common';
import { Component, computed, input, signal } from '@angular/core';

import { TrendPoint } from '../api/api.service';

// Ordered severity -> one-hue sequential ramp (validated with the dataviz validator, --ordinal):
//   light (#fff surface):  info..critical = blue 250, 350, 450, 550, 700 (darker = more severe)
//   dark  (#0f172a surface): info..critical = blue 650, 550, 400, 250, 100 (brighter = more severe)
const SERIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
type Sev = (typeof SERIES)[number];
const LABEL: Record<Sev, string> = { info: 'Info', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };

const W = 640;
const H = 200;
const PAD = { top: 8, right: 8, bottom: 24, left: 32 };
const GAP = 2; // surface gap between stacked segments

interface Bar { x: number; w: number; point: TrendPoint; total: number; segs: { sev: Sev; y: number; h: number; top: boolean }[] }

/** Open issues per week, stacked by severity. Bottom = info, top = critical (most severe on top). */
@Component({
  selector: 'j-trend-chart',
  imports: [DatePipe],
  styles: [`
    .viz { --sev-info:#84b9f3; --sev-low:#519ced; --sev-medium:#257de0; --sev-high:#1b64be; --sev-critical:#0e3d7e;
           --grid:#e2e8f0; --axis:#64748b; }
    :host-context(.dark) .viz { --sev-info:#0f4a96; --sev-low:#1b64be; --sev-medium:#338ced; --sev-high:#84b9f3;
           --sev-critical:#cce3fd; --grid:#1e293b; --axis:#94a3b8; }
  `],
  template: `
    <div class="viz">
      <div class="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
        @for (s of legendOrder; track s) {
          <span class="flex items-center gap-1.5"><span class="h-2.5 w-2.5 rounded-sm" [style.background]="'var(--sev-' + s + ')'"></span>{{ label[s] }}</span>
        }
        <button type="button" class="ml-auto text-indigo-600 hover:underline dark:text-indigo-400" (click)="asTable.set(!asTable())">
          {{ asTable() ? 'Show chart' : 'Show as table' }}</button>
      </div>

      @if (asTable()) {
        <div class="max-h-56 overflow-auto">
          <table class="w-full text-xs">
            <thead class="text-left text-slate-500"><tr><th class="py-1">Week ending</th>
              @for (s of legendOrder; track s) { <th class="py-1 text-right">{{ label[s] }}</th> }<th class="py-1 text-right">Total</th></tr></thead>
            <tbody>
              @for (b of bars(); track b.point.date) {
                <tr class="border-t border-slate-100 dark:border-slate-800"><td class="py-1">{{ b.point.date | date: 'mediumDate' }}</td>
                  @for (s of legendOrder; track s) { <td class="py-1 text-right tabular-nums">{{ b.point[s] }}</td> }
                  <td class="py-1 text-right font-medium tabular-nums">{{ b.total }}</td></tr>
              }
            </tbody>
          </table>
        </div>
      } @else {
        <div class="relative">
          <svg [attr.viewBox]="'0 0 ' + width + ' ' + height" class="h-auto w-full" role="img" [attr.aria-label]="summary()">
            @for (t of ticks(); track t.value) {
              <line [attr.x1]="pad.left" [attr.x2]="width - pad.right" [attr.y1]="t.y" [attr.y2]="t.y" stroke="var(--grid)" stroke-width="1" />
              <text [attr.x]="pad.left - 6" [attr.y]="t.y + 3" text-anchor="end" font-size="10" fill="var(--axis)">{{ t.value }}</text>
            }
            @for (b of bars(); track b.point.date; let i = $index) {
              @for (seg of b.segs; track seg.sev) {
                @if (seg.top) {
                  <path [attr.d]="topRounded(b.x, seg.y, b.w, seg.h)" [attr.fill]="'var(--sev-' + seg.sev + ')'" />
                } @else {
                  <rect [attr.x]="b.x" [attr.y]="seg.y" [attr.width]="b.w" [attr.height]="seg.h" [attr.fill]="'var(--sev-' + seg.sev + ')'" />
                }
              }
              @if (i % labelEvery() === 0 || i === bars().length - 1) {
                <text [attr.x]="b.x + b.w / 2" [attr.y]="height - 8" text-anchor="middle" font-size="10" fill="var(--axis)">{{ b.point.date | date: 'MMM d' }}</text>
              }
              <!-- hit target: full column height, wider than the bar -->
              <rect [attr.x]="b.x - slot() * 0.15" [attr.y]="pad.top" [attr.width]="b.w + slot() * 0.3" [attr.height]="plotH" fill="transparent"
                    (mouseenter)="hover.set(i)" (mouseleave)="hover.set(null)" (focus)="hover.set(i)" (blur)="hover.set(null)" tabindex="0"
                    [attr.aria-label]="b.point.date + ': ' + b.total + ' open issues'" />
            }
            <line [attr.x1]="pad.left" [attr.x2]="width - pad.right" [attr.y1]="pad.top + plotH" [attr.y2]="pad.top + plotH" stroke="var(--axis)" stroke-opacity="0.5" />
          </svg>
          @if (hovered(); as b) {
            <div class="pointer-events-none absolute top-0 z-10 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs shadow-lg dark:border-slate-700 dark:bg-slate-900"
                 [style.left.%]="tooltipLeft()">
              <div class="mb-1 font-medium">Week ending {{ b.point.date | date: 'mediumDate' }}</div>
              @for (s of legendOrder; track s) {
                <div class="flex items-center justify-between gap-4"><span class="flex items-center gap-1.5">
                  <span class="h-2 w-2 rounded-sm" [style.background]="'var(--sev-' + s + ')'"></span>{{ label[s] }}</span>
                  <span class="tabular-nums">{{ b.point[s] }}</span></div>
              }
              <div class="mt-1 flex justify-between border-t border-slate-100 pt-1 font-medium dark:border-slate-800"><span>Total</span><span class="tabular-nums">{{ b.total }}</span></div>
            </div>
          }
        </div>
      }
    </div>
  `,
})
export class TrendChart {
  readonly points = input.required<TrendPoint[]>();
  protected label = LABEL;
  protected legendOrder: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];
  protected width = W;
  protected height = H;
  protected pad = PAD;
  protected plotH = H - PAD.top - PAD.bottom;
  protected hover = signal<number | null>(null);
  protected asTable = signal(false);

  /** A round gridline step (1, 2, 5 x 10^n) giving at most 5 intervals. */
  protected step = computed(() => {
    const top = Math.max(1, ...this.points().map((p) => SERIES.reduce((n, s) => n + p[s], 0)));
    const raw = top / 5;
    const mag = 10 ** Math.floor(Math.log10(raw));
    const nice = [1, 2, 5, 10].find((m) => m * mag >= raw) ?? 10;
    return Math.max(1, nice * mag);
  });

  protected max = computed(() => {
    const top = Math.max(1, ...this.points().map((p) => SERIES.reduce((n, s) => n + p[s], 0)));
    return Math.ceil(top / this.step()) * this.step();
  });

  protected ticks = computed(() => {
    const out = [];
    for (let v = 0; v <= this.max(); v += this.step()) {
      out.push({ value: v, y: PAD.top + this.plotH - (this.plotH * v) / this.max() });
    }
    return out;
  });

  protected slot = computed(() => (W - PAD.left - PAD.right) / Math.max(1, this.points().length));
  protected labelEvery = computed(() => Math.max(1, Math.ceil(this.points().length / 7)));

  protected bars = computed<Bar[]>(() => {
    const slot = this.slot();
    const w = Math.max(4, Math.min(28, slot * 0.6));
    const scale = this.plotH / this.max();
    return this.points().map((point, i) => {
      const x = PAD.left + i * slot + (slot - w) / 2;
      let y = PAD.top + this.plotH;
      const present = SERIES.filter((s) => point[s] > 0);
      const segs = present.map((sev, idx) => {
        const h = point[sev] * scale;
        y -= h;
        const top = idx === present.length - 1;
        // 2px surface gap between segments: trimmed from the TOP of each lower segment, so the gap
        // sits between segments (not at the baseline) and the stack's total height stays true.
        const trim = top ? 0 : Math.min(GAP, h / 2);
        return { sev, y: y + trim, h: Math.max(0.5, h - trim), top };
      });
      return { x, w, point, total: present.reduce((n, s) => n + point[s], 0), segs };
    });
  });

  protected hovered = computed(() => (this.hover() === null ? null : this.bars()[this.hover()!]));
  protected tooltipLeft = computed(() => {
    const b = this.hovered();
    if (!b) return 0;
    const pct = ((b.x + b.w / 2) / W) * 100;
    return pct > 60 ? pct - 34 : pct + 2;
  });

  protected summary = computed(() => {
    const pts = this.points();
    if (!pts.length) return 'No data';
    const total = (p: TrendPoint) => SERIES.reduce((n, s) => n + p[s], 0);
    return `Open issues per week: ${total(pts[0])} on ${pts[0].date}, ${total(pts[pts.length - 1])} now.`;
  });

  /** Rect with 4px rounded top corners (the data end), square at the baseline side. */
  protected topRounded(x: number, y: number, w: number, h: number): string {
    const r = Math.min(4, w / 2, h);
    return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
  }
}
