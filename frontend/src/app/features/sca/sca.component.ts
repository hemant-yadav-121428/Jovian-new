import { environment } from '../../../environments/environment.prod';
import { Component, OnInit, AfterViewInit, ElementRef, ViewChild, OnDestroy } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';

type SeverityKey = 'critical' | 'high' | 'medium' | 'low';

interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

interface SeverityRowConfig {
  key: SeverityKey;
  label: string;
  badgeClass: string;
  rowClass: string;
}

interface ChartSegment {
  label: string;
  value: number;
  color: string;
  borderColor: string;
  gradientColor?: string;
  startAngle: number;
  endAngle: number;
}

@Component({
  selector: 'app-sca',
  templateUrl: './sca.component.html',
  imports: [TitleCasePipe, NgClass, DatePipe, NgFor, NgIf],
  styleUrls: ['./sca.component.css']
})
export class SCAComponent implements OnInit, AfterViewInit, OnDestroy {
  @ViewChild('scaPieChart', { static: false }) pieChartRef?: ElementRef<HTMLCanvasElement>;

  scaReport: any;
  flatVulnerabilities: any[] = [];
  reviewedCount: number = 0;
  sortField: string = '';
  sortAsc: boolean = true;

  severitySummary: SeveritySummary = { critical: 0, high: 0, medium: 0, low: 0 };
  readonly severityRows: SeverityRowConfig[] = [
    { key: 'critical', label: 'Critical', badgeClass: 'bg-red-100 text-red-700 border-red-300', rowClass: 'hover:from-red-25 hover:to-red-50' },
    { key: 'high', label: 'High', badgeClass: 'bg-orange-100 text-orange-700 border-orange-300', rowClass: 'hover:from-orange-25 hover:to-orange-50' },
    { key: 'medium', label: 'Medium', badgeClass: 'bg-yellow-100 text-yellow-700 border-yellow-300', rowClass: 'hover:from-yellow-25 hover:to-yellow-50' },
    { key: 'low', label: 'Low', badgeClass: 'bg-green-100 text-green-700 border-green-300', rowClass: 'hover:from-green-25 hover:to-green-50' },
  ];

  showModal: boolean = false;
  modalData: any = null;

  loading: boolean = false;
  error: string | null = null;
  private chartAnimationId: number | null = null;
  private lastLoadedId: string | null = null;

  constructor(private http: HttpClient) { }

  ngOnInit(): void {
    this.loading = true;
    const info_id = localStorage.getItem('currentSCAId');  // 🔑 auto-pick from localStorage
    console.log(`🔑 Loaded scaId from localStorage: ${info_id}`);


    if (info_id) {
      this.lastLoadedId = info_id;
      this.fetchScaReport(info_id);
    } else {
      this.error = 'No project selected.';
      this.loading = false;
    }
  }

  ngAfterViewInit(): void {
    if (this.flatVulnerabilities.length > 0) {
      this.scheduleChartRender();
    }
  }

  ngOnDestroy(): void {
    this.resetChartAnimation();
  }

  /** Fetch report directly from backend API (like curl) */
  fetchScaReport(info_id: string): void {
    this.loading = true;
    this.error = null;
    const url = `${environment.apiUrl}/sca/report/${info_id}`;

    this.http.get(url, { headers: { accept: 'application/json' } }).subscribe({
      next: (data: any) => {
        console.log(`✅ SCA report for scaId=${info_id}:`, data);
        this.scaReport = data['report'];
        this.finalizeReport();
        this.loading = false;
      },
      error: (err) => {
        console.error('❌ Backend fetch failed, using hardcoded data', err);
        this.error = 'Failed to load SCA report.';
        this.loading = false;
      }
    });
  }

  /** Fallback hardcoded JSON */
  loadHardcodedReport(): void {
    this.scaReport = {
      projectInfo: { reportDate: new Date() },
      dependencies: [
        {
          fileName: 'lodash-4.17.20.js',
          filePath: '/node_modules/lodash/lodash.js',
          sha1: 'abc123sha1',
          sha256: 'xyz456sha256',
          vulnerabilities: [
            {
              name: 'CVE-2020-8203',
              severity: 'HIGH',
              cwes: ['CWE-400'],
              description: 'Lodash versions before 4.17.21 are vulnerable...',
              references: [
                { url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-8203', name: 'NVD Link' }
              ]
            }
          ]
        }
      ]
    };
    this.finalizeReport();
  }

  /** Flatten dependencies → vulnerabilities for table */
  flattenVulnerabilities(): any[] {
    if (!this.scaReport?.dependencies) return [];
    return this.scaReport.dependencies.flatMap((dep: any) =>
      (dep.vulnerabilities || []).map((vuln: any) => ({
        fileName: dep.fileName,
        filePath: dep.filePath,
        sha1: dep.sha1,
        sha256: dep.sha256,
        vulnerability: vuln.name,
        severity: vuln.severity,
        cwes: vuln.cwes,
        description: vuln.description,
        references: this.mapReferences(vuln.references),
        reviewed: false
      }))
    );
  }

  /** Normalize references */
  mapReferences(refs: any): any[] {
    if (!refs) return [];
    return refs.map((r: any) => ({
      url: r.url || r,
      name: r.name || r.url || 'Reference'
    }));
  }

  toggleReview(vuln: any): void {
    vuln.reviewed = !vuln.reviewed;
    this.updateReviewCount();
  }

  updateReviewCount(): void {
    this.reviewedCount = this.flatVulnerabilities.filter(v => v.reviewed).length;
  }

  sortBy(field: string): void {
    if (this.sortField === field) {
      this.sortAsc = !this.sortAsc;
    } else {
      this.sortField = field;
      this.sortAsc = true;
    }
    this.flatVulnerabilities.sort((a, b) => {
      const valA = (a[field] || '').toString().toLowerCase();
      const valB = (b[field] || '').toString().toLowerCase();
      return this.sortAsc ? valA.localeCompare(valB) : valB.localeCompare(valA);
    });
  }

  openModal(vuln: any): void {
    this.modalData = vuln;
    this.showModal = true;
  }
  closeModal(): void {
    this.showModal = false;
    this.modalData = null;
  }

  getSeverityClass(sev: string): string {
    switch ((sev || '').toUpperCase()) {
      case 'CRITICAL': return 'bg-red-600 text-white';
      case 'HIGH': return 'bg-red-400 text-white';
      case 'MEDIUM': return 'bg-yellow-400 text-gray-900';
      case 'LOW': return 'bg-green-300 text-gray-900';
      default: return 'bg-gray-300 text-gray-900';
    }
  }

  getSeverityCount(key: SeverityKey): number {
    return this.severitySummary[key];
  }

  getSeverityPercentage(key: SeverityKey): number {
    const total = this.getTotalVulnerabilities();
    if (total === 0) {
      return 0;
    }
    return Number(((this.severitySummary[key] / total) * 100).toFixed(1));
  }

  getTotalVulnerabilities(): number {
    return this.flatVulnerabilities.length;
  }

  getCriticalHighCount(): number {
    return this.severitySummary.critical + this.severitySummary.high;
  }

  getSecurityScore(): number {
    const total = this.getTotalVulnerabilities();
    if (total === 0) {
      return 100;
    }

    const weights: Record<SeverityKey, number> = {
      critical: 12,
      high: 8,
      medium: 5,
      low: 2,
    };

    const weightedSum = (this.severitySummary.critical * weights.critical) +
      (this.severitySummary.high * weights.high) +
      (this.severitySummary.medium * weights.medium) +
      (this.severitySummary.low * weights.low);

    const maxPossible = total * weights.critical;
    const score = Math.round(100 - ((weightedSum / maxPossible) * 100));
    return Math.max(0, Math.min(100, score));
  }

  retryLoad(): void {
    if (!this.lastLoadedId) {
      this.error = 'No project selected.';
      return;
    }
    this.fetchScaReport(this.lastLoadedId);
  }

  private finalizeReport(): void {
    this.flatVulnerabilities = this.flattenVulnerabilities();
    this.updateReviewCount();
    this.calculateSeveritySummary();
    this.scheduleChartRender();
  }

  private calculateSeveritySummary(): void {
    const summary: SeveritySummary = { critical: 0, high: 0, medium: 0, low: 0 };
    this.flatVulnerabilities.forEach((vuln) => {
      const severity = (vuln.severity || '').toLowerCase();
      if (severity.includes('critical')) {
        summary.critical += 1;
      } else if (severity.includes('high')) {
        summary.high += 1;
      } else if (severity.includes('medium')) {
        summary.medium += 1;
      } else {
        summary.low += 1;
      }
    });
    this.severitySummary = summary;
  }

  private scheduleChartRender(retries: number = 3): void {
    setTimeout(() => {
      if (this.pieChartRef?.nativeElement) {
        this.drawPieChart();
      } else if (retries > 0) {
        this.scheduleChartRender(retries - 1);
      }
    }, 120);
  }

  private resetChartAnimation(): void {
    if (this.chartAnimationId) {
      cancelAnimationFrame(this.chartAnimationId);
      this.chartAnimationId = null;
    }
  }

  private drawPieChart(): void {
    const canvas = this.pieChartRef?.nativeElement;
    if (!canvas) {
      return;
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) {
      return;
    }

    this.resetChartAnimation();

    const size = 280;
    const pixelRatio = window.devicePixelRatio || 1;
    canvas.width = size * pixelRatio;
    canvas.height = size * pixelRatio;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    ctx.scale(pixelRatio, pixelRatio);

    const centerX = size / 2;
    const centerY = size / 2;
    const radius = size / 2 - 30;

    const data = [
      { label: 'Critical', value: this.severitySummary.critical, color: '#fee2e2', borderColor: '#b91c1c', gradientColor: '#fecaca' },
      { label: 'High', value: this.severitySummary.high, color: '#ffedd5', borderColor: '#c2410c', gradientColor: '#fed7aa' },
      { label: 'Medium', value: this.severitySummary.medium, color: '#fef3c7', borderColor: '#d97706', gradientColor: '#fde68a' },
      { label: 'Low', value: this.severitySummary.low, color: '#dcfce7', borderColor: '#16a34a', gradientColor: '#bbf7d0' },
    ].filter(segment => segment.value > 0);

    const total = data.reduce((sum, segment) => sum + segment.value, 0);

    const prepareEmptyState = () => {
      const gradient = ctx.createRadialGradient(centerX, centerY, 0, centerX, centerY, radius);
      gradient.addColorStop(0, '#f9fafb');
      gradient.addColorStop(1, '#f3f4f6');

      ctx.fillStyle = gradient;
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, 0, 2 * Math.PI);
      ctx.fill();

      ctx.strokeStyle = '#e5e7eb';
      ctx.lineWidth = 3;
      ctx.stroke();

      ctx.fillStyle = '#6b7280';
      ctx.font = 'bold 18px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No Vulnerabilities', centerX, centerY);
    };

    if (total === 0) {
      prepareEmptyState();
      return;
    }

    let currentAngle = -Math.PI / 2;
    const segments: ChartSegment[] = data.map((segment) => {
      const segmentAngle = (segment.value / total) * 2 * Math.PI;
      const chartSegment: ChartSegment = {
        ...segment,
        startAngle: currentAngle,
        endAngle: currentAngle + segmentAngle,
      };
      currentAngle += segmentAngle;
      return chartSegment;
    });

    const animationDuration = 2000;
    const startTime = Date.now();

    const animate = () => {
      const elapsed = Date.now() - startTime;
      const progress = Math.min(elapsed / animationDuration, 1);
      const easeOut = 1 - Math.pow(1 - progress, 4);

      ctx.clearRect(0, 0, size, size);

      segments.forEach((segment, index) => {
        const segmentProgress = Math.max(0, Math.min(1, (easeOut - index * 0.08) * 1.3));
        if (segmentProgress <= 0) {
          return;
        }

        const currentEndAngle = segment.startAngle + ((segment.endAngle - segment.startAngle) * segmentProgress);

        const gradient = ctx.createRadialGradient(centerX, centerY, radius * 0.3, centerX, centerY, radius);
        gradient.addColorStop(0, segment.color);
        gradient.addColorStop(1, segment.gradientColor || segment.color);

        ctx.fillStyle = gradient;
        ctx.strokeStyle = segment.borderColor;
        ctx.lineWidth = 3;
        ctx.shadowColor = 'rgba(0, 0, 0, 0.15)';
        ctx.shadowBlur = 8;
        ctx.shadowOffsetX = 2;
        ctx.shadowOffsetY = 2;

        ctx.beginPath();
        ctx.moveTo(centerX, centerY);
        ctx.arc(centerX, centerY, radius, segment.startAngle, currentEndAngle);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();

        if (segmentProgress > 0.85 && segment.value > 0) {
          const labelAngle = (segment.startAngle + currentEndAngle) / 2;
          const labelRadius = radius * 0.75;
          const labelX = centerX + Math.cos(labelAngle) * labelRadius;
          const labelY = centerY + Math.sin(labelAngle) * labelRadius;
          const percentage = Math.round((segment.value / total) * 100);

          if (percentage >= 3) {
            ctx.shadowColor = 'transparent';
            ctx.fillStyle = '#ffffff';
            ctx.beginPath();
            ctx.arc(labelX, labelY, 16, 0, 2 * Math.PI);
            ctx.fill();

            ctx.fillStyle = segment.borderColor;
            ctx.font = 'bold 13px sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(`${percentage}%`, labelX, labelY);
          }
        }
      });

      ctx.shadowColor = 'rgba(0, 0, 0, 0.1)';
      ctx.shadowBlur = 10;
      ctx.shadowOffsetX = 0;
      ctx.shadowOffsetY = 2;

      const centerGradient = ctx.createRadialGradient(centerX, centerY, 0, centerX, centerY, radius * 0.45);
      centerGradient.addColorStop(0, '#ffffff');
      centerGradient.addColorStop(1, '#f8fafc');

      ctx.fillStyle = centerGradient;
      ctx.strokeStyle = '#e2e8f0';
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius * 0.45, 0, 2 * Math.PI);
      ctx.fill();
      ctx.stroke();

      ctx.shadowColor = 'transparent';
      ctx.fillStyle = '#1e293b';
      ctx.font = 'bold 24px sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(total.toString(), centerX, centerY - 8);

      ctx.font = 'bold 14px sans-serif';
      ctx.fillStyle = '#64748b';
      ctx.fillText('Total Issues', centerX, centerY + 12);

      if (progress < 1) {
        this.chartAnimationId = requestAnimationFrame(animate);
      }
    };

    this.chartAnimationId = requestAnimationFrame(animate);
  }
}
