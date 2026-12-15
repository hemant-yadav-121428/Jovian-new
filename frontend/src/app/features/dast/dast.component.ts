import { environment } from '../../../environments/environment.prod';
import { Component, AfterViewInit, ElementRef, ViewChild, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient, HttpClientModule } from '@angular/common/http';
import { DomSanitizer } from '@angular/platform-browser';

interface DummyInstance {
  id: string;
  uri: string;
  method: string;
  param?: string;
  attack?: string;
  evidence: string;
  otherinfo?: string;
}

interface DummyAlert {
  pluginid: string;
  alertRef: string;
  alert: string;
  name: string;
  riskcode: string;
  confidence: string;
  riskdesc: string;
  desc: string;
  instances: DummyInstance[];
  count: string;
  solution: string;
  otherinfo: string;
  reference: string;
  cweid: string;
  wascid: string;
  sourceid: string;
}

interface DummyData {
  target: string;
  generatedOn: string;
  zapVersion: string;
  alerts: DummyAlert[];
  sequences: never[];
}

interface Summary {
  high: number;
  medium: number;
  low: number;
  informational: number;
  falsePositives: number;
}

interface DastReport {
  target: string;
  generatedOn: string;
  zapVersion: string;
  alerts: DummyAlert[];
  summary: Summary;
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
  selector: 'app-dast',
  standalone: true,
  imports: [CommonModule, HttpClientModule],
  templateUrl: './dast.component.html',
})
export class DastComponent implements OnInit, AfterViewInit, OnDestroy {
  @ViewChild('alertPieChart', { static: false }) canvasRef!: ElementRef<HTMLCanvasElement>;

  dastReport: DastReport | null = null;
  loading = true;
  error: string | null = null;
  expandedAlerts = new Set<number>();
  private animationId: number | null = null;

  constructor(private sanitizer: DomSanitizer, private http: HttpClient) { }

  ngOnInit() {
    this.loadDastData();
  }

  ngAfterViewInit() {
    if (this.dastReport) {
      this.drawPieChart();
    }
  }
  getRiskLevel(riskdesc: string): string {
    // Match text inside parentheses
    const match = riskdesc.match(/\(([^)]+)\)/);
    return match ? match[1] : riskdesc;
  }

  expanded = false;   // track toggle state

  toggleExpand() {
    this.expanded = !this.expanded;
  }

  needsToggle(text: string) {
    // You can refine this logic if you want, e.g., check line length
    return text && text.length > 200; // only show toggle if text is long
  }

  loadDastData() {
    this.loading = true;
    this.error = null;

    const scanId = localStorage.getItem('currentDASTId');
    if (!scanId) {
      this.error = 'No DAST scan ID found in local storage';
      this.loading = false;
      return;
    }

    this.http.get<any>(`${environment.dastApiUrl}/scan/${scanId}`).subscribe({
      next: (response) => {
        try {
          this.dastReport = this.transformDummyData(this.processDummyData(response));
          this.loading = false;
          // Draw pie chart after data is loaded
          setTimeout(() => {
            if (this.dastReport) {
              this.drawPieChart();
            }
          }, 100);
        } catch (error) {
          console.error('Error processing DAST data:', error);
          this.error = 'Error processing scan data';
          this.loading = false;
        }
      },
      error: (error) => {
        console.error('API Error:', error);
        this.error = 'Failed to load DAST scan data';
        this.loading = false;
      }
    });
  }

  processDummyData(apiResponse: any): DummyData {
    // Handle the API response structure
    const jsonData = apiResponse;

    // Extract data from the API response
    const zapData = jsonData.results?.zap || {};
    const siteData = zapData.site?.[0] || {};

    return {
      target: jsonData.target || 'Unknown Target',
      generatedOn: zapData["@generated"] || new Date().toISOString(),
      zapVersion: zapData["@version"] || 'Unknown Version',
      alerts: siteData.alerts || [],
      sequences: []
    };
  }

  transformDummyData(data: DummyData): DastReport {
    const summary: Summary = {
      high: 0,
      medium: 0,
      low: 0,
      informational: 0,
      falsePositives: 0,
    };

    data.alerts.forEach(alert => {
      const risk = alert.riskdesc.toLowerCase();
      if (risk.includes('high')) {
        summary.high++;
      } else if (risk.includes('medium')) {
        summary.medium++;
      } else if (risk.includes('low')) {
        summary.low++;
      } else if (risk.includes('informational')) {
        summary.informational++;
      } else if (risk.includes('false positive')) {
        summary.falsePositives++;
      }
    });

    return {
      target: data.target,
      generatedOn: data.generatedOn,
      zapVersion: data.zapVersion,
      alerts: data.alerts,
      summary,
    };
  }

  private drawPieChart(): void {
    if (!this.canvasRef?.nativeElement || !this.dastReport) return;

    const canvas = this.canvasRef.nativeElement;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // Set canvas size with higher resolution for better quality
    const size = 280;
    const pixelRatio = window.devicePixelRatio || 1;
    canvas.width = size * pixelRatio;
    canvas.height = size * pixelRatio;
    canvas.style.width = size + 'px';
    canvas.style.height = size + 'px';
    ctx.scale(pixelRatio, pixelRatio);

    const centerX = size / 2;
    const centerY = size / 2;
    const radius = size / 2 - 30;

    // Enhanced colors with gradients
    const data = [
      { label: 'High', value: this.dastReport.summary.high, color: '#fee2e2', borderColor: '#dc2626', gradientColor: '#fca5a5' },
      { label: 'Medium', value: this.dastReport.summary.medium, color: '#fef3c7', borderColor: '#d97706', gradientColor: '#fde68a' },
      { label: 'Low', value: this.dastReport.summary.low, color: '#dcfce7', borderColor: '#16a34a', gradientColor: '#bbf7d0' },
      { label: 'Informational', value: this.dastReport.summary.informational, color: '#dbeafe', borderColor: '#2563eb', gradientColor: '#bfdbfe' },
      { label: 'False Positives', value: this.dastReport.summary.falsePositives, color: '#f3f4f6', borderColor: '#6b7280', gradientColor: '#e5e7eb' }
    ].filter(item => item.value > 0);

    const total = data.reduce((sum, item) => sum + item.value, 0);

    if (total === 0) {
      // Enhanced empty state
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
      return;
    }

    // Calculate angles
    let currentAngle = -Math.PI / 2; // Start from top
    const segments: ChartSegment[] = data.map(item => {
      const segmentAngle = (item.value / total) * 2 * Math.PI;
      const segment: ChartSegment = {
        ...item,
        startAngle: currentAngle,
        endAngle: currentAngle + segmentAngle
      };
      currentAngle += segmentAngle;
      return segment;
    });

    // Animation variables
    let animationProgress = 0;
    const animationDuration = 2000;
    const startTime = Date.now();

    const animate = () => {
      const elapsed = Date.now() - startTime;
      animationProgress = Math.min(elapsed / animationDuration, 1);

      // Enhanced easing function
      const easeOut = 1 - Math.pow(1 - animationProgress, 4);

      // Clear canvas
      ctx.clearRect(0, 0, size, size);

      // Draw segments with enhanced effects
      segments.forEach((segment, index) => {
        const segmentProgress = Math.max(0, Math.min(1, (easeOut - index * 0.08) * 1.3));

        if (segmentProgress > 0) {
          const currentEndAngle = segment.startAngle +
            (segment.endAngle - segment.startAngle) * segmentProgress;

          // Create gradient for segment
          const gradient = ctx.createRadialGradient(centerX, centerY, radius * 0.3, centerX, centerY, radius);
          gradient.addColorStop(0, segment.color);
          gradient.addColorStop(1, segment.gradientColor || segment.color);

          // Draw segment with gradient
          ctx.fillStyle = gradient;
          ctx.strokeStyle = segment.borderColor;
          ctx.lineWidth = 3;

          // Add subtle shadow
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

          // Draw percentage labels with better positioning
          if (segmentProgress > 0.8 && segment.value > 0) {
            const labelAngle = (segment.startAngle + currentEndAngle) / 2;
            const labelRadius = radius * 0.75;
            const labelX = centerX + Math.cos(labelAngle) * labelRadius;
            const labelY = centerY + Math.sin(labelAngle) * labelRadius;

            const percentage = Math.round((segment.value / total) * 100);

            ctx.shadowColor = 'transparent';
            ctx.fillStyle = '#ffffff';
            ctx.font = 'bold 13px sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';

            if (percentage >= 3) { // Only show percentage if segment is large enough
              // Draw white background for text
              ctx.beginPath();
              ctx.arc(labelX, labelY, 16, 0, 2 * Math.PI);
              ctx.fill();

              ctx.fillStyle = segment.borderColor;
              ctx.fillText(`${percentage}%`, labelX, labelY);
            }
          }
        }
      });

      // Draw enhanced center circle for donut effect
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

      // Draw total count in center with enhanced styling
      ctx.shadowColor = 'transparent';
      ctx.fillStyle = '#1e293b';
      ctx.font = 'bold 24px sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(total.toString(), centerX, centerY - 8);

      ctx.font = 'bold 14px sans-serif';
      ctx.fillStyle = '#64748b';
      ctx.fillText('Total Alerts', centerX, centerY + 12);

      if (animationProgress < 1) {
        this.animationId = requestAnimationFrame(animate);
      }
    };

    animate();
  }

  getRiskBadgeClass(riskdesc: string): string {
    const risk = riskdesc.toLowerCase();
    if (risk.includes('high')) return 'bg-red-100 text-red-700 border-red-300';
    if (risk.includes('medium')) return 'bg-yellow-100 text-yellow-700 border-yellow-300';
    if (risk.includes('low')) return 'bg-green-100 text-green-700 border-green-300';
    if (risk.includes('informational')) return 'bg-blue-100 text-blue-700 border-blue-300';
    if (risk.includes('false positive')) return 'bg-gray-200 text-gray-700 border-gray-300';
    return 'bg-gray-100 text-gray-700 border-gray-300';
  }

  cleanHtml(html: string): string {
    return html || '';
  }

  extractReferences(refString: string): string[] {
    if (!refString) return [];
    return refString.split(/\s|,/).filter(ref => ref.startsWith('http'));
  }

  getTotalAlerts(): number {
    if (!this.dastReport?.summary) return 0;
    const summary = this.dastReport.summary;
    return summary.high + summary.medium + summary.low + summary.informational + summary.falsePositives;
  }

  getSecurityScore(): number {
    const total = this.getTotalAlerts();
    if (total === 0) return 100;

    const summary = this.dastReport?.summary;
    if (!summary) return 0;

    // Weighted risk levels
    const highWeight = 10;
    const mediumWeight = 5;
    const lowWeight = 2;

    const weightedTotal = (summary.high * highWeight) + (summary.medium * mediumWeight) + (summary.low * lowWeight);
    const maxPossibleWeight = total * highWeight;

    // A simpler and more robust scoring calculation
    const securityScore = maxPossibleWeight > 0
      ? Math.round(100 - (weightedTotal / maxPossibleWeight) * 100)
      : 100;

    return Math.max(0, securityScore);
  }

  toggleAlertDetails(index: number): void {
    if (this.expandedAlerts.has(index)) {
      this.expandedAlerts.delete(index);
    } else {
      this.expandedAlerts.add(index);
    }
  }

  ngOnDestroy() {
    if (this.animationId) {
      cancelAnimationFrame(this.animationId);
    }
  }
}