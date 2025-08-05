import { Component, AfterViewInit, ElementRef, ViewChild } from '@angular/core';
import { CommonModule } from '@angular/common';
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
  startAngle: number;
  endAngle: number;
}

@Component({
  selector: 'app-dast',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dast.component.html',
})
export class DastComponent implements AfterViewInit {
  @ViewChild('alertPieChart', { static: false }) canvasRef!: ElementRef<HTMLCanvasElement>;
  
  dastReport: DastReport | null = null;
  private animationId: number | null = null;

  constructor(private sanitizer: DomSanitizer) {
    this.dastReport = this.transformDummyData(this.processDummyData());
  }

  ngAfterViewInit() {
    if (this.dastReport) {
      this.drawPieChart();
    }
  }

  processDummyData(): DummyData {
    // Using the actual JSON data from your file
    const jsonData = {
      "status": "completed",
      "target": "http://zero.webappsecurity.com",
      "results": {
        "zap": {
          "@programName": "ZAP",
          "@version": "2.16.1",
          "@generated": "Wed, 30 Jul 2025 08:40:14",
          "site": [{
            "@name": "http://zero.webappsecurity.com",
            "@host": "zero.webappsecurity.com",
            "@port": "80",
            "@ssl": "false",
            "alerts": [
              {
                "pluginid": "10038",
                "alertRef": "10038-1",
                "alert": "Content Security Policy (CSP) Header Not Set",
                "name": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2",
                "confidence": "3",
                "riskdesc": "Medium (High)",
                "desc": "<p>Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks.</p>",
                "instances": [
                  {
                    "id": "1",
                    "uri": "http://zero.webappsecurity.com",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "",
                    "otherinfo": ""
                  }
                ],
                "count": "6",
                "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>",
                "otherinfo": "",
                "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/Security/CSP/Introducing_Content_Security_Policy</p>",
                "cweid": "693",
                "wascid": "15",
                "sourceid": "1"
              },
              {
                "pluginid": "10098",
                "alertRef": "10098",
                "alert": "Cross-Domain Misconfiguration",
                "name": "Cross-Domain Misconfiguration",
                "riskcode": "2",
                "confidence": "2",
                "riskdesc": "Medium (Medium)",
                "desc": "<p>Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.</p>",
                "instances": [
                  {
                    "id": "2",
                    "uri": "http://zero.webappsecurity.com",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "Access-Control-Allow-Origin: *",
                    "otherinfo": ""
                  }
                ],
                "count": "15",
                "solution": "<p>Configure the \"Access-Control-Allow-Origin\" HTTP header to a more restrictive set of domains.</p>",
                "otherinfo": "",
                "reference": "<p>https://vulncat.fortify.com/en/detail?id=desc.config.dotnet.html5_overly_permissive_cors_policy</p>",
                "cweid": "264",
                "wascid": "14",
                "sourceid": "1"
              },
              {
                "pluginid": "40035",
                "alertRef": "40035",
                "alert": "Hidden File Found",
                "name": "Hidden File Found",
                "riskcode": "2",
                "confidence": "3",
                "riskdesc": "Medium (High)",
                "desc": "<p>A sensitive file was identified as accessible or available.</p>",
                "instances": [
                  {
                    "id": "64",
                    "uri": "http://zero.webappsecurity.com/server-status",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "HTTP/1.1 200 OK",
                    "otherinfo": "apache_server_status"
                  }
                ],
                "count": "1",
                "solution": "<p>Consider whether or not the component is actually required in production.</p>",
                "otherinfo": "",
                "reference": "<p>https://blog.hboeck.de/archives/892-Introducing-Snallygaster-a-Tool-to-Scan-for-Secrets-on-Web-Servers.html</p>",
                "cweid": "538",
                "wascid": "13",
                "sourceid": "566"
              },
              {
                "pluginid": "10003",
                "alertRef": "10003",
                "alert": "Vulnerable JS Library",
                "name": "Vulnerable JS Library",
                "riskcode": "2",
                "confidence": "2",
                "riskdesc": "Medium (Medium)",
                "desc": "<p>The identified library appears to be vulnerable.</p>",
                "instances": [
                  {
                    "id": "48",
                    "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "jquery-1.8.2.min.js",
                    "otherinfo": ""
                  }
                ],
                "count": "1",
                "solution": "<p>Upgrade to the latest version of the affected library.</p>",
                "otherinfo": "",
                "reference": "<p>https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/</p>",
                "cweid": "1395",
                "wascid": "-1",
                "sourceid": "31"
              },
              {
                "pluginid": "10036",
                "alertRef": "10036",
                "alert": "Server Leaks Version Information",
                "name": "Server Leaks Version Information via \"Server\" HTTP Response Header Field",
                "riskcode": "1",
                "confidence": "3",
                "riskdesc": "Low (High)",
                "desc": "<p>The web/application server is leaking version information via the \"Server\" HTTP response header.</p>",
                "instances": [
                  {
                    "id": "4",
                    "uri": "http://zero.webappsecurity.com",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "Apache-Coyote/1.1",
                    "otherinfo": ""
                  }
                ],
                "count": "15",
                "solution": "<p>Ensure that your web server is configured to suppress the \"Server\" header.</p>",
                "otherinfo": "",
                "reference": "<p>https://httpd.apache.org/docs/current/mod/core.html#servertokens</p>",
                "cweid": "497",
                "wascid": "13",
                "sourceid": "1"
              },
              {
                "pluginid": "10021",
                "alertRef": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "name": "X-Content-Type-Options Header Missing",
                "riskcode": "1",
                "confidence": "2",
                "riskdesc": "Low (Medium)",
                "desc": "<p>The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'.</p>",
                "instances": [
                  {
                    "id": "5",
                    "uri": "http://zero.webappsecurity.com",
                    "method": "GET",
                    "param": "x-content-type-options",
                    "attack": "",
                    "evidence": "",
                    "otherinfo": ""
                  }
                ],
                "count": "13",
                "solution": "<p>Ensure that the application/web server sets the X-Content-Type-Options header to 'nosniff'.</p>",
                "otherinfo": "",
                "reference": "<p>https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85)</p>",
                "cweid": "693",
                "wascid": "15",
                "sourceid": "1"
              },
              {
                "pluginid": "10027",
                "alertRef": "10027",
                "alert": "Information Disclosure - Suspicious Comments",
                "name": "Information Disclosure - Suspicious Comments",
                "riskcode": "0",
                "confidence": "1",
                "riskdesc": "Informational (Low)",
                "desc": "<p>The response appears to contain suspicious comments which may help an attacker.</p>",
                "instances": [
                  {
                    "id": "60",
                    "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "username",
                    "otherinfo": ""
                  }
                ],
                "count": "1",
                "solution": "<p>Remove all comments that return information that may help an attacker.</p>",
                "otherinfo": "",
                "reference": "",
                "cweid": "615",
                "wascid": "13",
                "sourceid": "31"
              },
              {
                "pluginid": "10109",
                "alertRef": "10109",
                "alert": "Modern Web Application",
                "name": "Modern Web Application",
                "riskcode": "0",
                "confidence": "2",
                "riskdesc": "Informational (Medium)",
                "desc": "<p>The application appears to be a modern web application.</p>",
                "instances": [
                  {
                    "id": "3",
                    "uri": "http://zero.webappsecurity.com",
                    "method": "GET",
                    "param": "",
                    "attack": "",
                    "evidence": "<a id=\"online-banking\" class=\"btn btn-small btn-info\">More Services</a>",
                    "otherinfo": ""
                  }
                ],
                "count": "3",
                "solution": "<p>This is an informational alert and so no changes are required.</p>",
                "otherinfo": "",
                "reference": "",
                "cweid": "-1",
                "wascid": "-1",
                "sourceid": "1"
              }
            ]
          }]
        }
      }
    };

    return {
      target: jsonData.target,
      generatedOn: jsonData.results.zap["@generated"],
      zapVersion: jsonData.results.zap["@version"],
      alerts: jsonData.results.zap.site[0].alerts,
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
      if (risk.includes('high') && (risk.includes('high (') || risk.includes('(high'))) {
        // Only count as high if it's actually high risk, not just high confidence
        if (alert.riskcode === '3') summary.high++;
        else if (alert.riskcode === '2') summary.medium++;
        else if (alert.riskcode === '1') summary.low++;
        else summary.informational++;
      } else if (risk.includes('medium')) {
        summary.medium++;
      } else if (risk.includes('low')) {
        summary.low++;
      } else if (risk.includes('informational')) {
        summary.informational++;
      } else if (risk.includes('false positive')) {
        summary.falsePositives++;
      } else {
        // Default classification based on riskcode
        if (alert.riskcode === '3') summary.high++;
        else if (alert.riskcode === '2') summary.medium++;
        else if (alert.riskcode === '1') summary.low++;
        else summary.informational++;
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

    // Set canvas size
    const size = 220;
    canvas.width = size;
    canvas.height = size;

    const centerX = size / 2;
    const centerY = size / 2;
    const radius = size / 2 - 20;

    // Prepare data
    const data = [
      { label: 'High', value: this.dastReport.summary.high, color: '#fecaca', borderColor: '#dc2626' },
      { label: 'Medium', value: this.dastReport.summary.medium, color: '#fef3c7', borderColor: '#d97706' },
      { label: 'Low', value: this.dastReport.summary.low, color: '#dcfce7', borderColor: '#16a34a' },
      { label: 'Informational', value: this.dastReport.summary.informational, color: '#dbeafe', borderColor: '#2563eb' },
      { label: 'False Positives', value: this.dastReport.summary.falsePositives, color: '#e5e7eb', borderColor: '#6b7280' }
    ].filter(item => item.value > 0);

    const total = data.reduce((sum, item) => sum + item.value, 0);
    
    if (total === 0) {
      // Draw empty state
      ctx.fillStyle = '#f3f4f6';
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, 0, 2 * Math.PI);
      ctx.fill();
      
      ctx.fillStyle = '#6b7280';
      ctx.font = '16px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No Data', centerX, centerY);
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
    const animationDuration = 1500;
    const startTime = Date.now();

    const animate = () => {
      const elapsed = Date.now() - startTime;
      animationProgress = Math.min(elapsed / animationDuration, 1);
      
      // Easing function (ease-out)
      const easeOut = 1 - Math.pow(1 - animationProgress, 3);
      
      // Clear canvas
      ctx.clearRect(0, 0, size, size);
      
      // Draw segments
      segments.forEach((segment, index) => {
        const segmentProgress = Math.max(0, Math.min(1, (easeOut - index * 0.1) * 1.2));
        
        if (segmentProgress > 0) {
          const currentEndAngle = segment.startAngle + 
            (segment.endAngle - segment.startAngle) * segmentProgress;
          
          // Draw segment
          ctx.fillStyle = segment.color;
          ctx.strokeStyle = segment.borderColor;
          ctx.lineWidth = 2;
          
          ctx.beginPath();
          ctx.moveTo(centerX, centerY);
          ctx.arc(centerX, centerY, radius, segment.startAngle, currentEndAngle);
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
          
          // Add subtle shadow
          ctx.shadowColor = 'rgba(0, 0, 0, 0.1)';
          ctx.shadowBlur = 4;
          ctx.shadowOffsetX = 2;
          ctx.shadowOffsetY = 2;
          
          // Draw percentage labels
          if (segmentProgress > 0.7 && segment.value > 0) {
            const labelAngle = (segment.startAngle + currentEndAngle) / 2;
            const labelRadius = radius * 0.7;
            const labelX = centerX + Math.cos(labelAngle) * labelRadius;
            const labelY = centerY + Math.sin(labelAngle) * labelRadius;
            
            const percentage = Math.round((segment.value / total) * 100);
            
            ctx.shadowColor = 'transparent';
            ctx.fillStyle = segment.borderColor;
            ctx.font = 'bold 14px sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            
            if (percentage >= 5) { // Only show percentage if segment is large enough
              ctx.fillText(`${percentage}%`, labelX, labelY);
            }
          }
        }
      });
      
      // Draw center circle for donut effect
      ctx.shadowColor = 'transparent';
      ctx.fillStyle = '#ffffff';
      ctx.strokeStyle = '#e5e7eb';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius * 0.4, 0, 2 * Math.PI);
      ctx.fill();
      ctx.stroke();
      
      // Draw total count in center
      ctx.fillStyle = '#374151';
      ctx.font = 'bold 18px sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(total.toString(), centerX, centerY - 5);
      
      ctx.font = '12px sans-serif';
      ctx.fillStyle = '#6b7280';
      ctx.fillText('Total Alerts', centerX, centerY + 15);
      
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
    
    // Calculate security score based on weighted risk levels
    const highWeight = 10;
    const mediumWeight = 5;
    const lowWeight = 2;
    const infoWeight = 1;
    
    const totalRiskScore = (summary.high * highWeight) + 
                          (summary.medium * mediumWeight) + 
                          (summary.low * lowWeight) + 
                          (summary.informational * infoWeight);
    
    const maxPossibleScore = total * highWeight;
    const securityScore = Math.max(0, Math.round(((maxPossibleScore - totalRiskScore) / maxPossibleScore) * 100));
    
    return securityScore;
  }

  ngOnDestroy() {
    if (this.animationId) {
      cancelAnimationFrame(this.animationId);
    }
  }
}