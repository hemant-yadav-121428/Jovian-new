import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { DomSanitizer } from '@angular/platform-browser';

// interface ZapAlert {
//   name: string;
//   riskcode: string;
//   riskdesc: string;
//   desc: string;
//   solution: string;
//   reference: string;
//   instances: {
//     uri: string;
//     method: string;
//     evidence: string;
//   }[];
// }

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

@Component({
  selector: 'app-dast',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dast.component.html',
})
export class DastComponent {
  dastReport: DastReport | null = null;

  constructor(private sanitizer: DomSanitizer) {
    this.dastReport = this.transformDummyData(this.processDummyData());
  }

  processDummyData(): DummyData {
    // Replace with actual API call in production
    // Dummy data for demonstration
    return {
      target: 'http://example.com',
      generatedOn: '2025-08-05',
      zapVersion: '2.14.0',
      alerts: [
        {
          pluginid: '10001',
          alertRef: 'A1',
          alert: 'SQL Injection',
          name: 'SQL Injection',
          riskcode: '3',
          confidence: 'High',
          riskdesc: 'High (3)',
          desc: 'SQL injection vulnerability.',
          instances: [
            {
              id: '1',
              uri: 'http://example.com/login',
              method: 'POST',
              evidence: 'id=1 OR 1=1',
            },
          ],
          count: '1',
          solution: 'Use parameterized queries.',
          otherinfo: '',
          reference: 'https://owasp.org/www-community/attacks/SQL_Injection',
          cweid: '89',
          wascid: '19',
          sourceid: '3',
        },
      ],
      sequences: [],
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
      if (risk.includes('high')) summary.high++;
      else if (risk.includes('medium')) summary.medium++;
      else if (risk.includes('low')) summary.low++;
      else if (risk.includes('informational')) summary.informational++;
      else if (risk.includes('false positive')) summary.falsePositives++;
    });
    return {
      target: data.target,
      generatedOn: data.generatedOn,
      zapVersion: data.zapVersion,
      alerts: data.alerts,
      summary,
    };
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
    // Optionally sanitize or escape HTML if needed
    return html || '';
  }

  extractReferences(refString: string): string[] {
    if (!refString) return [];
    // Split by whitespace or comma, filter valid URLs
    return refString.split(/\s|,/).filter(ref => ref.startsWith('http'));
  }
}