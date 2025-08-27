import { Component, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';

@Component({
  selector: 'app-sca',
  templateUrl: './sca.component.html',
  imports: [TitleCasePipe, NgClass, DatePipe, NgFor, NgIf],
  styleUrls: ['./sca.component.css']
})
export class SCAComponent implements OnInit {
  scaReport: any;
  flatVulnerabilities: any[] = [];
  reviewedCount: number = 0;
  sortField: string = '';
  sortAsc: boolean = true;

  showModal: boolean = false;
  modalData: any = null;

  loading: boolean = false;
  error: string | null = null;

  constructor(private http: HttpClient) { }

  ngOnInit(): void {
    this.loading = true;
    const info_id = localStorage.getItem('currentSCAId');  // 🔑 auto-pick from localStorage
    console.log(`🔑 Loaded scaId from localStorage: ${info_id}`);


    if (info_id) {
      this.fetchScaReport(info_id);
    } else {
      this.error = 'No project selected.';
      this.loading = false;
    }
  }

  /** Fetch report directly from backend API (like curl) */
  fetchScaReport(info_id: string): void {
    const url = `http://localhost:9000/report/${info_id}`;

    this.http.get(url, { headers: { accept: 'application/json' } }).subscribe({
      next: (data: any) => {
        console.log(`✅ SCA report for scaId=${info_id}:`, data);
        this.scaReport = data['report'];
        this.flatVulnerabilities = this.flattenVulnerabilities();
        this.updateReviewCount();
        this.loading = false;
      },
      error: (err) => {
        console.error('❌ Backend fetch failed, using hardcoded data', err);
        // this.loadHardcodedReport();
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
    this.flatVulnerabilities = this.flattenVulnerabilities();
    this.updateReviewCount();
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
}
