import { Component, OnInit } from '@angular/core';
import { ScaService } from '../../core/sca.service';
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

  constructor(private scaService: ScaService) { }

  ngOnInit(): void {
    const fileId = 'replace-with-your-file-id'; // TODO: pass dynamically

    this.scaService.getReportById(fileId).subscribe({
      next: (report) => {
        console.log('✅ Backend report received:', report);
        this.scaReport = report;
        this.flatVulnerabilities = this.flattenVulnerabilities();
        this.updateReviewCount();
      },
      error: (err) => {
        console.error('❌ Backend fetch failed, using hardcoded data', err);
        this.loadHardcodedReport();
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
        },
        {
          fileName: 'jquery-3.4.1.js',
          filePath: '/node_modules/jquery/jquery.js',
          sha1: 'def789sha1',
          sha256: 'uvw000sha256',
          vulnerabilities: [
            {
              name: 'CVE-2019-11358',
              severity: 'MEDIUM',
              cwes: ['CWE-79'],
              description: 'jQuery versions before 3.5.0 are vulnerable...',
              references: [
                { url: 'https://nvd.nist.gov/vuln/detail/CVE-2019-11358' }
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

  /** Toggle review status */
  toggleReview(vuln: any): void {
    vuln.reviewed = !vuln.reviewed;
    this.updateReviewCount();
  }

  /** Count reviewed vulns */
  updateReviewCount(): void {
    this.reviewedCount = this.flatVulnerabilities.filter(v => v.reviewed).length;
  }

  /** Sorting */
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

  /** Modal control */
  openModal(vuln: any): void {
    this.modalData = vuln;
    this.showModal = true;
  }
  closeModal(): void {
    this.showModal = false;
    this.modalData = null;
  }

  /** Severity badge colors */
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
