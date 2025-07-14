import { Component, NgModule, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { SASTService } from '../../core/sast.service';
import { FormsModule, NgModel } from '@angular/forms';
import { ToastComponent } from '../../shared/components/toast/toast.component';

interface SASTSummary {
  Scan_Time: string;
  Risk_Score: number;
  Total_Vulnerabilities: number;
  Severity_Counts: {
    [key: string]: number;
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    INFO: number;
  };
  Most_Critical_Finding: string;
  Overall_Risk: string;
}

interface SASRVulnerability {
  ID: string;
  Type: string;
  CVSS_Score: number;
  Severity: string;
  Description: string;
  Impact: string;
  Remediation: string;
  File_Path: string;
  Start_Line: number;
  End_Line: number;
  OWASP_Category: string;
  POC: string;
  Original_Code: string;
  Secure_Code: string;
  Status?: string;
  Comment?: string;
  References: string[];
}

@Component({
  selector: 'app-sast',
  imports: [TitleCasePipe, NgClass, DatePipe, NgFor, NgIf, FormsModule, ToastComponent],
  templateUrl: './sast.component.html',
  styleUrls: ['./sast.component.css'],
})
export class SASTComponent implements OnInit {
  vulnSummary: SASTSummary = {
    Scan_Time: '',
    Risk_Score: 0,
    Total_Vulnerabilities: 0,
    Severity_Counts: {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0
    },
    Most_Critical_Finding: '',
    Overall_Risk: ''
  };

  sastReport: SASRVulnerability[] = [];
  vulnReport: any;
  loading = false;
  error: string | null = null;
  sortColumn: string = '';
  sortDirection: 'asc' | 'desc' = 'asc';

  // Modal state
  showModal = false;
  modalData: any = null;

  totalvulnerability = 0;
  reviewedvulnerability = 0;
  successMessage: string | null = null;
  successType: string | null = null;

  constructor(private sastService: SASTService, private http: HttpClient) { }

  ngOnInit() {
    this.loading = true;
    const infoId = localStorage.getItem('currentProjectId');

    if (infoId) {
      this.fetchSastDetails(infoId);
      this.loading = false;
    } else {
      this.error = 'No project selected.';
    }
  }
  fetchSastDetails(infoId: string) {
    this.loading = true;
    this.sastService.getSastById(infoId).subscribe({
      next: (data) => {
        this.vulnReport = data.content.files;

        console.log('Vulnerability Report:', this.vulnReport);

        for (const file of this.vulnReport) {
          this.vulnSummary.Scan_Time = file.report?.timestamp?.$date || '';
          this.vulnSummary.Risk_Score += file.report?.summary?.risk_score || 0;
          this.vulnSummary.Total_Vulnerabilities += file.report?.summary?.total_vulnerabilities || 0;
          this.vulnSummary.Severity_Counts.CRITICAL += file.report?.summary?.severity_counts?.CRITICAL || 0;
          this.vulnSummary.Severity_Counts.HIGH += file.report?.summary?.severity_counts?.HIGH || 0;
          this.vulnSummary.Severity_Counts.MEDIUM += file.report?.summary?.severity_counts?.MEDIUM || 0;
          this.vulnSummary.Severity_Counts.LOW += file.report?.summary?.severity_counts?.LOW || 0;
          this.vulnSummary.Severity_Counts.INFO += file.report?.summary?.severity_counts?.INFO || 0;
          this.vulnSummary.Most_Critical_Finding = file.report?.summary?.most_critical_finding || '';
          this.vulnSummary.Overall_Risk = file.report?.summary?.overall_risk || '';


          this.totalvulnerability += file.report?.summary?.total_vulnerabilities || 0;
          for (const vuln of file.report.vulnerabilities) {
            // Ensure the vulnerability has a valid ID
            if (vuln.id) {
              vuln.ID = vuln.id;
            } else {
              vuln.ID = 'N/A'; // Default value if no ID is present
            }

            this.reviewedvulnerability += vuln.review_status && vuln.review_status !== "Not Started" && vuln.comment && vuln.comment.trim().length > 0 ? 1 : 0;

            // Add the vulnerability to the sastReport array
            this.sastReport.push({
              ID: vuln.id,
              Type: vuln.type ? vuln.type.replace(/_/g, ' ') : '',
              CVSS_Score: vuln.cvss_score,
              Severity: vuln.severity,
              Description: vuln.description,
              Impact: vuln.impact,
              Remediation: vuln.remediation,
              File_Path: file.filename,
              Start_Line: vuln.location.start_line,
              End_Line: vuln.location.end_line,
              OWASP_Category: vuln.owasp_category,
              POC: vuln.proof_of_concept,
              Original_Code: vuln.location.context,
              Secure_Code: vuln.secure_code_example,
              References: vuln.references || [],
              Status: vuln.review_status || 'Not Started',
              Comment: vuln.comment || ''
            });
          }
        }

        console.log('Vulnerability Summary:', this.vulnSummary);


        this.loading = false;
      },
      error: () => {
        this.error = 'Failed to load threat details';
        this.loading = false;
      }
    });
  }

  openModal(vuln: any) {
    this.modalData = vuln;
    this.showModal = true;
  }

  closeModal() {
    this.showModal = false;
    this.modalData = null;
  }
  onStatusChange(vuln: any, event: any) {
    const newStatus = event.target.value;
    vuln.status = newStatus;
    this.updateDatabase(vuln);


    this.successMessage = `Status updated`;
    this.successType = 'success';
    setTimeout(() => {
      this.successMessage = null;
      this.successType = null;
    }, 3000);
  }
  submitComment(vuln: any) {
    if (vuln.Comment && vuln.Comment.trim().length > 0) {

      this.updateDatabase(vuln);

      this.successMessage = `Comment submitted`;
      this.successType = 'success';

      setTimeout(() => {
        this.successMessage = null;
        this.successType = null;
      }, 3000);
    }
  }

  updateDatabase(vuln: any) {
    const infoId = localStorage.getItem('currentProjectId');
    if (!infoId) {
      this.error = 'No project selected.';
      return;
    }

    const data = {
      filename: vuln.File_Path,
      vulnerability_id: vuln.ID,
      review_status: vuln.Status,
      comment: vuln.Comment
    };
    console.log('Updating SAST report with data:', data);
    if (!data.filename || !data.vulnerability_id) {
      this.error = 'Failed to update SAST report.';
      return;
    }
    this.sastService.updateSastReport(infoId, data).subscribe({
      next: () => {
        this.successMessage = 'SAST report updated successfully';
        this.successType = 'success';
        setTimeout(() => {
          this.successMessage = null;
          this.successType = null;
        }, 3000);
        // update reviewd vulnerabilities count
        this.reviewedvulnerability = this.sastReport.filter(
          (v: any) =>
            v.Status &&
            v.Status !== 'Not Started' &&
            v.Comment &&
            v.Comment.trim().length > 0
        ).length;
      },
      error: () => {
        this.error = 'Failed to update SAST report';
        this.successMessage = null;
      }
    });
  }

  autoGrow(event: Event) {
    const textarea = event.target as HTMLTextAreaElement;
    textarea.style.height = 'auto';
    textarea.style.height = Math.min(textarea.scrollHeight, 120) + 'px';
  }

  sortBy(column: string) {
    if (this.sortColumn === column) {
      this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      this.sortColumn = column;
      this.sortDirection = 'asc';
    }

    if (this.sastReport) {
      this.sastReport.sort((a: any, b: any) => {
        let valA = a[column] ? a[column].toString().toLowerCase() : '';
        let valB = b[column] ? b[column].toString().toLowerCase() : '';

        if (column === 'risk') {
          const riskOrder = { 'low': 1, 'medium': 2, 'high': 3 };
          valA = riskOrder[valA as keyof typeof riskOrder] || 0;
          valB = riskOrder[valB as keyof typeof riskOrder] || 0;
        }

        if (valA < valB) return this.sortDirection === 'asc' ? -1 : 1;
        if (valA > valB) return this.sortDirection === 'asc' ? 1 : -1;
        return 0;
      });
    }
  }
}
