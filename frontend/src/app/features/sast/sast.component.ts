import { Component, NgModule, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DatePipe, DecimalPipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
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
  imports: [TitleCasePipe, NgClass, DatePipe, NgFor, NgIf, FormsModule, ToastComponent, DecimalPipe],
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
    const infoId = localStorage.getItem('currentSASTId');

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
        console.log(`SAST data for info_id: ${infoId}`, data);


        this.vulnReport = data.reports;


        for (const file of this.vulnReport) {
          this.vulnSummary.Scan_Time = data.created_on.$date || '';
          this.vulnSummary.Risk_Score += file.summary?.risk_score || 0;
          this.vulnSummary.Total_Vulnerabilities += file.summary?.total_vulnerabilities || 0;
          this.vulnSummary.Severity_Counts.CRITICAL += file.summary?.severity_counts?.CRITICAL || 0;
          this.vulnSummary.Severity_Counts.HIGH += file.summary?.severity_counts?.HIGH || 0;
          this.vulnSummary.Severity_Counts.MEDIUM += file.summary?.severity_counts?.MEDIUM || 0;
          this.vulnSummary.Severity_Counts.LOW += file.summary?.severity_counts?.LOW || 0;
          this.vulnSummary.Severity_Counts.INFO += file.summary?.severity_counts?.INFO || 0;
          this.vulnSummary.Most_Critical_Finding = file.summary?.most_critical_finding || '';
          this.vulnSummary.Overall_Risk = file.summary?.overall_risk || '';



          this.totalvulnerability += file.summary?.total_vulnerabilities || 0;
          // console.log(`Total vulnerabilities after processing file ${file.filename}:`, file.vulnerabilities);

          for (const vuln of file.vulnerabilities) {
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
              File_Path: vuln.location.file_path,
              Start_Line: vuln.location.start_line,
              End_Line: vuln.location.end_line,
              OWASP_Category: vuln.owasp_category,
              POC: vuln.proof_of_concept,
              Original_Code: vuln.location.context,
              Secure_Code: vuln.secure_code_example,
              References: vuln.references || [],
              Status: vuln.review_status || "Not_Started",
              Comment: vuln.comment || ''
            });
            console.log("SAST Report:", this.sastReport);
          }
        }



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
  onStatusChange(vuln: any, newStatus: string) {
    vuln.Status = newStatus;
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
    const infoId = localStorage.getItem('currentSASTId');
    if (!infoId) {
      this.error = 'No project selected.';
      return;
    }

    // Use 'id' instead of 'ID' for MongoDB array filter
    const data = {
      vulnerability_id: vuln.id || vuln.ID, // fallback if only 'ID' exists
      review_status: vuln.Status,
      comment: vuln.Comment
    };
    console.log('PATCH payload:', data);

    if (!data.vulnerability_id) {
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

        if (column === 'Severity') {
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
