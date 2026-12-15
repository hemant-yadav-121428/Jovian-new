import { Component, OnInit } from '@angular/core';
import { InfoService } from '../../core/info.service';
import { NgClass, NgFor, NgIf, TitleCasePipe, DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ThreatService } from '../../core/threat.service';
import { ToastComponent } from '../../shared/components/toast/toast.component';

@Component({
  selector: 'app-threat-modling',
  templateUrl: './threat-modling.component.html',
  styleUrls: ['./threat-modling.component.css'],
  imports: [NgIf, NgFor, NgClass, TitleCasePipe, FormsModule, DatePipe, ToastComponent],
  standalone: true
})
export class ThreatModlingComponent implements OnInit {
  threatDetails: any;
  loading = false;
  error: string | null = null;
  sortColumn: string = '';
  sortDirection: 'asc' | 'desc' = 'asc';

  totalThreats = 0;
  reviewedThreats = 0;
  successMessage: string | null = null;
  successType: string | null = null;

  threatDiagrams: any;
  sequenceDiagram: any;
  flowDiagram: any;

  selectedDiagram: string | null = null;
  infoId: string = '';

  constructor(
    private infoService: InfoService,
    private threatService: ThreatService,
  ) { }

  ngOnInit() {
    this.infoId = localStorage.getItem('currentThreatModelingId') ?? '';
    if (this.infoId) {
      this.fetchThreatDetails(this.infoId);
      this.fetchThreatDiagrams(this.infoId);
    } else {
      this.error = 'No project selected.';
    }
  }

  fetchThreatDetails(infoId: string) {
    this.loading = true;
    this.infoService.getThreatDetails(infoId).subscribe({
      next: (data) => {
        this.threatDetails = data;

        // Ensure threats exist and sort them by date and time (latest first)
        if (this.threatDetails?.threats) {
          this.threatDetails.threats.sort((a: any, b: any) => {
            const dateA = new Date(a.ThreatDate).getTime();
            const dateB = new Date(b.ThreatDate).getTime();
            return dateB - dateA; // Sort descending (latest first)
          });
        }

        // Calculate total and reviewed threats
        const threats = Array.isArray(data.threats) ? data.threats : [];
        this.totalThreats = threats.length;
        this.reviewedThreats = threats.filter(
          (t: any) =>
            t.status &&
            t.status !== 'notstarted' &&
            t.comment &&
            t.comment.trim().length > 0
        ).length;

        this.loading = false;
      },
      error: () => {
        this.error = 'Failed to load threat details';
        this.loading = false;
      }
    });
  }

  fetchThreatDiagrams(info_id: string) {
    this.threatService.getThreatDiagramsByInfoId(info_id).subscribe({
      next: (data) => {
        this.threatDiagrams = data
        this.flowDiagram = data.flow_diagram;
        this.sequenceDiagram = data.sequence_diagram;
      },
      error: () => {
        this.threatDiagrams = {};
      }
    });
  }

  sortBy(column: string) {
    if (this.sortColumn === column) {
      this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      this.sortColumn = column;
      this.sortDirection = 'asc';
    }

    if (this.threatDetails?.threats) {
      this.threatDetails.threats.sort((a: any, b: any) => {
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

  autoGrow(event: Event) {
    const textarea = event.target as HTMLTextAreaElement;
    textarea.style.height = 'auto';
    textarea.style.height = Math.min(textarea.scrollHeight, 120) + 'px';
  }

  diagramUrl(base64: string): string | null {
    return base64 ? `data:image/png;base64,${base64}` : null;
  }

  onStatusChange(vuln: any, event: any) {
    const newStatus = event.target.value;
    vuln.status = newStatus;
    this.updateThreatStatusAndComment(vuln);


    this.successMessage = `Status updated`;
    this.successType = 'success';
    setTimeout(() => {
      this.successMessage = null;
      this.successType = null;
    }, 3000);
  }
  submitComment(vuln: any) {
    if (vuln.comment && vuln.comment.trim().length > 0) {

      this.updateThreatStatusAndComment(vuln);

      this.successMessage = `Comment submitted`;
      this.successType = 'success';

      setTimeout(() => {
        this.successMessage = null;
        this.successType = null;
      }, 3000);
    }
  }




  updateThreatStatusAndComment(threat: any) {
    const patchData: any = {};
    console.log(`Updating threat for info_id: ${this.infoId}`, threat);

    if (threat.status) {
      patchData.status = threat.status;
    }
    if (threat.comment) {
      patchData.comment = threat.comment;
    }
    if (threat.scan_id) {
      patchData.scan_id = threat.scan_id;
    }
    // patchData.info_id = threat.info_id;
    if (!patchData.status && !patchData.comment && !patchData.scan_id) {
      this.error = 'Please provide a status or comment.';
      return;
    }

    this.threatService.updateThreat(this.infoId, patchData).subscribe({
      next: () => {
        this.successMessage = 'Review updated';
        this.successType = 'success';

        // Recalculate reviewed threats
        if (this.threatDetails?.threats) {
          this.reviewedThreats = this.threatDetails.threats.filter(
            (t: any) =>
              t.status &&
              t.status !== 'notstarted' &&
              t.comment &&
              t.comment.trim().length > 0
          ).length;
        }

        setTimeout(() => {
          this.successMessage = null;
          this.successType = null;
        }, 3000);
      },
      error: (err) => {
        console.error('Update failed', err);
      }
    });
  }

  openDiagramModal(base64: string) {
    this.selectedDiagram = base64;
  }

  closeDiagramModal() {
    this.selectedDiagram = null;
  }
}
