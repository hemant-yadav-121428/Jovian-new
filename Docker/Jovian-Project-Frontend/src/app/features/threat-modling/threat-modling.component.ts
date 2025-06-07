import { Component, OnInit } from '@angular/core';
import { InfoService } from '../../core/info.service';
import { NgClass, NgFor, NgIf, TitleCasePipe, DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ThreatService } from '../../core/threat.service';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';
import { ToastComponent } from '../../shared/toast/toast.component';

@Component({
  selector: 'app-threat-modling',
  templateUrl: './threat-modling.component.html',
  styleUrls: ['./threat-modling.component.css'],
  imports: [NgIf, NgFor, NgClass, TitleCasePipe, FormsModule, SidebarProjectComponent, DatePipe, ToastComponent],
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

  constructor(
    private infoService: InfoService,
    private threatService: ThreatService,
  ) { }

  ngOnInit() {
    const infoId = localStorage.getItem('currentProjectId');
    if (infoId) {
      this.fetchThreatDetails(infoId);
      this.fetchThreatDiagrams(infoId);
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
            t.Status &&
            t.Status !== 'notstarted' &&
            t.Justification &&
            t.Justification.trim().length > 0
        ).length;

        this.loading = false;
      },
      error: () => {
        this.error = 'Failed to load threat details';
        this.loading = false;
      }
    });
  }

  fetchThreatDiagrams(infoId: string) {
    this.threatService.getThreatDiagramsByInfoId(infoId).subscribe({
      next: (data) => {
        this.threatDiagrams = data
        this.flowDiagram = data.FlowDiagram;
        this.sequenceDiagram = data.SequenceDiagram;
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
        

        if (column === 'Risk') {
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

  updateThreatStatusAndComment(threat: any) {
    this.threatService.getThreatById(threat.ID).subscribe((fullThreat) => {

      const updatedThreat = {
        ID: fullThreat.ID,
        InfoID: fullThreat.InfoID,
        Name: fullThreat.Name,
        ScanDate: fullThreat.ScanDate,
        ScanID: fullThreat.ScanID,
        ThreatTitle: fullThreat.ThreatTitle,
        ThreatDescription: fullThreat.ThreatDescription,
        Categories: fullThreat.Categories,
        Remediation: fullThreat.Remediation,
        ThreatDate: fullThreat.ThreatDate,
        Justification: threat.Justification ?? fullThreat.Justification,
        Risk: fullThreat.Risk,
        IsUpdated: true,
        IsDeleted: fullThreat.IsDeleted,
        UpdatedOn: new Date().toISOString(),
        DeletedOn: fullThreat.DeletedOn,
        Status: threat.Status ?? fullThreat.Status
      };

      this.threatService.updateThreat(threat.ID, updatedThreat).subscribe({
        next: () => {
          this.successMessage = 'Review updated';
          this.successType = "success"
          setTimeout(() => {
            this.successMessage = null;
            this.successMessage = null;
          }, 3000);
        },
        error: (err) => {
          console.error('Update failed', err);
        }
      });
    });
  }

  openDiagramModal(base64: string) {
    this.selectedDiagram = base64;
  }

  closeDiagramModal() {
    this.selectedDiagram = null;
  }
}
