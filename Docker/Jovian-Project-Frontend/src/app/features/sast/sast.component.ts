import { Component, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-sast',
  imports: [TitleCasePipe, NgClass, DatePipe, NgFor, NgIf, CommonModule],
  templateUrl: './sast.component.html',
  styleUrl: './sast.component.css',
})
export class SASTComponent implements OnInit {
  vulnReport: any;
  loading = false;
  error: string | null = null;
  sortColumn: string = '';
  sortDirection: 'asc' | 'desc' = 'asc';

  // Modal state
  showModal = false;
  modalData: any = null;

  constructor(private http: HttpClient) { }

  ngOnInit() {
    this.loading = true;
    this.http.get('assets/vulnerability_report.json').subscribe({
      next: (data) => {
        this.vulnReport = data;
        console.log('Vulnerability Report:', this.vulnReport);

        this.loading = false;
      },
      error: () => {
        this.error = 'Failed to load vulnerability report';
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


  sortBy(column: string) {
    if (this.sortColumn === column) {
      this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      this.sortColumn = column;
      this.sortDirection = 'asc';
    }

    if (this.vulnReport?.vulnerabilities) {
      this.vulnReport.vulnerabilities.sort((a: any, b: any) => {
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
