import { Component, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-sast',
  imports: [SidebarProjectComponent, TitleCasePipe, NgClass, DatePipe, NgFor, NgIf, CommonModule],
  templateUrl: './sast.component.html',
  styleUrl: './sast.component.css'
})
export class SASTComponent implements OnInit {
  vulnReport: any;
  loading = false;
  error: string | null = null;

  // Modal state
  showModal = false;
  modalData: any = null;

  constructor(private http: HttpClient) {}

  ngOnInit() {
    this.loading = true;
    this.http.get('assets/vulnerability_report.json').subscribe({
      next: (data) => {
        this.vulnReport = data;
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
}
