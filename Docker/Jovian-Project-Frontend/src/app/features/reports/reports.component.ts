import { Component, OnInit } from '@angular/core';
import { InfoService } from '../../core/info.service';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';
import { DatePipe, NgClass, NgFor, NgIf } from '@angular/common';

@Component({
  selector: 'app-reports',
  imports: [SidebarProjectComponent, NgIf, DatePipe, NgClass, NgFor],
  templateUrl: './reports.component.html',
  styleUrl: './reports.component.css'
})
export class ReportsComponent implements OnInit {
  threatDetails: any = null;
  loading = false;
  error: string | null = null;
  selectedTab: string = '';
  analysisTabs = [
    { key: 'sast', label: 'SAST' },
    { key: 'dast', label: 'DAST' },
    { key: 'threat-modling', label: 'Threat Modeling' },
    { key: 'sca', label: 'SCA' }
  ];

  constructor(private infoService: InfoService) {}

  ngOnInit() {
    const infoId = localStorage.getItem('currentProjectId');
    if (infoId) {
      this.loading = true;
      this.infoService.getThreatDetails(infoId).subscribe({
        next: (data) => {
          this.threatDetails = data;
          this.loading = false;
        },
        error: (err) => {
          this.error = 'Failed to load project details';
          this.loading = false;
        }
      });
    } else {
      this.error = 'No project selected.';
    }
  }

  selectTab(tab: string) {
    // Route to the correct analysis page for the current project
    const infoId = this.threatDetails?.info?.id || localStorage.getItem('currentProjectId');
    if (!infoId) return;
    let route = '';
    switch (tab) {
      case 'sast':
        route = `/${infoId}/SAST`;
        break;
      case 'dast':
        route = `/${infoId}/DAST`;
        break;
      case 'threat-modling':
        route = `/${infoId}/threat-modling`;
        break;
      case 'sca':
        route = `/${infoId}/SCA`;
        break;
      default:
        route = `/${infoId}/report`;
    }
    window.location.href = route;
  }
}
