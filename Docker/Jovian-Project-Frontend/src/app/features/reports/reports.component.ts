import { Component, OnInit } from '@angular/core';
import { InfoService } from '../../core/info.service';
import { DatePipe, NgClass, NgFor, NgIf } from '@angular/common';

@Component({
  selector: 'app-reports',
  imports: [ NgIf, DatePipe, NgClass, NgFor],
  templateUrl: './reports.component.html',
  styleUrl: './reports.component.css'
})
export class ReportsComponent implements OnInit {
  threatDetails: any = null;
  loading = false;
  error: string | null = null;
  selectedTab = '';
  analysisTabs = [
    { key: 'sast', label: 'SAST' },
    { key: 'dast', label: 'DAST' },
    { key: 'threat-modeling', label: 'Threat Modeling' },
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
        error: () => {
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
        route = `/SAST/${infoId}`;
        break;
      case 'dast':
        route = `/DAST/${infoId}`;
        break;
      case 'threat-modeling':
        route = `/threat-modeling/${infoId}`;
        break;
      case 'sca':
        route = `/SCA/${infoId}`;
        break;
      default:
        route = `/report/${infoId}`;
    }
    window.location.href = route;
  }
}
