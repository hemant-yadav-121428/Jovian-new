import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { SidebarHomeComponent } from '../../layout/sidebar-home/sidebar-home.component';
import { InfoService } from '../../core/info.service';
import { ToastComponent } from '../../shared/toast/toast.component';
import { RefreshService } from '../../shared/service/refresh.service';
import { ScanInfo, ScanInfoRaw } from '../../shared/interfaces/scan-info.model';

@Component({
  selector: 'app-home',
  standalone: true,
  imports: [NgFor, RouterLink, NgClass, DatePipe, TitleCasePipe, SidebarHomeComponent, NgIf, ToastComponent],
  templateUrl: './home.component.html',
  styleUrls: ['./home.component.css']
})
export class HomeComponent implements OnInit {
  infoList: ScanInfo[] = [];
  completedScans: ScanInfo[] = [];
  ongoingScans: ScanInfo[] = [];
  failedScans: ScanInfo[] = [];
  activeSection: 'completed' | 'inprogress' | 'failed' = 'completed';
  sortColumn = '';
  sortDirection: 'asc' | 'desc' = 'asc';
  errorMessage: string | null = null; // For toast message
  errorType: string | null = null;

  constructor(private infoService: InfoService, private refreshService: RefreshService) {
    this.refreshService.refreshNeeded.subscribe(() => {
      this.loadData(); // Replace with your actual data loading method
    });
  }

  ngOnInit() {
    this.loadData();
  }

  loadData() {
    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoByActor(actorId).subscribe({
        next: (data) => {
          this.infoList = data.data.map((info: ScanInfoRaw) => ({
            ...info,
            scanDate: new Date(info.scan_date),
            name: info.name,
            repoName: info.repo_name,
            status: info.status,
            id: info.id
          }));
          this.filterAndSortScans();
        },
        error: (err) => {
          if (err.status === 401) {
            this.errorMessage = 'Session expired. Please log in again.';
            this.errorType = "error"
            setTimeout(() => {
              this.errorMessage = null;
              this.errorType = null;
            }, 3000);
          } else {
            console.error('Error fetching data:', err);
          }
        }
      });
    }
  }

  filterAndSortScans() {
    this.completedScans = this.infoList
      .filter(i => i.status?.toLowerCase() === 'completed')
      .sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());


      
    this.ongoingScans = this.infoList
      .filter(i => i.status?.toLowerCase() !== 'completed' && i.status?.toLowerCase() !== 'failed')
      .sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());
    this.failedScans = this.infoList
      .filter(i => i.status?.toLowerCase() === 'failed')
      .sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());
  }

  setCurrentProjectId(id: string) {
    localStorage.setItem('currentProjectId', id);
  }

  sortBy(column: string) {
    if (this.sortColumn === column) {
      this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      this.sortColumn = column;
      this.sortDirection = 'asc';
    }

    // Choose which array to sort based on the active section
    const arrayToSort = this.activeSection === 'completed' ? this.completedScans : this.ongoingScans;

    arrayToSort.sort((a, b) => {
      const valA = a[column as keyof ScanInfo];
      const valB = b[column as keyof ScanInfo];
      // Special handling for scanDate (Date object)
      if (column === 'scanDate') {
        const timeA = valA instanceof Date ? valA.getTime() : new Date(valA as string).getTime();
        const timeB = valB instanceof Date ? valB.getTime() : new Date(valB as string).getTime();
        if (timeA < timeB) return this.sortDirection === 'asc' ? -1 : 1;
        if (timeA > timeB) return this.sortDirection === 'asc' ? 1 : -1;
        return 0;
      } else {
        const strA = valA ? valA.toString().toLowerCase() : '';
        const strB = valB ? valB.toString().toLowerCase() : '';
        if (strA < strB) return this.sortDirection === 'asc' ? -1 : 1;
        if (strA > strB) return this.sortDirection === 'asc' ? 1 : -1;
        return 0;
      }
    });
  }

  setActiveSection(section: 'completed' | 'inprogress' | 'failed') {
    this.activeSection = section;
    this.loadData();
    // Always sort by scanDate (latest first) when toggling sections
    if (section === 'completed') {
      this.completedScans.sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());
    } else if (section === 'inprogress') {
      this.ongoingScans.sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());
    } else if (section === 'failed') {
      this.failedScans.sort((a, b) => b.scanDate.getTime() - a.scanDate.getTime());
    }
  }

  showReportAlert(status: string) {
    if (!status) {
      alert('Scan is under progress.');
      return;
    }
    const lowerStatus = status.toLowerCase();
    if (lowerStatus === 'inprogress' || lowerStatus === 'notstarted') {
      alert('Scan is under progress.');
    } else if (lowerStatus === 'failed') {
      alert('Scan failed. Try again.');
    } else {
      alert('Report is not available.');
    }
  }
}
