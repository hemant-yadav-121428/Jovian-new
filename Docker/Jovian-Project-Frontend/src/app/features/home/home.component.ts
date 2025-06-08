import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { SidebarHomeComponent } from '../../layout/sidebar-home/sidebar-home.component';
import { InfoService } from '../../core/info.service';
import { ToastComponent } from '../../shared/toast/toast.component';
import { RefreshService } from '../../shared/service/refresh.service';

@Component({
  selector: 'app-home',
  standalone: true,
  imports: [NgFor, RouterLink, NgClass, DatePipe, TitleCasePipe, SidebarHomeComponent, NgIf, ToastComponent],
  templateUrl: './home.component.html',
  styleUrls: ['./home.component.css']
})
export class HomeComponent implements OnInit {
  infoList: any[] = [];
  completedScans: any[] = [];
  ongoingScans: any[] = [];
  activeSection: 'completed' | 'inprogress' = 'completed';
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
    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoByActor(actorId).subscribe({
        next: (data) => {
          this.infoList = data.data.map((info: any) => ({
            ...info,
            scanDate: new Date(info.scan_date),
            name: info.name,
            repoName: info.repo_name,
            status: info.status,
            id: info.id
          }));
          this.completedScans = this.infoList.filter(i => i.status?.toLowerCase() === 'completed');
          this.ongoingScans = this.infoList.filter(i => i.status?.toLowerCase() !== 'completed');

        }
        ,
        error: (err) => {
          if (err.status === 401) {
            this.errorMessage = 'Session expired. Please log in again.';
            this.errorType = "error"
            setTimeout(() => {
              this.errorMessage = null; // Clear the toast after 3 seconds
              this.errorType = null;
            }, 3000);
          } else {
            console.error('Error fetching data:', err);
          }
        }
      });
    }
  }

  loadData() {
    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoByActor(actorId).subscribe({
        next: (data) => {
          this.infoList = data.data.map((info: any) => ({
            ...info,
            scanDate: new Date(info.scan_date),
            name: info.name,
            repoName: info.repo_name,
            status: info.status,
            id: info.id
          }));
          this.completedScans = this.infoList.filter(i => i.status?.toLowerCase() === 'completed');
          this.ongoingScans = this.infoList.filter(i => i.status?.toLowerCase() !== 'completed');

        }
        ,
        error: (err) => {
          if (err.status === 401) {
            this.errorMessage = 'Session expired. Please log in again.';
            this.errorType = "error"
            setTimeout(() => {
              this.errorMessage = null; // Clear the toast after 3 seconds
              this.errorType = null;
            }, 3000);
          } else {
            console.error('Error fetching data:', err);
          }
        }
      });
    }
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
      let valA = a[column];
      let valB = b[column];
      // Special handling for scanDate (Date object)
      if (column === 'scanDate') {
        valA = a[column] instanceof Date ? a[column].getTime() : new Date(a[column]).getTime();
        valB = b[column] instanceof Date ? b[column].getTime() : new Date(b[column]).getTime();
      } else {
        valA = valA ? valA.toString().toLowerCase() : '';
        valB = valB ? valB.toString().toLowerCase() : '';
      }
      if (valA < valB) return this.sortDirection === 'asc' ? -1 : 1;
      if (valA > valB) return this.sortDirection === 'asc' ? 1 : -1;
      return 0;
    });
  }

  setActiveSection(section: 'completed' | 'inprogress') {
    this.activeSection = section;

    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoByActor(actorId).subscribe({
        next: (data) => {
          this.infoList = data.data.map((info: any) => ({
            ...info,
            scanDate: new Date(info.scan_date),
            name: info.name,
            repoName: info.repo_name,
            status: info.status,
            id: info.id,
          }));

          this.completedScans = this.infoList.filter(
            (i) => i.status?.toLowerCase() === 'completed'
          );
          this.ongoingScans = this.infoList.filter(
            (i) => i.status?.toLowerCase() !== 'completed'
          );
        },
        error: (err) => {
          if (err.status === 401) {
            this.errorMessage = 'Session expired. Please log in again.';
            this.errorType = "error"
            setTimeout(() => {
              this.errorMessage = null; // Clear the toast after 3 seconds
              this.errorType = null
            }, 3000);
          } else {
            console.error('Error fetching data:', err);
          }
        },
      });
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
