import { Component, OnInit } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { RouterLink } from '@angular/router';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { SidebarHomeComponent } from '../../layout/sidebar-home/sidebar-home.component';
import { InfoService } from '../../core/info.service';

@Component({
  selector: 'app-home',
  standalone: true,
  imports: [NgFor, RouterLink, NgClass, DatePipe, TitleCasePipe, SidebarHomeComponent, NgIf],
  templateUrl: './home.component.html',
  styleUrls: ['./home.component.css']
})
export class HomeComponent implements OnInit {
  infoList: any[] = [];
  completedScans: any[] = [];
  ongoingScans: any[] = [];
  activeSection: 'completed' | 'ongoing' = 'completed';
  sortColumn = '';
  sortDirection: 'asc' | 'desc' = 'asc';

  constructor(private infoService: InfoService) { }

  ngOnInit() {
    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoByActor(actorId)
        .subscribe({
          next: (data) => {


            this.infoList = data.data.map((info: any) => ({
              ...info,
              scanDate: new Date(info.ScanDate),
              name: info.Name,
              repoName: info.RepoName,
              status: info.Status,
              id: info.ID
            }));
            this.completedScans = this.infoList.filter(i => i.status?.toLowerCase() === 'completed');
            this.ongoingScans = this.infoList.filter(i => i.status?.toLowerCase() !== 'completed');
          },
          error: (err) => {
            console.error('Error fetching data:', err);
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

  setActiveSection(section: 'completed' | 'ongoing') {
    this.activeSection = section;
  }
}
