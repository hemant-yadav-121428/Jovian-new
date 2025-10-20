import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { InfoService } from '../../core/info.service';
import { ToastComponent } from '../../shared/components/toast/toast.component';
import { RefreshService } from '../../shared/service/refresh.service';
import { ScanInfo, ScanInfoRaw } from '../../shared/interfaces/scan-info.model';
import { ScanTableComponent } from '../../shared/components/scan-table/scan-table.component';

@Component({
  selector: 'app-home',
  standalone: true,
  imports: [NgClass, NgIf, ToastComponent, ScanTableComponent],
  templateUrl: './home.component.html',
})
export class HomeComponent implements OnInit {
  infoList: ScanInfo[] = [];
  completedScans: ScanInfo[] = [];
  ongoingScans: ScanInfo[] = [];
  failedScans: ScanInfo[] = [];
  activeSection: 'completed' | 'inprogress' | 'failed' = 'completed';
  sortColumn = '';
  sortDirection: 'asc' | 'desc' = 'asc';
  errorMessage: string | null = null;
  errorType: string | null = null;

  constructor(private infoService: InfoService, private refreshService: RefreshService) {
    this.refreshService.refreshNeeded.subscribe(() => {
      this.loadData();
    });
  }

  ngOnInit() {
    // Clear scan IDs when visiting homepage
    localStorage.removeItem('currentSASTId');
    localStorage.removeItem('currentDASTId');
    localStorage.removeItem('currentThreatModelingId');
    localStorage.removeItem('currentSCAId');

    this.loadData();
  }


  loadData() {
    const actorId = localStorage.getItem('actorId');
    if (actorId) {
      this.infoService.getInfoScanByActor(actorId).subscribe({
        next: (data) => {
          this.infoList = data.data.map((info: any) => {

            const name =
              info.tm_info?.name ||
              info.sast_info?.name ||
              info.dast_info?.name ||
              info.sca_info?.name ||
              '';
            const repoName = (() => {
              console.log("Calculating repo name for info:", info);

              let rPName = "";
              if (info.tm_info?.repo_name) rPName = info.tm_info.repo_name;
              if (info.sast_info?.repo_name) rPName = info.sast_info.repo_name;
              const dastName = info.dast_info?.repo_name;
              const scaName = info.sca_info?.repo_name;
              if (dastName) rPName = rPName ? `${rPName} | ${dastName}` : ``;
              if (scaName) rPName = rPName ? `${rPName} | ${scaName}` : ``;
              console.log(rPName);

              return rPName;
            })();
            const status =
              info.tm_info?.status ||
              info.sast_info?.status ||
              info.dast_info?.status ||
              info.sca_info?.status ||
              '';
            const scanDate = new Date(info?.date);
            scanDate.setHours(scanDate.getHours() + 5);
            scanDate.setMinutes(scanDate.getMinutes() + 30);

            return {
              ...info,
              name,
              repoName,
              status,
              scanDate: scanDate ? scanDate : null,
              id: info.id
            };
          });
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
      .sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });

    this.ongoingScans = this.infoList
      .filter(i => i.status?.toLowerCase() !== 'completed' && i.status?.toLowerCase() !== 'failed')
      .sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });
    this.failedScans = this.infoList
      .filter(i => i.status?.toLowerCase() === 'failed')
      .sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });
  }



  setActiveSection(section: 'completed' | 'inprogress' | 'failed') {
    this.activeSection = section;
    this.loadData();
    // Always sort by scanDate (latest first) when toggling sections
    if (section === 'completed') {
      this.completedScans.sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });
    } else if (section === 'inprogress') {
      this.ongoingScans.sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });
    } else if (section === 'failed') {
      this.failedScans.sort((a, b) => {
        const timeA = a.scanDate ? new Date(a.scanDate).getTime() : 0;
        const timeB = b.scanDate ? new Date(b.scanDate).getTime() : 0;
        return timeB - timeA;
      });
    }
  }

}
