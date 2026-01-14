import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { InfoService } from '../../core/info.service';
import { ToastComponent } from '../../shared/components/toast/toast.component';
import { RefreshService } from '../../shared/service/refresh.service';
import { ScanBadge, ScanBadgeType, ScanInfo, ScanInfoRaw } from '../../shared/interfaces/scan-info.model';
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
  private readonly scanOrder: Array<{
    key: 'sast_info' | 'dast_info' | 'tm_info' | 'sca_info';
    format: 'sast' | 'dast' | 'tm' | 'sca';
    badge: ScanBadgeType;
  }> = [
    { key: 'sast_info', format: 'sast', badge: 'SAST' },
    { key: 'dast_info', format: 'dast', badge: 'DAST' },
    { key: 'tm_info', format: 'tm', badge: 'Threat Modeling' },
    { key: 'sca_info', format: 'sca', badge: 'SCA' },
  ];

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
            const { name, repoName, badges } = this.buildScanIdentity(info);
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
              id: info.id,
              scanBadges: badges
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

  private buildScanIdentity(info: any): { name: string; repoName: string; badges: ScanBadge[] } {
    const names: string[] = [];
    const repoNames: string[] = [];
    const badges: ScanBadge[] = [];

    this.scanOrder.forEach(({ key, format, badge }) => {
      const scan = info?.[key];
      if (!scan) {
        return;
      }

      const repoValue = this.safeString(scan.repo_name);
      const fallbackName = this.safeString(scan.name);
      const artifactUrl = this.safeString(scan.artifact_url);
      const derivedName = this.deriveDisplayName(format, repoValue, fallbackName);
      const displayName = derivedName || fallbackName || 'Unnamed';
      const badgeHref = this.resolveBadgeHref(format, artifactUrl, repoValue);

      if (displayName) {
        names.push(displayName);
      }

      const repoDisplay = repoValue || fallbackName || displayName;
      if (repoDisplay) {
        repoNames.push(repoDisplay);
      }

      badges.push({
        type: badge,
        label: displayName,
        href: badgeHref || undefined
      });
    });

    return {
      name: names.join(' | '),
      repoName: repoNames.join(' | '),
      badges
    };
  }

  private deriveDisplayName(type: 'sast' | 'dast' | 'tm' | 'sca', repoName?: string | null, fallback?: string | null): string | null {
    switch (type) {
      case 'sast':
      case 'tm':
        return this.formatGitStyleName(repoName) || fallback || null;
      case 'dast':
        return this.formatHostname(repoName) || fallback || null;
      case 'sca':
        return fallback || this.formatPackageName(repoName) || null;
      default:
        return fallback || null;
    }
  }

  private formatGitStyleName(value?: string | null): string | null {
    const sanitized = this.safeString(value);
    if (!sanitized) {
      return null;
    }

    const normalized = sanitized.replace(/\.git$/i, '');

    try {
      const parsed = new URL(normalized);
      const segments = parsed.pathname.split('/').filter(Boolean);
      if (segments.length >= 2) {
        return `${segments[0]}-${segments[1]}`;
      }
      if (segments.length === 1) {
        return segments[0];
      }
    } catch (error) {
      // Ignore URL parse errors and fall back to string parsing
    }

    const withoutProtocol = normalized.replace(/^https?:\/\//i, '').replace(/^www\./i, '');
    const parts = withoutProtocol.split('/').filter(Boolean);
    if (parts.length >= 3) {
      return `${parts[1]}-${parts[2]}`;
    }
    if (parts.length >= 2) {
      return `${parts[parts.length - 2]}-${parts[parts.length - 1]}`;
    }
    if (parts.length === 1) {
      return parts[0];
    }

    return normalized;
  }

  private formatHostname(value?: string | null): string | null {
    const sanitized = this.safeString(value);
    if (!sanitized) {
      return null;
    }

    try {
      const hostname = new URL(sanitized).hostname;
      return hostname.replace(/^www\./i, '');
    } catch (error) {
      const withoutProtocol = sanitized.replace(/^https?:\/\//i, '').replace(/^www\./i, '');
      const domain = withoutProtocol.split(/[/?#]/)[0];
      return domain || sanitized;
    }
  }

  private formatPackageName(value?: string | null): string | null {
    const sanitized = this.safeString(value);
    if (!sanitized) {
      return null;
    }
    const fileName = sanitized.split(/[/\\]/).pop();
    if (!fileName) {
      return sanitized;
    }
    const base = fileName.replace(/\.[^.]+$/, '');
    return base || fileName;
  }

  private resolveBadgeHref(
    format: 'sast' | 'dast' | 'tm' | 'sca',
    artifactUrl?: string | null,
    repoValue?: string | null
  ): string | null {
    if (artifactUrl) {
      return artifactUrl;
    }
    if (format === 'sca') {
      return repoValue && this.looksLikeUrl(repoValue) ? repoValue : null;
    }
    if (repoValue && this.looksLikeUrl(repoValue)) {
      return repoValue;
    }
    return null;
  }

  private looksLikeUrl(value?: string | null): boolean {
    if (!value) {
      return false;
    }
    return /^https?:\/\//i.test(value);
  }

  private safeString(value: any): string | null {
    if (typeof value !== 'string') {
      return null;
    }
    const trimmed = value.trim();
    return trimmed.length ? trimmed : null;
  }
}
