import { Component, Input, Output, EventEmitter, SimpleChanges } from '@angular/core';
import { ScanBadgeType, ScanInfo } from '../../interfaces/scan-info.model';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { HttpClient } from '@angular/common/http';
import { environment } from '../../../../environments/environment.prod';

@Component({
    selector: 'app-scan-table',
    imports: [NgFor, NgIf, NgClass, DatePipe, TitleCasePipe, RouterLink],
    templateUrl: './scan-table.component.html'
})
export class ScanTableComponent {
    constructor(private http: HttpClient) { }

    @Input() scans: any;
    sortDirection: 'asc' | 'desc' = 'asc';
    sortColumn = '';
    readonly badgeColorMap: Record<ScanBadgeType, string> = {
        'SAST': 'bg-purple-100 text-purple-800 border border-purple-200',
        'DAST': 'bg-indigo-100 text-indigo-800 border border-indigo-200',
        'TM': 'bg-emerald-100 text-emerald-800 border border-emerald-200',
        'SCA': 'bg-amber-100 text-amber-800 border border-amber-200'
    };

    getBadgeClass(type?: ScanBadgeType): string {
        if (!type) {
            return 'bg-slate-100 text-slate-700 border border-slate-200';
        }
        return this.badgeColorMap[type] || 'bg-slate-100 text-slate-700 border border-slate-200';
    }
    ngOnChanges(changes: SimpleChanges) { }

    /**
     * Links to our own API (e.g. SCA uploaded files) need the auth header, which a
     * plain <a href> can't send — fetch them as a blob and save instead.
     */
    openBadgeLink(event: MouseEvent, href: string) {
        if (!href.startsWith(environment.apiUrl)) {
            return; // external link (repo URL): let the browser open it
        }
        event.preventDefault();
        this.http.get(href, { responseType: 'blob', observe: 'response' }).subscribe({
            next: (resp) => {
                const disposition = resp.headers.get('Content-Disposition') || '';
                const match = /filename="?([^"]+)"?/.exec(disposition);
                const url = URL.createObjectURL(resp.body as Blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = match ? match[1] : 'download';
                a.click();
                URL.revokeObjectURL(url);
            },
            error: () => alert('Could not download the file.')
        });
    }


    sortBy(column: string) {
        // Map column names to actual data keys
        const keyMap: { [key: string]: string } = {
            scanDate: 'scanDate',
            name: 'name',
            repoName: 'repoName'
        };
        const key = keyMap[column] || column;

        if (this.sortColumn === column) {
            this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
        } else {
            this.sortColumn = column;
            this.sortDirection = 'asc';
        }

        this.scans.sort((a: any, b: any) => {
            const valA = a[key];
            const valB = b[key];
            if (key === 'scanDate') {
                const timeA = valA ? new Date(valA).getTime() : 0;
                const timeB = valB ? new Date(valB).getTime() : 0;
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

    setCurrentProjectId(info: any) {
        if (!info) return;
        if (info.sast_info && info.sast_info._id) {
            localStorage.setItem('currentSASTId', info.sast_info._id);
        }
        if (info.dast_info && info.dast_info._id) {
            localStorage.setItem('currentDASTId', info.dast_info._id);
        }
        if (info.tm_info && info.tm_info._id) {
            localStorage.setItem('currentThreatModelingId', info.tm_info._id);
        }
        if (info.sca_info && info.sca_info._id) {
            localStorage.setItem('currentSCAId', info.sca_info._id);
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
