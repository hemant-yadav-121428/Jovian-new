import { Component, Input, Output, EventEmitter, SimpleChanges } from '@angular/core';
import { ScanBadgeType, ScanInfo } from '../../interfaces/scan-info.model';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { RouterLink } from '@angular/router';

@Component({
    selector: 'app-scan-table',
    imports: [NgFor, NgIf, NgClass, DatePipe, TitleCasePipe, RouterLink],
    templateUrl: './scan-table.component.html'
})
export class ScanTableComponent {



    @Input() scans: any;
    sortDirection: 'asc' | 'desc' = 'asc';
    sortColumn = '';
    readonly badgeColorMap: Record<ScanBadgeType, string> = {
        'SAST': 'bg-purple-100 text-purple-800 border border-purple-200',
        'DAST': 'bg-indigo-100 text-indigo-800 border border-indigo-200',
        'Threat Modeling': 'bg-emerald-100 text-emerald-800 border border-emerald-200',
        'SCA': 'bg-amber-100 text-amber-800 border border-amber-200'
    };

    getBadgeClass(type?: ScanBadgeType): string {
        if (!type) {
            return 'bg-slate-100 text-slate-700 border border-slate-200';
        }
        return this.badgeColorMap[type] || 'bg-slate-100 text-slate-700 border border-slate-200';
    }
    ngOnChanges(changes: SimpleChanges) {
        if (changes['scans']) {
            console.log('Scans input changed:', this.scans);
        }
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
