import { Component, Input, Output, EventEmitter } from '@angular/core';
import { ScanInfo } from '../../interfaces/scan-info.model';
import { DatePipe, NgClass, NgFor, NgIf, TitleCasePipe } from '@angular/common';
import { RouterLink } from '@angular/router';

@Component({
    selector: 'app-scan-table',
    imports: [NgFor, NgIf, NgClass, DatePipe, TitleCasePipe, RouterLink],
    templateUrl: './scan-table.component.html'
})
export class ScanTableComponent {



    @Input() scans: ScanInfo[] = [];
    sortDirection: 'asc' | 'desc' = 'asc';
    sortColumn = '';


    sortBy(column: string) {
        if (this.sortColumn === column) {
            this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
        } else {
            this.sortColumn = column;
            this.sortDirection = 'asc';
        }

        // Choose which array to sort based on the active section
        // const arrayToSort = this.activeSection === 'completed' ? this.completedScans : this.ongoingScans;

        this.scans.sort((a, b) => {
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

    setCurrentProjectId(id: string) {
        localStorage.setItem('currentProjectId', id);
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
