import { Component, Input, Output, EventEmitter } from '@angular/core';

@Component({
    selector: 'app-scan-table',
    templateUrl: './scan-table.component.html'
})
export class ScanTableComponent {
    @Input() scans: any[] = [];
    @Input() sortColumn = '';
    @Input() sortDirection = '';
    @Input() section = '';
    @Output() sortBy = new EventEmitter<string>();
    @Output() viewReport = new EventEmitter<any>();

    handleSort(column: string) {
        this.sortBy.emit(column);
    }

    handleViewReport(scan: any) {
        this.viewReport.emit(scan);
    }
}
