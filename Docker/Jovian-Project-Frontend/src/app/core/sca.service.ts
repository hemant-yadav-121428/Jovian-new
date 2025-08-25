import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable({ providedIn: 'root' })
export class ScaService {
    private apiUrl = `${environment.apiUrl}/sca`;

    constructor(private http: HttpClient) { }

    // Upload file
    uploadFile(file: File): Observable<any> {
        const formData = new FormData();
        formData.append('file', file);
        return this.http.post(`${this.apiUrl}/upload`, formData);
    }

    // Fetch report by file_id
    getReportById(fileId: string): Observable<any> {
        return this.http.get(`${this.apiUrl}/report/${fileId}`);
    }
}
