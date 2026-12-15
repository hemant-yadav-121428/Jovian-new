import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable({ providedIn: 'root' })
export class InfoService {
    private apiUrl = `${environment.apiUrl}/Infoes`;

    constructor(private http: HttpClient) { }

    getThreatDetails(infoId: string): Observable<any> {
        return this.http.get(`${this.apiUrl}/threat-details/${infoId}`);
    }

    getInfoByActor(actorId: string): Observable<any> {
        return this.http.get<any>(`${environment.apiUrl}/Infoes/by-actor/${actorId}`);
    }

    getInfoScanByActor(actorId: string): Observable<any> {
        return this.http.get<any>(`${environment.apiUrl}/InfoScan/by-actor/${actorId}`);
    }
}