import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable({ providedIn: 'root' })
export class ThreatService {
  private apiUrl = `${environment.apiUrl}/Threats`;

  constructor(private http: HttpClient) { }

  getThreatById(id: string): Observable<any> {
    return this.http.get(`${this.apiUrl}/${id}`);
  }

  updateThreat(id: string, data: any): Observable<any> {
    return this.http.patch(`${this.apiUrl}/update/${id}`, data);
  }

  getThreatDiagramsByInfoId(infoId: string): Observable<any> {
    return this.http.get<any>(`${this.apiUrl.replace('/Threats', '')}/Threat-diagram/${infoId}`);
  }
}