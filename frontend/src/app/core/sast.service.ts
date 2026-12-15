import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable({ providedIn: 'root' })
export class SASTService {
  private apiUrl = `${environment.apiUrl}/sast`;

  constructor(private http: HttpClient) { }

  getSastById(info_id: string): Observable<any> {
    return this.http.get(`${this.apiUrl}/by-info/${info_id}`);
  }

  // updateSast(info_id: string, sast: any): Observable<any> {
  //   return this.http.put(`${this.apiUrl}/${info_id}`, sast);
  // }
  updateSastReport(info_id: string, sast: any): Observable<any> {
    return this.http.patch(`${this.apiUrl}/update/comment/${info_id}`, sast);
  }

}