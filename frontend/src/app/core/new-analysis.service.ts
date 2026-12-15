import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable()
export class NewAnalysisService {
  constructor(private http: HttpClient) { }

  private apiBaseUrl = `${environment.apiUrl}/analysis`;

  /**
   * Unified scan analysis function for all scan types.
   * Accepts FormData (for file pass-through) or plain JSON.
   */
  analyzeScan(payload: any | FormData): Observable<any> {
    const url = `${this.apiBaseUrl}/all`;
    // HttpClient will automatically set correct headers for FormData.
    return this.http.post(url, payload);
  }
}
