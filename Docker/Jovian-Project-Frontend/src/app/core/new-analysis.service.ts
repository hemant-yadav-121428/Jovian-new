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
   * @param payload - The payload containing repo_URL, actor_id, scan_type, etc.
   * @returns Observable with the API response.
   */
  analyzeScan(payload: any): Observable<any> {
    const url = `${this.apiBaseUrl}/all`;
    return this.http.post(url, payload);
  }
}