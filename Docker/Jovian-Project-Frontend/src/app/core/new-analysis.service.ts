import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

// @Injectable()
// export class NewAnalysisService {
//   constructor(private http: HttpClient) { }

//   private apiBaseUrl = `${environment.apiUrl}/analysis`;
//   private dastApiUrl = `${environment.dastapiUrl}/scan`;

//   /**
//    * Unified scan analysis function for all scan types.
//    * @param payload - The payload containing repo_URL, actor_id, scan_type, etc.
//    * @returns Observable with the API response.
//    */
//   analyzeScan(payload: any): Observable<any> {
//     // If DAST only (scan_type contains only 'dast'), call DAST API
//     if (
//       Array.isArray(payload.scan_type) &&
//       payload.scan_type.length === 1 &&
//       payload.scan_type[0] === 'dast'
//     ) 
//     {
//       // DAST expects { url: string }
//       return this.http.post(`${environment.dastapiUrl}/dast`, { url: payload.dast_url });
//     }
//     // // If SCA only (scan_type contains only 'sca'), call SCA API
//     // if (
//     //   Array.isArray(payload.scan_type) &&
//     //   payload.scan_type.length === 1 &&
//     //   payload.scan_type[0] === 'sca'
//     // ) 
//     // {
//     //   // SCA expects { projectId: string }
//     //   return this.http.post(`${environment.scaapiUrl}/sca`, { projectId: payload.projectId });
//     // }
//     // Otherwise, call the main analysis API
//     const url = `${this.apiBaseUrl}/all`;
//     return this.http.post(url, payload);
//   }
// }


// {
//   repo_URL: string,           // The repository URL entered by the user
//   actor_id: string,           // The actorId from localStorage
//   scan_type: string[],        // Array of selected scan types, e.g., ['sast', 'dast', 'sca', 'threat_modeling']
//   dast_url?: string           // (Optional) The Website URL for DAST, only present if DAST is selected
// }


@Injectable()
export class NewAnalysisService {
  constructor(private http: HttpClient) { }

  private apiBaseUrl = `${environment.apiUrl}/analysis`;
  private dastApiUrl = `${environment.dastapiUrl}/scan`;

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