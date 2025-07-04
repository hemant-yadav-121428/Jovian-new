import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable()
export class NewAnalysisService {
  constructor(private http: HttpClient) { }

  private apiBaseUrl = `${environment.apiUrl}/analysis`;

  /**
   * Start analysis by repository URL.
   * @param payload - The payload containing the repository URL and actorId.
   * @returns Observable with the API response.
   */
  // analyzeThreatmodlingByRepoURL(payload: { repo_URL: string, actor_id: string }): Observable<any> {
  //   console.log(`Starting analysis for URL: ${payload.repo_URL} with actor ID: ${payload.actor_id}`);

  //   const url = `${this.apiBaseUrl}/threat-modling/by-repoURL`;
  //   return this.http.post(url, payload);
  // }

  analyzeThreatmodlingByRepoURL(payload: { repo_URL: string, actor_id: string }): Observable<any> {
    console.log(`Starting analysis for URL: ${payload.repo_URL} with actor ID: ${payload.actor_id}`);

    const url = `${this.apiBaseUrl}/threat-modling/by-repoURL`;
    return this.http.post(url, payload);
  }

  /**
   * Start analysis by uploaded ZIP file.
   * @param payload - The payload containing the ZIP file and actorId.
   * @returns Observable with the API response.
   */
  analyzeThreatmodlingByRepoZip(payload: { file: File, actor_id: string }): Observable<any> {
    const url = `${this.apiBaseUrl}/threat-modling/by-repoZip`;
    const formData = new FormData();
    formData.append('repoZip', payload.file);
    formData.append('actor_id', payload.actor_id);
    return this.http.post(url, formData);
  }

  // /**
  //  * Start analysis by repository URL.
  //  * @param payload - The payload containing the repository URL and actorId.
  //  * @returns Observable with the API response.
  //  */
  // analyzeSASTByRepoURL(payload: { repo_URL: string, actor_id: string }): Observable<any> {
  //   console.log(`Starting analysis for URL: ${payload.repo_URL} with actor ID: ${payload.actor_id}`);

  //   const url = `${this.apiBaseUrl}/sast/by-repoURL`;
  //   return this.http.post(url, payload);
  // }

  // /**
  //  * Start analysis by uploaded ZIP file.
  //  * @param payload - The payload containing the ZIP file and actorId.
  //  * @returns Observable with the API response.
  //  */
  // analyzeSASTByRepoZip(payload: { file: File, actor_id: string }): Observable<any> {
  //   const url = `${this.apiBaseUrl}/sast/by-repoZip`;
  //   const formData = new FormData();
  //   formData.append('repoZip', payload.file);
  //   formData.append('actor_id', payload.actor_id);
  //   return this.http.post(url, formData);
  // }
}