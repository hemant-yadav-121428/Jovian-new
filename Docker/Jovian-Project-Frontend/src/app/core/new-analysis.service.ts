import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';

@Injectable()
export class NewAnalysisService {
  constructor(private http: HttpClient) {}

  private apiBaseUrl = `${environment.apiUrl}/Analysis`;

  /**
   * Start analysis by repository URL.
   * @param payload - The payload containing the repository URL.
   * @returns Observable with the API response.
   */
  analyzeByRepoURL(payload: { repo_URL: string }): Observable<any> {
    const url = `${this.apiBaseUrl}/by-repoURL`;
    return this.http.post(url, payload);
  }

  /**
   * Start analysis by uploaded ZIP file.
   * @param file - The ZIP file to upload.
   * @returns Observable with the API response.
   */
  analyzeByRepoZip(file: File): Observable<any> {
    const url = `${this.apiBaseUrl}/by-repoZip`;
    const formData = new FormData();
    formData.append('repoZip', file);
    return this.http.post(url, formData);
  }
}