import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment.prod';


@Injectable({
  providedIn: 'root',
})
export class AuthService {
  constructor(private http: HttpClient) { }

  login(email: string, password: string): Observable<any> {
    const url = `${environment.apiUrl}/Login`;
    return this.http.post(url, { email, password });
  }

  register(email: string, password: string): Observable<any> {
    const url = `${environment.apiUrl}/Register`;
    return this.http.post(url, { email, password });
  }
}