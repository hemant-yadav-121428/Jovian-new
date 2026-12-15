import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, throwError } from 'rxjs';
import { environment } from '../../environments/environment.prod';
import { clearSession, getToken } from './session';

/** Adds the Bearer token to API calls; on 401 ends the session and goes to login. */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const router = inject(Router);
  const isApiCall = req.url.startsWith(environment.apiUrl);
  const isAuthCall = /\/(Login|Register)$/.test(req.url);
  const token = getToken();

  const outgoing = token && isApiCall
    ? req.clone({ setHeaders: { Authorization: `Bearer ${token}` } })
    : req;

  return next(outgoing).pipe(
    catchError((err: HttpErrorResponse) => {
      if (err.status === 401 && isApiCall && !isAuthCall) {
        clearSession();
        router.navigate(['/login']);
      }
      return throwError(() => err);
    })
  );
};
