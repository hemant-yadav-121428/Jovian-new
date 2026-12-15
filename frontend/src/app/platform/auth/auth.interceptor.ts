import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, switchMap, throwError } from 'rxjs';

import { API } from '../api/api.service';
import { AuthService } from './auth.service';

/** Platform API calls: on 401, refresh the session once and retry; if that fails, go to login. */
export const platformAuthInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith(API)) return next(req);
  const auth = inject(AuthService);
  const router = inject(Router);
  // These must not trigger a refresh (a 401 from them is the real answer). /auth/me is NOT here:
  // an expired access token on page load must be renewed silently, not sent to the login page.
  const isAuthCall = /\/auth\/(login|register|refresh|logout)$/.test(req.url);
  const request = req.clone({ withCredentials: true });

  return next(request).pipe(
    catchError((err: HttpErrorResponse) => {
      if (err.status !== 401 || isAuthCall) return throwError(() => err);
      return auth.refresh().pipe(
        switchMap((ok) => {
          if (ok) return next(request);
          auth.clear();
          // /auth/me runs inside the route guard, which redirects with the page being opened.
          // router.url would still be the previous page ("/" on a fresh load) and lose it.
          if (!req.url.endsWith('/auth/me')) {
            router.navigate(['/app/login'], { queryParams: { next: router.url } });
          }
          return throwError(() => err);
        }),
      );
    }),
  );
};
