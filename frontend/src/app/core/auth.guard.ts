import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { clearSession, hasValidSession } from './session';

/** Blocks the signed-in area unless there is an unexpired session. */
export const authGuard: CanActivateFn = () => {
  if (hasValidSession()) return true;
  clearSession();
  return inject(Router).createUrlTree(['/login']);
};
