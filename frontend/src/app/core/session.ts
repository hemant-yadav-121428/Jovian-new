/** Helpers for the locally stored login session. */
export function getToken(): string | null {
  return localStorage.getItem('token');
}

/** True when a token exists and its `exp` claim is still in the future. */
export function hasValidSession(): boolean {
  const token = getToken();
  if (!token) return false;
  try {
    const payload = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return typeof payload.exp === 'number' && payload.exp * 1000 > Date.now();
  } catch {
    return false;
  }
}

export function clearSession(): void {
  localStorage.clear();
}
