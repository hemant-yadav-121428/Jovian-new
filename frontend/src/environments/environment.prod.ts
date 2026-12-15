export const environment = {
  production: true,
  // All browser traffic goes through core-api; SCA and DAST are reached via /api/sca and /api/dast.
  apiUrl: 'http://localhost:5166/api',
};
