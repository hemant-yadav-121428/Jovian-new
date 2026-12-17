import { Page, expect, test } from '@playwright/test';

/** Unique test account per run (local dev / CI database only). */
function newUser(prefix = 'e2e') {
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  return { email: `${prefix}-${id}@example.com`, password: `E2e-${id}-pass` };
}

async function register(page: Page, user: { email: string; password: string }) {
  await page.goto('/app/register');
  await expect(page.getByRole('heading', { name: 'Create your account' })).toBeVisible();
  await page.getByLabel('Email').fill(user.email);
  await page.getByLabel('Password').fill(user.password);
  await page.getByRole('button', { name: 'Create account' }).click();
}

test('signed-out visitors are sent to sign in; wrong passwords are refused', async ({ page }) => {
  await page.goto('/app/projects');
  await expect(page).toHaveURL(/\/app\/login\?next=%2Fapp%2Fprojects/);

  const user = newUser();
  await register(page, user);
  await expect(page.getByRole('heading', { name: 'Projects' })).toBeVisible();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/app\/login/);

  await page.getByLabel('Email').fill(user.email);
  await page.getByLabel('Password').fill('definitely-wrong');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toContainText('Invalid email or password');

  await page.getByLabel('Password').fill(user.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Projects' })).toBeVisible();
});

test('project → demo scan → findings → triage → overview → CSV export', async ({ page }) => {
  await register(page, newUser());
  await page.getByRole('button', { name: 'New project' }).click();
  await page.getByLabel('Name', { exact: true }).fill('E2E shop');
  await page.getByRole('button', { name: 'Create project' }).click();
  await expect(page.getByRole('heading', { name: 'E2E shop' })).toBeVisible();

  // A new project has no results: the overview says to start a scan (scans are always started by hand).
  await expect(page.getByText('Start by running a scan')).toBeVisible();
  await page.screenshot({ path: 'test-results/overview-no-scans.png' });
  await page.getByRole('link', { name: 'Start a scan' }).click();

  // Scan: the button opens the New scan form directly
  await expect(page.getByRole('heading', { name: 'New scan' })).toBeVisible();
  await page.getByRole('radio', { name: /^Demo/ }).check();
  await page.getByRole('button', { name: 'Start scan' }).click();
  const issues = page.getByRole('link', { name: /^3 issues/ });
  await expect(issues).toBeVisible();

  // Findings: most severe first, drawer, triage with validation
  await issues.click();
  await expect(page.getByRole('row')).toHaveCount(4); // header + 3 issues
  await page.getByText('Vulnerable dependency: examplelib').click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText('Upgrade examplelib to 1.0.1 or later.')).toBeVisible();
  await drawer.getByLabel('Status').selectOption('false_positive');
  await drawer.getByRole('button', { name: 'Save' }).click();
  await expect(drawer.getByRole('alert')).toContainText('reason');
  await drawer.getByLabel(/Reason/).fill('Test package, never deployed');
  await drawer.getByRole('button', { name: 'Save' }).click();
  await expect(drawer.getByRole('status')).toContainText('Saved');
  await drawer.getByRole('button', { name: 'Close' }).click();

  // Overview reflects the triage; the trend chart is there
  await page.getByRole('link', { name: 'Overview', exact: true }).click();
  const openCount = page.getByText('Open issues', { exact: true }).locator('xpath=following-sibling::*[1]');
  await expect(openCount).toHaveText('2');
  await expect(page.getByText('Start by running a scan')).toHaveCount(0); // overlay gone once there are results
  await expect(page.getByRole('img', { name: /Open issues per week/ })).toBeVisible();

  // Export
  await page.getByRole('link', { name: 'Findings', exact: true }).click();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'CSV' }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^jovian-E2E-shop-\d{8}\.csv$/);
});

test('team invite link is accepted by a new account', async ({ page, browser }) => {
  await register(page, newUser('owner'));
  await page.getByRole('link', { name: 'Team' }).click();
  const invitee = newUser('invitee');
  await page.getByLabel('Invite by email').fill(invitee.email);
  await page.getByRole('button', { name: 'Create invite link' }).click();
  const link = await page.getByLabel('Invite link').inputValue();
  expect(link).toContain('/app/invite?token=inv_');

  // The invitee opens the link in their own browser, creates an account, and lands back on the invite.
  const other = await browser.newContext();
  const theirs = await other.newPage();
  await theirs.goto(link);
  await expect(theirs).toHaveURL(/\/app\/login\?next=/);
  await theirs.getByRole('link', { name: 'Create an account' }).click();
  // The form resets when it switches to "register": wait for it before typing.
  await expect(theirs.getByRole('heading', { name: 'Create your account' })).toBeVisible();
  await theirs.getByLabel('Email').fill(invitee.email);
  await theirs.getByLabel('Password').fill(invitee.password);
  await theirs.getByRole('button', { name: 'Create account' }).click();
  await expect(theirs.getByText(/You joined/)).toBeVisible();
  await other.close();

  await page.reload();
  await expect(page.getByText(invitee.email)).toBeVisible();
});

test('domains show how to prove ownership', async ({ page }) => {
  await register(page, newUser());
  await page.getByRole('link', { name: 'Domains' }).click();
  await page.getByLabel('Add a domain').fill('staging.example.com');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('_jovian-challenge.staging.example.com', { exact: true })).toBeVisible();
  await expect(page.getByText('Not verified')).toBeVisible();
});
