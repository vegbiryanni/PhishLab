import { expect, test } from '@playwright/test';

const adminUsername = process.env.E2E_ADMIN_USERNAME ?? '';
const adminPassword = process.env.E2E_ADMIN_PASSWORD ?? '';

test.describe('unauthenticated access', () => {
  test('redirects a protected route to the sign-in page', async ({ page }) => {
    await page.goto('/investigations');

    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('heading', { name: /sign in to your workspace/i })).toBeVisible();
    await expect(page.getByLabel(/^username$/i)).toBeVisible();
    await expect(page.getByLabel(/^password$/i)).toBeVisible();
    await expect(page.getByRole('button', { name: /^sign in$/i })).toBeVisible();
  });

  test('does not render the workspace navigation before sign-in', async ({ page }) => {
    await page.goto('/');

    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('navigation', { name: /primary/i })).toHaveCount(0);
  });

  test('serves the backend health probe through the frontend proxy', async ({ request }) => {
    const response = await request.get('/api/v1/system/health');

    expect(response.ok()).toBeTruthy();
    expect(await response.json()).toMatchObject({ status: 'ok', database: 'ok' });
  });
});

test.describe('authenticated administrator journey', () => {
  test('signs in and reaches the security overview', async ({ page }) => {
    test.skip(!adminUsername || !adminPassword, 'Set E2E_ADMIN_USERNAME and E2E_ADMIN_PASSWORD to run this journey.');

    await page.goto('/login');
    await page.getByLabel(/^username$/i).fill(adminUsername);
    await page.getByLabel(/^password$/i).fill(adminPassword);
    await page.getByRole('button', { name: /^sign in$/i }).click();

    await expect(page).toHaveURL(/\/analysis$/);
    await expect(page.getByRole('heading', { name: /analyze a suspicious email/i })).toBeVisible();
    await page.getByRole('navigation', { name: /primary/i }).getByRole('link', { name: /security overview/i }).click();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole('heading', { name: /threat posture at a glance/i })).toBeVisible();

    const navigation = page.getByRole('navigation', { name: /primary/i });
    await expect(navigation.getByRole('link', { name: /security overview/i })).toBeVisible();
    await expect(navigation.getByRole('link', { name: /investigations/i })).toBeVisible();
    await expect(navigation.getByRole('link', { name: /campaign intelligence/i })).toBeVisible();
    await expect(navigation.getByRole('link', { name: /user & access/i })).toBeVisible();
    await expect(navigation.getByRole('link', { name: /settings/i })).toBeVisible();
  });

  test('opens the users administration page', async ({ page }) => {
    test.skip(!adminUsername || !adminPassword, 'Set E2E_ADMIN_USERNAME and E2E_ADMIN_PASSWORD to run this journey.');

    await page.goto('/login');
    await page.getByLabel(/^username$/i).fill(adminUsername);
    await page.getByLabel(/^password$/i).fill(adminPassword);
    await page.getByRole('button', { name: /^sign in$/i }).click();
    await expect(page).toHaveURL(/\/analysis$/);
    await expect(page.getByRole('heading', { name: /analyze a suspicious email/i })).toBeVisible();

    await page.getByRole('navigation', { name: /primary/i }).getByRole('link', { name: /user & access/i }).click();

    await expect(page).toHaveURL(/\/users$/);
    await expect(page.getByRole('heading', { name: /users & access/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /new user/i })).toBeVisible();
  });
});
