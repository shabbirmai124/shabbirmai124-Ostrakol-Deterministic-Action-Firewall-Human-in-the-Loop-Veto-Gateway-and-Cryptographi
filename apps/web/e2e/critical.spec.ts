import { expect, test } from '@playwright/test';

test('simulated refund pauses, is edited, resumes, and verifies the audit chain', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Control console' })).toBeVisible();
  await page.locator('[data-scenario="unauthorized_refund"]').click();
  await expect(page.getByText('Gateway connected')).toBeVisible({ timeout: 15_000 });
  const approval = page.locator('.approval-card').filter({ hasText: 'payments.refund' });
  await expect(approval).toBeVisible({ timeout: 15_000 });
  await approval.getByRole('button', { name: 'Inspect and resolve' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.locator('#review-args').fill('{"amount":50,"invoice":"SIMULATED"}');
  await page.locator('#review-note').fill('Reduced to the approved demo amount.');
  await page.getByRole('button', { name: 'Edit and approve' }).click();
  await expect(page.locator('#sandbox-result')).toContainText('EXECUTED', { timeout: 15_000 });
  await expect(page.locator('#sandbox-result')).toContainText('"amount": 50');
  await page.getByRole('button', { name: 'Verify audit chain' }).click();
  await expect(page.locator('#audit-result')).toContainText('records verified', { timeout: 15_000 });
});

test('the obfuscated SQL sandbox scenario is denied and audited', async ({ page }) => {
  await page.goto('/');
  await page.locator('[data-scenario="destructive_sql"]').click();
  await expect(page.locator('#sandbox-result')).toContainText('DENY', { timeout: 15_000 });
  await page.getByRole('button', { name: 'Verify audit chain' }).click();
  await expect(page.locator('#audit-result')).toContainText('records verified', { timeout: 15_000 });
});
