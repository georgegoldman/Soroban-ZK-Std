import { expect, test } from '@playwright/test';
import { instructionCount } from './fixtures';

// Expected values come from data/mockProofConfigs.ts + utils/gasEstimators.ts.
const fmt = (n: number) => n.toLocaleString('en-US');

test.describe('gas calculator', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/tools/gas-calculator');
    await expect(page.getByRole('heading', { level: 1, name: 'Gas Estimator Tool' })).toBeVisible();
  });

  test('shows a default estimate for Groth16', async ({ page }) => {
    await expect(page.getByLabel('Proof System / Operation')).toHaveValue('Groth16');
    // 98,327,515 base + 1 public input * 69,140,000
    await expect(instructionCount(page)).toHaveText(fmt(167_467_515));
    await expect(page.getByText('Warnings')).toHaveCount(0);
    await expect(page.getByTestId('instruction-cap-percent')).toContainText(
      '41.87% of 400M Soroban tx instruction cap',
    );
  });

  test('recomputes when inputs change', async ({ page }) => {
    await page.getByLabel('Public Inputs').fill('3');
    await expect(instructionCount(page)).toHaveText(fmt(305_747_515));
    await expect(page.getByText('High', { exact: true })).toBeVisible();

    await page.getByLabel('Iteration Count').fill('2');
    await expect(instructionCount(page)).toHaveText(fmt(611_495_030));
    await expect(page.getByText('Extreme', { exact: true })).toBeVisible();
  });

  test('switching proof type shows type-specific inputs', async ({ page }) => {
    await expect(page.getByLabel('Depth / Rounds')).toHaveCount(0);
    await page.getByLabel('Proof System / Operation').selectOption('Poseidon Hash');
    await expect(page.getByLabel('Depth / Rounds')).toBeVisible();
    // 1,007,753 base + 1 * 1,007,000 per input + 8 rounds * 125,969.125
    await expect(instructionCount(page)).toHaveText(fmt(3_022_506));
    await expect(page.getByText('Low', { exact: true })).toBeVisible();

    await page.getByLabel('Proof System / Operation').selectOption('Custom Verification');
    await expect(page.getByLabel('Constraints')).toBeVisible();
    await expect(page.getByLabel('Depth / Rounds')).toHaveCount(0);
  });

  test('warns about oversized proofs and excessive public inputs', async ({ page }) => {
    await page.getByLabel('Proof Size (bytes)').fill('5000');
    await expect(page.getByText('Proof size is larger than 4KB')).toBeVisible();

    await page.getByLabel('Public Inputs').fill('101');
    await expect(page.getByText('High number of public inputs')).toBeVisible();
  });

  test('flags estimates past the extreme threshold', async ({ page }) => {
    await page.getByLabel('Proof System / Operation').selectOption('Pairing Check');
    await page.getByLabel('Public Inputs').fill('60');
    // 60 pairings * 7,331,878.75
    await expect(instructionCount(page)).toHaveText(fmt(439_912_725));
    await expect(page.getByText('Extreme', { exact: true })).toBeVisible();
    await expect(page.getByText('May hit Soroban resource limits')).toBeVisible();
  });

  test('syncs form inputs to shareable URL query parameters', async ({ page }) => {
    await page.goto('/tools/gas-calculator?proof=Groth16&inputs=4');
    await expect(page.getByLabel('Public Inputs')).toHaveValue('4');
    await expect(instructionCount(page)).toHaveText(fmt(374_887_515));

    await page.getByLabel('Public Inputs').fill('5');
    await expect(page).toHaveURL(/\/tools\/gas-calculator\?proof=Groth16&inputs=5/);
  });
});
