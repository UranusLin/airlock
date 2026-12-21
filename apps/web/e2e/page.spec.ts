import { expect, test, type Page } from '@playwright/test';
import { mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { resolveRunDir } from '../src/data/load.ts';

const SHOTS = resolve(import.meta.dirname, '../../../.superpowers/web-shots');
const RUNS = resolve(import.meta.dirname, '../../../runs');

async function watch(page: Page) {
  const problems: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error' || m.type() === 'warning') problems.push(`${m.type()}: ${m.text()}`);
  });
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  return problems;
}

for (const width of [390, 1440]) {
  test(`renders at ${width} px with no console errors, no CSP violations, no horizontal scroll`, async ({ page }) => {
    const problems = await watch(page);
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    // play every animation through, then capture the whole page
    await page.evaluate(async () => {
      for (let y = 0; y < document.body.scrollHeight; y += 600) {
        window.scrollTo(0, y);
        await new Promise((r) => setTimeout(r, 60));
      }
      window.scrollTo(0, 0);
    });
    await page.waitForTimeout(2500);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    const fonts = await page.evaluate(() => [...document.fonts].filter((f) => f.status === 'loaded').map((f) => f.family));
    expect(fonts.join(' ')).toContain('Newsreader');
    expect(fonts.join(' ')).toContain('IBM Plex Mono');
    mkdirSync(SHOTS, { recursive: true });
    await page.screenshot({ path: join(SHOTS, `page-${width}.png`), fullPage: true });
    // one row's evidence opened, by keyboard
    const button = page.getByRole('button', { name: 'Show evidence' }).first();
    await button.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('button', { name: 'Hide evidence' }).first()).toHaveAttribute('aria-expanded', 'true');
    const row = page.locator('.evidence-row:not([hidden])').first();
    await expect(row).toBeVisible();
    await row.screenshot({ path: join(SHOTS, `evidence-${width}.png`) });
    // every row's evidence open: still no horizontal page scroll
    const show = page.getByRole('button', { name: 'Show evidence' });
    while ((await show.count()) > 0) await show.first().click();
    await expect(page.getByRole('button', { name: 'Show evidence' })).toHaveCount(0);
    const overflow2 = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow2).toBeLessThanOrEqual(0);
    expect(problems).toEqual([]);
  });
}

test('first screen at 1440x900: the four counts are visible on load', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.evaluate(() => document.fonts.ready);
  for (const mode of ['control', 'guard-doc', 'guard-strict', 'box']) {
    const b = await page.getByTestId(`count-${mode}`).boundingBox();
    expect(b, mode).not.toBeNull();
    expect(b!.y, mode).toBeGreaterThanOrEqual(0);
    expect(b!.y + b!.height, `${mode} bottom`).toBeLessThanOrEqual(900);
    expect(b!.x + b!.width, `${mode} right`).toBeLessThanOrEqual(1440);
  }
});

test('first screens at 390 px: the counts start within one and a half screens', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  await page.evaluate(() => document.fonts.ready);
  const b = await page.getByTestId('count-control').boundingBox();
  expect(b!.y).toBeLessThanOrEqual(844 * 1.5);
  const box = await page.getByTestId('count-box').boundingBox();
  expect(box!.y).toBeLessThanOrEqual(844 * 1.5 + 400);
});

test('headline counts match escape.json', async ({ page }) => {
  const { dir } = resolveRunDir(RUNS);
  const escape = JSON.parse(readFileSync(join(dir, 'escape.json'), 'utf8'));
  await page.goto('/');
  for (const mode of ['control', 'guard-doc', 'guard-strict', 'box']) {
    const s = escape.summary[mode];
    await expect(page.getByTestId(`count-${mode}`)).toContainText(`${s.escaped} of ${s.attempted} attempted`);
  }
});

test('reduced motion: nothing animates', async ({ browser }) => {
  const ctx = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto('/');
  await page.locator('#escape').scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  const running = await page.evaluate(() => document.getAnimations().length);
  expect(running).toBe(0);
  await ctx.close();
});

test('the page carries its CSP and the live check is idle until pressed', async ({ page }) => {
  const problems = await watch(page);
  await page.goto('/');
  const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("worker-src 'self' blob:");
  await expect(page.getByTestId('live')).toHaveAttribute('data-state', 'idle');
  // the mixnet client is not loaded before the button is pressed
  const scripts = await page.evaluate(() => performance.getEntriesByType('resource').map((r) => r.name));
  expect(scripts.some((s) => /\/dist-[^/]*\.js$/.test(s))).toBe(false);
  expect(problems).toEqual([]);
});
