import { expect, test } from '@playwright/test';

// Opt-in (LIVE=1): builds a real mixnet tunnel from this browser. The result
// holds this machine's address, so nothing here prints page text, takes a
// screenshot or keeps a trace; only the state and whether the addresses differ.

const redact = (s: string) => s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[ip]');

test.skip(!process.env.LIVE, 'set LIVE=1 to run the live mixnet check');

test('live check: two different addresses', async ({ page }) => {
  test.setTimeout(150_000);
  const problems: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') problems.push(redact(m.text()));
  });
  page.on('pageerror', (e) => problems.push(redact(e.message)));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`));
  });
  await page.goto('/');
  const live = page.getByTestId('live');
  const t0 = Date.now();
  await page.getByTestId('live-start').click();
  await expect(live).toHaveAttribute('data-state', /done|failed/, { timeout: 75_000 });
  const state = await live.getAttribute('data-state');
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  let summary = `state=${state} after ${secs} s`;
  if (state === 'done') {
    const r = page.getByTestId('live-result');
    summary += ` differ=${await r.getAttribute('data-differ')} mixnetOk=${await r.getAttribute('data-mixnet-ok')}`;
  } else {
    summary += ` error=${redact((await live.locator('.live-status code').first().textContent()) ?? '')}`;
  }
  console.log(`LIVE: ${summary}`);
  console.log(`LIVE console errors: ${JSON.stringify(problems)}`);
  expect(state).toBe('done');
  await expect(page.getByTestId('live-result')).toHaveAttribute('data-differ', 'true');
});
