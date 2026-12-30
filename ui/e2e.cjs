const { chromium } = require('playwright');
const { spawn } = require('node:child_process');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = require('node:readline');

async function main() {
  const live = Boolean(process.env.TL_LIVE_URL) || (process.env.GITHUB_ACTIONS === 'true' && process.env.TL_WINDOWS_TEST === '1');
  const origin = process.env.TL_LIVE_URL || (live ? 'http://127.0.0.1:18765' : 'http://localhost');
  const python = live
    ? null
    : spawn(process.env.PYTHON || 'python', ['-u', '-m', 'tests.bridge'], {
        cwd: path.join(__dirname, '..'),
        stdio: ['pipe', 'pipe', 'inherit'],
      });
  const pending = new Map();
  let serial = 0;
  if (python) {
    read.createInterface({ input: python.stdout }).on('line', line => {
      const r = JSON.parse(line);
      pending.get(r.id)(r);
      pending.delete(r.id);
    });
  }

  const browser = await chromium.launch({ executablePath: process.env.TL_CHROMIUM || undefined });
  const page = await browser.newPage({ viewport: { width: 1440, height: 990 }, reducedMotion: 'reduce' });
  const failures = [];
  const consoleErrors = [];
  page.on('pageerror', err => {
    console.error('PAGEERROR:', err.message);
    failures.push(err.message);
  });
  page.on('console', msg => {
    if (msg.type() === 'error') {
      const txt = msg.text().slice(0, 180);
      console.log('console.error:', txt);
      consoleErrors.push(txt);
    }
  });

  if (python) {
    await page.route('**/*', async route => {
      const req = route.request();
      const url = new URL(req.url());
      if (url.origin !== origin) return route.abort();
      const q = {
        id: ++serial,
        path: url.pathname + url.search,
        method: req.method(),
        headers: await req.allHeaders(),
        data: req.postDataBuffer()?.toString('base64') || '',
      };
      const result = await new Promise(resolve => {
        pending.set(q.id, resolve);
        python.stdin.write(JSON.stringify(q) + '\n');
      });
      if (result.status >= 400) {
        console.log(q.method, q.path, result.status, Buffer.from(result.body, 'base64').toString().slice(0, 150));
      }
      await route.fulfill({
        status: result.status,
        headers: result.headers,
        body: Buffer.from(result.body, 'base64'),
      });
    });
  }

  const btn = name => page.getByRole('button', { name, exact: true });
  const text = t => page.getByText(t, { exact: true }).first();
  const nav = name => page.locator('nav button').filter({ hasText: name }).first().click();
  const snap = async name => {
    if (process.env.TL_SHOTS) {
      fs.mkdirSync(process.env.TL_SHOTS, { recursive: true });
      await page.screenshot({ path: path.join(process.env.TL_SHOTS, name + '.png'), fullPage: name === 'Overview' || name === 'MLAnalytics' });
    }
  };
  const idle = () => page.locator('.progress').waitFor({ state: 'hidden' });
  const note = 'Check this sign-in with the account owner.';
  const pass = 'only for isolated browser tests';
  const signin = async name => {
    await btn(name).waitFor();
    await idle();
    await page.locator('[name=name]').fill('analyst');
    await page.locator('[name=password]').fill(pass);
    await btn(name).click();
    await idle();
  };

  try {
    await page.goto(origin + '/', { timeout: 120000 });
    await signin('Create workspace');
    await btn('Load demo case').click();
    await text('Investigation overview').waitFor();
    await idle();
    assert.equal(await page.locator('.stat b').first().innerText(), '2,319');
    await page.waitForFunction(() => document.querySelectorAll('.recharts-area-curve').length > 0);
    await page.mouse.move(5, 5);
    await page.waitForTimeout(700);
    await snap('Overview');
    console.log('PASS 1: setup, synthetic import (2,319 events) and chart rendering');

    // Check all 9 responsive widths for zero horizontal overflow
    for (const width of [1920, 1440, 1280, 1024, 768, 430, 390, 375, 320]) {
      await page.setViewportSize({ width, height: 920 });
      await page.waitForTimeout(350);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
      if (overflow) {
        const offenders = await page.evaluate(() => [
          document.documentElement.scrollWidth,
          window.innerWidth,
          ...[...document.querySelectorAll('body *')]
            .filter(x => x.getBoundingClientRect().right > window.innerWidth + 1 && !x.closest('.scroll'))
            .slice(0, 8)
            .map(x => [x.tagName, x.getAttribute('class'), Math.round(x.getBoundingClientRect().right)]),
        ]);
        console.log('OVERFLOW at', width, offenders);
      }
      assert(!overflow, 'horizontal overflow at width ' + width);
      if (width === 390) await snap('Mobile');
    }
    await page.setViewportSize({ width: 1440, height: 990 });
    await page.waitForTimeout(250);
    console.log('PASS 2: all 9 responsive viewports (320px-1920px) overflow-free');

    // Test collapsible sidebar
    await page.getByLabel('Collapse sidebar').click();
    await page.waitForTimeout(250);
    await page.getByLabel('Expand sidebar').click();
    await page.waitForTimeout(250);

    // Chart interval drilldown -> Log Explorer
    await page.locator('.plot').click({ position: { x: 210, y: 90 } });
    await text('Log explorer').waitFor();
    assert((await page.locator('input[type=datetime-local]').first().inputValue()).length > 0);
    await nav('Overview');
    await page.getByLabel('Time resolution').selectOption('48');
    await page.locator('.levelList button').first().click();
    assert.equal(await page.getByLabel('Severity', { exact: true }).inputValue(), 'Critical');

    // Detail drawer: bookmark, note, disposition
    await page.locator('tbody tr').first().click();
    await btn('Bookmark').click();
    await btn('Remove bookmark').waitFor();
    await page.locator('textarea').fill(note);
    await btn('Save note').click();
    await text(note).waitFor();
    await page.getByLabel('Disposition').selectOption('Confirmed');
    await idle();
    await snap('Detail');
    await btn('Close details').click();

    // Notes module
    await nav('Notes');
    await text(note).waitFor();
    assert.equal(await page.locator('tbody tr').count(), 1);
    console.log('PASS 3: collapsible sidebar, filters, bookmarks, notes, disposition');

    // Visual Incident Timeline module
    await nav('Timeline');
    await text('Incident timeline').waitFor();
    assert((await page.locator('.railItem').count()) > 0);
    await snap('Timeline');

    // Relationships module
    await nav('Relationships');
    await page.locator('.network g').first().click();
    await text('Log explorer').waitFor();
    assert((await page.locator('tbody tr').count()) > 0);

    // Threat Findings module + Incident clusters + Model-only filter
    await nav('Findings');
    await text('Threat findings').waitFor();
    await snap('Findings');
    await page.locator('.compare button').last().click();
    assert.equal(await page.getByLabel('Event subset').inputValue(), 'Model only');

    // ML Analytics module
    await nav('ML Analytics');
    await text('Machine learning analytics').waitFor();
    await page.waitForTimeout(500);
    await snap('MLAnalytics');

    // Evidence Locker: verify, verify all, tags, compare, manifest
    await nav('Evidence');
    await btn('Verify').first().click();
    await text('Verified').waitFor();
    await idle();
    await btn('Verify all').click();
    await idle();
    await btn('Compare files').click();
    await idle();
    await snap('Evidence');
    const [dlMan] = await Promise.all([page.waitForEvent('download'), btn('Export manifest').click()]);
    assert((await dlMan.suggestedFilename()).endsWith('-manifest.json'));
    await idle();

    // Reports Center: PDF, JSON, CSV
    await nav('Reports');
    for (const f of ['PDF', 'JSON', 'CSV']) {
      const [dl] = await Promise.all([page.waitForEvent('download'), btn(f).click()]);
      assert((await dl.suggestedFilename()).endsWith('.' + f.toLowerCase()));
      assert(fs.statSync(await dl.path()).size > 500);
      if (f === 'PDF' && process.env.TL_SHOTS) await dl.saveAs(path.join(process.env.TL_SHOTS, 'CaseReport.pdf'));
      await idle();
    }
    console.log('PASS 4: timeline rail, graph, clusters, ML analytics, evidence compare, manifest & 3 exports');

    // Audit History & Settings modules
    await nav('Audit History');
    await text('Chain-of-custody audit').waitFor();
    await nav('Settings');
    await text('Settings & detection rules').waitFor();
    await text('Detection engine profile').waitFor();
    await page.waitForTimeout(300);
    await snap('Settings');

    // Case Management, close/reopen, multi-file upload, team, logout/login
    await nav('Notes');
    await btn('Close case').click();
    await btn('Reopen case').click();
    await idle();

    await nav('Cases');
    await text('Case management').waitFor();
    await btn('New case').click();
    await page.locator('[name=name]').fill('Imported files');
    await page.locator('input[type=file]').setInputFiles([
      {
        name: 'one.csv',
        mimeType: 'text/csv',
        buffer: Buffer.from('timestamp,ip,user,action,status\n1700000000,192.0.2.3,newuser,login,failed'),
      },
      {
        name: 'two.json',
        mimeType: 'application/json',
        buffer: Buffer.from('{"time":1700000002,"user":"newuser","action":"grant_admin"}'),
      },
    ]);
    await page.getByRole('checkbox').check();
    await btn('Analyze files').click();
    await page.locator('.meta').getByText('Imported files').waitFor();
    assert.equal(await page.locator('.stat b').first().innerText(), '2');
    await nav('Log Explorer');
    await page.getByLabel('Search events').fill('grant_admin');
    assert.equal(await page.locator('tbody tr').count(), 1);
    await page.getByLabel('Select case').selectOption({ index: 1 });
    await text('2,319').waitFor();

    await nav('Team');
    await page.locator('form [name=name]').fill('inspector');
    await page.locator('form [name=password]').fill(pass);
    await btn('Add account').click();
    await btn('Disable').click();
    await btn('Enable').waitFor();
    await idle();
    await page.getByTitle('Sign out').click();
    await signin('Sign in');
    await text('Investigation overview').waitFor();

    // Full 13-module x 9-viewport responsive matrix (117 overflow checks)
    const allModules = ['Overview', 'Cases', 'Log Explorer', 'Findings', 'Timeline', 'Relationships', 'ML Analytics', 'Evidence', 'Notes', 'Reports', 'Audit History', 'Team', 'Settings'];
    const viewports = [1920, 1440, 1280, 1024, 768, 430, 390, 375, 320];
    let checkedCells = 0;
    for (const mod of allModules) {
      await page.setViewportSize({ width: 1440, height: 920 });
      await nav(mod);
      await page.waitForTimeout(180);
      for (const width of viewports) {
        await page.setViewportSize({ width, height: 920 });
        await page.waitForTimeout(80);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
        if (overflow) {
          const offenders = await page.evaluate(() => [
            document.documentElement.scrollWidth,
            window.innerWidth,
            ...[...document.querySelectorAll('body *')]
              .filter(x => x.getBoundingClientRect().right > window.innerWidth + 1 && !x.closest('.scroll'))
              .slice(0, 6)
              .map(x => [x.tagName, x.getAttribute('class'), Math.round(x.getBoundingClientRect().right)]),
          ]);
          console.log('OVERFLOW', mod, width, offenders);
        }
        assert(!overflow, `horizontal overflow in ${mod} at ${width}px`);
        checkedCells++;
      }
    }
    await page.setViewportSize({ width: 1440, height: 990 });
    await nav('Overview');
    await page.waitForTimeout(200);
    console.log(`PASS 6: full 13x9 responsive matrix (${checkedCells} module-viewport checks, 0 overflows)`);

    assert.equal(failures.length, 0, 'Page errors: ' + failures.join('; '));
    assert.equal(consoleErrors.length, 0, 'Console errors: ' + consoleErrors.join('; '));
    console.log('PASS 5: all 13 modules, cases, upload, search, switch, team, logout/login, zero console errors');
  } catch (e) {
    await snap('Error');
    console.error((await page.locator('body').innerText()).slice(0, 740));
    throw e;
  } finally {
    await browser.close();
    python?.stdin.end();
  }
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
