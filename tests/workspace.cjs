'use strict';
// Deterministic UI/API integration: offline capture and mocked active investigation.
// Install Playwright separately; this test never sends active probes to the Internet.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');

async function main() {
  const directory = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'pkt-workspace-'));
  const capture = Buffer.alloc(24 + 16 + 54);
  capture.writeUInt32LE(0xa1b23c4d, 0);
  capture.writeUInt16LE(2, 4);
  capture.writeUInt16LE(4, 6);
  capture.writeUInt32LE(256, 16);
  capture.writeUInt32LE(1, 20);
  capture.writeUInt32LE(1799999999, 24);
  capture.writeUInt32LE(123456789, 28);
  capture.writeUInt32LE(54, 32);
  capture.writeUInt32LE(54, 36);
  const frame = capture.subarray(40);
  frame.writeUInt16BE(0x0800, 12);
  frame[14] = 0x45;
  frame.writeUInt16BE(40, 16);
  frame[23] = 6;
  frame.set([192, 0, 2, 1], 26);
  frame.set([198, 51, 100, 1], 30);
  frame.writeUInt16BE(40000, 34);
  frame.writeUInt16BE(443, 36);
  frame[46] = 0x50;
  frame[47] = 0x02;
  const filename = path.join(directory, 'fixture.pcap');
  await fs.writeFile(filename, capture);
  const app = spawn(process.env.PKT_BINARY || './target/debug/pkt', [
    '--read', filename, '--web', '--port', '0',
    '--archive-dir', path.join(directory, 'reports'),
  ], {stdio: ['ignore', 'ignore', 'pipe']});
  const exited = new Promise(resolve => app.once('exit', resolve));
  let browser;
  try {
    const url = await new Promise((resolve, reject) => {
      let output = '';
      app.stderr.on('data', chunk => {
        output += chunk;
        const match = output.match(/pkt web: (http:\/\/[^\s]+)/);
        if (match) resolve(match[1]);
      });
      app.once('exit', code => reject(new Error(`App exited ${code}: ${output}`)));
      setTimeout(() => reject(new Error(`Startup timeout: ${output}`)), 10000).unref();
    });
    browser = await chromium.launch({
      headless: true,
      ...(process.env.PKT_CHROME ? {executablePath: process.env.PKT_CHROME} : {}),
    });
    const page = await browser.newPage({viewport: {width: 1440, height: 1000}});
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(url);
    await page.waitForFunction(() => document.querySelectorAll('#packets tr').length === 1);
    await page.locator('#packets tr').click();
    assert.match(await page.locator('#layers').innerText(), /1799999999123456789/);
    const downloadReady = page.waitForEvent('download');
    await page.locator('#export-pcap').click();
    const download = await downloadReady;
    const exported = await fs.readFile(await download.path());
    assert(exported.subarray(40).equals(frame), 'PCAP exports exact retained frame bytes');
    await page.locator('.sidebar [data-view=flows]').click();
    await page.waitForFunction(() => document.querySelectorAll('#flows tr').length === 1);
    await page.locator('#flows tr').click();
    assert.match(await page.locator('#session-details').innerText(), /evidence_caveat/);
    await page.getByRole('button', {name: 'View retained session packets'}).click();
    assert.equal(await page.locator('#packets tr').count(), 1);
    await page.locator('.sidebar [data-view=traces]').click();
    const report = {
      investigation_id: 'a'.repeat(32), domain: 'example.com', target: '198.51.100.1',
      addresses: ['198.51.100.1'], elapsed_ms: 12, request_error: null, route_error: null,
      stages: ['DNS', 'TCP', 'TCP', 'TLS', 'First byte', 'HTTP',
        'DNS', 'TCP', 'TLS', 'First byte', 'HTTP'].map((name, index) => ({
          name, ok: index !== 1, ms: index + 1, detail: '<img src=x onerror=alert(1)>',
          fields: name === 'HTTP' ? [['Request', 'GET / HTTP/1.1']] : [],
        })),
      hops: [], route_note: 'Synthetic test fixture, no probes sent', route_fields: [],
      request: {url: 'https://example.com/path?token=redact', method: 'GET',
        options: {max_redirects: 1}, note: 'Mocked redirect/fallback UI test'},
      redirects: [
        {index: 0, url: 'https://example.com/path', method: 'GET', status: 301},
        {index: 1, url: 'https://example.com/finish', method: 'GET', status: 200},
      ],
      connection_attempts: [
        {leg: 0, transport: 'TCP', remote_addr: '192.0.2.1:443', connected: false, phase: 'TCP'},
        {leg: 0, transport: 'TCP', remote_addr: '198.51.100.1:443', connected: true, phase: 'complete'},
        {leg: 1, transport: 'TCP', remote_addr: '198.51.100.1:443', connected: true, phase: 'complete'},
      ],
      correlation: {packet_ids: [1, ...Array.from({length: 100}, (_, i) => i + 1000)],
        attempts: [{local: '192.0.2.1:50000', remote: '198.51.100.1:443'},
          {local: '192.0.2.1:50001', remote: '198.51.100.1:443'}],
        evidence_incomplete: true, kernel_dropped: 3, scope: 'Mocked UI selection fixture only'},
    };
    const submitted = [];
    await page.route('**/api/trace', route => {
      submitted.push(route.request().postDataJSON());
      return route.fulfill({json: report});
    });
    await page.locator('#domain').fill('https://example.com/path');
    await page.locator('#request-method').selectOption('GET');
    await page.locator('#redirect-limit').fill('1');
    await page.locator('#run-trace').click();
    await page.waitForFunction(() => document.querySelector('#trace-history').children.length === 1);
    assert.equal(submitted[0].method, 'GET');
    assert.equal(submitted[0].max_redirects, 1);
    assert.equal(await page.locator('#trace-result img').count(), 0, 'Evidence uses safe text rendering');
    assert.match(await page.locator('#correlation-summary').innerText(),
      /101 retained matched packets.*2 socket\/time windows.*Incomplete or unavailable evidence.*3 kernel drops/);
    assert.equal(await page.locator('#correlation-details').evaluate(element => element.open), false);
    assert.equal(await page.locator('#correlation-details .technical-fields').isVisible(), false);
    assert((await page.locator('#trace-result .trace-grid').boundingBox()).y
      - (await page.locator('#trace-result').boundingBox()).y < 650,
    'Collapsed correlation keeps the timeline near the report summary despite many packet IDs');
    await page.locator('#correlation-details > summary').click();
    assert.match(await page.locator('#correlation-details').innerText(), /1099/);
    await page.locator('#correlation-details > summary').click();
    await page.getByRole('button', {name: 'View socket/time-matched packets'}).click();
    await page.locator('#layers').getByRole('button', {name: 'Open matched investigation: example.com'}).click();
    const reportDownloadReady = page.waitForEvent('download');
    await page.getByRole('button', {name: 'Export trace JSON', exact: true}).click();
    const reportDownload = await reportDownloadReady;
    const redacted = JSON.parse(await fs.readFile(await reportDownload.path(), 'utf8'));
    assert(!JSON.stringify(redacted).includes('token=redact'), 'Current exports use server redaction');
    assert.equal(redacted.correlation, undefined, 'Exported packet IDs are historical, not reusable');
    assert.deepEqual(redacted.stages, report.stages, 'Current export preserves every repeated phase');
    await page.getByRole('button', {name: 'Save report', exact: true}).click();
    await page.waitForFunction(() => document.querySelector('#archive-status').textContent.startsWith('Report saved'));
    await page.locator('#saved-reports > span > button').first().click();
    await page.waitForFunction(() => document.querySelector('#trace-result').textContent.includes('Historical/imported report'));
    assert.equal(await page.locator('#trace-result [data-stage]').count(), report.stages.length);
    assert.match(await page.locator('#trace-result [data-stage=HTTP]').nth(1).innerText(), /occurrence 2/);
    assert(await page.getByRole('button', {name: 'View socket/time-matched packets'}).isDisabled(),
      'Reopened reports cannot reuse packet IDs from a previous capture');
    await page.locator('#report-file').setInputFiles({
      name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
    });
    await page.waitForFunction(() => document.querySelector('#trace-progress').textContent.startsWith('Import failed'));
    await page.locator('#report-file').setInputFiles({
      name: 'report.json', mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({...report, investigation_id: 'b'.repeat(32),
        elapsed_ms: 20, hops: [{ttl: 1, status: 'timeout'}]})),
    });
    await page.waitForFunction(() => document.querySelector('#trace-progress').textContent.startsWith('Imported validated'));
    assert(await page.getByRole('button', {name: 'View socket/time-matched packets'}).isDisabled(),
      'Imported historical packet IDs cannot select current capture');
    await page.getByRole('button', {name: 'Save report', exact: true}).click();
    await page.waitForFunction(() => document.querySelectorAll('#saved-reports > span').length === 2);
    const compares = page.locator('#saved-reports button').filter({hasText: /^Compare /});
    await compares.nth(0).click();
    await compares.nth(1).click();
    await page.waitForFunction(() => document.querySelector('#comparison').textContent.includes('elapsed_delta_ms'));
    for (const width of [320, 375, 768, 1440]) {
      await page.setViewportSize({width, height: 1000});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        `Responsive workspace overflow at ${width}px`);
    }
    assert.deepEqual(errors, []);
    console.log('Offline PCAP/session selection, exact timestamps/export, safe evidence, archive/import/compare and responsive workspace passed.');
  } finally {
    if (browser) await browser.close();
    app.kill('SIGINT');
    await exited;
    // Only this test's resolved temporary directory and owned contents.
    await fs.rm(directory, {recursive: true, force: true});
  }
}
main().catch(error => {console.error(error); process.exitCode = 1;});
