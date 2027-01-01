import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const SAMPLE_SCANS = [
  {
    scan_id: '77b99435-1fa8-405d-b90a-c85f6f94b05d',
    submitted_url: 'https://example.org/login/verify-account',
    normalized_url: 'https://example.org/login/verify-account',
    group_domain: 'example.org',
    verdict: 'uncertain',
    decision_source: 'policy_fallback',
    client_source: 'api',
    cached: false,
    created_at: '2026-12-31T09:44:10+00:00',
  },
  {
    scan_id: '2c3060eb-8a53-436c-a049-19bdc9b567c5',
    submitted_url: 'https://example.com',
    normalized_url: 'https://example.com/',
    group_domain: 'example.com',
    verdict: 'uncertain',
    decision_source: 'policy_fallback',
    client_source: 'api',
    cached: false,
    created_at: '2026-12-31T09:42:42+00:00',
  },
];

function extractRowCells(html) {
  const rows = [...html.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)].map((m) => m[1]);
  // Skip header row (<th>), extract <td> text per data row.
  return rows
    .filter((rowHtml) => /<td\b/.test(rowHtml))
    .map((rowHtml) =>
      [...rowHtml.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map((m) =>
        m[1].replace(/<[^>]+>/g, '').trim(),
      ),
    );
}

test('RecentActivityTable and HistoryTable render only normalized_url in Normalized URL column', async () => {
  const vite = await createServer({
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  });

  try {
    const { RecentActivityTable } = await vite.ssrLoadModule('/src/pages/OverviewPage.jsx');
    const { HistoryTable } = await vite.ssrLoadModule('/src/pages/HistoryPage.jsx');

    const overviewHtml = renderToStaticMarkup(
      React.createElement(RecentActivityTable, {
        recent: SAMPLE_SCANS,
        onInspectScan: () => {},
      }),
    );
    const historyHtml = renderToStaticMarkup(
      React.createElement(HistoryTable, {
        items: SAMPLE_SCANS,
        onInspectScan: () => {},
      }),
    );

    for (const [label, html] of [
      ['RecentActivityTable', overviewHtml],
      ['HistoryTable', historyHtml],
    ]) {
      assert.equal(
        html.includes('example.orgexample.org'),
        false,
        `${label} must not concatenate domain onto URL`,
      );
      assert.equal(
        html.includes('example.com/example.com'),
        false,
        `${label} must not concatenate domain onto URL`,
      );
      assert.equal(
        /<a\b[^>]*href=/i.test(html),
        false,
        `${label} must not render untrusted scanned URLs as clickable anchor hrefs`,
      );

      const dataRows = extractRowCells(html);
      assert.equal(dataRows.length, 2, `${label} should render 2 data rows`);

      assert.equal(dataRows[0][0], 'https://example.org/login/verify-account');
      assert.equal(dataRows[0][1], 'example.org');

      assert.equal(dataRows[1][0], 'https://example.com/');
      assert.equal(dataRows[1][1], 'example.com');
    }
  } finally {
    await vite.close();
  }
});
