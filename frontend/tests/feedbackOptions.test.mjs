import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'vite';

test('getFeedbackOptionsForVerdict never labels Uncertain or Low Risk scans as false positives', async () => {
  const vite = await createServer({
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  });

  try {
    const { getFeedbackOptionsForVerdict } = await vite.ssrLoadModule(
      '/src/components/ScanDrawer.jsx',
    );

    const uncertainCfg = getFeedbackOptionsForVerdict('uncertain');
    assert.equal(/false positive/i.test(uncertainCfg.title), false);
    assert.equal(
      uncertainCfg.options.some((o) => o.value === 'legitimate_site_flagged'),
      false,
    );

    const lowRiskCfg = getFeedbackOptionsForVerdict('low_risk');
    assert.equal(/false positive/i.test(lowRiskCfg.title), false);
    assert.equal(
      lowRiskCfg.options.some((o) => o.value === 'legitimate_site_flagged'),
      false,
    );

    const highRiskCfg = getFeedbackOptionsForVerdict('high_risk');
    assert.equal(/false positive/i.test(highRiskCfg.title), true);
    assert.equal(
      highRiskCfg.options.some((o) => o.value === 'legitimate_site_flagged'),
      true,
    );
  } finally {
    await vite.close();
  }
});
