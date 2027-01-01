import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

test('Verdict display components render mapped probabilities, overrides, UNVERIFIED, and caveats honestly', async () => {
  const vite = await createServer({
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  });

  try {
    const {
      DisplayVerdictBadge,
      ProbabilityGauge,
      VerdictSourceCategoryBadge,
    } = await vite.ssrLoadModule('/src/components/VerdictBadge.jsx');
    const { formatProbabilityPercent } = await vite.ssrLoadModule('/src/utils/format.js');

    assert.equal(formatProbabilityPercent(96), '96.0%');
    assert.equal(formatProbabilityPercent(10), '10.0%');
    assert.equal(formatProbabilityPercent(Number.NaN), 'N/A');
    assert.equal(formatProbabilityPercent(-5), 'N/A');
    assert.equal(formatProbabilityPercent(105), 'N/A');
    assert.equal(formatProbabilityPercent(null), 'N/A');

    // Experimental 100% ML prediction: ML band = HIGH RISK, overall assessment = UNVERIFIED / CAUTION
    const highHtml = renderToStaticMarkup(
      React.createElement(
        'div',
        null,
        React.createElement(DisplayVerdictBadge, {
          displayVerdict: 'UNVERIFIED',
          size: 'md',
          labelOverride: 'UNVERIFIED / CAUTION',
        }),
        React.createElement(VerdictSourceCategoryBadge, { category: 'ml' }),
        React.createElement(ProbabilityGauge, {
          percent: 100,
          displayVerdict: 'UNVERIFIED',
          mlVerdict: 'HIGH RISK',
          isExperimental: true,
        }),
      ),
    );
    assert.match(highHtml, /UNVERIFIED \/ CAUTION/);
    assert.match(highHtml, /Experimental ML Prediction: HIGH RISK/);
    assert.match(highHtml, /100\.0%/);
    assert.match(highHtml, /Not Production-Ready/);
    assert.match(highHtml, /overall security assessment remains UNVERIFIED \/ CAUTION/i);
    assert.match(highHtml, /Source: ML Model/);
    assert.match(highHtml, /ML estimate only/);

    // Experimental 0.7% ML prediction: ML band = LOW RISK, overall = UNVERIFIED / CAUTION, never SAFE
    const expLowHtml = renderToStaticMarkup(
      React.createElement(
        'div',
        null,
        React.createElement(DisplayVerdictBadge, {
          displayVerdict: 'UNVERIFIED',
          size: 'md',
          labelOverride: 'UNVERIFIED / CAUTION',
        }),
        React.createElement(ProbabilityGauge, {
          percent: 0.7,
          displayVerdict: 'UNVERIFIED',
          mlVerdict: 'LOW RISK',
          isExperimental: true,
        }),
      ),
    );
    assert.match(expLowHtml, /Experimental ML Prediction: LOW RISK/);
    assert.match(expLowHtml, /0\.7%/);
    assert.match(expLowHtml, /not verified safe/i);
    assert.equal(/VERIFIED SAFE/i.test(expLowHtml.replace(/not verified safe/gi, '')), false);

    // Low risk (4%) must NEVER say VERIFIED SAFE
    const lowHtml = renderToStaticMarkup(
      React.createElement(
        'div',
        null,
        React.createElement(DisplayVerdictBadge, { displayVerdict: 'LOW RISK', size: 'md' }),
        React.createElement(ProbabilityGauge, {
          percent: 4,
          displayVerdict: 'LOW RISK',
          mlVerdict: 'LOW RISK',
        }),
      ),
    );
    assert.match(lowHtml, /LOW RISK/);
    assert.match(lowHtml, /4\.0%/);
    assert.match(lowHtml, /not verified safe/i);
    assert.equal(/VERIFIED SAFE/i.test(lowHtml.replace(/not verified safe/gi, '')), false);

    // Override applied (ML 4% overridden to MODERATE)
    const ovrHtml = renderToStaticMarkup(
      React.createElement(
        'div',
        null,
        React.createElement(DisplayVerdictBadge, { displayVerdict: 'MODERATE', size: 'md' }),
        React.createElement(VerdictSourceCategoryBadge, { category: 'ml_and_rules' }),
        React.createElement(ProbabilityGauge, {
          percent: 4,
          displayVerdict: 'MODERATE',
          mlVerdict: 'LOW RISK',
          overrideApplied: true,
        }),
      ),
    );
    assert.match(ovrHtml, /MODERATE/);
    assert.match(ovrHtml, /Source: ML \+ Security Rules/);
    assert.match(ovrHtml, /override applied/i);

    // Invalid probability / unavailable -> UNVERIFIED (not LOW RISK)
    const invHtml = renderToStaticMarkup(
      React.createElement(
        'div',
        null,
        React.createElement(DisplayVerdictBadge, { displayVerdict: 'UNVERIFIED', size: 'md' }),
        React.createElement(VerdictSourceCategoryBadge, { category: 'unavailable' }),
        React.createElement(ProbabilityGauge, {
          percent: null,
          displayVerdict: 'UNVERIFIED',
          mlVerdict: 'UNVERIFIED',
          invalidProbability: true,
        }),
      ),
    );
    assert.match(invHtml, /UNVERIFIED/);
    assert.match(invHtml, /N\/A/);
    assert.match(invHtml, /invalid probability/i);
    assert.match(invHtml, /Source: Unavailable/);
  } finally {
    await vite.close();
  }
});
