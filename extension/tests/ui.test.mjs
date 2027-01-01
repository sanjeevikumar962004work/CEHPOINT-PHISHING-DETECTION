import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { DEFAULT_API_BASE_URL } from '../shared/config.js';
import { evaluateOptionsInput } from '../options.js';
import {
  formatEvidenceCategoryLabel,
  formatEvidenceCodeLabel,
  formatEvidenceItem,
  formatEvidenceValue,
  getFeedbackOptionsForPolicy,
  getWarningPresentation,
  validateWarningRecord,
} from '../warning.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, '..');

test('getWarningPresentation distinguishes all 7 outcomes and enforces bypass restrictions', () => {
  const ti = getWarningPresentation({ code: 'verified_threat_intel', allowBypass: false });
  assert.equal(ti.allowBypass, false);
  assert.equal(ti.proceedLabel, null);
  assert.equal(ti.cardClass, 'card-danger');

  // Even if caller mistakenly passed allowBypass: true, forbidden code MUST stay blocked.
  const tiForced = getWarningPresentation({ code: 'verified_threat_intel', allowBypass: true });
  assert.equal(tiForced.allowBypass, false);
  const blForced = getWarningPresentation({ code: 'blocklist_override', allowBypass: true });
  assert.equal(blForced.allowBypass, false);

  const mlHigh = getWarningPresentation({ code: 'high_risk_ml', allowBypass: true });
  assert.equal(mlHigh.allowBypass, true);
  assert.equal(mlHigh.proceedLabel, 'Proceed at Own Risk');
  assert.match(mlHigh.subtitle, /not verified threat intelligence/i);

  const uncertain = getWarningPresentation({ code: 'uncertain', allowBypass: true });
  assert.equal(uncertain.allowBypass, true);
  assert.equal(uncertain.proceedLabel, 'Continue at Own Risk');
  assert.match(uncertain.subtitle, /neither confirmed phishing nor verified safe/i);

  const allowlist = getWarningPresentation({ code: 'allowlist_override', allowBypass: true });
  assert.equal(allowlist.cardClass, 'card-low');
  assert.match(allowlist.subtitle, /not ml verification/i);

  const low = getWarningPresentation({ code: 'low_risk', allowBypass: true });
  assert.equal(low.cardClass, 'card-low');
  assert.match(low.subtitle, /not guaranteed safe/i);

  const unavail = getWarningPresentation({ code: 'unverified_unavailable', allowBypass: true });
  assert.equal(unavail.showRetry, true);
  assert.equal(unavail.proceedLabel, 'Continue Unverified');
  assert.match(unavail.subtitle, /do not assume it is safe/i);
});

test('getFeedbackOptionsForPolicy never classifies uncertain or low_risk as false positives', () => {
  for (const code of ['verified_threat_intel', 'blocklist_override', 'high_risk_ml']) {
    const cfg = getFeedbackOptionsForPolicy({ code });
    assert.equal(
      cfg.options.some((o) => o.value === 'legitimate_site_flagged'),
      true,
      code,
    );
  }

  for (const code of ['uncertain', 'low_risk', 'allowlist_override', 'unverified_unavailable']) {
    const cfg = getFeedbackOptionsForPolicy({ code });
    assert.equal(/false positive/i.test(cfg.title), false, code);
    assert.equal(
      cfg.options.some((o) => o.value === 'legitimate_site_flagged'),
      false,
      code,
    );
  }
});

test('validateWarningRecord rejects missing, malformed, non-http, and expired records', () => {
  const now = 5_000_000;
  const valid = {
    id: 'w-1',
    destinationUrl: 'https://example.org/docs',
    policy: { code: 'uncertain', allowBypass: true },
    createdAt: now - 10_000,
  };
  assert.equal(validateWarningRecord(valid, { nowMs: now }).ok, true);

  assert.equal(validateWarningRecord(null, { nowMs: now }).ok, false);
  assert.equal(validateWarningRecord([], { nowMs: now }).ok, false);
  assert.equal(validateWarningRecord({ ...valid, id: '' }, { nowMs: now }).ok, false);
  assert.equal(
    validateWarningRecord({ ...valid, destinationUrl: 'javascript:alert(1)' }, { nowMs: now }).ok,
    false,
  );
  assert.equal(validateWarningRecord({ ...valid, policy: null }, { nowMs: now }).ok, false);
  assert.equal(
    validateWarningRecord({ ...valid, createdAt: now - 20 * 60 * 1000 }, { nowMs: now }).ok,
    false,
  );
});

test('evaluateOptionsInput validates default, custom origins, optional permissions, and rejections', () => {
  const def = evaluateOptionsInput(DEFAULT_API_BASE_URL);
  assert.equal(def.ok, true);
  assert.equal(def.baseUrl, 'http://127.0.0.1:8000');
  assert.equal(def.needsOptionalPermission, false);
  assert.equal(def.warning, null);

  const localAlt = evaluateOptionsInput('http://localhost:8000/');
  assert.equal(localAlt.ok, true);
  assert.equal(localAlt.needsOptionalPermission, false);

  const remoteHttps = evaluateOptionsInput('https://cehpoint.example.org/');
  assert.equal(remoteHttps.ok, true);
  assert.equal(remoteHttps.needsOptionalPermission, true);
  assert.equal(remoteHttps.originPattern, 'https://cehpoint.example.org/*');
  assert.equal(remoteHttps.warning, null);

  const remoteHttp = evaluateOptionsInput('http://10.0.0.5:9000');
  assert.equal(remoteHttp.ok, true);
  assert.equal(remoteHttp.needsOptionalPermission, true);
  assert.ok(remoteHttp.warning);

  assert.equal(evaluateOptionsInput('ftp://example.org').ok, false);
  assert.equal(evaluateOptionsInput('https://user:pass@example.org').ok, false);
  assert.equal(evaluateOptionsInput('https://example.org?token=1').ok, false);
  assert.equal(evaluateOptionsInput('https://example.org#hash').ok, false);
});

test('manifest references and all Phase 3 HTML/JS/CSS files exist and obey CSP security', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_ROOT, 'manifest.json'), 'utf-8'));

  const requiredFiles = [
    manifest.background.service_worker,
    ...manifest.content_scripts[0].js,
    manifest.action.default_popup,
    manifest.options_page,
    ...Object.values(manifest.icons),
    'warning.html',
    'warning.js',
    'popup.js',
    'options.js',
    'styles.css',
  ];

  for (const rel of requiredFiles) {
    assert.equal(fs.existsSync(path.join(EXT_ROOT, rel)), true, `Missing referenced file: ${rel}`);
  }

  // Static security checks on all Phase 3 HTML and JS files.
  for (const rel of ['warning.html', 'popup.html', 'options.html']) {
    const html = fs.readFileSync(path.join(EXT_ROOT, rel), 'utf-8');
    assert.equal(/\bon[a-z]+\s*=/i.test(html), false, `${rel} must not use inline event handlers`);
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, `${rel} must not use inline scripts`);
    assert.equal(/X-API-Key|CEHPOINT_ADMIN_API_KEY/i.test(html), false, rel);
  }

  for (const rel of ['warning.js', 'popup.js', 'options.js']) {
    const js = fs.readFileSync(path.join(EXT_ROOT, rel), 'utf-8');
    assert.equal(/innerHTML|outerHTML|document\.write|\beval\s*\(/i.test(js), false, rel);
    assert.equal(/X-API-Key|CEHPOINT_ADMIN_API_KEY/i.test(js), false, rel);
    assert.equal(/\bfetch\s*\(/i.test(js), false, `${rel} must route API calls via background.js`);
  }
});

test('formatEvidenceItem converts raw snake_case codes/categories and formats meaningful values', () => {
  assert.equal(formatEvidenceCategoryLabel('threat_intel'), 'Threat Intelligence');
  assert.equal(formatEvidenceCategoryLabel('override'), 'Administrative List');
  assert.equal(formatEvidenceCategoryLabel('lexical_feature'), 'URL Signal');
  assert.equal(formatEvidenceCategoryLabel('model_caveat'), 'Model Status');
  assert.equal(formatEvidenceCategoryLabel('ml_explanation'), 'ML Risk Factor');

  assert.equal(formatEvidenceCodeLabel('reputation_not_configured'), 'Threat Intel Not Configured');
  assert.equal(formatEvidenceCodeLabel('model_unavailable'), 'ML Model Unavailable');
  assert.equal(formatEvidenceCodeLabel('ml_risk_factor_2'), 'ML Risk Factor #2');
  assert.equal(formatEvidenceCodeLabel('suspicious_url_length'), 'Suspicious URL Length');

  // Redundant status string values are suppressed cleanly
  assert.equal(
    formatEvidenceValue({ category: 'threat_intel', code: 'reputation_not_configured', value: 'not_configured' }),
    null,
  );
  assert.equal(
    formatEvidenceValue({ category: 'model_caveat', code: 'model_unavailable', value: 'model_unavailable' }),
    null,
  );

  // Meaningful domain, numeric, and threat type values are formatted clearly
  const domainOverride = formatEvidenceItem({
    category: 'override',
    code: 'blocklist_domain_match',
    detail: 'Matched explicit domain blocklist rule.',
    value: 'phish.example',
  });
  assert.equal(domainOverride.codeLabel, 'Blocklist Domain Match');
  assert.equal(domainOverride.categoryLabel, 'Administrative List');
  assert.equal(domainOverride.valueLabel, 'Matched rule: phish.example');

  const numericSignal = formatEvidenceItem({
    category: 'lexical_feature',
    code: 'url_length',
    detail: 'Long URL path detected.',
    value: 164,
  });
  assert.equal(numericSignal.codeLabel, 'URL Length');
  assert.equal(numericSignal.categoryLabel, 'URL Signal');
  assert.equal(numericSignal.valueLabel, 'Value: 164');

  const threatType = formatEvidenceItem({
    category: 'threat_intel',
    code: 'threat_intel_malicious',
    detail: 'Flagged by verified threat feed.',
    value: 'SOCIAL_ENGINEERING',
  });
  assert.equal(threatType.valueLabel, 'Signal: Social Engineering');

  const mlHigh = formatEvidenceItem({
    category: 'model_caveat',
    code: 'experimental_model_active',
    detail: 'Experimental benchmark model active.',
    value: 'exp_a_full_18',
  });
  assert.equal(mlHigh.codeLabel, 'Experimental ML Model Active');
  assert.equal(mlHigh.categoryLabel, 'Model Status');
  assert.equal(mlHigh.valueLabel, 'Observed: exp_a_full_18');

  const expPres = getWarningPresentation({
    code: 'high_risk_ml',
    allowBypass: true,
    isExperimentalMl: true,
  });
  assert.match(expPres.title, /Experimental ML/i);
  assert.match(expPres.subtitle, /shortcut-bias/i);
  assert.equal(expPres.verdictLabel, 'High Risk (Experimental ML)');

  const expLowPres = getWarningPresentation({
    code: 'low_risk',
    allowBypass: true,
    isExperimentalMl: true,
  });
  assert.equal(expLowPres.cardClass, 'card-caution');
  assert.match(expLowPres.subtitle, /not verified protection/i);

  const advSignal = formatEvidenceItem({
    category: 'model_caveat',
    code: 'experimental_ml_advisory_signal',
    detail: 'Advisory experimental ML risk score is 1.0000 (high_risk_band).',
    value: 1,
  });
  assert.equal(advSignal.codeLabel, 'Experimental ML Advisory Score');
  assert.equal(advSignal.categoryLabel, 'Model Status');
  assert.equal(advSignal.valueLabel, 'Value: 1');

  const expUncertainPres = getWarningPresentation({
    code: 'uncertain',
    allowBypass: true,
    isExperimentalMl: true,
  });
  assert.equal(expUncertainPres.title, 'Caution: Experimental ML Advisory (Not Verified)');
  assert.match(expUncertainPres.subtitle, /advisory only/i);
  assert.equal(expUncertainPres.verdictLabel, 'Uncertain (Advisory Experimental ML)');
});
