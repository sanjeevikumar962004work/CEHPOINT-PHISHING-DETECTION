import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  BRAND_PALETTE,
  DEFAULT_API_BASE_URL,
  toOriginPattern,
  validateApiBaseUrl,
  validateHttpUrl,
} from '../shared/config.js';
import {
  buildUnavailablePolicy,
  classifyVerdictPolicy,
  extractGenuineEvidence,
  parseApiErrorDetail,
  validateScanResponse,
} from '../shared/verdict.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, '..');

function makeResponse(overrides = {}) {
  return {
    scan_id: '77b99435-1fa8-405d-b90a-c85f6f94b05d',
    submitted_url: 'https://example.org/login/verify-account',
    normalized_url: 'https://example.org/login/verify-account',
    group_domain: 'example.org',
    verdict: 'uncertain',
    recommended_action: 'caution',
    decision_source: 'policy_fallback',
    is_verified_threat_intel: false,
    safety_disclaimer:
      'No approved production ML model is loaded and no verified threat-intelligence verdict was available; treat this URL cautiously rather than assuming it is safe.',
    explanation_summary:
      "Uncertain (model unavailable): no approved production ML model is loaded and threat-intelligence status is 'not_configured'.",
    cached: false,
    cache_age_seconds: null,
    cache_ttl_seconds: 300.0,
    reputation: {
      status: 'not_configured',
      provider: null,
      threat_type: null,
      checked_at: '2026-12-31T09:44:10+00:00',
      note: 'No real threat-intelligence API key or local threat feed is configured; reputation verification was not performed.',
    },
    ml_assessment: {
      available: false,
      status: 'model_unavailable',
      model_id: null,
      model_sha256: null,
      production_ready: null,
      ml_risk_score: null,
      high_risk_threshold: 0.8,
      low_risk_threshold: 0.35,
      caveat: 'No approved production model loaded.',
    },
    ml_explanation: null,
    evidence: [
      {
        category: 'threat_intel',
        code: 'reputation_not_configured',
        detail:
          'No real threat-intelligence API key or local threat feed is configured; reputation verification was not performed.',
        value: 'not_configured',
      },
      {
        category: 'model_caveat',
        code: 'model_unavailable',
        detail: 'No approved production model loaded.',
        value: 'model_unavailable',
      },
    ],
    created_at: '2026-12-31T09:44:10+00:00',
    ...overrides,
  };
}

function readPngDimensions(filePath) {
  const buf = fs.readFileSync(filePath);
  const sig = buf.subarray(0, 8);
  assert.deepEqual(
    [...sig],
    [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
    `${filePath} must have a valid PNG signature`,
  );
  const ihdrType = buf.subarray(12, 16).toString('ascii');
  assert.equal(ihdrType, 'IHDR');
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    bytes: buf.length,
  };
}

test('manifest.json is valid MV3 with minimal permissions and real PNG icons', () => {
  const manifestPath = path.join(EXT_ROOT, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));

  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['storage', 'tabs']);
  assert.equal(manifest.permissions.includes('webNavigation'), false);
  assert.deepEqual(manifest.host_permissions, [
    'http://127.0.0.1:8000/*',
    'http://localhost:8000/*',
  ]);
  assert.equal(manifest.host_permissions.includes('<all_urls>'), false);
  assert.deepEqual(manifest.optional_host_permissions, ['https://*/*', 'http://*/*']);
  assert.equal(manifest.background?.service_worker, 'background.js');
  assert.equal(manifest.background?.type, 'module');
  assert.equal(manifest.content_scripts?.[0]?.run_at, 'document_start');
  assert.equal(
    manifest.content_security_policy?.extension_pages,
    "script-src 'self'; object-src 'self';",
  );

  // Confirm no admin key or secret accidentally embedded.
  assert.equal(/ADMIN_API_KEY|X-API-Key/i.test(JSON.stringify(manifest)), false);

  // Confirm real PNG files with exact dimensions exist.
  for (const size of [16, 48, 128]) {
    const iconRel = manifest.icons[String(size)];
    const dims = readPngDimensions(path.join(EXT_ROOT, iconRel));
    assert.equal(dims.width, size);
    assert.equal(dims.height, size);
    assert.ok(dims.bytes > 80);
  }
});

test('config defaults and strict HTTP/HTTPS URL validation', () => {
  assert.equal(DEFAULT_API_BASE_URL, 'http://127.0.0.1:8000');

  assert.equal(validateHttpUrl('https://example.org/login?a=1').ok, true);
  assert.equal(validateHttpUrl('http://127.0.0.1:8000/health').ok, true);
  assert.equal(validateHttpUrl('https://xn--80ak6aa92e.example/').ok, true);

  for (const bad of [
    '',
    '   ',
    null,
    123,
    'example.com',
    'javascript:alert(1)',
    'mailto:user@example.com',
    'data:text/html,<h1>hi</h1>',
    'file:///etc/passwd',
    'https://exa mple.com/',
    'https://example.com/a\nb',
    'https://example.com/a\x00b',
    'http://',
    'https://example.com:99999/',
  ]) {
    assert.equal(validateHttpUrl(bad).ok, false, `Expected rejection for ${String(bad)}`);
  }

  assert.equal(validateHttpUrl(`https://example.com/${'a'.repeat(8200)}`).ok, false);
});

test('validateApiBaseUrl enforces credential/query rules and warns on remote HTTP', () => {
  const local = validateApiBaseUrl('http://127.0.0.1:8000/');
  assert.equal(local.ok, true);
  assert.equal(local.baseUrl, 'http://127.0.0.1:8000');
  assert.equal(local.originPattern, 'http://127.0.0.1:8000/*');
  assert.equal(local.isLoopback, true);
  assert.equal(local.warning, null);

  const remoteHttp = validateApiBaseUrl('http://api.cehpoint.example:8080/v1/');
  assert.equal(remoteHttp.ok, true);
  assert.equal(remoteHttp.baseUrl, 'http://api.cehpoint.example:8080/v1');
  assert.equal(remoteHttp.originPattern, 'http://api.cehpoint.example:8080/*');
  assert.equal(remoteHttp.isLoopback, false);
  assert.ok(remoteHttp.warning);

  const remoteHttps = validateApiBaseUrl('https://api.cehpoint.example');
  assert.equal(remoteHttps.ok, true);
  assert.equal(remoteHttps.warning, null);

  assert.equal(validateApiBaseUrl('https://user:pass@api.example.com').ok, false);
  assert.equal(validateApiBaseUrl('https://api.example.com?key=secret').ok, false);
  assert.equal(validateApiBaseUrl('https://api.example.com#frag').ok, false);
  assert.equal(toOriginPattern('https://api.example.com/sub'), 'https://api.example.com/*');
  assert.equal(toOriginPattern('javascript:alert(1)'), null);
});

test('validateScanResponse accepts valid payloads and rejects malformed responses', () => {
  assert.equal(validateScanResponse(makeResponse()).ok, true);

  for (const invalid of [
    null,
    'ok',
    [],
    makeResponse({ scan_id: '' }),
    makeResponse({ verdict: 'phishing' }),
    makeResponse({ recommended_action: 'ignore' }),
    makeResponse({ decision_source: 'guessed' }),
    makeResponse({ is_verified_threat_intel: 'true' }),
    makeResponse({ reputation: { status: 'maybe' } }),
    makeResponse({ ml_assessment: { available: 'no', status: 'model_unavailable' } }),
    makeResponse({
      ml_assessment: { available: true, status: 'ready', ml_risk_score: 1.5 },
    }),
    makeResponse({ evidence: 'not-an-array' }),
    makeResponse({ evidence: [{ category: 'bogus', code: 'x', detail: 'y' }] }),
    makeResponse({ evidence: [{ category: 'override', code: 'x', detail: '' }] }),
    makeResponse({ ml_explanation: 'bad-type' }),
  ]) {
    assert.equal(validateScanResponse(invalid).ok, false);
  }
});

test('extractGenuineEvidence deduplicates, prioritizes, and never invents reasons', () => {
  // Single genuine evidence item must remain 1 item (no fabricated second reason).
  const single = makeResponse({
    decision_source: 'blocklist_override',
    verdict: 'high_risk',
    recommended_action: 'block',
    reputation: { status: 'not_configured', provider: null, threat_type: null, checked_at: null, note: null },
    evidence: [
      { category: 'override', code: 'blocklist_match', detail: 'Matched blocklist domain.', value: 'bad.example' },
    ],
  });
  const singleReasons = extractGenuineEvidence(single);
  assert.equal(singleReasons.length, 1);
  assert.equal(singleReasons[0].code, 'blocklist_match');

  // Empty evidence + null note yields 0 items.
  const empty = makeResponse({
    reputation: { status: 'clean', provider: 'test', threat_type: null, checked_at: null, note: null },
    evidence: [],
  });
  assert.equal(extractGenuineEvidence(empty).length, 0);

  // Deduplication + ordering: override before lexical_feature, ml_explanation appended, duplicate note dropped.
  const multi = makeResponse({
    evidence: [
      { category: 'lexical_feature', code: 'ip_literal_host', detail: 'Hostname is an IP.', value: 1 },
      { category: 'override', code: 'blocklist_match', detail: 'Matched blocklist.', value: 'x' },
    ],
    ml_explanation: { top_risk_factors: ['Long path increased score (+0.2200).'] },
    reputation: {
      status: 'not_configured',
      provider: null,
      threat_type: null,
      checked_at: null,
      note: 'Hostname is an IP.',
    },
  });
  const multiReasons = extractGenuineEvidence(multi);
  assert.equal(multiReasons.length, 3);
  assert.equal(multiReasons[0].code, 'blocklist_match');
  assert.equal(multiReasons[1].code, 'ip_literal_host');
  assert.equal(multiReasons[2].source, 'ml_explanation');
});

test('classifyVerdictPolicy distinguishes all required security outcomes honestly', () => {
  // 1. Verified malicious threat intelligence -> hard block, no bypass
  const ti = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'block',
      decision_source: 'threat_intelligence',
      is_verified_threat_intel: true,
      safety_disclaimer: 'Confirmed malicious by independent threat intelligence.',
    }),
  );
  assert.equal(ti.code, 'verified_threat_intel');
  assert.equal(ti.interstitial, 'block');
  assert.equal(ti.allowBypass, false);
  assert.equal(ti.accentColor, BRAND_PALETTE.warningRed);
  assert.equal(ti.isVerifiedThreatIntel, true);
  assert.equal(ti.allowsFalsePositiveOption, true);

  // 2. Blocklist override -> hard block, no silent bypass
  const block = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'block',
      decision_source: 'blocklist_override',
      is_verified_threat_intel: false,
    }),
  );
  assert.equal(block.code, 'blocklist_override');
  assert.equal(block.interstitial, 'block');
  assert.equal(block.allowBypass, false);
  assert.equal(block.isVerifiedThreatIntel, false);

  // 3. High-risk approved ML warning -> warn with explicit bypass option
  const mlHigh = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'warn',
      decision_source: 'ml_model',
      is_verified_threat_intel: false,
      ml_assessment: {
        available: true,
        status: 'ready',
        production_ready: true,
        is_experimental: false,
        ml_risk_score: 0.91,
      },
    }),
  );
  assert.equal(mlHigh.code, 'high_risk_ml');
  assert.equal(mlHigh.interstitial, 'warn');
  assert.equal(mlHigh.allowBypass, true);
  assert.equal(mlHigh.isMlVerified, true);
  assert.equal(mlHigh.isExperimentalMl, false);
  assert.equal(mlHigh.allowsFalsePositiveOption, true);

  // 3b. Defense-in-depth: experimental + high_risk + ML-only => forced advisory caution
  const mlExpHigh = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'warn',
      decision_source: 'ml_model',
      is_verified_threat_intel: false,
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        model_version: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 0.99,
      },
    }),
  );
  assert.equal(mlExpHigh.code, 'uncertain');
  assert.equal(mlExpHigh.interstitial, 'caution');
  assert.equal(mlExpHigh.isMlVerified, false);
  assert.equal(mlExpHigh.isExperimentalMl, true);
  assert.equal(mlExpHigh.mlScore, 0.99);
  assert.equal(mlExpHigh.badgeText, 'ADVISORY · EXPERIMENTAL ML');
  assert.equal(mlExpHigh.allowsFalsePositiveOption, false);

  // 4. Uncertain -> caution, NOT labeled false positive
  const uncertain = classifyVerdictPolicy(makeResponse());
  assert.equal(uncertain.code, 'uncertain');
  assert.equal(uncertain.interstitial, 'caution');
  assert.equal(uncertain.allowsFalsePositiveOption, false);
  assert.equal(/false positive/i.test(uncertain.feedbackTitle), false);
  assert.equal(uncertain.accentColor, BRAND_PALETTE.cautionAmber);

  // 4b. Advisory experimental ML -> uncertain/caution, isMlVerified false, not false-positive
  const advExp = classifyVerdictPolicy(
    makeResponse({
      verdict: 'uncertain',
      recommended_action: 'caution',
      decision_source: 'policy_fallback',
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        model_version: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 1.0,
      },
    }),
  );
  assert.equal(advExp.code, 'uncertain');
  assert.equal(advExp.interstitial, 'caution');
  assert.equal(advExp.isMlVerified, false);
  assert.equal(advExp.isExperimentalMl, true);
  assert.equal(advExp.mlScore, 1.0);
  assert.equal(advExp.badgeText, 'ADVISORY · EXPERIMENTAL ML');
  assert.equal(advExp.allowsFalsePositiveOption, false);

  // 5. Allowlist override -> NOT ML verification, NOT proof of safety
  const allowlist = classifyVerdictPolicy(
    makeResponse({
      verdict: 'low_risk',
      recommended_action: 'allow',
      decision_source: 'allowlist_override',
      safety_disclaimer: 'Allowed by an explicit administrative allowlist rule.',
    }),
  );
  assert.equal(allowlist.code, 'allowlist_override');
  assert.equal(allowlist.interstitial, 'allow');
  assert.equal(allowlist.isMlVerified, false);
  assert.match(allowlist.disclaimer, /not ml verification/i);
  assert.match(allowlist.disclaimer, /not proof/i);

  // 6. Low risk approved ML -> allow, NEVER described as guaranteed safe
  const lowMl = classifyVerdictPolicy(
    makeResponse({
      verdict: 'low_risk',
      recommended_action: 'allow',
      decision_source: 'ml_model',
      safety_disclaimer: 'Fewer syntactic indicators.',
      ml_assessment: {
        available: true,
        status: 'ready',
        production_ready: true,
        is_experimental: false,
        ml_risk_score: 0.12,
      },
    }),
  );
  assert.equal(lowMl.code, 'low_risk');
  assert.equal(lowMl.interstitial, 'allow');
  assert.equal(lowMl.isMlVerified, true);
  assert.match(lowMl.disclaimer, /not guaranteed safe/i);
  assert.equal(lowMl.allowsFalsePositiveOption, false);

  // 6b. Defense-in-depth: experimental + low_risk + low score => forced advisory caution
  const lowExpMl = classifyVerdictPolicy(
    makeResponse({
      verdict: 'low_risk',
      recommended_action: 'allow',
      decision_source: 'ml_model',
      safety_disclaimer: 'Fewer syntactic indicators.',
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 0.04,
      },
    }),
  );
  assert.equal(lowExpMl.code, 'uncertain');
  assert.equal(lowExpMl.interstitial, 'caution');
  assert.equal(lowExpMl.isMlVerified, false);
  assert.equal(lowExpMl.isExperimentalMl, true);
  assert.equal(lowExpMl.badgeText, 'ADVISORY · EXPERIMENTAL ML');
  assert.match(lowExpMl.disclaimer, /advisory only/i);

  // 6c. Experimental + authoritative overrides preserve backend precedence
  const expTi = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'block',
      decision_source: 'threat_intelligence',
      is_verified_threat_intel: true,
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 0.05,
      },
    }),
  );
  assert.equal(expTi.code, 'verified_threat_intel');
  assert.equal(expTi.interstitial, 'block');
  assert.equal(expTi.allowBypass, false);
  assert.equal(expTi.isMlVerified, false);

  const expBlock = classifyVerdictPolicy(
    makeResponse({
      verdict: 'high_risk',
      recommended_action: 'block',
      decision_source: 'blocklist_override',
      is_verified_threat_intel: false,
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 0.05,
      },
    }),
  );
  assert.equal(expBlock.code, 'blocklist_override');
  assert.equal(expBlock.interstitial, 'block');
  assert.equal(expBlock.allowBypass, false);
  assert.equal(expBlock.isMlVerified, false);

  const expAllow = classifyVerdictPolicy(
    makeResponse({
      verdict: 'low_risk',
      recommended_action: 'allow',
      decision_source: 'allowlist_override',
      is_verified_threat_intel: false,
      ml_assessment: {
        available: true,
        status: 'experimental_ready',
        model_id: 'exp_a_full_18',
        production_ready: false,
        is_experimental: true,
        ml_risk_score: 0.99,
      },
    }),
  );
  assert.equal(expAllow.code, 'allowlist_override');
  assert.equal(expAllow.interstitial, 'allow');
  assert.equal(expAllow.isMlVerified, false);

  // 7. Invalid payload falls back to unverified/unavailable with zero invented reasons
  const invalid = classifyVerdictPolicy({ bogus: true });
  assert.equal(invalid.code, 'unverified_unavailable');
  assert.equal(invalid.reasons.length, 0);
});

test('buildUnavailablePolicy and parseApiErrorDetail behave honestly', () => {
  const unavail = buildUnavailablePolicy({ reason: 'Request timed out', errorCode: 'timeout', status: 0 });
  assert.equal(unavail.code, 'unverified_unavailable');
  assert.equal(unavail.interstitial, 'unverified');
  assert.equal(unavail.reasons.length, 0);
  assert.match(unavail.disclaimer, /do not treat it as safe/i);

  assert.equal(
    parseApiErrorDetail({ detail: 'URL must include an explicit http:// or https:// scheme.' }),
    'URL must include an explicit http:// or https:// scheme.',
  );
  assert.equal(
    parseApiErrorDetail({
      detail: [{ loc: ['body', 'url'], msg: 'String should have at least 1 character' }],
    }),
    'url: String should have at least 1 character',
  );
  assert.equal(parseApiErrorDetail(null, 'Fallback'), 'Fallback');
});

test('extractGenuineEvidence avoids repetitive reputation boilerplate and preserves meaningful values', () => {
  // Overlapping non-configured reputation note when threat_intel evidence item already exists
  const notConfigured = makeResponse({
    evidence: [
      {
        category: 'threat_intel',
        code: 'reputation_not_configured',
        detail: 'No threat-intelligence provider is configured.',
        value: 'not_configured',
      },
      {
        category: 'model_caveat',
        code: 'model_unavailable',
        detail: 'No approved production model loaded.',
        value: 'model_unavailable',
      },
    ],
    reputation: {
      status: 'not_configured',
      provider: null,
      threat_type: null,
      checked_at: null,
      note: 'Threat-intelligence verification skipped because no key is configured.',
    },
  });
  const notConfReasons = extractGenuineEvidence(notConfigured);
  assert.equal(notConfReasons.length, 2);
  assert.equal(notConfReasons.some((item) => item.source === 'reputation_note'), false);
  assert.equal(notConfReasons[0].value, 'not_configured');

  // Distinct actionable reputation note when evidence has NO threat_intel item is preserved with provider value
  const distinctIntel = makeResponse({
    evidence: [
      {
        category: 'lexical_feature',
        code: 'url_length',
        detail: 'URL exceeds normal length.',
        value: 142,
      },
    ],
    reputation: {
      status: 'clean',
      provider: 'local_feed',
      threat_type: null,
      checked_at: null,
      note: 'No match found in local threat feed.',
    },
  });
  const distinctReasons = extractGenuineEvidence(distinctIntel);
  assert.equal(distinctReasons.length, 2);
  assert.equal(distinctReasons[0].value, 142);
  assert.equal(distinctReasons[1].source, 'reputation_note');
  assert.equal(distinctReasons[1].value, 'local_feed');
});

test('extension Phase 1 source files contain no innerHTML or admin key references', () => {
  for (const rel of ['shared/config.js', 'shared/verdict.js']) {
    const content = fs.readFileSync(path.join(EXT_ROOT, rel), 'utf-8');
    assert.equal(/innerHTML|outerHTML|document\.write/i.test(content), false, rel);
    assert.equal(/CEHPOINT_ADMIN_API_KEY|X-API-Key/i.test(content), false, rel);
  }
});
