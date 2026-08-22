/**
 * Lightweight regional privacy *signals* + scoring (mirrors src/lib/scanner without Node deps).
 * Keyword/presence analysis — not a legal certification. No cheerio, no Playwright.
 */

const PRIVACY_LAWS = [
  { id: "gdpr", name: "General Data Protection Regulation", shortName: "GDPR", region: "European Union", checks: [
    ["lawful_basis", "Lawful basis disclosed"], ["data_subject_rights", "Data subject rights section"],
    ["dpo_contact", "DPO or contact info"], ["international_transfers", "International transfer disclosure"],
    ["retention_period", "Data retention period stated"], ["consent_mechanism", "Valid consent mechanism"],
    ["privacy_policy_link", "Accessible privacy policy"], ["cookie_disclosure", "Cookie categories disclosed"],
  ]},
  { id: "uk_gdpr", name: "UK General Data Protection Regulation", shortName: "UK GDPR", region: "United Kingdom", checks: [
    ["lawful_basis", "Lawful basis disclosed"], ["data_subject_rights", "Data subject rights section"],
    ["ico_contact", "Privacy contact or DPO listed"], ["international_transfers", "International transfer disclosure"],
    ["retention_period", "Data retention period stated"], ["privacy_policy_link", "Accessible privacy policy"],
    ["cookie_disclosure", "Cookie categories disclosed"],
  ]},
  { id: "ccpa", name: "California Consumer Privacy Act", shortName: "CCPA", region: "California, USA", checks: [
    ["do_not_sell", "Do Not Sell link present"], ["categories_collected", "Categories of PI collected"],
    ["business_purpose", "Business purpose disclosure"], ["third_party_sharing", "Third-party sharing disclosure"],
    ["consumer_rights", "Consumer rights (access/delete)"], ["non_discrimination", "Non-discrimination notice"],
  ]},
  { id: "cpra", name: "California Privacy Rights Act", shortName: "CPRA", region: "California, USA", checks: [
    ["do_not_sell", "Do Not Sell/Share link present"], ["sensitive_pi", "Sensitive personal information disclosed"],
    ["right_to_correct", "Right to correct data"], ["retention_period", "Retention periods disclosed"],
    ["automated_decision", "Automated decision-making disclosed"], ["consumer_rights", "Consumer rights documented"],
  ]},
  { id: "lgpd", name: "Lei Geral de Proteção de Dados", shortName: "LGPD", region: "Brazil", checks: [
    ["lawful_basis", "Legal basis for processing"], ["data_subject_rights", "Data subject rights (titular)"],
    ["dpo_contact", "DPO (encarregado) contact"], ["consent_mechanism", "Valid consent mechanism"],
    ["privacy_policy_link", "Accessible privacy policy"], ["international_transfers", "International transfer disclosure"],
    ["retention_period", "Data retention period stated"],
  ]},
  { id: "pipeda", name: "PIPEDA", shortName: "PIPEDA", region: "Canada", checks: [
    ["consent", "Meaningful consent explained"], ["collection_purpose", "Purpose of collection stated"],
    ["access_rights", "Access and correction rights"], ["privacy_officer", "Privacy officer contact"],
    ["privacy_policy_link", "Accessible privacy policy"], ["international_transfers", "Cross-border transfer disclosure"],
  ]},
  { id: "popia", name: "Protection of Personal Information Act", shortName: "POPIA", region: "South Africa", checks: [
    ["lawful_basis", "Lawful processing basis"], ["data_subject_rights", "Data subject rights"],
    ["privacy_officer", "Information officer contact"], ["privacy_policy_link", "Accessible privacy policy"],
    ["international_transfers", "Cross-border transfer disclosure"], ["consent_mechanism", "Valid consent mechanism"],
  ]},
  { id: "appi", name: "Act on the Protection of Personal Information", shortName: "APPI", region: "Japan", checks: [
    ["collection_purpose", "Purpose of use specified"], ["third_party_sharing", "Third-party provision disclosed"],
    ["access_rights", "Access/disclosure rights"], ["privacy_policy_link", "Accessible privacy policy"],
    ["security_measures", "Security measures mentioned"],
  ]},
  { id: "pdpa_sg", name: "Personal Data Protection Act", shortName: "PDPA", region: "Singapore", checks: [
    ["consent", "Consent for collection"], ["collection_purpose", "Purpose limitation stated"],
    ["access_rights", "Access and correction rights"], ["dpo_contact", "DPO contact listed"],
    ["privacy_policy_link", "Accessible privacy policy"], ["international_transfers", "Cross-border transfer disclosure"],
  ]},
  { id: "vcdpa", name: "Virginia Consumer Data Protection Act", shortName: "VCDPA", region: "Virginia, USA", checks: [
    ["privacy_policy_link", "Privacy notice accessible"], ["opt_out_rights", "Opt-out of sale/targeted ads"],
    ["consumer_rights", "Consumer rights documented"], ["categories_collected", "Personal data categories listed"],
    ["non_discrimination", "Non-discrimination notice"],
  ]},
  { id: "cpa_co", name: "Colorado Privacy Act", shortName: "CPA", region: "Colorado, USA", checks: [
    ["privacy_policy_link", "Privacy notice accessible"], ["opt_out_rights", "Opt-out of sale/targeted ads"],
    ["consumer_rights", "Consumer rights documented"], ["categories_collected", "Personal data categories listed"],
    ["universal_opt_out", "Universal opt-out mechanism"],
  ]},
  { id: "ctdpa", name: "Connecticut Data Privacy Act", shortName: "CTDPA", region: "Connecticut, USA", checks: [
    ["privacy_policy_link", "Privacy notice accessible"], ["opt_out_rights", "Opt-out of sale/targeted ads"],
    ["consumer_rights", "Consumer rights documented"], ["categories_collected", "Personal data categories listed"],
    ["non_discrimination", "Non-discrimination notice"],
  ]},
  { id: "pipa_kr", name: "Personal Information Protection Act", shortName: "PIPA", region: "South Korea", checks: [
    ["collection_purpose", "Purpose of collection stated"], ["consent", "Consent mechanism present"],
    ["access_rights", "Access and deletion rights"], ["privacy_policy_link", "Accessible privacy policy"],
    ["third_party_sharing", "Third-party sharing disclosed"],
  ]},
  { id: "privacy_act_au", name: "Privacy Act 1988", shortName: "Privacy Act", region: "Australia", checks: [
    ["collection_purpose", "Collection notice provided"], ["access_rights", "Access and correction rights"],
    ["privacy_policy_link", "Accessible privacy policy"], ["international_transfers", "Overseas disclosure stated"],
    ["complaints", "Complaints process documented"],
  ]},
  { id: "eprivacy", name: "ePrivacy Directive (Cookie Law)", shortName: "ePrivacy", region: "European Union", checks: [
    ["consent_mechanism", "Prior consent before non-essential cookies"],
    ["cookie_disclosure", "Cookie information provided"],
    ["reject_option", "Reject/refuse option available"],
    ["granular_choices", "Granular cookie category choices"],
  ]},
  { id: "fadp", name: "Federal Act on Data Protection", shortName: "FADP", region: "Switzerland", checks: [
    ["collection_purpose", "Processing purpose disclosed"], ["data_subject_rights", "Data subject rights"],
    ["privacy_policy_link", "Accessible privacy policy"], ["international_transfers", "Cross-border transfer disclosure"],
  ]},
];

const KW = {
  lawful_basis: ["lawful basis", "legal basis", "legitimate interest", "rechtsgrundlage", "base légale", "base legale", "base legal", "behandlingsgrunnlag", "rettslig grunnlag", "lgpd"],
  data_subject_rights: ["right to access", "right of access", "data subject rights", "right to erasure", "your privacy rights", "right to delete", "betroffenenrechte", "derechos del interesado", "de registrertes rettigheter"],
  dpo_contact: ["data protection officer", "privacy@", "dpo@", "datenschutzbeauftragter", "personvernombud", "encarregado", "privacy officer", "information officer"],
  ico_contact: ["information commissioner's office", "information commissioners office", "data protection act 2018", "uk gdpr", "privacy@", "dpo@"],
  international_transfers: ["international transfer", "cross-border", "standard contractual clauses", "adequacy decision", "overseas disclosure", "scc"],
  retention_period: ["retention period", "how long we keep", "storage period", "aufbewahrungsfrist", "lagringstid"],
  cookie_disclosure: ["cookie categor", "essential cookies", "analytics cookies", "strictly necessary", "cookie policy", "informasjonskapsler"],
  do_not_sell: ["do not sell", "do not share", "your privacy choices", "limit the use"],
  categories_collected: ["categories of personal", "information we collect", "personal data we collect", "types of personal data"],
  business_purpose: ["business purpose", "purpose of collection", "why we collect", "processing purpose"],
  third_party_sharing: ["third-party", "third party", "service provider", "share your information", "we share"],
  consumer_rights: ["right to know", "right to delete", "consumer rights", "right to correct", "right to portability"],
  non_discrimination: ["non-discrimination", "will not discriminate", "non discrimination"],
  sensitive_pi: ["sensitive personal information", "sensitive personal data", "precise geolocation", "biometric"],
  right_to_correct: ["right to correct", "right to rectification", "correct your data"],
  automated_decision: ["automated decision", "profiling", "automated processing"],
  opt_out_rights: ["opt out", "opt-out", "opt out of sale", "opt out of targeted", "do not sell", "your privacy choices"],
  universal_opt_out: ["global privacy control", "sec-gpc", "universal opt-out", "gpc"],
  collection_purpose: ["purpose of collection", "purpose of use", "why we collect", "identifying purposes", "利用目的"],
  access_rights: ["right to access", "access and correction", "right of access", "disclosure request"],
  privacy_officer: ["privacy officer", "information officer", "chief privacy officer"],
  security_measures: ["security measures", "safeguard", "encryption", "安全管理措置"],
  complaints: ["privacy complaint", "how to complain", "oaic", "complaints process"],
  reject_option: ["reject all", "refuse all", "decline all", "only necessary", "essential only", "necessary only", "alle ablehnen", "tout refuser"],
  granular_choices: ["manage cookies", "cookie settings", "cookie preferences", "granular", "analytics cookies", "marketing cookies"],
  consent: ["meaningful consent", "consent to collection", "consent for collection"],
};

function hasAny(text, words) {
  if (!text || !words) return false;
  return words.some((w) => text.includes(w));
}

function hasPrivacyContact(text) {
  return /(?:privacy|dpo|datenschutz|personvern|privacidade)@/i.test(text) || hasAny(text, KW.dpo_contact);
}

function evaluateCheck(checkId, ctx) {
  const text = ctx.text;
  const signals = ctx.signals;
  const issues = ctx.consentIssues;
  const preConsent = issues.some((i) => i.id === "pre_consent_tracking");
  const bannerOk = signals.hasConsentBanner && !preConsent;

  switch (checkId) {
    case "consent_mechanism":
      return bannerOk
        ? { passed: true, detail: `Live consent banner detected${signals.bannerSource ? ` (${signals.bannerSource})` : ""}` }
        : { passed: false, detail: signals.htmlConsentCodeDetected
          ? "Consent code found in page source but no rendered banner (static scan)"
          : "No live consent banner detected" };
    case "privacy_policy_link":
      return signals.hasPrivacyPolicyLink
        ? { passed: true, detail: signals.privacyPolicyLinks[0]
          ? `Found: ${signals.privacyPolicyLinks[0].text || signals.privacyPolicyLinks[0].href}`
          : "Privacy policy detected" }
        : { passed: false, detail: "No privacy policy link found" };
    case "do_not_sell":
    case "opt_out_rights": {
      const link = signals.hasOptOutLink;
      const textHit = hasAny(text, KW.do_not_sell) || hasAny(text, KW.opt_out_rights);
      return {
        passed: link || textHit,
        detail: link ? "Opt-out link detected" : textHit ? "Opt-out language found" : 'Missing "Do Not Sell" or privacy choices',
      };
    }
    case "dpo_contact":
    case "ico_contact":
    case "privacy_officer":
      return hasPrivacyContact(text)
        ? { passed: true, detail: "Privacy contact found" }
        : { passed: false, detail: "No DPO or privacy contact found" };
    case "universal_opt_out":
      return hasAny(text, KW.universal_opt_out)
        ? { passed: true, detail: "Universal opt-out / GPC referenced" }
        : { passed: false, detail: "Universal opt-out (GPC) not mentioned" };
    case "reject_option":
      return hasAny(text, KW.reject_option)
        ? { passed: true, detail: "Reject/refuse option available" }
        : { passed: false, detail: "No clear reject-all option detected" };
    case "granular_choices":
      return hasAny(text, KW.granular_choices)
        ? { passed: true, detail: "Granular cookie choices available" }
        : { passed: false, detail: "Granular cookie category choices not found" };
    case "consent":
      return bannerOk || hasAny(text, KW.consent)
        ? { passed: true, detail: "Consent mechanism documented" }
        : { passed: false, detail: "Meaningful consent not explained" };
    default: {
      const words = KW[checkId];
      if (!words) return { passed: false, detail: "Check not evaluated" };
      const passed = hasAny(text, words);
      return { passed, detail: passed ? "Language found in page or legal text" : "Not found in scanned text" };
    }
  }
}

function runRegionalCompliance(ctx, focusedLaws = []) {
  const selected = focusedLaws.length ? new Set(focusedLaws) : null;
  const regional = [];
  for (const law of PRIVACY_LAWS) {
    if (selected && !selected.has(law.id)) continue;
    const checks = law.checks.map(([id, label]) => {
      const result = evaluateCheck(id, ctx);
      return { id, label, passed: result.passed, detail: result.detail, method: "keyword-signal" };
    });
    regional.push({
      lawId: law.id,
      name: law.name,
      shortName: law.shortName,
      region: law.region,
      checks,
      gaps: checks.filter((c) => !c.passed).length,
    });
  }
  return regional;
}

function calculateFocusedScore({ trackers, consentIssues, regionalCompliance }) {
  let score = 100;
  score -= trackers.filter((t) => t.severity === "high").length * 8;
  score -= trackers.filter((t) => t.severity === "medium").length * 4;
  score -= trackers.filter((t) => t.severity === "low").length * 2;
  score -= consentIssues.filter((i) => i.severity === "critical").length * 15;
  score -= consentIssues.filter((i) => i.severity === "high").length * 10;
  score -= consentIssues.filter((i) => i.severity === "medium").length * 5;

  const failed = regionalCompliance.reduce((sum, r) => sum + r.checks.filter((c) => !c.passed).length, 0);
  score -= Math.min(35, Math.round(failed * 0.8));
  score = Math.max(0, Math.min(100, score));

  const budgetImpact = Math.min(
    40,
    trackers.length * 3 + consentIssues.length * 5 + Math.min(15, failed)
  );
  const totalComplianceGaps = regionalCompliance.reduce((sum, r) => sum + r.gaps, 0);
  return { score, budgetImpact, totalComplianceGaps };
}

module.exports = {
  PRIVACY_LAWS,
  runRegionalCompliance,
  calculateFocusedScore,
};
