/**
 * Lightweight scanner for on-prem agent (mirrors cloud engine logic).
 * Uses native fetch + regex — no cheerio dependency for minimal footprint on RPi.
 */

const TRACKER_DOMAINS = [
  "google-analytics.com",
  "googletagmanager.com",
  "doubleclick.net",
  "facebook.net",
  "hotjar.com",
  "mixpanel.com",
  "fullstory.com",
  "clarity.ms",
];

async function scanWebsite(url) {
  let html = "";
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": "PrivBeacon-Agent/1.0" },
      signal: AbortSignal.timeout(10000),
    });
    html = await res.text();
  } catch {
    return {
      url,
      scannedAt: new Date().toISOString(),
      trackers: [],
      consentIssues: [{ id: "unreachable", severity: "high", title: "Host unreachable", detail: `Could not fetch ${url}` }],
      score: 0,
    };
  }

  const lower = html.toLowerCase();
  const trackers = TRACKER_DOMAINS.filter((d) => lower.includes(d)).map((domain) => ({
    domain,
    vendor: domain.split(".")[0],
    category: "Unknown",
    severity: "medium",
  }));

  const consentIssues = [];
  if (!lower.includes("cookie") && !lower.includes("consent")) {
    consentIssues.push({
      id: "no_consent",
      severity: "critical",
      title: "No consent mechanism detected",
      detail: "No cookie/consent keywords found in page source.",
    });
  }

  let score = 100 - trackers.length * 10 - consentIssues.length * 15;
  score = Math.max(0, Math.min(100, score));

  return {
    url,
    scannedAt: new Date().toISOString(),
    trackers,
    consentIssues,
    score,
  };
}

module.exports = { scanWebsite };
