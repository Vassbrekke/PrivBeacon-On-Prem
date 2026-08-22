/**
 * Optional cloud sync — POST local reports to PrivBeacon (Pro/Enterprise API key).
 */

const { AGENT_VERSION } = require("./scanner");

const DEFAULT_SYNC_URL = "https://privbeacon.com/api/v1/agent/sync";

function syncConfig() {
  const apiKey = (process.env.PRIVBEACON_API_KEY || "").trim();
  const syncUrl = (process.env.PRIVBEACON_SYNC_URL || DEFAULT_SYNC_URL).trim();
  return { apiKey, syncUrl };
}

function assertSyncUrl(syncUrl) {
  let parsed;
  try {
    parsed = new URL(syncUrl);
  } catch {
    throw new Error("PRIVBEACON_SYNC_URL is not a valid URL.");
  }
  const local =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "::1";
  if (parsed.protocol === "http:" && !local) {
    throw new Error("PRIVBEACON_SYNC_URL must be https unless it is localhost.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("PRIVBEACON_SYNC_URL must be http(s).");
  }
  const known =
    parsed.hostname === "privbeacon.com" ||
    parsed.hostname === "www.privbeacon.com" ||
    parsed.hostname.endsWith(".privbeacon.com") ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "::1";
  if (!known) {
    console.warn(`[PrivBeacon Agent] Syncing to ${parsed.hostname}. Reports will leave this device.`);
  }
  if (!parsed.pathname.includes("/api/v1/agent/sync")) {
    throw new Error("PRIVBEACON_SYNC_URL must point at /api/v1/agent/sync (see Dashboard → On-Prem).");
  }
}

function toCloudReport(report) {
  return {
    url: report.url,
    scannedAt: report.scannedAt,
    trackers: report.trackers || [],
    thirdPartyDomains: report.thirdPartyDomains || [],
    consentIssues: report.consentIssues || [],
    consentSignals: report.consentSignals,
    gdprChecks: report.gdprChecks || [],
    ccpaChecks: report.ccpaChecks || [],
    regionalCompliance: report.regionalCompliance || [],
    totalComplianceGaps: report.totalComplianceGaps ?? 0,
    focusedLaws: report.focusedLaws || [],
    sitePlatform: report.sitePlatform || "unknown",
    score: report.score,
    privacyBudgetImpact: report.privacyBudgetImpact ?? 0,
    htmlSnippet: String(report.htmlSnippet || "").slice(0, 480),
    legalPagesScanned: report.legalPagesScanned || [],
    privacyPagesScanned: report.privacyPagesScanned || report.legalPagesScanned || [],
    localId: report.id,
  };
}

async function syncReports(reports, overrides = {}) {
  const { apiKey, syncUrl } = { ...syncConfig(), ...overrides };
  if (!apiKey) {
    throw new Error("PRIVBEACON_API_KEY is not set. Create an agent key in Dashboard → On-Prem.");
  }
  assertSyncUrl(syncUrl);

  const payload = reports.filter((r) => r && r.url && typeof r.score === "number");
  if (payload.length === 0) {
    return { accepted: 0, skipped: reports.length, scans: [], message: "No URL reports to sync" };
  }

  const res = await fetch(syncUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": `PrivBeacon-Agent/${AGENT_VERSION}`,
    },
    body: JSON.stringify({
      agentVersion: AGENT_VERSION,
      mode: "on-prem",
      reports: payload.map(toCloudReport),
    }),
    signal: AbortSignal.timeout(60_000),
  });

  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`Sync failed (HTTP ${res.status}): ${text.slice(0, 200)}`);
  }

  if (!res.ok) {
    throw new Error(data.error || `Sync failed (HTTP ${res.status})`);
  }

  return data;
}

module.exports = { syncReports, syncConfig, DEFAULT_SYNC_URL, toCloudReport };
