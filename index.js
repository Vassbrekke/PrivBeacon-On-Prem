#!/usr/bin/env node
/**
 * PrivBeacon On-Prem Scanner Agent
 * Run on Raspberry Pi or home lab for air-gapped / local IoT audits.
 *
 * Usage:
 *   node index.js scan --url https://192.168.1.100
 *   node index.js scan --subnet 192.168.1.0/24 --iot-mode
 *   node index.js export --format json
 */

const { scanWebsite } = require("./scanner");
const fs = require("fs");
const path = require("path");

const DATA_DIR = path.join(__dirname, "data");
const REPORTS_FILE = path.join(DATA_DIR, "reports.json");
const AGENT_VERSION = "1.0.0";

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadReports() {
  ensureDataDir();
  if (!fs.existsSync(REPORTS_FILE)) return [];
  return JSON.parse(fs.readFileSync(REPORTS_FILE, "utf8"));
}

function saveReport(report) {
  ensureDataDir();
  const reports = loadReports();
  reports.push(report);
  fs.writeFileSync(REPORTS_FILE, JSON.stringify(reports, null, 2));
}

async function scanUrl(url) {
  console.log(`[PrivBeacon Agent] Scanning ${url}...`);
  const result = await scanWebsite(url);
  const report = { ...result, agentVersion: AGENT_VERSION, mode: "on-prem" };
  saveReport(report);
  console.log(`[PrivBeacon Agent] Score: ${result.score}/100 | Trackers: ${result.trackers.length}`);
  return report;
}

async function scanSubnet(subnet, iotMode) {
  console.log(`[PrivBeacon Agent] Scanning subnet ${subnet}${iotMode ? " (IoT mode)" : ""}...`);
  const base = subnet.replace(/\.0\/24$/, "");
  const targets = iotMode
    ? [1, 100, 101, 102, 254].map((n) => `http://${base}.${n}`)
    : [1, 10, 20].map((n) => `http://${base}.${n}`);

  const results = [];
  for (const url of targets) {
    try {
      const r = await scanWebsite(url);
      if (r.trackers.length > 0 || r.consentIssues.length > 0) {
        results.push(r);
        console.log(`  Found signals at ${url} (score: ${r.score})`);
      }
    } catch {
      // host unreachable — expected for most IPs
    }
  }

  saveReport({ subnet, iotMode, results, scannedAt: new Date().toISOString() });
  console.log(`[PrivBeacon Agent] Subnet scan complete. ${results.length} host(s) with privacy signals.`);
  return results;
}

function exportReports(format) {
  const reports = loadReports();
  const output = format === "json" ? JSON.stringify(reports, null, 2) : reports.map((r) => r.url || r.subnet).join("\n");
  console.log(output);
}

function printHelp() {
  console.log(`
PrivBeacon On-Prem Agent v${AGENT_VERSION}

Commands:
  scan --url <url>                         Scan a single URL
  scan --subnet 192.168.1.0/24             Scan local subnet
  scan --subnet 192.168.1.0/24 --iot-mode  IoT-focused scan
  export --format json                     Export all reports

Install on Raspberry Pi:
  git clone https://github.com/Vassbrekke/PrivBeacon-On-Prem.git
  cd PrivBeacon-On-Prem
  npm install
  node index.js scan --url http://192.168.1.100
`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === "scan") {
    const urlIdx = args.indexOf("--url");
    const subnetIdx = args.indexOf("--subnet");
    const iotMode = args.includes("--iot-mode");

    if (urlIdx >= 0) return scanUrl(args[urlIdx + 1]);
    if (subnetIdx >= 0) return scanSubnet(args[subnetIdx + 1], iotMode);

    console.error("Usage: scan --url <url> | scan --subnet <cidr> [--iot-mode]");
    process.exit(1);
  }

  if (cmd === "export") {
    const fmtIdx = args.indexOf("--format");
    return exportReports(fmtIdx >= 0 ? args[fmtIdx + 1] : "json");
  }

  printHelp();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
