#!/usr/bin/env node
/**
 * PrivBeacon On-Prem Scanner Agent
 * Raspberry Pi / home lab / air-gapped networks.
 */

const fs = require("fs");
const http = require("http");
const https = require("https");
const path = require("path");
const { randomUUID } = require("crypto");
const { scanWebsite, scanSubnet, AGENT_VERSION, isPrivateOrLocalHost, normalizeUrl } = require("./scanner");
const { syncReports, syncConfig } = require("./sync");

const DATA_DIR = path.join(__dirname, "data");
const REPORTS_FILE = path.join(DATA_DIR, "reports.json");
const ENV_FILE = path.join(__dirname, ".env");

function loadEnv() {
  if (!fs.existsSync(ENV_FILE)) return;
  for (const line of fs.readFileSync(ENV_FILE, "utf8").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (key && process.env[key] == null) process.env[key] = val;
  }
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

function loadReports() {
  ensureDataDir();
  if (!fs.existsSync(REPORTS_FILE)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(REPORTS_FILE, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeReports(reports) {
  ensureDataDir();
  const tmp = `${REPORTS_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(reports, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, REPORTS_FILE);
}

function wrapReport(result) {
  return {
    id: randomUUID(),
    ...result,
    agentVersion: AGENT_VERSION,
    mode: "on-prem",
    synced: false,
    syncedAt: null,
  };
}

function saveReports(newReports) {
  const reports = loadReports();
  reports.push(...newReports);
  writeReports(reports);
  return newReports;
}

function argValue(args, flag) {
  const i = args.indexOf(flag);
  if (i < 0) return null;
  return args[i + 1] || null;
}

function hasFlag(args, flag) {
  return args.includes(flag);
}

function parsePorts(raw) {
  if (!raw) return null;
  const ports = raw.split(",").map((p) => Number(p.trim())).filter((n) => n > 0 && n < 65536);
  return ports.length ? ports : null;
}

function parseLaws(raw) {
  if (!raw) return [];
  return raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function scanOptionsFromArgs(args) {
  const insecureAny = hasFlag(args, "--insecure-any");
  return {
    insecure: hasFlag(args, "--insecure") || insecureAny,
    insecureAny,
    iotMode: hasFlag(args, "--iot-mode"),
    gpc: !hasFlag(args, "--no-gpc"),
    ports: parsePorts(argValue(args, "--ports")),
    complianceLaws: parseLaws(argValue(args, "--laws")),
  };
}

function printScan(result) {
  const trackers = result.trackers?.length ?? 0;
  const issues = result.consentIssues?.length ?? 0;
  const gaps = result.totalComplianceGaps ?? 0;
  console.log(`  ${result.url}`);
  console.log(`    Score ${result.score}/100 · ${trackers} tracker(s) · ${issues} consent issue(s) · ${gaps} privacy-signal gap(s)`);
}

function assertInsecureAllowed(target, opts) {
  if (!opts.insecure || opts.insecureAny) return;
  let host = String(target).split("/")[0];
  try {
    host = new URL(normalizeUrl(target)).hostname;
  } catch {
    /* CIDR or raw host */
  }
  if (isPrivateOrLocalHost(host)) return;
  console.error("--insecure is limited to private/LAN hosts. Pass --insecure-any to disable TLS verification for a public URL.");
  process.exit(1);
}

async function maybeSync(reports, doSync) {
  if (!doSync) return;
  const pending = reports.filter((r) => r.url && typeof r.score === "number");
  console.log(`[PrivBeacon Agent] Syncing ${pending.length} report(s)...`);
  const result = await syncReports(pending);
  markSynced(pending.map((r) => r.id), result);
  console.log(`[PrivBeacon Agent] Synced ${result.accepted ?? 0} report(s).`);
  if (result.scans?.length) {
    for (const s of result.scans) {
      if (s.scanId) console.log(`    ${s.url} → ${s.reportUrl || s.scanId}`);
    }
  }
}

function markSynced(ids, syncResult) {
  const accepted = new Set(
    (syncResult?.scans || []).filter((s) => s.scanId && s.localId).map((s) => s.localId)
  );
  if (accepted.size === 0) return;
  const reports = loadReports();
  const now = new Date().toISOString();
  for (const r of reports) {
    if (accepted.has(r.id) || (ids.includes(r.id) && accepted.has(r.id))) {
      r.synced = true;
      r.syncedAt = now;
    }
  }
  writeReports(reports);
}

async function cmdScan(args) {
  const url = argValue(args, "--url");
  const subnet = argValue(args, "--subnet");
  const doSync = hasFlag(args, "--sync");
  const opts = scanOptionsFromArgs(args);

  if (url) {
    assertInsecureAllowed(url, opts);
    if (opts.insecure) console.warn("[PrivBeacon Agent] TLS certificate verification is disabled for this scan.");
    console.log(`[PrivBeacon Agent] Scanning ${url}...`);
    const result = await scanWebsite(url, opts);
    const report = wrapReport(result);
    saveReports([report]);
    printScan(result);
    console.log("    Heuristic from static HTML — not a legal certification.");
    await maybeSync([report], doSync);
    return;
  }

  if (subnet) {
    assertInsecureAllowed(subnet, opts);
    if (opts.insecure) console.warn("[PrivBeacon Agent] TLS certificate verification is disabled for this scan.");
    console.log(`[PrivBeacon Agent] Scanning subnet ${subnet}${opts.iotMode ? " (IoT ports)" : ""}...`);
    const results = await scanSubnet(subnet, opts);
    const reports = results.map(wrapReport);
    saveReports(reports);
    console.log(`[PrivBeacon Agent] ${results.length} reachable host(s).`);
    for (const r of results) printScan(r);
    if (results.length) console.log("    Heuristic from static HTML — not a legal certification.");
    await maybeSync(reports, doSync);
    return;
  }

  console.error("Usage: scan --url <url> | scan --subnet <cidr> [--iot-mode] [--sync] [--insecure] [--laws gdpr,ccpa]");
  process.exit(1);
}

async function cmdSync() {
  const pending = loadReports().filter((r) => !r.synced && r.url && typeof r.score === "number");
  if (pending.length === 0) {
    console.log("[PrivBeacon Agent] Nothing to sync.");
    return;
  }
  console.log(`[PrivBeacon Agent] Syncing ${pending.length} unsynced report(s)...`);
  const result = await syncReports(pending);
  markSynced(pending.map((r) => r.id), result);
  console.log(`[PrivBeacon Agent] Accepted ${result.accepted ?? 0}.`);
  if (result.error) console.error(result.error);
  for (const s of result.scans || []) {
    if (s.error) console.error(`  ${s.url}: ${s.error}`);
    else if (s.reportUrl) console.log(`  ${s.url} → ${s.reportUrl}`);
  }
}

function cmdExport(args) {
  const format = argValue(args, "--format") || "json";
  const reports = loadReports();
  if (format === "json") {
    console.log(JSON.stringify(reports, null, 2));
    return;
  }
  console.log(reports.map((r) => r.url || r.subnet).filter(Boolean).join("\n"));
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function uiPage(tokenRequired) {
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>PrivBeacon On-Prem</title>
<style>
:root{color-scheme:dark;--bg:#09090b;--card:#18181b;--line:#27272a;--text:#fafafa;--muted:#a1a1aa;--accent:#38bdf8}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--text)}
main{max-width:720px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:6px}
input,select{width:100%;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:#09090b;color:var(--text)}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
button{background:var(--accent);color:#082f49;border:0;border-radius:8px;padding:10px 14px;font-weight:600;cursor:pointer}
button.sec{background:transparent;color:var(--text);border:1px solid var(--line)}
.report{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-top:1px solid var(--line);font-size:13px}
.score{font-weight:700}.ok{color:#34d399}.warn{color:#fbbf24}.bad{color:#fb7185}
#status{color:var(--muted);min-height:1.2em;margin-top:8px}
</style></head><body><main>
<h1>PrivBeacon On-Prem</h1>
<p class="sub">Local scanner · v${escapeHtml(AGENT_VERSION)} · reports stay on this device unless you sync</p>
<div class="card">
  <form id="scan">
    <label for="url">URL or device</label>
    <input id="url" name="url" placeholder="http://192.168.1.1" required ${tokenRequired ? "" : ""}/>
    ${tokenRequired ? `<label for="token" style="margin-top:10px">Agent token</label><input id="token" name="token" type="password" autocomplete="off"/>` : ""}
    <div class="row">
      <button type="submit">Scan</button>
      <button type="button" class="sec" id="syncBtn">Sync to website</button>
    </div>
    <div id="status"></div>
  </form>
</div>
<div class="card">
  <strong>Recent reports</strong>
  <div id="list">Loading…</div>
</div>
<script>
const tokenInput = document.getElementById("token");
function esc(s){return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}
function headers() {
  const h = { "Content-Type": "application/json" };
  if (tokenInput && tokenInput.value) h["X-Agent-Token"] = tokenInput.value;
  return h;
}
async function load() {
  const res = await fetch("/api/reports", { headers: headers() });
  const data = await res.json();
  const el = document.getElementById("list");
  if (!res.ok) { el.textContent = data.error || "Unauthorized"; return; }
  const reports = (data.reports || []).slice().reverse().slice(0, 30);
  if (!reports.length) { el.textContent = "No scans yet."; return; }
  el.innerHTML = reports.map(r => {
    const cls = r.score >= 80 ? "ok" : r.score >= 60 ? "warn" : "bad";
    return '<div class="report"><div>' + esc(r.url) + '<div class="sub">' + esc(r.scannedAt) + (r.synced ? " · synced" : "") + '</div></div><div class="score ' + cls + '">' + esc(r.score) + '</div></div>';
  }).join("");
}
document.getElementById("scan").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = document.getElementById("status");
  status.textContent = "Scanning…";
  const res = await fetch("/api/scan", { method: "POST", headers: headers(), body: JSON.stringify({ url: document.getElementById("url").value }) });
  const data = await res.json();
  status.textContent = res.ok ? ("Score " + data.score + "/100") : (data.error || "Scan failed");
  load();
});
document.getElementById("syncBtn").addEventListener("click", async () => {
  const status = document.getElementById("status");
  status.textContent = "Syncing…";
  const res = await fetch("/api/sync", { method: "POST", headers: headers() });
  const data = await res.json();
  status.textContent = res.ok ? ("Synced " + (data.accepted || 0)) : (data.error || "Sync failed");
  load();
});
load();
</script>
</main></body></html>`;
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) {
        reject(new Error("payload too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function json(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  });
  res.end(data);
}

function timingSafeEqual(a, b) {
  const crypto = require("crypto");
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  const len = Math.max(left.length, right.length, 32);
  const x = Buffer.alloc(len);
  const y = Buffer.alloc(len);
  left.copy(x);
  right.copy(y);
  return crypto.timingSafeEqual(x, y) && left.length === right.length;
}

function authLimiter() {
  const hits = new Map();
  return function allowed(ip) {
    const now = Date.now();
    const entry = hits.get(ip);
    if (!entry || now > entry.resetAt) {
      hits.set(ip, { count: 1, resetAt: now + 10 * 60 * 1000 });
      return true;
    }
    if (entry.count >= 8) return false;
    entry.count += 1;
    return true;
  };
}

function cmdServe(args) {
  const port = Number(argValue(args, "--port") || process.env.PORT || 8080);
  const host = argValue(args, "--host") || "127.0.0.1";
  const token = (process.env.PRIVBEACON_AGENT_TOKEN || "").trim();
  const tlsCert = argValue(args, "--tls-cert") || process.env.PRIVBEACON_TLS_CERT || "";
  const tlsKey = argValue(args, "--tls-key") || process.env.PRIVBEACON_TLS_KEY || "";
  const useTls = Boolean(tlsCert && tlsKey);
  if (host !== "127.0.0.1" && host !== "localhost" && !token) {
    console.error("Bind to a non-local host requires PRIVBEACON_AGENT_TOKEN.");
    process.exit(1);
  }
  if (useTls && (!fs.existsSync(tlsCert) || !fs.existsSync(tlsKey))) {
    console.error("TLS cert/key files were set but could not be read.");
    process.exit(1);
  }

  let scanning = false;
  const allowAuthAttempt = authLimiter();

  const handler = async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const exposed = host !== "127.0.0.1" && host !== "localhost";
    if (exposed) {
      const ip = req.socket.remoteAddress || "unknown";
      const provided = String(req.headers["x-agent-token"] || "");
      if (!token || !timingSafeEqual(provided, token)) {
        if (url.pathname === "/" && req.method === "GET") {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
          res.end(uiPage(true));
          return;
        }
        if (!allowAuthAttempt(ip)) {
          json(res, 429, { error: "Too many failed attempts" });
          return;
        }
        json(res, 401, { error: "Unauthorized" });
        return;
      }
    }

    try {
      if (req.method === "GET" && url.pathname === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        res.end(uiPage(false));
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/reports") {
        const reports = loadReports().map((r) => ({
          id: r.id, url: r.url, score: r.score, scannedAt: r.scannedAt, synced: r.synced,
          trackers: r.trackers?.length ?? 0, consentIssues: r.consentIssues?.length ?? 0,
        }));
        json(res, 200, { reports });
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/scan") {
        if (scanning) {
          json(res, 429, { error: "A scan is already running" });
          return;
        }
        const body = JSON.parse(await readBody(req, 4096) || "{}");
        if (!body.url || typeof body.url !== "string") {
          json(res, 400, { error: "url required" });
          return;
        }
        scanning = true;
        try {
          const result = await scanWebsite(body.url, {
            insecure: hasFlag(args, "--insecure") || hasFlag(args, "--insecure-any"),
            insecureAny: hasFlag(args, "--insecure-any"),
          });
          const report = wrapReport(result);
          saveReports([report]);
          json(res, 200, { score: result.score, url: result.url, id: report.id, trackers: result.trackers.length });
        } finally {
          scanning = false;
        }
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/sync") {
        try {
          const pending = loadReports().filter((r) => !r.synced && r.url && typeof r.score === "number");
          const result = await syncReports(pending);
          markSynced(pending.map((r) => r.id), result);
          json(res, 200, result);
        } catch (err) {
          json(res, 400, { error: err.message || "Sync failed" });
        }
        return;
      }
      json(res, 404, { error: "Not found" });
    } catch (err) {
      const invalid = err instanceof SyntaxError || err.message === "payload too large";
      json(res, invalid ? 400 : 500, {
        error: invalid ? (err.message === "payload too large" ? "Payload too large" : "Invalid JSON") : "Server error",
      });
    }
  };

  const server = useTls
    ? https.createServer(
        { cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) },
        handler
      )
    : http.createServer(handler);

  server.listen(port, host, () => {
    const scheme = useTls ? "https" : "http";
    console.log(`[PrivBeacon Agent] Listening on ${scheme}://${host}:${port}`);
    if (host === "127.0.0.1") console.log("  Bound to localhost. Use --host 0.0.0.0 and PRIVBEACON_AGENT_TOKEN to share on LAN.");
    if (host !== "127.0.0.1" && host !== "localhost" && !useTls) {
      console.warn("  LAN bind without TLS: the agent token travels in cleartext. Pass --tls-cert and --tls-key, or put a reverse proxy in front.");
    }
  });
}

function usage() {
  console.log(`
PrivBeacon On-Prem Agent v${AGENT_VERSION}

Commands:
  scan --url <url>                 Scan a site or local device
  scan --subnet 192.168.1.0/24     Scan a /24 (HTTP/HTTPS)
  scan --subnet 192.168.1.0/24 --iot-mode
                                   Also try 8080/8443
  scan --url <url> --sync          Scan and push to PrivBeacon
  scan --url <url> --insecure      Allow self-signed TLS on LAN/IoT
  scan --url <url> --insecure-any  Same, including public HTTPS hosts
  scan --url <url> --laws gdpr,ccpa
                                   Score only selected frameworks
  sync                             Push unsynced local reports
  export --format json             Print reports.json
  serve [--port 8080] [--host 127.0.0.1]
                                   Tiny local UI for the Pi
  serve --host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem
                                   LAN UI over HTTPS

Env (optional .env in this folder):
  PRIVBEACON_API_KEY     Agent key from Dashboard → On-Prem
  PRIVBEACON_SYNC_URL    https://privbeacon.com/api/v1/agent/sync
  PRIVBEACON_AGENT_TOKEN Required if serve --host is not localhost
  PRIVBEACON_TLS_CERT    Optional PEM for serve HTTPS
  PRIVBEACON_TLS_KEY     Optional PEM for serve HTTPS
`);
}

async function main() {
  loadEnv();
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === "scan") return cmdScan(args);
  if (cmd === "sync") return cmdSync();
  if (cmd === "export") return cmdExport(args);
  if (cmd === "serve") return cmdServe(args);

  usage();
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
