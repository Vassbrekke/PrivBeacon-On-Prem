/**
 * On-prem privacy scanner — static fetch only (no Playwright/cheerio).
 * Mirrors the cloud engine's trackers, consent, legal pages, platform, GPC, and scoring.
 */

const http = require("http");
const https = require("https");
const { runRegionalCompliance, calculateFocusedScore } = require("./compliance");

const AGENT_VERSION = "1.2.1";
const USER_AGENT = `PrivBeacon-Agent/${AGENT_VERSION}`;
const MAX_HTML_BYTES = 1_200_000;
const FETCH_TIMEOUT_MS = 10_000;
const LEGAL_TIMEOUT_MS = 6_000;
const MAX_REDIRECTS = 4;

const TRACKER_DOMAINS = {
  "google-analytics.com": { vendor: "Google", category: "Analytics", severity: "high" },
  "googletagmanager.com": { vendor: "Google", category: "Tag Manager", severity: "high" },
  "doubleclick.net": { vendor: "Google", category: "Advertising", severity: "high" },
  "googleadservices.com": { vendor: "Google", category: "Advertising", severity: "high" },
  "googlesyndication.com": { vendor: "Google", category: "Advertising", severity: "high" },
  "adservice.google.com": { vendor: "Google", category: "Advertising", severity: "high" },
  "facebook.net": { vendor: "Meta", category: "Social/Ads", severity: "high" },
  "facebook.com/tr": { vendor: "Meta", category: "Pixel", severity: "high" },
  "connect.facebook.net": { vendor: "Meta", category: "Pixel", severity: "high" },
  "hotjar.com": { vendor: "Hotjar", category: "Session Recording", severity: "high" },
  "mixpanel.com": { vendor: "Mixpanel", category: "Analytics", severity: "medium" },
  "segment.com": { vendor: "Segment", category: "CDP", severity: "medium" },
  "segment.io": { vendor: "Segment", category: "CDP", severity: "medium" },
  "amplitude.com": { vendor: "Amplitude", category: "Analytics", severity: "medium" },
  "fullstory.com": { vendor: "FullStory", category: "Session Recording", severity: "high" },
  "clarity.ms": { vendor: "Microsoft", category: "Analytics", severity: "medium" },
  "linkedin.com/insight": { vendor: "LinkedIn", category: "Ads", severity: "medium" },
  "snap.licdn.com": { vendor: "LinkedIn", category: "Ads", severity: "medium" },
  "tiktok.com/i18n/pixel": { vendor: "TikTok", category: "Ads", severity: "high" },
  "analytics.tiktok.com": { vendor: "TikTok", category: "Ads", severity: "high" },
  "hubspot.com": { vendor: "HubSpot", category: "Marketing", severity: "medium" },
  "intercom.io": { vendor: "Intercom", category: "Chat/Support", severity: "low" },
  "crisp.chat": { vendor: "Crisp", category: "Chat", severity: "low" },
  "stripe.com": { vendor: "Stripe", category: "Payment", severity: "low" },
  "sentry.io": { vendor: "Sentry", category: "Error Tracking", severity: "low" },
  "newrelic.com": { vendor: "New Relic", category: "APM", severity: "low" },
  "datadoghq.com": { vendor: "Datadog", category: "APM", severity: "low" },
  "mouseflow.com": { vendor: "Mouseflow", category: "Session Recording", severity: "high" },
  "crazyegg.com": { vendor: "Crazy Egg", category: "Heatmaps", severity: "medium" },
  "optimizely.com": { vendor: "Optimizely", category: "A/B Testing", severity: "medium" },
  "quantserve.com": { vendor: "Quantcast", category: "Advertising", severity: "high" },
  "scorecardresearch.com": { vendor: "Comscore", category: "Analytics", severity: "medium" },
  "ads-twitter.com": { vendor: "Twitter/X", category: "Ads", severity: "high" },
  "static.ads-twitter.com": { vendor: "Twitter/X", category: "Ads", severity: "high" },
  "pinimg.com": { vendor: "Pinterest", category: "Ads", severity: "medium" },
  "cdn.heapanalytics.com": { vendor: "Heap", category: "Analytics", severity: "medium" },
  "plausible.io": { vendor: "Plausible", category: "Privacy-friendly Analytics", severity: "low" },
  "matomo.cloud": { vendor: "Matomo", category: "Analytics", severity: "low" },
  "bat.bing.com": { vendor: "Microsoft", category: "Ads", severity: "medium" },
  "mc.yandex.ru": { vendor: "Yandex", category: "Analytics", severity: "medium" },
  "cdn.mxpnl.com": { vendor: "Mixpanel", category: "Analytics", severity: "medium" },
  "js.hs-scripts.com": { vendor: "HubSpot", category: "Marketing", severity: "medium" },
};

const INLINE_TRACKER_SIGNALS = [
  { test: /\bgtag\s*\(|\bga\s*\(\s*['"]create|['"]G-[A-Z0-9]{6,}/, domain: "gtag-inline", vendor: "Google", category: "Analytics", severity: "high", description: "Google gtag/GA snippet in page source (static)" },
  { test: /\bfbq\s*\(/, domain: "fbq-inline", vendor: "Meta", category: "Pixel", severity: "high", description: "Meta fbq() snippet in page source (static)" },
  { test: /\bttq\s*\.(?:load|track|page)\s*\(/, domain: "ttq-inline", vendor: "TikTok", category: "Ads", severity: "high", description: "TikTok ttq snippet in page source (static)" },
  { test: /\b_paq\s*\.push\s*\(/, domain: "matomo-inline", vendor: "Matomo", category: "Analytics", severity: "low", description: "Matomo _paq snippet in page source (static)" },
  { test: /\bclarity\s*\(\s*['"]set['"]/, domain: "clarity-inline", vendor: "Microsoft", category: "Analytics", severity: "medium", description: "Microsoft Clarity snippet in page source (static)" },
];

const FIRST_PARTY_PROXY_PATHS = [
  { test: /\/gtag\/js|\/gtm\.js$/i, domain: "first-party-gtm", vendor: "Google", category: "Tag Manager", severity: "high", description: "First-party Google tag/GTM path (static)" },
  { test: /\/analytics\.js$/i, domain: "first-party-ga", vendor: "Google", category: "Analytics", severity: "high", description: "First-party analytics.js path (static)" },
  { test: /\/fbevents\.js$/i, domain: "first-party-meta", vendor: "Meta", category: "Pixel", severity: "high", description: "First-party Meta pixel path (static)" },
];

const SCAN_LIMITATIONS = [
  "static-html: JavaScript-only trackers, CNAME cloaking, and banners rendered after load may be missed",
  "keyword-checks: regional results are textual signals, not a legal certification",
  "gpc: compares the first HTML response only",
  "score: PrivBeacon heuristic, not a percentage of legal compliance",
];

const CMP_DOMAINS = {
  "onetrust.com": "OneTrust",
  "cookielaw.org": "OneTrust",
  "cookiebot.com": "Cookiebot",
  "didomi.io": "Didomi",
  "privacy-mgmt.com": "Didomi",
  "trustarc.com": "TrustArc",
  "iubenda.com": "Iubenda",
  "osano.com": "Osano",
  "termly.io": "Termly",
  "usercentrics.eu": "Usercentrics",
  "cookiepro.com": "CookiePro",
  "cookie-script.com": "CookieScript",
  "consentmanager.net": "ConsentManager",
};

const BANNER_MARKERS = [
  "onetrust-banner-sdk", "cybotcookiebotdialog", "didomi-popup", "didomi-notice",
  "truste-consent-track", "qc-cmp2", "iubenda-cs-banner", "osano-cm-dialog",
  "usercentrics-root", "cookie-banner", "cookie-consent", "cookie-notice",
  "consent-banner", "consent-modal", "cookieconsent",
];

const BANNER_KEYWORDS = [
  "cookie consent", "accept cookies", "we use cookies", "manage cookies",
  "privacy preferences", "consent manager", "cookie policy",
];

const PRIVACY_HREF = /privacy|personvern|datenschutz|privatliv|integritet|confidentialit|privacidad|cookie-?policy|cookiepolicy/i;
const PRIVACY_TEXT = /privacy policy|privacy notice|personvern|datenschutz|privatlivspolitik|integritetspolicy|politique de confidentialit/i;
const OPT_OUT_HREF = /do-not-sell|donotsell|privacy-choices|your-privacy-choices|opt-?out/i;
const OPT_OUT_TEXT = /do not sell|do not share|your privacy choices|opt-?out of sale/i;

const LEGAL_PATHS = [
  "/privacy", "/privacy-policy", "/privacy-notice", "/legal/privacy",
  "/cookies", "/cookie-policy", "/cookie-notice",
  "/terms", "/legal", "/impressum", "/personvern", "/datenschutz",
];

const PLATFORM_LABELS = {
  wordpress: "WordPress", shopify: "Shopify", nextjs: "Next.js", nuxt: "Nuxt.js",
  wix: "Wix", squarespace: "Squarespace", drupal: "Drupal", magento: "Magento",
  webflow: "Webflow", php: "PHP", javascript: "JavaScript app", static: "Static HTML",
  unknown: "Unknown",
};

function normalizeUrl(input) {
  const raw = String(input || "").trim();
  if (!raw) throw new Error("URL is required");
  const withScheme = /^https?:\/\//i.test(raw)
    ? raw
    : /^\d{1,3}(\.\d{1,3}){3}/.test(raw) || raw.startsWith("[") || raw.includes(".local")
      ? `http://${raw}`
      : `https://${raw}`;
  const url = new URL(withScheme);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only http and https URLs are allowed");
  }
  if (url.username || url.password) {
    url.username = "";
    url.password = "";
  }
  url.hash = "";
  return url.href.replace(/\/$/, "") || url.origin;
}

function extractDomain(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "";
  }
}

function isPrivateOrLocalHost(hostname) {
  const h = String(hostname || "").replace(/^\[|\]$/g, "").toLowerCase();
  if (!h) return false;
  if (h === "localhost" || h === "::1" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  return /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h);
}

function headerMap(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[String(k).toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  return out;
}

function fetchPage(targetUrl, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? FETCH_TIMEOUT_MS;
  const insecure = opts.insecure === true;
  const extraHeaders = opts.headers || {};
  const maxBytes = opts.maxBytes ?? MAX_HTML_BYTES;

  return new Promise((resolve) => {
    const attempt = (url, redirectsLeft) => {
      let parsed;
      try {
        parsed = new URL(url);
      } catch {
        resolve({ ok: false, html: "", headers: {}, status: 0, error: "Invalid URL", cookieNames: "" });
        return;
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        resolve({ ok: false, html: "", headers: {}, status: 0, error: "Blocked redirect", cookieNames: "" });
        return;
      }

      const lib = parsed.protocol === "https:" ? https : http;
      const req = lib.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
          path: `${parsed.pathname}${parsed.search}`,
          method: "GET",
          headers: {
            "User-Agent": USER_AGENT,
            Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-GB,en;q=0.9",
            Connection: "close",
            ...extraHeaders,
          },
          timeout: timeoutMs,
          rejectUnauthorized: !insecure,
        },
        (res) => {
          const status = res.statusCode || 0;
          const headers = headerMap(res.headers);
          const cookies = res.headers["set-cookie"];
          const cookieNames = Array.isArray(cookies)
            ? cookies.map((c) => c.split("=")[0]).join("; ")
            : "";

          if (status >= 300 && status < 400 && headers.location && redirectsLeft > 0) {
            res.resume();
            try {
              attempt(new URL(headers.location, url).href, redirectsLeft - 1);
            } catch {
              resolve({ ok: false, html: "", headers, status, error: "Bad redirect", cookieNames });
            }
            return;
          }

          const chunks = [];
          let size = 0;
          let truncated = false;
          res.on("data", (chunk) => {
            size += chunk.length;
            if (size > maxBytes) {
              truncated = true;
              req.destroy();
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            const html = Buffer.concat(chunks).toString("utf8");
            resolve({
              ok: status >= 200 && status < 400 && html.length > 0,
              html,
              headers,
              status,
              cookieNames,
              truncated,
              error: status >= 400 ? `HTTP ${status}` : "",
            });
          });
        }
      );
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", (err) => {
        resolve({
          ok: false,
          html: "",
          headers: {},
          status: 0,
          cookieNames: "",
          error: err.code || err.message || "unreachable",
        });
      });
      req.end();
    };

    attempt(targetUrl, MAX_REDIRECTS);
  });
}

function stripTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

function attrMatches(html, re) {
  const out = [];
  let m;
  const copy = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
  while ((m = copy.exec(html))) {
    if (m[1]) out.push(m[1]);
  }
  return out;
}

function findTrackers(html, pageUrl) {
  const lower = html.toLowerCase();
  const pageDomain = extractDomain(pageUrl);
  const found = new Map();
  const thirdParty = new Set();

  const urls = attrMatches(
    html,
    /(?:src|href|srcset|ping|poster|data-src|data-lazy-src|action|data)\s*=\s*["']([^"']+)["']/gi
  );

  for (const raw of urls) {
    if (!raw || raw.startsWith("data:") || raw.startsWith("#") || raw.startsWith("mailto:")) continue;
    const first = raw.split(/[\s,]/)[0];
    try {
      const resolved = new URL(first, pageUrl);
      const host = resolved.hostname.replace(/^www\./, "").toLowerCase();
      if (host && pageDomain && host !== pageDomain) thirdParty.add(host);
      if (host && pageDomain && host === pageDomain) {
        for (const proxy of FIRST_PARTY_PROXY_PATHS) {
          if (proxy.test.test(resolved.pathname) && !found.has(proxy.domain)) {
            found.set(proxy.domain, {
              domain: proxy.domain,
              vendor: proxy.vendor,
              category: proxy.category,
              severity: proxy.severity,
              description: proxy.description,
            });
          }
        }
      }
    } catch {
      /* ignore */
    }
  }

  for (const [domain, meta] of Object.entries(TRACKER_DOMAINS)) {
    if (!lower.includes(domain)) continue;
    if (found.has(domain)) continue;
    found.set(domain, {
      domain,
      vendor: meta.vendor,
      category: meta.category,
      severity: meta.severity,
      description: `${meta.vendor} ${meta.category} detected via ${domain}`,
    });
  }

  for (const signal of INLINE_TRACKER_SIGNALS) {
    if (!signal.test.test(html) || found.has(signal.domain)) continue;
    found.set(signal.domain, {
      domain: signal.domain,
      vendor: signal.vendor,
      category: signal.category,
      severity: signal.severity,
      description: signal.description,
    });
  }

  return { trackers: [...found.values()], thirdParty: [...thirdParty].slice(0, 30) };
}

function detectCmp(html) {
  const lower = html.toLowerCase();
  for (const [domain, vendor] of Object.entries(CMP_DOMAINS)) {
    if (lower.includes(domain)) return vendor;
  }
  return null;
}

function collectLinks(html, pageUrl) {
  const links = [];
  const re = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html))) {
    const attrs = m[1];
    const hrefMatch = attrs.match(/href\s*=\s*["']([^"']+)["']/i);
    if (!hrefMatch) continue;
    const href = hrefMatch[1].trim();
    if (!href || href.startsWith("#") || href.startsWith("javascript:") || href.startsWith("mailto:")) continue;
    const text = stripTags(m[2]).slice(0, 120);
    const aria = (attrs.match(/aria-label\s*=\s*["']([^"']+)["']/i) || [])[1] || "";
    let resolved;
    try {
      resolved = new URL(href, pageUrl).href;
    } catch {
      continue;
    }
    const inFooter = /footer/i.test(html.slice(Math.max(0, m.index - 400), m.index));
    links.push({ text: (aria || text).trim(), href: resolved, location: inFooter ? "footer" : "page" });
  }
  return links;
}

function analyzeConsent(html, pageUrl) {
  const lower = html.toLowerCase();
  const cmpVendor = detectCmp(html);
  const hasBannerMarker = BANNER_MARKERS.some((id) => lower.includes(id));
  const hasBannerKeyword = BANNER_KEYWORDS.some((k) => lower.includes(k));
  const htmlConsentCodeDetected = /cookieconsent|consentmanager|gdpr|tcfapi|__tcfapi/i.test(html);

  const links = collectLinks(html, pageUrl);
  const privacyPolicyLinks = links.filter(
    (l) => PRIVACY_HREF.test(l.href) || PRIVACY_TEXT.test(l.text)
  ).slice(0, 8);
  const optOutLinks = links.filter(
    (l) => OPT_OUT_HREF.test(l.href) || OPT_OUT_TEXT.test(l.text)
  ).slice(0, 8);
  const legalPageLinks = links.filter(
    (l) => /cookie|terms|legal|impressum|personvern|datenschutz/i.test(`${l.href} ${l.text}`)
  ).slice(0, 8);

  const bannerSource = cmpVendor || (hasBannerMarker ? "html-marker" : hasBannerKeyword ? "keyword" : null);

  return {
    hasConsentBanner: Boolean(cmpVendor || hasBannerMarker || hasBannerKeyword),
    bannerSource,
    hasPrivacyPolicyLink: privacyPolicyLinks.length > 0,
    privacyPolicyLinks,
    legalPageLinks,
    hasOptOutLink: optOutLinks.length > 0,
    optOutLinks,
    cmpVendor,
    scanMethod: "static",
    htmlConsentCodeDetected,
  };
}

function consentSignalsToIssues(signals, html, trackers) {
  const issues = [];
  if (!signals.hasConsentBanner && !signals.htmlConsentCodeDetected) {
    issues.push({
      id: "no_consent_banner",
      severity: signals.cmpVendor ? "high" : "critical",
      title: "No cookie consent banner detected",
      detail: signals.cmpVendor
        ? `${signals.cmpVendor} script found but no consent UI was detected in static HTML.`
        : "No consent popup, CMP, or consent code found in page source.",
    });
  } else if (!signals.hasConsentBanner && signals.htmlConsentCodeDetected) {
    issues.push({
      id: "consent_not_rendered",
      severity: "medium",
      title: "Consent code exists but banner not visible",
      detail: "Consent-management code found in page source, but no banner markup was detected. A JS-rendered banner needs a browser scan to verify.",
    });
  }

  if (!signals.hasPrivacyPolicyLink) {
    issues.push({
      id: "no_privacy_link",
      severity: "high",
      title: "Privacy policy link not found",
      detail: "No privacy policy link detected in page links (href patterns and link text).",
    });
  } else if (signals.privacyPolicyLinks.every((l) => l.location !== "footer")) {
    issues.push({
      id: "privacy_not_in_footer",
      severity: "low",
      title: "Privacy policy not in footer",
      detail: "Privacy link found but not in the footer — best practice is footer placement.",
    });
  }

  if (!signals.hasOptOutLink) {
    issues.push({
      id: "no_ccpa_optout",
      severity: "medium",
      title: "CCPA opt-out mechanism missing",
      detail: 'No "Do Not Sell" or privacy choices link found.',
    });
  }

  const preConsent = /<(?:script|iframe)\b[^>]*(?:google-analytics|googletagmanager|facebook\.net|doubleclick|hotjar|clarity\.ms)/i.test(html);
  if (preConsent && !signals.hasConsentBanner) {
    issues.push({
      id: "pre_consent_tracking",
      severity: signals.htmlConsentCodeDetected ? "medium" : "critical",
      title: "Trackers load before consent",
      detail: `${trackers.filter((t) => t.severity === "high").length || 1} tracking script(s) appear in page source without a detected consent mechanism.`,
    });
  }

  return issues;
}

function detectPlatform(html, headers, url) {
  const blob = `${html}\n${Object.entries(headers).map(([k, v]) => `${k}:${v}`).join("\n")}\n${url}`.toLowerCase();
  const hits = [];
  if (/\/wp-content\/|\/wp-includes\/|wordpress/.test(blob)) hits.push("wordpress");
  if (/cdn\.shopify|myshopify\.com|shopify/.test(blob)) hits.push("shopify");
  if (/__next_data__|\/_next\//.test(blob)) hits.push("nextjs");
  if (/__nuxt|\/_nuxt\//.test(blob)) hits.push("nuxt");
  if (/wix\.com|wixstatic/.test(blob)) hits.push("wix");
  if (/squarespace/.test(blob)) hits.push("squarespace");
  if (/\/sites\/default\/files\/|drupal/.test(blob)) hits.push("drupal");
  if (/mage\/|magento/.test(blob)) hits.push("magento");
  if (/webflow/.test(blob)) hits.push("webflow");
  if (/\.php\b|x-powered-by: php/.test(blob)) hits.push("php");
  const platform = hits[0] || (/<div id=["'](?:root|app|__next)["']/.test(html) ? "javascript" : "unknown");
  return platform;
}

async function fetchLegalPages(baseUrl, extraUrls, opts) {
  if (opts.skipLegal) return { urls: [], text: "" };
  const origin = new URL(baseUrl).origin;
  const seen = new Set();
  const urls = [];
  const chunks = [];
  const probes = [...new Set([
    ...LEGAL_PATHS.map((p) => `${origin}${p}`),
    ...extraUrls.filter((u) => {
      try {
        return new URL(u).origin === origin;
      } catch {
        return false;
      }
    }),
  ])].slice(0, opts.fast ? 4 : 8);

  for (const pageUrl of probes) {
    if (seen.has(pageUrl)) continue;
    seen.add(pageUrl);
    const res = await fetchPage(pageUrl, { timeoutMs: LEGAL_TIMEOUT_MS, insecure: opts.insecure, maxBytes: 400_000 });
    if (!res.ok || res.html.length < 120) continue;
    const text = stripTags(res.html);
    if (text.length < 150) continue;
    urls.push(pageUrl);
    chunks.push(text.slice(0, 20_000));
  }
  return { urls, text: chunks.join(" ") };
}

function headerIssues(pageUrl, headers, cookieNames) {
  const issues = [];
  try {
    if (new URL(pageUrl).protocol === "http:") {
      const host = new URL(pageUrl).hostname;
      const isLocal = /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
      if (isLocal) {
        issues.push({
          id: "insecure_http",
          severity: "medium",
          title: "Device served over HTTP",
          detail: "This local endpoint does not use HTTPS. Common on IoT firmware, but credentials and cookies travel in cleartext on the LAN.",
        });
      }
    }
  } catch {
    /* ignore */
  }
  const setCookie = headers["set-cookie"] || "";
  if (setCookie && /session|auth|token|sid=/i.test(setCookie) && !/;\s*secure/i.test(setCookie)) {
    issues.push({
      id: "insecure_cookie",
      severity: "medium",
      title: "Session cookie missing Secure flag",
      detail: "A session-like cookie was set without the Secure attribute.",
    });
  }
  if (headers["www-authenticate"]) {
    issues.push({
      id: "iot_auth_realm",
      severity: "low",
      title: "HTTP authentication exposed",
      detail: "Device advertised HTTP Basic/Digest auth. Default vendor passwords are a common IoT risk — change them if still default.",
    });
  }
  if (cookieNames) {
    /* cookie names recorded for platform hints only */
  }
  return issues;
}

function unreachableResult(url, error) {
  return {
    url,
    scannedAt: new Date().toISOString(),
    trackers: [],
    thirdPartyDomains: [],
    consentIssues: [{
      id: "unreachable",
      severity: "high",
      title: "Host unreachable",
      detail: `Could not fetch ${url}${error ? ` (${error})` : ""}`,
    }],
    consentSignals: {
      hasConsentBanner: false,
      bannerSource: null,
      hasPrivacyPolicyLink: false,
      privacyPolicyLinks: [],
      legalPageLinks: [],
      hasOptOutLink: false,
      optOutLinks: [],
      cmpVendor: null,
      scanMethod: "static",
    },
    gdprChecks: [],
    ccpaChecks: [],
    regionalCompliance: [],
    totalComplianceGaps: 0,
    focusedLaws: [],
    sitePlatform: "unknown",
    score: 0,
    privacyBudgetImpact: 0,
    htmlSnippet: `Unreachable · ${error || "no response"}`,
    legalPagesScanned: [],
    privacyPagesScanned: [],
  };
}

async function scanWebsite(inputUrl, options = {}) {
  let scanUrl;
  try {
    scanUrl = normalizeUrl(inputUrl);
  } catch (err) {
    return unreachableResult(String(inputUrl || ""), err.message);
  }

  let insecure = options.insecure === true;
  if (insecure && !options.insecureAny && !isPrivateOrLocalHost(new URL(scanUrl).hostname)) {
    insecure = false;
  }

  const page = await fetchPage(scanUrl, {
    insecure,
    timeoutMs: options.timeoutMs,
  });

  if (!page.ok) {
    return unreachableResult(scanUrl, page.error || `HTTP ${page.status}`);
  }

  const html = page.html;
  const { trackers, thirdParty } = findTrackers(html, scanUrl);
  let consentSignals = analyzeConsent(html, scanUrl);

  const extraLegal = [
    ...consentSignals.privacyPolicyLinks.map((l) => l.href),
    ...(consentSignals.legalPageLinks || []).map((l) => l.href),
  ];
  const legal = await fetchLegalPages(scanUrl, extraLegal, {
    insecure,
    skipLegal: options.skipLegal === true,
    fast: options.fast === true,
  });

  if (!consentSignals.hasPrivacyPolicyLink && legal.urls.some((u) => /privacy|personvern|datenschutz/i.test(u))) {
    consentSignals = {
      ...consentSignals,
      hasPrivacyPolicyLink: true,
      privacyPolicyLinks: [
        ...consentSignals.privacyPolicyLinks,
        { text: "Privacy page (probed)", href: legal.urls.find((u) => /privacy|personvern|datenschutz/i.test(u)), location: "probe" },
      ],
    };
  }

  const pageText = `${stripTags(html)} ${legal.text}`.toLowerCase();
  const consentIssues = [
    ...consentSignalsToIssues(consentSignals, html, trackers),
    ...headerIssues(scanUrl, page.headers, page.cookieNames),
  ];

  if (
    html.length < 120 &&
    stripTags(html).length < 20 &&
    trackers.length === 0 &&
    !consentSignals.cmpVendor
  ) {
    consentIssues.push({
      id: "page_load_blocked",
      severity: "high",
      title: "Page may not have fully loaded",
      detail: "Very little content was captured — the device may require authentication, or the site is a JS shell. Results may be incomplete.",
    });
  }

  if (options.gpc !== false) {
    const gpcPage = await fetchPage(scanUrl, {
      insecure,
      timeoutMs: Math.min(options.timeoutMs || FETCH_TIMEOUT_MS, 8000),
      headers: { "Sec-GPC": "1", DNT: "1" },
    });
    if (gpcPage.ok) {
      const baseVendors = new Set(trackers.map((t) => t.vendor));
      const gpcVendors = new Set(findTrackers(gpcPage.html, scanUrl).trackers.map((t) => t.vendor));
      const dropped = [...baseVendors].filter((v) => !gpcVendors.has(v));
      if (dropped.length === 0 && baseVendors.size > 0) {
        consentIssues.push({
          id: "gpc_not_respected",
          severity: "low",
          title: "GPC signal: trackers unchanged in first HTML",
          detail: "This is a lightweight signal, not proof of GPC compliance. The first HTML response still included the same known tracker hosts after Sec-GPC: 1. Scripts that load later in the browser are not compared.",
        });
      }
    }
  }

  const platform = detectPlatform(html, page.headers, scanUrl);
  const focusedLaws = Array.isArray(options.complianceLaws) ? options.complianceLaws : [];
  const regionalCompliance = runRegionalCompliance(
    { text: pageText, signals: consentSignals, consentIssues },
    focusedLaws
  );
  const focused = calculateFocusedScore({ trackers, consentIssues, regionalCompliance });
  const gdprChecks = regionalCompliance.find((r) => r.lawId === "gdpr")?.checks ?? [];
  const ccpaChecks = regionalCompliance.find((r) => r.lawId === "ccpa")?.checks ?? [];

  return {
    url: scanUrl,
    scannedAt: new Date().toISOString(),
    trackers,
    thirdPartyDomains: thirdParty,
    consentIssues,
    consentSignals,
    gdprChecks,
    ccpaChecks,
    regionalCompliance,
    totalComplianceGaps: focused.totalComplianceGaps,
    focusedLaws,
    sitePlatform: platform,
    score: focused.score,
    privacyBudgetImpact: focused.budgetImpact,
    htmlSnippet: `${PLATFORM_LABELS[platform] || platform} · ${stripTags(html).slice(0, 480)}`,
    legalPagesScanned: legal.urls,
    privacyPagesScanned: legal.urls,
    limitations: SCAN_LIMITATIONS,
    scoreMeaning: "PrivBeacon heuristic from static HTML signals — not a legal compliance percentage",
  };
}

function parseCidr(cidr) {
  const m = String(cidr).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!m) throw new Error("Subnet must look like 192.168.1.0/24");
  const prefix = Number(m[2]);
  if (prefix < 24 || prefix > 32) {
    throw new Error("Only /24 to /32 IPv4 subnets are allowed on-prem (protects small devices)");
  }
  const parts = m[1].split(".").map(Number);
  if (parts.some((n) => n < 0 || n > 255)) throw new Error("Invalid IPv4 address");
  const ip = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const mask = prefix === 32 ? 0xffffffff : (0xffffffff << (32 - prefix)) >>> 0;
  const network = ip & mask;
  const size = 2 ** (32 - prefix);
  const hosts = [];
  const first = prefix === 32 ? 0 : 1;
  const last = prefix === 32 ? 0 : size - 2;
  for (let i = first; i <= last; i++) {
    const n = (network + i) >>> 0;
    hosts.push(`${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`);
  }
  return { hosts, prefix };
}

function defaultPorts(iotMode, extraPorts) {
  if (extraPorts && extraPorts.length) return extraPorts;
  return iotMode ? [80, 443, 8080, 8443] : [80, 443];
}

async function mapPool(items, limit, worker) {
  const out = [];
  let i = 0;
  async function run() {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await worker(items[idx], idx);
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, limit) }, run));
  return out;
}

async function scanSubnet(cidr, options = {}) {
  const { hosts } = parseCidr(cidr);
  const ports = defaultPorts(options.iotMode, options.ports);
  const concurrency = Math.min(3, Math.max(1, Number(options.concurrency) || 2));
  const results = [];

  await mapPool(hosts, concurrency, async (host) => {
    const schemes = [];
    for (const port of ports) {
      const scheme = port === 443 || port === 8443 ? "https" : "http";
      const portPart = (scheme === "https" && port === 443) || (scheme === "http" && port === 80) ? "" : `:${port}`;
      schemes.push(`${scheme}://${host}${portPart}`);
    }

    for (const url of schemes) {
      const result = await scanWebsite(url, {
        insecure: options.insecure,
        insecureAny: options.insecureAny,
        skipLegal: true,
        fast: true,
        gpc: false,
        timeoutMs: 1500,
      });
      const unreachable = result.consentIssues.some((i) => i.id === "unreachable");
      if (unreachable) continue;
      results.push(result);
      break;
    }
  });

  return results;
}

module.exports = {
  AGENT_VERSION,
  scanWebsite,
  scanSubnet,
  normalizeUrl,
  parseCidr,
  isPrivateOrLocalHost,
};
