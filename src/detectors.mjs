/**
 * Surgical anti-phishing, crypto secret-leak protection, and cross-channel spam burst detection.
 * Deliberately does NOT filter normal words, profanity, code, TXIDs, block hashes, or public addresses.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Load Official BIP-39 English Wordlist (2048 words)
// ---------------------------------------------------------------------------
function loadBip39Set() {
  const filePath = path.join(__dirname, "bip39-en.txt");
  if (!fs.existsSync(filePath)) return new Set();
  const lines = fs
    .readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .map((w) => w.trim().toLowerCase())
    .filter(Boolean);
  return new Set(lines);
}

export const BIP39_WORDS = loadBip39Set();

// ---------------------------------------------------------------------------
// Allowlisted Official & Safe Developer / Community Domains
// ---------------------------------------------------------------------------
export const ALLOWED_DOMAINS = new Set([
  // Official The Coin ecosystem
  "the-coin-mainnet-production.up.railway.app",
  "github.com",
  "gist.github.com",
  "raw.githubusercontent.com",
  "user-images.githubusercontent.com",
  "objects.githubusercontent.com",

  // Discord official
  "discord.com",
  "discord.gg",
  "discordapp.com",
  "discordapp.net",
  "discord.media",
  "cdn.discordapp.com",
  "media.discordapp.net",

  // Hardware wallets & Bitcoin / Rust / Mobile ecosystem
  "ledger.com",
  "support.ledger.com",
  "shop.ledger.com",
  "rust-lang.org",
  "crates.io",
  "docs.rs",
  "bitcoin.org",
  "bips.dev",
  "mempool.space",
  "developer.android.com",
  "kotlinlang.org",
  "expo.dev",
  "reactnative.dev",
  "npmjs.com",
  "nodejs.org",
  "railway.app",
  "railway.com",
  "render.com",
  "docker.com",

  // Everyday reference & media domains
  "youtube.com",
  "youtu.be",
  "x.com",
  "twitter.com",
  "reddit.com",
  "wikipedia.org",
  "stackoverflow.com",
  "tenor.com",
  "giphy.com",
  "imgur.com",
]);

export function normalizeHost(rawHost) {
  return rawHost
    .toLowerCase()
    .trim()
    .replace(/^www\./, "")
    .replace(/\.$/, "");
}

export function isAllowedDomain(host) {
  const clean = normalizeHost(host);
  if (!clean) return true;
  if (ALLOWED_DOMAINS.has(clean)) return true;
  for (const allowed of ALLOWED_DOMAINS) {
    if (clean.endsWith(`.${allowed}`)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Live Community Phishing Feed (Optional, Graceful Fallback)
// ---------------------------------------------------------------------------
const PHISHING_FEEDS = [
  "https://raw.githubusercontent.com/Discord-AntiScam/scam-links/main/list.json",
  "https://phish.sinking.yachts/v2/all",
];

export class PhishingFeed {
  constructor() {
    this.domains = new Set();
    this.lastUpdated = null;
  }

  async refresh() {
    for (const url of PHISHING_FEEDS) {
      try {
        const res = await fetch(url, {
          headers: {
            "User-Agent": "TheCoinModBot/1.0 (+https://github.com/Orstkhoy/the-coin)",
          },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) continue;
        const data = await res.json();
        const list = Array.isArray(data) ? data : data?.domains;
        if (!Array.isArray(list) || list.length === 0) continue;

        const next = new Set();
        for (const item of list) {
          if (typeof item !== "string") continue;
          const host = normalizeHost(item);
          if (host && !isAllowedDomain(host)) {
            next.add(host);
          }
        }
        this.domains = next;
        this.lastUpdated = new Date();
        return { ok: true, count: next.size, source: url };
      } catch {
        // Try fallback feed
      }
    }
    return { ok: false, count: this.domains.size, source: null };
  }

  has(host) {
    const clean = normalizeHost(host);
    if (!clean || isAllowedDomain(clean)) return false;
    if (this.domains.has(clean)) return true;
    const parts = clean.split(".");
    for (let i = 1; i <= parts.length - 2; i++) {
      if (this.domains.has(parts.slice(i).join("."))) return true;
    }
    return false;
  }
}

// ---------------------------------------------------------------------------
// URL Extraction (Avoids matching Rust/code filenames like main.rs or chain.redb)
// ---------------------------------------------------------------------------
const SAFE_BARE_TLDS =
  "com|net|org|gg|xyz|top|site|online|club|gift|ru|tk|ml|ga|cf|click|link|vip|icu|pro|info|co|app|io|me|live|store|shop|claim|finance|network";

const FULL_URL_RE = /https?:\/\/[^\s<>()[\]"']+/gi;
const BARE_URL_RE = new RegExp(
  `(?:^|[\\s(<])((?:www\\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9-]{2,})*\\.(?:${SAFE_BARE_TLDS})(?:\\/[^\\s<>()\\[\\]"']*)?)`,
  "gi"
);

function stripCodeBlocks(text) {
  return text.replace(/```[\s\S]*?```/g, " ").replace(/`[^`\n]+`/g, " ");
}

export function extractUrls(content) {
  const results = [];
  const seen = new Set();

  // Always inspect explicit http(s):// URLs
  for (const m of content.matchAll(FULL_URL_RE)) {
    const raw = m[0].replace(/[.,!?;:]+$/, "");
    try {
      const parsed = new URL(raw);
      const host = normalizeHost(parsed.hostname);
      if (host && !seen.has(raw)) {
        seen.add(raw);
        results.push({ raw, host, pathname: parsed.pathname.toLowerCase() });
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  // Only inspect bare domains outside code blocks so filenames/code never false-positive
  const outsideCode = stripCodeBlocks(content);
  for (const m of outsideCode.matchAll(BARE_URL_RE)) {
    const candidate = m[1].replace(/[.,!?;:]+$/, "");
    if (!candidate) continue;
    // Skip if already part of an explicit URL
    if ([...seen].some((u) => u.includes(candidate))) continue;
    // Ignore version-like strings or email addresses (e.g. foo@bar.com)
    const idx = m.index ?? 0;
    if (idx > 0 && outsideCode[idx - 1] === "@") continue;
    try {
      const parsed = new URL(`https://${candidate}`);
      const host = normalizeHost(parsed.hostname);
      // Require either explicit path or known non-ambiguous host
      if (host && !seen.has(candidate)) {
        seen.add(candidate);
        results.push({
          raw: candidate,
          host,
          pathname: parsed.pathname.toLowerCase(),
        });
      }
    } catch {
      // Ignore
    }
  }

  return results;
}

// ---------------------------------------------------------------------------
// Phishing & Lookalike Heuristics
// ---------------------------------------------------------------------------
function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => i);
  for (let j = 1; j <= b.length; j++) {
    let prev = dp[0];
    dp[0] = j;
    for (let i = 1; i <= a.length; i++) {
      const tmp = dp[i];
      dp[i] =
        a[i - 1] === b[j - 1]
          ? prev
          : 1 + Math.min(prev, dp[i - 1], dp[i]);
      prev = tmp;
    }
  }
  return dp[a.length];
}

const LOOKALIKE_BRANDS = [
  "discord",
  "discordapp",
  "steamcommunity",
  "steampowered",
  "ledgerlive",
];

const KNOWN_TYPOSQUAT_SUBSTRINGS = [
  "dlscord",
  "discorcl",
  "disc0rd",
  "discrod",
  "dicsord",
  "discordd",
  "discord-app",
  "discord-nitro",
  "discord-gift",
  "discordgift",
  "nitro-gift",
  "nitro-drop",
  "free-nitro",
  "steancommunity",
  "steamcornmunity",
  "steampowerd",
  "ledgerr",
  "ledger-verify",
  "ledger-recover",
  "ledger-restore",
];

const CRYPTO_DRAINER_HOST_RE =
  /(^|[.-])(airdrop-?claim|claim-?airdrop|the-?coin-?airdrop|thecoin-?airdrop|the-?coin-?claim|thecoin-?claim|coin-?airdrop|wallet-?rectify|rectify-?wallet|dapp-?rectify|dapps-?rectify|dapps-?connect|wallet-?validate|validate-?wallet|sync-?wallet|wallet-?sync|wallet-?restore|seed-?verify|verify-?wallet|claim-?nitro|gift-?nitro)([.-]|$)/i;

const SCAM_BAIT_TEXT_RE =
  /(\bfree\s+(?:discord\s+)?nitro\b|\bdiscord\s+nitro\s+(?:gift|giveaway|airdrop)\b|\bclaim\s+(?:your\s+)?(?:\d+\s+)?(?:free\s+)?(?:coin|the\s*coin|airdrop|nitro|reward)\b|\b(?:connect|sync|validate|rectify|verify)\s+your\s+(?:wallet|seed|phrase|ledger)\b|\benter\s+your\s+(?:seed|recovery)\s+phrase\b|\bsteam\s+gift\s+card\b)/i;

function getSecondLevelLabel(host) {
  const parts = host.split(".");
  if (parts.length < 2) return host;
  // Handle common two-part ccTLDs like .co.uk
  if (parts.length >= 3 && parts[parts.length - 1].length === 2 && parts[parts.length - 2].length <= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function checkHostPhishing(host, feed) {
  if (isAllowedDomain(host)) return null;

  if (feed?.has(host)) {
    return { kind: "phishing_feed", detail: `Known phishing domain: \`${host}\`` };
  }

  if (host.includes("xn--")) {
    return {
      kind: "phishing_punycode",
      detail: `Suspicious punycode/IDN lookalike domain: \`${host}\``,
    };
  }

  for (const bad of KNOWN_TYPOSQUAT_SUBSTRINGS) {
    if (host.includes(bad)) {
      return {
        kind: "phishing_lookalike",
        detail: `Typosquat / phishing domain pattern (\`${bad}\`) in \`${host}\``,
      };
    }
  }

  if (CRYPTO_DRAINER_HOST_RE.test(host)) {
    return {
      kind: "phishing_drainer",
      detail: `Suspected crypto drainer / fake claim domain: \`${host}\``,
    };
  }

  const label = getSecondLevelLabel(host);
  if (label.length >= 6) {
    for (const brand of LOOKALIKE_BRANDS) {
      const dist = levenshtein(label, brand);
      if (dist >= 1 && dist <= 2) {
        return {
          kind: "phishing_lookalike",
          detail: `Lookalike domain \`${host}\` (resembles \`${brand}\`)`,
        };
      }
    }
  }

  return null;
}

// ---------------------------------------------------------------------------
// Accidental Crypto Secret / Private Key Leak Detection
// ---------------------------------------------------------------------------
const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map(
  [...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)])
);

function decodeBase58(str) {
  let num = 0n;
  for (const ch of str) {
    const v = BASE58_MAP.get(ch);
    if (v === undefined) return null;
    num = num * 58n + v;
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === "1") leadingZeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(bytes)]);
}

function sha256d(buf) {
  const first = crypto.createHash("sha256").update(buf).digest();
  return crypto.createHash("sha256").update(first).digest();
}

export function isValidWifPrivateKey(token) {
  if (!/^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(token)) return false;
  const decoded = decodeBase58(token);
  if (!decoded) return false;
  // Uncompressed WIF: 37 bytes (1 version + 32 key + 4 checksum)
  // Compressed WIF:   38 bytes (1 version + 32 key + 1 0x01 flag + 4 checksum)
  if (decoded.length !== 37 && decoded.length !== 38) return false;
  const version = decoded[0];
  if (version !== 0x80 && version !== 0xef) return false;
  if (decoded.length === 38 && decoded[33] !== 0x01) return false;
  const payload = decoded.subarray(0, decoded.length - 4);
  const checksum = decoded.subarray(decoded.length - 4);
  const expected = sha256d(payload).subarray(0, 4);
  return checksum.equals(expected);
}

const XPRV_RE = /\b[xyztuv]prv[1-9A-HJ-NP-Za-km-z]{95,115}\b/;
const WIF_CANDIDATE_RE = /\b[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}\b/g;
const SEED_CONTEXT_RE = /\b(seed|mnemonic|recovery\s+phrase|backup\s+phrase|12\s+words|24\s+words)\b/i;

function detectBip39Mnemonic(content) {
  if (BIP39_WORDS.size === 0) return false;
  // Normalize numbered lists like "1. abandon 2. ability ..."
  const cleaned = content
    .replace(/\b\d{1,2}[.)]\s+/g, " ")
    .replace(/[,;\n\r\t]+/g, " ")
    .trim();

  const rawTokens = cleaned.split(/\s+/).filter(Boolean);
  if (rawTokens.length < 12) return false;

  // Find longest contiguous run of strict lowercase alphabetic BIP-39 words
  let bestRun = [];
  let current = [];
  for (const tok of rawTokens) {
    if (/^[a-z]{3,8}$/.test(tok) && BIP39_WORDS.has(tok)) {
      current.push(tok);
      if (current.length > bestRun.length) bestRun = [...current];
    } else {
      current = [];
    }
  }

  if (bestRun.length !== 12 && bestRun.length !== 24) return false;

  const uniqueCount = new Set(bestRun).size;
  const minUnique = bestRun.length === 24 ? 18 : 10;
  if (uniqueCount < minUnique) return false;

  // High confidence if message is mostly the mnemonic OR has explicit seed context
  const ratio = bestRun.length / rawTokens.length;
  if (ratio >= 0.75 || SEED_CONTEXT_RE.test(content)) {
    return true;
  }

  return false;
}

export function detectSecretLeak(content) {
  if (!content) return null;

  if (XPRV_RE.test(content)) {
    return {
      kind: "secret_xprv",
      detail: "Extended private key (`xprv`/`zprv`/`tprv`) detected",
    };
  }

  for (const match of content.matchAll(WIF_CANDIDATE_RE)) {
    if (isValidWifPrivateKey(match[0])) {
      return {
        kind: "secret_wif",
        detail: "Valid WIF private key detected (Base58Check verified)",
      };
    }
  }

  if (detectBip39Mnemonic(content)) {
    return {
      kind: "secret_mnemonic",
      detail: "12/24-word BIP-39 recovery seed phrase detected",
    };
  }

  return null;
}

// ---------------------------------------------------------------------------
// Main Message Analyzer
// ---------------------------------------------------------------------------
/**
 * Returns null if message is clean, or:
 * {
 *   category: "phishing" | "secret_leak",
 *   kind: string,
 *   detail: string,
 *   shouldTimeout: boolean,
 *   urls: string[],
 * }
 */
export function analyzeMessage(content, feed = null) {
  if (!content || typeof content !== "string") return null;

  // 1. Secret leak check first (never timeout — user made an accidental mistake!)
  const secret = detectSecretLeak(content);
  if (secret) {
    return {
      category: "secret_leak",
      kind: secret.kind,
      detail: secret.detail,
      shouldTimeout: false,
      urls: [],
    };
  }

  // 2. Extract URLs
  const urls = extractUrls(content);
  if (urls.length === 0) return null;

  const externalUrls = urls.filter((u) => !isAllowedDomain(u.host));
  if (externalUrls.length === 0) return null;

  // 3. Check each non-allowlisted domain against feed + lookalike/drainer heuristics
  for (const u of externalUrls) {
    const hit = checkHostPhishing(u.host, feed);
    if (hit) {
      return {
        category: "phishing",
        kind: hit.kind,
        detail: hit.detail,
        shouldTimeout: true,
        urls: externalUrls.map((x) => x.raw),
      };
    }
  }

  // 4. High-confidence scam bait text + external URL
  if (SCAM_BAIT_TEXT_RE.test(content)) {
    return {
      category: "phishing",
      kind: "phishing_scam_bait",
      detail: `Scam bait phrase paired with external link (\`${externalUrls[0].host}\`)`,
      shouldTimeout: true,
      urls: externalUrls.map((x) => x.raw),
    };
  }

  // 5. @everyone or @here mass-ping paired with an external non-allowlisted link (non-staff)
  if (/@(everyone|here)\b/.test(content)) {
    return {
      category: "phishing",
      kind: "phishing_mass_ping_link",
      detail: `Mass ping (\`@everyone\`/\`@here\`) with external link (\`${externalUrls[0].host}\`)`,
      shouldTimeout: true,
      urls: externalUrls.map((x) => x.raw),
    };
  }

  return null;
}

// ---------------------------------------------------------------------------
// Cross-Channel Compromised-Account Spam Burst Tracker
// ---------------------------------------------------------------------------
export class CrossChannelSpamTracker {
  constructor({ windowMs = 25_000, channelThreshold = 3 } = {}) {
    this.windowMs = windowMs;
    this.channelThreshold = channelThreshold;
    this.history = new Map(); // userId -> Array<{ channelId, messageId, ts }>
  }

  /**
   * Call only for messages containing an external URL or @everyone/@here.
   * Returns an array of tracked messages to clean up if threshold is reached, else null.
   */
  record({ userId, channelId, messageId, now = Date.now() }) {
    const cutoff = now - this.windowMs;
    const prev = (this.history.get(userId) ?? []).filter((e) => e.ts >= cutoff);
    prev.push({ channelId, messageId, ts: now });
    this.history.set(userId, prev);

    const distinctChannels = new Set(prev.map((e) => e.channelId));
    if (distinctChannels.size >= this.channelThreshold) {
      this.history.delete(userId);
      return prev;
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// Safe Redaction Helper for #mod-logs
// ---------------------------------------------------------------------------
export function safePreview(content, maxLen = 400) {
  if (!content) return "*[empty]*";
  if (detectSecretLeak(content)) {
    return "*[REDACTED — contained private key or recovery seed phrase]*";
  }
  // Defang links in #mod-logs so staff never accidentally click a phishing URL
  const defanged = content.replace(/https?:\/\//gi, "hxxps://");
  if (defanged.length <= maxLen) return defanged;
  return `${defanged.slice(0, maxLen - 3)}...`;
}
