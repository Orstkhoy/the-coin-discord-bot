/**
 * Live Mainnet v2 Explorer API client for The Coin (COIN).
 */

export const DEFAULT_EXPLORER_URL =
  process.env.EXPLORER_URL?.replace(/\/$/, "") ||
  "https://the-coin-mainnet-production.up.railway.app";

const TXID_RE = /^[0-9a-f]{64}$/i;
const ADDRESS_RE = /^(coin1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,90}|[CP][1-9A-HJ-NP-Za-km-z]{25,34})$/;

export function isValidTxid(txid) {
  return typeof txid === "string" && TXID_RE.test(txid.trim());
}

export function isValidCoinAddress(addr) {
  return typeof addr === "string" && ADDRESS_RE.test(addr.trim());
}

export function explorerTxUrl(txid, base = DEFAULT_EXPLORER_URL) {
  return `${base}/#tx/${txid.trim().toLowerCase()}`;
}

export function explorerAddrUrl(addr, base = DEFAULT_EXPLORER_URL) {
  return `${base}/#address/${addr.trim()}`;
}

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: {
      "User-Agent": "TheCoinDiscordBot/1.0 (+https://github.com/Orstkhoy/the-coin)",
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(8_000),
  });
  if (res.status === 404) return null;
  if (!res.ok) {
    throw new Error(`Explorer HTTP ${res.status}`);
  }
  return res.json();
}

export async function getChainStatus(base = DEFAULT_EXPLORER_URL) {
  return fetchJson(`${base}/api/status`);
}

export async function getTx(txid, base = DEFAULT_EXPLORER_URL) {
  const clean = txid.trim().toLowerCase();
  if (!isValidTxid(clean)) {
    throw new Error("Invalid TXID format (expected 64 hexadecimal characters).");
  }
  return fetchJson(`${base}/api/tx/${clean}`);
}

export async function getAddressBalance(address, base = DEFAULT_EXPLORER_URL) {
  const clean = address.trim();
  if (!isValidCoinAddress(clean)) {
    throw new Error(
      "Invalid COIN address format (expected coin1q..., coin1p..., C..., or P...)."
    );
  }
  return fetchJson(`${base}/api/balance/${encodeURIComponent(clean)}`);
}

/**
 * Broadcasts a canonical Bitcoin-wire-format signed Mainnet v2 transaction hex
 * via POST /api/tx. Returns { txid, status }.
 */
export async function broadcastTx(rawHex, base = DEFAULT_EXPLORER_URL) {
  const res = await fetch(`${base}/api/tx`, {
    method: "POST",
    headers: {
      "User-Agent": "TheCoinDiscordBot/1.0 (+https://github.com/Orstkhoy/the-coin)",
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ hex: rawHex.trim() }),
    signal: AbortSignal.timeout(10_000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Broadcast failed (HTTP ${res.status})`);
  }
  return data;
}
