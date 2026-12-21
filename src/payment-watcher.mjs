/**
 * Multi-chain on-chain payment verifiers for automated OTC escrow release:
 *  - COIN escrow funding watcher (via Mainnet v2 Explorer)
 *  - BTC (mempool.space Esplora API)
 *  - LTC (litecoinspace.org Esplora API)
 *  - SOL (Solana Mainnet public JSON-RPC)
 *  - USDC_BASE (Base Mainnet ERC-20 Transfer logs via public JSON-RPC)
 */

import { getAddressBalance } from "./explorer.mjs";

const BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
// keccak256("Transfer(address,address,uint256)")
const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const AUTO_CRYPTO_RAILS = new Set(["BTC", "LTC", "SOL", "USDC_BASE"]);

export function isAutoCryptoRail(rail) {
  return AUTO_CRYPTO_RAILS.has(rail);
}

export function validateRailAddress(rail, address) {
  const a = (address ?? "").trim();
  if (rail === "BTC") {
    return /^(bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/i.test(a);
  }
  if (rail === "LTC") {
    return /^(ltc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}|[LM3][a-km-zA-HJ-NP-Z1-9]{25,34})$/i.test(a);
  }
  if (rail === "SOL") {
    return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a);
  }
  if (rail === "USDC_BASE") {
    return /^0x[0-9a-fA-F]{40}$/.test(a);
  }
  return a.length >= 3;
}

/**
 * Check whether the seller has funded the unique per-trade Mainnet v2 COIN escrow address.
 */
export async function checkCoinEscrowFunding(escrowAddress, requiredUnits) {
  const bal = await getAddressBalance(escrowAddress);
  if (!bal) {
    return {
      funded: false,
      spendableUnits: 0n,
      pendingUnits: 0n,
      immatureUnits: 0n,
      utxos: [],
    };
  }
  const spendableUnits = BigInt(bal.spendable_units ?? 0);
  const pendingUnits = BigInt(bal.pending_in_units ?? 0);
  const immatureUnits = BigInt(bal.immature_units ?? 0);
  const utxos = Array.isArray(bal.utxos) ? bal.utxos : [];
  const matureUtxos = utxos.filter((u) => u.mature !== false);
  const matureSum = matureUtxos.reduce(
    (acc, u) => acc + BigInt(u.value_units ?? 0),
    0n
  );

  return {
    funded:
      spendableUnits >= BigInt(requiredUnits) &&
      matureSum >= BigInt(requiredUnits),
    spendableUnits,
    pendingUnits,
    immatureUnits,
    utxos: matureUtxos,
  };
}

// ---------------------------------------------------------------------------
// External Crypto Payment Watchers (No API Keys Required)
// ---------------------------------------------------------------------------
async function checkEsploraPayment({ baseUrl, address, minSats, sinceUnixSec }) {
  const res = await fetch(`${baseUrl}/api/address/${encodeURIComponent(address)}/txs`, {
    signal: AbortSignal.timeout(8_000),
  });
  if (!res.ok) return { paid: false, error: `HTTP ${res.status}` };
  const txs = await res.json();
  if (!Array.isArray(txs)) return { paid: false };

  for (const tx of txs) {
    const confirmed = Boolean(tx.status?.confirmed);
    const blockTime = Number(tx.status?.block_time ?? 0);
    // Allow 120s clock skew before trade opened
    if (confirmed && blockTime > 0 && blockTime < sinceUnixSec - 120) {
      continue;
    }
    let receivedSats = 0;
    for (const vout of tx.vout ?? []) {
      if (vout.scriptpubkey_address === address) {
        receivedSats += Number(vout.value ?? 0);
      }
    }
    if (receivedSats >= minSats) {
      return {
        paid: confirmed,
        seenUnconfirmed: !confirmed,
        txid: tx.txid,
        receivedUnits: receivedSats,
        explorerUrl: `${baseUrl}/tx/${tx.txid}`,
      };
    }
  }
  return { paid: false };
}

async function checkSolanaPayment({ address, minLamports, sinceUnixSec }) {
  const rpcUrl = process.env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com";
  const rpc = async (method, params) => {
    const r = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(8_000),
    });
    if (!r.ok) throw new Error(`Solana RPC HTTP ${r.status}`);
    const j = await r.json();
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };

  const sigs = await rpc("getSignaturesForAddress", [address, { limit: 10 }]);
  if (!Array.isArray(sigs)) return { paid: false };

  for (const item of sigs) {
    if (item.err) continue;
    if (item.blockTime && item.blockTime < sinceUnixSec - 120) continue;
    if (item.confirmationStatus !== "finalized" && item.confirmationStatus !== "confirmed") {
      continue;
    }
    const tx = await rpc("getTransaction", [
      item.signature,
      { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 },
    ]);
    if (!tx?.meta || tx.meta.err) continue;
    const keys = (tx.transaction?.message?.accountKeys ?? []).map((k) =>
      typeof k === "string" ? k : k.pubkey
    );
    const idx = keys.indexOf(address);
    if (idx === -1) continue;
    const pre = BigInt(tx.meta.preBalances?.[idx] ?? 0);
    const post = BigInt(tx.meta.postBalances?.[idx] ?? 0);
    const diff = post - pre;
    if (diff >= BigInt(minLamports)) {
      return {
        paid: true,
        txid: item.signature,
        receivedUnits: Number(diff),
        explorerUrl: `https://solscan.io/tx/${item.signature}`,
      };
    }
  }
  return { paid: false };
}

async function checkBaseUsdcPayment({ address, minMicroUsdc, sinceUnixSec }) {
  const rpcUrl = process.env.BASE_RPC_URL || "https://mainnet.base.org";
  const rpc = async (method, params) => {
    const r = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(8_000),
    });
    if (!r.ok) throw new Error(`Base RPC HTTP ${r.status}`);
    const j = await r.json();
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };

  const latestHex = await rpc("eth_blockNumber", []);
  const latestBlock = parseInt(latestHex, 16);
  // Base produces 1 block every 2s -> ~900 blocks = last 30 minutes
  const fromBlock = Math.max(0, latestBlock - 1200);
  const paddedTo =
    "0x" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");

  const logs = await rpc("eth_getLogs", [
    {
      address: BASE_USDC_CONTRACT,
      fromBlock: "0x" + fromBlock.toString(16),
      toBlock: "latest",
      topics: [ERC20_TRANSFER_TOPIC, null, paddedTo],
    },
  ]);
  if (!Array.isArray(logs) || logs.length === 0) return { paid: false };

  for (let i = logs.length - 1; i >= 0; i--) {
    const log = logs[i];
    const value = BigInt(log.data);
    if (value < BigInt(minMicroUsdc)) continue;
    // Verify block timestamp is after trade creation
    const block = await rpc("eth_getBlockByNumber", [log.blockNumber, false]);
    const blockTs = block?.timestamp ? parseInt(block.timestamp, 16) : 0;
    if (blockTs > 0 && blockTs < sinceUnixSec - 120) continue;
    return {
      paid: true,
      txid: log.transactionHash,
      receivedUnits: Number(value),
      explorerUrl: `https://basescan.org/tx/${log.transactionHash}`,
    };
  }
  return { paid: false };
}

/**
 * Checks whether the buyer's external crypto payment has arrived on-chain.
 * `expectedAmount` is a decimal number (e.g. 10.5 USDC, 0.0005 BTC, 0.25 SOL).
 */
export async function checkCryptoPayment({
  rail,
  sellerPayAddress,
  expectedAmount,
  sinceMs,
}) {
  const sinceUnixSec = Math.floor(sinceMs / 1000);
  const amt = Number(expectedAmount);
  if (!sellerPayAddress || !Number.isFinite(amt) || amt <= 0) {
    return { paid: false };
  }

  // Allow 0.5% tolerance for minor rounding/fee quirks while still protecting seller
  const tol = 0.995;

  if (rail === "BTC") {
    return checkEsploraPayment({
      baseUrl: "https://mempool.space",
      address: sellerPayAddress.trim(),
      minSats: Math.floor(amt * 1e8 * tol),
      sinceUnixSec,
    });
  }
  if (rail === "LTC") {
    return checkEsploraPayment({
      baseUrl: "https://litecoinspace.org",
      address: sellerPayAddress.trim(),
      minSats: Math.floor(amt * 1e8 * tol),
      sinceUnixSec,
    });
  }
  if (rail === "SOL") {
    return checkSolanaPayment({
      address: sellerPayAddress.trim(),
      minLamports: Math.floor(amt * 1e9 * tol),
      sinceUnixSec,
    });
  }
  if (rail === "USDC_BASE") {
    return checkBaseUsdcPayment({
      address: sellerPayAddress.trim(),
      minMicroUsdc: Math.floor(amt * 1e6 * tol),
      sinceUnixSec,
    });
  }
  return { paid: false };
}
