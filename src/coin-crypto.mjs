/**
 * Native Mainnet v2 cryptography, deterministic per-trade SegWit escrow wallets,
 * address encoding/decoding (coin1q / coin1p / C / P), and canonical BIP-143 P2WPKH
 * transaction builder & signer compatible with Orstkhoy/the-coin POST /api/tx.
 */

import crypto from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ripemd160 } from "@noble/hashes/legacy.js";

export const COIN_UNITS = 100_000_000n;
export const DUST_LIMIT_UNITS = 546n;
export const ESCROW_FEE_BUFFER_UNITS = 10_000n; // 0.00010000 COIN fee buffer

const MAINNET_HRP = "coin";
const MAINNET_P2PKH_VERSION = 0x1c; // 'C...'
const MAINNET_P2SH_VERSION = 0x37; // 'P...'

// ---------------------------------------------------------------------------
// Hashing Primitives
// ---------------------------------------------------------------------------
export function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

export function sha256d(buf) {
  return sha256(sha256(buf));
}

export function hash160(buf) {
  return Buffer.from(ripemd160(sha256(buf)));
}

// ---------------------------------------------------------------------------
// Base58Check (P2PKH 'C...' & P2SH 'P...')
// ---------------------------------------------------------------------------
const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, BigInt(i)]));

function decodeBase58(str) {
  let num = 0n;
  for (const ch of str) {
    const v = B58_MAP.get(ch);
    if (v === undefined) return null;
    num = num * 58n + v;
  }
  const out = [];
  while (num > 0n) {
    out.push(Number(num & 0xffn));
    num >>= 8n;
  }
  out.reverse();
  let zeros = 0;
  for (const ch of str) {
    if (ch === "1") zeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(out)]);
}

// ---------------------------------------------------------------------------
// Bech32 / Bech32m (BIP-173 / BIP-350) for coin1q... and coin1p...
// ---------------------------------------------------------------------------
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_REV = new Map([...BECH32_CHARSET].map((c, i) => [c, i]));
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >>> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    return null;
  }
  return ret;
}

export function encodeSegwitAddress(hrp, witnessVersion, programBytes) {
  const words = [witnessVersion, ...convertBits(programBytes, 8, 5, true)];
  const spec = witnessVersion === 0 ? BECH32_CONST : BECH32M_CONST;
  const values = [...bech32HrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ spec;
  const checksum = [];
  for (let i = 0; i < 6; i++) {
    checksum.push((polymod >>> (5 * (5 - i))) & 31);
  }
  return (
    hrp +
    "1" +
    [...words, ...checksum].map((w) => BECH32_CHARSET[w]).join("")
  );
}

export function decodeSegwitAddress(addr) {
  const lower = addr.toLowerCase();
  if (addr !== lower && addr !== addr.toUpperCase()) return null;
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length || lower.length > 90) return null;
  const hrp = lower.slice(0, pos);
  const data = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const v = BECH32_REV.get(lower[i]);
    if (v === undefined) return null;
    data.push(v);
  }
  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  const witnessVersion = data[0];
  if (witnessVersion === 0 && polymod !== BECH32_CONST) return null;
  if (witnessVersion > 0 && polymod !== BECH32M_CONST) return null;
  const program = convertBits(data.slice(1, -6), 5, 8, false);
  if (!program || program.length < 2 || program.length > 40) return null;
  return { hrp, witnessVersion, program: Buffer.from(program) };
}

/**
 * Decode any valid Mainnet v2 The Coin address into its consensus scriptPubKey.
 */
export function addressToScriptPubKey(address) {
  const trimmed = address.trim();

  // SegWit v0 (coin1q...) / Taproot v1 (coin1p...)
  if (trimmed.toLowerCase().startsWith(`${MAINNET_HRP}1`)) {
    const dec = decodeSegwitAddress(trimmed);
    if (!dec || dec.hrp !== MAINNET_HRP) {
      throw new Error(`Invalid Bech32/Bech32m COIN address: ${address}`);
    }
    if (dec.witnessVersion === 0 && (dec.program.length === 20 || dec.program.length === 32)) {
      return Buffer.concat([Buffer.from([0x00, dec.program.length]), dec.program]);
    }
    if (dec.witnessVersion === 1 && dec.program.length === 32) {
      return Buffer.concat([Buffer.from([0x51, 0x20]), dec.program]);
    }
    throw new Error(`Unsupported witness program v${dec.witnessVersion} len=${dec.program.length}`);
  }

  // Base58Check Legacy P2PKH ('C...') or P2SH ('P...')
  const raw = decodeBase58(trimmed);
  if (!raw || raw.length !== 25) {
    throw new Error(`Invalid COIN address: ${address}`);
  }
  const payload = raw.subarray(0, 21);
  const checksum = raw.subarray(21, 25);
  if (!sha256d(payload).subarray(0, 4).equals(checksum)) {
    throw new Error(`Invalid address checksum: ${address}`);
  }
  const version = payload[0];
  const hash = payload.subarray(1, 21);
  if (version === MAINNET_P2PKH_VERSION) {
    return Buffer.concat([
      Buffer.from([0x76, 0xa9, 0x14]),
      hash,
      Buffer.from([0x88, 0xac]),
    ]);
  }
  if (version === MAINNET_P2SH_VERSION) {
    return Buffer.concat([
      Buffer.from([0xa9, 0x14]),
      hash,
      Buffer.from([0x87]),
    ]);
  }
  throw new Error(`Unsupported address version byte 0x${version.toString(16)}`);
}

// ---------------------------------------------------------------------------
// Deterministic Per-Trade SegWit Escrow Wallet Derivation
// ---------------------------------------------------------------------------
/**
 * Derives a unique, deterministic Mainnet v2 P2WPKH (`coin1q...`) escrow wallet
 * for `tradeId` using HMAC-SHA256(masterKey, "the-coin-escrow-v1:" + tradeId).
 * No private keys are ever written to otc-store.json.
 */
export function deriveTradeEscrowWallet(masterKeyHex, tradeId) {
  if (!masterKeyHex || masterKeyHex.length < 32) {
    throw new Error("ESCROW_MASTER_KEY must be at least 32 hex chars.");
  }
  const master = Buffer.from(masterKeyHex, "hex");
  let counter = 0;
  while (counter < 100) {
    const privkey = crypto
      .createHmac("sha256", master)
      .update(`the-coin-escrow-v1:${tradeId}:${counter}`)
      .digest();
    if (secp256k1.utils.isValidSecretKey(privkey)) {
      const pubkey = Buffer.from(secp256k1.getPublicKey(privkey, true));
      const pubkeyHash = hash160(pubkey);
      const address = encodeSegwitAddress(MAINNET_HRP, 0, pubkeyHash);
      const scriptPubKey = Buffer.concat([Buffer.from([0x00, 0x14]), pubkeyHash]);
      return { privkey, pubkey, pubkeyHash, address, scriptPubKey };
    }
    counter++;
  }
  throw new Error("Failed to derive valid secp256k1 escrow key.");
}

// ---------------------------------------------------------------------------
// CompactSize VarInt & Little-Endian Helpers
// ---------------------------------------------------------------------------
function encodeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b;
  }
  if (n <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = 0xfe;
    b.writeUInt32LE(n, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0xff;
  b.writeBigUInt64LE(BigInt(n), 1);
  return b;
}

function u32LE(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function u64LE(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

// ---------------------------------------------------------------------------
// Canonical BIP-143 SegWit v0 P2WPKH Transaction Builder & Signer
// Compatible with Orstkhoy/the-coin Transaction::from_bitcoin_hex (POST /api/tx)
// ---------------------------------------------------------------------------
/**
 * Builds and signs a canonical BIP-141/BIP-143 SegWit v0 transaction spending
 * P2WPKH UTXOs owned by `escrowWallet` to `outputs: [{ address, units }]`.
 *
 * NOTE: In Orstkhoy/the-coin, `utxo.txid` hex is already in wire byte order
 * (forward bytes — NOT reversed like Bitcoin Core display order).
 */
export function buildAndSignP2wpkhTx({
  escrowWallet,
  utxos,
  outputs,
  sequence = 0xffffffff, // FINAL (non-RBF) so escrow releases cannot be replaced
  lockTime = 0,
}) {
  if (!utxos || utxos.length === 0) {
    throw new Error("No UTXOs provided to spend.");
  }
  if (!outputs || outputs.length === 0) {
    throw new Error("No outputs provided.");
  }

  const version = 2;
  const preparedInputs = utxos.map((u) => {
    const txidBuf = Buffer.from(u.txid.trim(), "hex");
    if (txidBuf.length !== 32) {
      throw new Error(`Invalid UTXO txid: ${u.txid}`);
    }
    return {
      prevTxid: txidBuf,
      prevVout: Number(u.vout),
      valueUnits: BigInt(u.value_units ?? u.valueUnits),
      sequence,
    };
  });

  const preparedOutputs = outputs.map((o) => {
    const valueUnits = BigInt(o.units);
    if (valueUnits < DUST_LIMIT_UNITS) {
      throw new Error(`Output ${valueUnits} units is below 546-unit dust limit.`);
    }
    return {
      valueUnits,
      scriptPubKey: addressToScriptPubKey(o.address),
    };
  });

  const totalIn = preparedInputs.reduce((acc, i) => acc + i.valueUnits, 0n);
  const totalOut = preparedOutputs.reduce((acc, o) => acc + o.valueUnits, 0n);
  if (totalOut >= totalIn) {
    throw new Error(`Insufficient funds for fee: totalIn=${totalIn}, totalOut=${totalOut}`);
  }
  const feeUnits = totalIn - totalOut;

  // BIP-143 precomputed hashes (SIGHASH_ALL = 0x01)
  const hashPrevouts = sha256d(
    Buffer.concat(preparedInputs.map((i) => Buffer.concat([i.prevTxid, u32LE(i.prevVout)])))
  );
  const hashSequence = sha256d(
    Buffer.concat(preparedInputs.map((i) => u32LE(i.sequence)))
  );
  const hashOutputs = sha256d(
    Buffer.concat(
      preparedOutputs.map((o) =>
        Buffer.concat([u64LE(o.valueUnits), encodeVarInt(o.scriptPubKey.length), o.scriptPubKey])
      )
    )
  );

  // BIP-143 scriptCode for P2WPKH: 0x19 76 a9 14 <20-byte pubkeyHash> 88 ac
  const scriptCode = Buffer.concat([
    Buffer.from([0x19, 0x76, 0xa9, 0x14]),
    escrowWallet.pubkeyHash,
    Buffer.from([0x88, 0xac]),
  ]);

  // Sign each input
  const witnesses = preparedInputs.map((inp) => {
    const preimage = Buffer.concat([
      u32LE(version),
      hashPrevouts,
      hashSequence,
      inp.prevTxid,
      u32LE(inp.prevVout),
      scriptCode,
      u64LE(inp.valueUnits),
      u32LE(inp.sequence),
      hashOutputs,
      u32LE(lockTime),
      u32LE(1), // SIGHASH_ALL
    ]);
    const digest = sha256d(preimage);
    const derSig = Buffer.from(
      secp256k1.sign(digest, escrowWallet.privkey, {
        prehash: false,
        lowS: true,
        format: "der",
      })
    );
    const sigWithHashType = Buffer.concat([derSig, Buffer.from([0x01])]);
    return [sigWithHashType, escrowWallet.pubkey];
  });

  // Serialize in canonical BIP-141 Bitcoin SegWit wire format
  const chunks = [
    u32LE(version),
    Buffer.from([0x00, 0x01]), // SegWit marker & flag
    encodeVarInt(preparedInputs.length),
  ];

  for (const inp of preparedInputs) {
    chunks.push(
      inp.prevTxid,
      u32LE(inp.prevVout),
      Buffer.from([0x00]), // empty scriptSig for P2WPKH
      u32LE(inp.sequence)
    );
  }

  chunks.push(encodeVarInt(preparedOutputs.length));
  for (const out of preparedOutputs) {
    chunks.push(
      u64LE(out.valueUnits),
      encodeVarInt(out.scriptPubKey.length),
      out.scriptPubKey
    );
  }

  for (const stack of witnesses) {
    chunks.push(encodeVarInt(stack.length));
    for (const item of stack) {
      chunks.push(encodeVarInt(item.length), item);
    }
  }

  chunks.push(u32LE(lockTime));
  const rawBytes = Buffer.concat(chunks);

  return {
    hex: rawBytes.toString("hex"),
    feeUnits,
    totalIn,
    totalOut,
    inputsCount: preparedInputs.length,
    outputsCount: preparedOutputs.length,
  };
}

/**
 * Helper to plan an escrow payout (either release to buyer or refund to seller).
 * Keeps a sensible fee (~5 sat/vB, min 2,000 units) and optionally returns excess
 * overpayment to `changeAddress` if excess exceeds 100,000 units (0.001 COIN).
 */
export function planEscrowPayout({
  utxos,
  targetAddress,
  exactAmountUnits = null,
  changeAddress = null,
}) {
  const mature = utxos.filter((u) => u.mature !== false);
  if (mature.length === 0) {
    throw new Error("No mature spendable UTXOs found in escrow address yet.");
  }
  const totalIn = mature.reduce((acc, u) => acc + BigInt(u.value_units), 0n);
  // Estimate vbytes: ~10 overhead + 68/input + 31/output
  const estVbytes = BigInt(11 + mature.length * 68 + 62);
  let feeUnits = estVbytes * 5n;
  if (feeUnits < 2_000n) feeUnits = 2_000n;
  if (feeUnits > 25_000n) feeUnits = 25_000n;
  if (feeUnits >= totalIn - DUST_LIMIT_UNITS) {
    feeUnits = totalIn > DUST_LIMIT_UNITS + 500n ? 500n : 0n;
  }

  const netAvailable = totalIn - feeUnits;
  if (netAvailable < DUST_LIMIT_UNITS) {
    throw new Error("Escrow balance is too small to cover network fee + dust limit.");
  }

  const outputs = [];
  if (
    exactAmountUnits !== null &&
    changeAddress &&
    netAvailable > BigInt(exactAmountUnits) + 100_000n
  ) {
    outputs.push({ address: targetAddress, units: BigInt(exactAmountUnits) });
    outputs.push({
      address: changeAddress,
      units: netAvailable - BigInt(exactAmountUnits),
    });
  } else {
    outputs.push({ address: targetAddress, units: netAvailable });
  }

  return { matureUtxos: mature, outputs, feeUnits, totalIn };
}

export function coinToUnits(amount) {
  return BigInt(Math.round(Number(amount) * 1e8));
}

export function unitsToCoinString(units) {
  const n = BigInt(units);
  const whole = n / COIN_UNITS;
  const frac = (n % COIN_UNITS).toString().padStart(8, "0");
  return `${whole}.${frac} COIN`;
}
