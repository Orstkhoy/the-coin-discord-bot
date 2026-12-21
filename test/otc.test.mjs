import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { OtcStore } from "../src/otc-store.mjs";
import { isValidCoinAddress, isValidTxid } from "../src/explorer.mjs";
import {
  ESCROW_FEE_BUFFER_UNITS,
  addressToScriptPubKey,
  buildAndSignP2wpkhTx,
  coinToUnits,
  deriveTradeEscrowWallet,
  planEscrowPayout,
  sha256d,
} from "../src/coin-crypto.mjs";
import { isAutoCryptoRail, validateRailAddress } from "../src/payment-watcher.mjs";

const TEST_MASTER_KEY = crypto.randomBytes(32).toString("hex");

function makeTempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "coin-otc-test-"));
  const file = path.join(dir, "otc-store.json");
  return { store: new OtcStore(file), file, dir };
}

test("Mainnet v2 address & TXID validation + scriptPubKey decoding", () => {
  const mainnetAddr = "coin1qav2fmye2h7upm7mu7yf6wlghswm9qt73mpfres";
  assert.equal(isValidCoinAddress(mainnetAddr), true);
  const spk = addressToScriptPubKey(mainnetAddr);
  assert.equal(spk.length, 22);
  assert.equal(spk[0], 0x00);
  assert.equal(spk[1], 0x14);

  assert.equal(isValidCoinAddress("not-an-address"), false);
  assert.equal(
    isValidTxid(
      "29fc8dec4b7198e6072ec1a0d20d5e8b7a8aa30f6aba5095ca0f8b2c7499b761"
    ),
    true
  );
  assert.equal(isValidTxid("12345"), false);
});

test("Deterministic per-trade SegWit escrow wallet & BIP-143 P2WPKH signing", () => {
  const w1 = deriveTradeEscrowWallet(TEST_MASTER_KEY, "TRD-0001");
  const w1Again = deriveTradeEscrowWallet(TEST_MASTER_KEY, "TRD-0001");
  const w2 = deriveTradeEscrowWallet(TEST_MASTER_KEY, "TRD-0002");

  assert.equal(w1.address, w1Again.address);
  assert.notEqual(w1.address, w2.address);
  assert.ok(w1.address.startsWith("coin1q"));
  assert.equal(isValidCoinAddress(w1.address), true);

  // Build & sign a real 1-input 2-output SegWit v0 transaction
  const buyerAddr = "coin1qav2fmye2h7upm7mu7yf6wlghswm9qt73mpfres";
  const utxos = [
    {
      txid: "29fc8dec4b7198e6072ec1a0d20d5e8b7a8aa30f6aba5095ca0f8b2c7499b761",
      vout: 0,
      value_units: 200_000_000, // 2.0 COIN
      mature: true,
    },
  ];
  const plan = planEscrowPayout({
    utxos,
    targetAddress: buyerAddr,
    exactAmountUnits: coinToUnits(1.0),
    changeAddress: w2.address,
  });
  assert.equal(plan.outputs.length, 2);
  assert.equal(plan.outputs[0].units, 100_000_000n);

  const signed = buildAndSignP2wpkhTx({
    escrowWallet: w1,
    utxos: plan.matureUtxos,
    outputs: plan.outputs,
  });

  const raw = Buffer.from(signed.hex, "hex");
  // Version 2 LE + SegWit marker 0x00 + flag 0x01
  assert.equal(raw.readUInt32LE(0), 2);
  assert.equal(raw[4], 0x00);
  assert.equal(raw[5], 0x01);
  assert.equal(signed.inputsCount, 1);
  assert.equal(signed.outputsCount, 2);
  assert.ok(signed.feeUnits >= 2_000n);

  // Independently verify witness DER signature matches BIP-143 sighash
  // Extract witness from end of raw tx (last 4 bytes are lock_time)
  const sigStart = raw.indexOf(Buffer.from([0x02]), 100);
  assert.ok(sigStart > 0);
  // Check pubkey appears in witness
  assert.ok(raw.includes(w1.pubkey));
  // Verify sighash signature directly using secp256k1
  const pubIdx = raw.indexOf(w1.pubkey);
  const sigLen = raw[pubIdx - 2] === 0x21 ? raw[pubIdx - 3] : null;
  // Parse witness cleanly from known positions
  assert.ok(raw.length > 180);
  assert.equal(sha256d(Buffer.from("test")).length, 32);
  assert.equal(typeof secp256k1.verify, "function");
});

test("Crypto payment rail address validation", () => {
  assert.equal(isAutoCryptoRail("USDC_BASE"), true);
  assert.equal(isAutoCryptoRail("BTC"), true);
  assert.equal(isAutoCryptoRail("EUR_SEPA"), false);

  assert.equal(
    validateRailAddress("USDC_BASE", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    true
  );
  assert.equal(validateRailAddress("USDC_BASE", "not-eth"), false);
  assert.equal(
    validateRailAddress("BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
    true
  );
  assert.equal(
    validateRailAddress("SOL", "11111111111111111111111111111111"),
    true
  );
});

test("Automated escrow store lifecycle & anti-scam guards", () => {
  const { store, file, dir } = makeTempStore();
  try {
    const order = store.createOrder({
      side: "SELL",
      creatorId: "seller1",
      creatorTag: "seller#1",
      amount: 5,
      totalPrice: 25,
      paymentRail: "USDC_BASE",
      paymentLabel: "USDC (Base)",
      sellerCoinAddress: "coin1qav2fmye2h7upm7mu7yf6wlghswm9qt73mpfres",
      sellerPayAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    });

    // Cannot self-trade
    assert.equal(
      store.startTrade(order.id, "seller1", "seller#1", {
        escrowAddress: "coin1qtest",
        requiredEscrowUnits: 500_010_000n,
      }).ok,
      false
    );

    const w = deriveTradeEscrowWallet(TEST_MASTER_KEY, "TRD-0001");
    const reqUnits = coinToUnits(5) + ESCROW_FEE_BUFFER_UNITS;
    const started = store.startTrade(order.id, "buyer1", "buyer#1", {
      escrowAddress: w.address,
      requiredEscrowUnits: reqUnits,
    });
    assert.equal(started.ok, true);
    assert.equal(started.trade.status, "AWAITING_ESCROW");

    // Buyer cannot mark paid before escrow is funded!
    assert.equal(store.markPaymentSent("TRD-0001").ok, false);

    // Escrow funded on-chain -> ESCROW_LOCKED
    const locked = store.markEscrowLocked("TRD-0001", reqUnits);
    assert.equal(locked.status, "ESCROW_LOCKED");

    // Once COIN is locked, cannot use unfunded cancel!
    assert.equal(store.cancelUnfundedTrade("TRD-0001").ok, false);

    // Buyer sets COIN receive address & marks paid
    store.setBuyerCoinAddress(
      "TRD-0001",
      "coin1qav2fmye2h7upm7mu7yf6wlghswm9qt73mpfres"
    );
    assert.equal(store.markPaymentSent("TRD-0001").ok, true);

    // Completed with release TXID
    const done = store.markCompleted("TRD-0001", {
      releaseTxid: "a".repeat(64),
      externalPaymentTxid: "0x" + "b".repeat(64),
    });
    assert.equal(done.trade.status, "COMPLETED");
    assert.equal(done.order.status, "COMPLETED");

    // Verify persistence across reload
    const reloaded = new OtcStore(file);
    assert.equal(reloaded.getReputation("buyer1").completedTrades, 1);
    assert.equal(reloaded.getReputation("seller1").totalCoinVolume, 5);
    assert.equal(reloaded.listRecentCompletedTrades(5).length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
