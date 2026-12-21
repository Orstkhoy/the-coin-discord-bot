import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  BIP39_WORDS,
  CrossChannelSpamTracker,
  PhishingFeed,
  analyzeMessage,
  isValidWifPrivateKey,
  safePreview,
} from "../src/detectors.mjs";

// Helper to build a valid Base58Check WIF private key for testing
function makeTestWif() {
  const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const payload = Buffer.concat([
    Buffer.from([0x80]),
    crypto.randomBytes(32),
    Buffer.from([0x01]),
  ]);
  const h1 = crypto.createHash("sha256").update(payload).digest();
  const h2 = crypto.createHash("sha256").update(h1).digest();
  const full = Buffer.concat([payload, h2.subarray(0, 4)]);
  let n = BigInt("0x" + full.toString("hex"));
  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return out;
}

test("BIP-39 English wordlist loaded (2048 words)", () => {
  assert.equal(BIP39_WORDS.size, 2048);
});

test("Normal chat, profanity, code, hashes, addresses & official links are ALLOWED", () => {
  const safeMessages = [
    "damn this Rust CPU miner is fast as hell!",
    "Check out the repo: https://github.com/Orstkhoy/the-coin and explorer https://the-coin-mainnet-production.up.railway.app",
    "Genesis hash is 0000516e37fb7ff90715e4fedc65dd6f70baa39223814114da00db56dfb6be23",
    "Send test coins to coin1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "Watch-only xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
    "Edit `src/main.rs` and `src/balance.rs` then check `chain.redb`",
    "Join our Discord at https://discord.gg/3jSa6EQeUm",
    "My Ledger Nano X pairs fine over BLE — see https://support.ledger.com/article/test",
    "Look at this random blog post https://example.com/rust-sha256-guide",
  ];

  for (const msg of safeMessages) {
    assert.equal(analyzeMessage(msg), null, `Should allow: ${msg}`);
  }
});

test("Phishing lookalikes, drainer domains, punycode, and scam bait are BLOCKED", () => {
  const badMessages = [
    "Free Nitro here!! https://dlscord-nitro.com/claim",
    "Claim your steam gift: https://steancommunity.com/tradeoffer",
    "Get 100 COIN free at https://the-coin-airdrop.xyz/claim",
    "Fix your wallet sync at https://wallet-rectify.app/connect",
    "Verify your ledger https://xn--ledgr-cta.com/verify",
    "Claim your free coin airdrop now: https://sketchy-site.org/drop",
    "@everyone check this out https://random-promo-drop.xyz/x",
  ];

  for (const msg of badMessages) {
    const hit = analyzeMessage(msg);
    assert.ok(hit, `Should block: ${msg}`);
    assert.equal(hit.category, "phishing");
    assert.equal(hit.shouldTimeout, true);
  }
});

test("PhishingFeed domain match blocks listed domains but respects allowlist", () => {
  const feed = new PhishingFeed();
  feed.domains.add("evil-drop.site");
  feed.domains.add("github.com"); // even if poisoned, allowlist protects github.com

  const bad = analyzeMessage("check https://sub.evil-drop.site/go", feed);
  assert.equal(bad?.kind, "phishing_feed");

  const safe = analyzeMessage("check https://github.com/Orstkhoy/the-coin", feed);
  assert.equal(safe, null);
});

test("Accidental WIF, xprv, and BIP-39 mnemonic leaks are caught and REDACTED (no timeout)", () => {
  const wif = makeTestWif();
  assert.equal(isValidWifPrivateKey(wif), true);
  assert.equal(isValidWifPrivateKey("L123456789012345678901234567890123456789012345678901"), false);

  const wifHit = analyzeMessage(`help why won't ${wif} import?`);
  assert.equal(wifHit?.category, "secret_leak");
  assert.equal(wifHit?.kind, "secret_wif");
  assert.equal(wifHit?.shouldTimeout, false);
  assert.match(safePreview(`help ${wif}`), /REDACTED/);

  const xprv =
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const xprvHit = analyzeMessage(`my key is ${xprv}`);
  assert.equal(xprvHit?.kind, "secret_xprv");

  const mnemonic =
    "abandon ability able about above absent absorb abstract absurd abuse access accident";
  const seedHit = analyzeMessage(mnemonic);
  assert.equal(seedHit?.kind, "secret_mnemonic");
  assert.equal(seedHit?.shouldTimeout, false);
  assert.match(safePreview(mnemonic), /REDACTED/);
});

test("Cross-channel spam tracker flags 3 channels in 25s, ignores same-channel chat", () => {
  const tracker = new CrossChannelSpamTracker({
    windowMs: 25_000,
    channelThreshold: 3,
  });

  // 3 links in the SAME channel -> allowed
  assert.equal(tracker.record({ userId: "u1", channelId: "c1", messageId: "m1", now: 1000 }), null);
  assert.equal(tracker.record({ userId: "u1", channelId: "c1", messageId: "m2", now: 2000 }), null);
  assert.equal(tracker.record({ userId: "u1", channelId: "c1", messageId: "m3", now: 3000 }), null);

  // 3 DIFFERENT channels within 25s -> flagged!
  assert.equal(tracker.record({ userId: "u2", channelId: "c1", messageId: "a1", now: 1000 }), null);
  assert.equal(tracker.record({ userId: "u2", channelId: "c2", messageId: "a2", now: 5000 }), null);
  const burst = tracker.record({ userId: "u2", channelId: "c3", messageId: "a3", now: 9000 });
  assert.equal(burst?.length, 3);
});
