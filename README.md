# The Coin (`COIN`) — OTC Market, Anti-Phishing Moderator & Audit Logger Bot

All-in-one Discord bot for **The Coin (`COIN`)**:
1. **Non-Custodial P2P / OTC Trading Desk** with live Mainnet v2 Explorer on-chain verification
2. **Surgical Anti-Phishing & Secret-Leak Protection** (zero banned-word list)
3. **Full `#mod-logs` Audit Logger**

## OTC / P2P Trading Commands
- `/wtb amount price payment_method [notes]` — Post a **Buy** order card in `#order-book`
- `/wts amount price payment_method [seller_address] [notes]` — Post a **Sell** order card in `#order-book` *(supplying a `coin1q...` / `C...` address automatically verifies live spendable COIN balance via the Explorer!)*
- `/orders [side]` — View open Buy & Sell orders
- `/verify-tx txid` — Live Mainnet v2 TX verification (confirmations, RBF warning, SPV Merkle proof, outputs; auto-links when run inside a trade thread)
- `/rep [user]` — Check completed trades, total COIN volume, account age, and `Verified Trader` / `Official Escrow` badges
- `/market` — Live Mainnet v2 chain height, circulating supply, 24h emission throttle status, open orders, and recent completed OTC trade prices

### Interactive Trade Flow
1. Someone clicks **🤝 Take Order** on an `#order-book` card → bot opens a dedicated trade thread in `#otc-chat` with a live Trade Ticket.
2. Inside the thread: **🔍 Verify TXID**, **🛡️ Request Escrow**, **✅ Confirm Completed** *(dual-party required)*, **🚫 Cancel**, or **⚠️ Dispute**.
3. Once both buyer and seller confirm, the bot updates both traders' `/rep`, marks the order **FILLED**, and publishes a permanent price-discovery receipt to `#completed-trades`.

## Anti-Phishing & Logger
- **No word bans** — normal chat, slang, code, TXIDs, hashes, `coin1q...` addresses, and `xpub...` keys are never touched.
- Blocks 36k+ known phishing domains, lookalike/punycode domains, crypto drainers, scam bait + external link combos, cross-channel link spam bursts, and accidental WIF / `xprv` / BIP-39 mnemonic leaks (redacted in `#mod-logs`, no timeout).
- Logs auto-mod actions, deletes, edits, joins (flags `< 7d` accounts), leaves, bans, timeouts, role changes, and channel changes to `#mod-logs`.

## Setup & Run

### 1. Enable Privileged Intents (one-time)
In [Discord Developer Portal](https://discord.com/developers/applications) → **The Coin Bot** → **Bot** → **Privileged Gateway Intents**, enable:
- **Server Members Intent**
- **Message Content Intent**

Click **Save Changes**.

### 2. Run Locally
```powershell
npm.cmd install
node --test test/detectors.test.mjs test/otc.test.mjs
node src/index.mjs
```

### 3. Deploy 24/7 on Railway
Deploy this folder (using the included `Dockerfile`) to Railway with the environment variables in `.env.example`, and attach a persistent Railway volume mounted at `/data` with `OTC_DATA_PATH=/data/otc-store.json` so open orders and trader reputation persist across redeploys.
