/**
 * Automated On-Chain Escrow OTC / P2P Trading Desk for The Coin (COIN).
 *
 * Security model:
 * 1. Every trade gets a unique deterministic Mainnet v2 SegWit escrow address (coin1q...).
 * 2. Buyer NEVER pays until the bot verifies on-chain that the seller's COIN is locked in escrow.
 * 3. For supported crypto rails (USDC on Base, BTC, LTC, SOL), the bot watches the payment
 *    blockchain and AUTOMATICALLY signs & broadcasts the locked COIN straight to the buyer's wallet.
 * 4. For fiat/P2P rails (SEPA, PayPal, Revolut), COIN stays locked in escrow until the seller clicks
 *    Release (triggering automatic on-chain delivery) or Official Escrow / Staff resolves a dispute.
 */

import {
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  ChannelType,
  EmbedBuilder,
  MessageFlags,
  ModalBuilder,
  SlashCommandBuilder,
  TextInputBuilder,
  TextInputStyle,
} from "discord.js";
import {
  DEFAULT_EXPLORER_URL,
  broadcastTx,
  explorerAddrUrl,
  explorerTxUrl,
  getAddressBalance,
  getChainStatus,
  getTx,
  isValidCoinAddress,
  isValidTxid,
} from "./explorer.mjs";
import {
  ESCROW_FEE_BUFFER_UNITS,
  buildAndSignP2wpkhTx,
  coinToUnits,
  deriveTradeEscrowWallet,
  planEscrowPayout,
  unitsToCoinString,
} from "./coin-crypto.mjs";
import {
  checkCoinEscrowFunding,
  checkCryptoPayment,
  isAutoCryptoRail,
  validateRailAddress,
} from "./payment-watcher.mjs";

const PAYMENT_RAILS = [
  { name: "⚡ USDC on Base (Auto-Release, ~$0.01 fee)", value: "USDC_BASE", label: "USDC (Base)" },
  { name: "⚡ SOL Solana (Auto-Release, ~1s)", value: "SOL", label: "SOL" },
  { name: "⚡ LTC Litecoin (Auto-Release)", value: "LTC", label: "LTC" },
  { name: "⚡ BTC Bitcoin (Auto-Release)", value: "BTC", label: "BTC" },
];

const RAIL_LABEL = new Map(PAYMENT_RAILS.map((r) => [r.value, r.label]));

export const OTC_COMMANDS = [
  new SlashCommandBuilder()
    .setName("wtb")
    .setDescription("Post a Want-To-Buy (BUY) order for COIN with automated on-chain escrow")
    .addNumberOption((o) =>
      o
        .setName("amount")
        .setDescription("Amount of COIN you want to buy (e.g. 5)")
        .setRequired(true)
        .setMinValue(0.001)
        .setMaxValue(42000)
    )
    .addNumberOption((o) =>
      o
        .setName("total_price")
        .setDescription("Total amount you will pay in the chosen currency (e.g. 25 for 25 USDC)")
        .setRequired(true)
        .setMinValue(0.000001)
    )
    .addStringOption((o) =>
      o
        .setName("payment_method")
        .setDescription("Payment method (⚡ rails auto-verify & auto-release COIN!)")
        .setRequired(true)
        .addChoices(...PAYMENT_RAILS.map((r) => ({ name: r.name, value: r.value })))
    )
    .addStringOption((o) =>
      o
        .setName("my_coin_address")
        .setDescription("Your COIN receive address (coin1q...) where escrow will auto-send COIN")
        .setRequired(false)
        .setMaxLength(100)
    )
    .addStringOption((o) =>
      o
        .setName("notes")
        .setDescription("Optional trade notes")
        .setRequired(false)
        .setMaxLength(200)
    ),

  new SlashCommandBuilder()
    .setName("wts")
    .setDescription("Post a Want-To-Sell (SELL) order for COIN with automated on-chain escrow")
    .addNumberOption((o) =>
      o
        .setName("amount")
        .setDescription("Amount of COIN you want to sell (e.g. 5)")
        .setRequired(true)
        .setMinValue(0.001)
        .setMaxValue(42000)
    )
    .addNumberOption((o) =>
      o
        .setName("total_price")
        .setDescription("Total price you want in the chosen currency (e.g. 25 for 25 USDC)")
        .setRequired(true)
        .setMinValue(0.000001)
    )
    .addStringOption((o) =>
      o
        .setName("payment_method")
        .setDescription("Accepted payment method (⚡ rails auto-verify & auto-release COIN!)")
        .setRequired(true)
        .addChoices(...PAYMENT_RAILS.map((r) => ({ name: r.name, value: r.value })))
    )
    .addStringOption((o) =>
      o
        .setName("my_payment_address")
        .setDescription("Your BTC / LTC / SOL / 0x Base receive address for 100% automatic COIN release")
        .setRequired(false)
        .setMaxLength(120)
    )
    .addStringOption((o) =>
      o
        .setName("my_coin_address")
        .setDescription("Your COIN address (verifies spendable Proof of Funds + used for refunds)")
        .setRequired(false)
        .setMaxLength(100)
    )
    .addStringOption((o) =>
      o
        .setName("notes")
        .setDescription("Optional trade notes")
        .setRequired(false)
        .setMaxLength(200)
    ),

  new SlashCommandBuilder()
    .setName("orders")
    .setDescription("Show currently open COIN Buy & Sell orders")
    .addStringOption((o) =>
      o
        .setName("side")
        .setDescription("Filter by BUY or SELL")
        .setRequired(false)
        .addChoices(
          { name: "Buy Orders (WTB)", value: "BUY" },
          { name: "Sell Orders (WTS)", value: "SELL" }
        )
    ),

  new SlashCommandBuilder()
    .setName("verify-tx")
    .setDescription("Verify any Mainnet v2 COIN transaction live on the Explorer")
    .addStringOption((o) =>
      o
        .setName("txid")
        .setDescription("64-character hexadecimal COIN TXID")
        .setRequired(true)
        .setMinLength(64)
        .setMaxLength(64)
    ),

  new SlashCommandBuilder()
    .setName("rep")
    .setDescription("Check a trader's OTC reputation & completed COIN trade volume")
    .addUserOption((o) =>
      o
        .setName("user")
        .setDescription("User to check (defaults to yourself)")
        .setRequired(false)
    ),

  new SlashCommandBuilder()
    .setName("market")
    .setDescription("Live Mainnet v2 chain telemetry, supply, and OTC market snapshot"),
];

// ---------------------------------------------------------------------------
// Embed & Button Builders
// ---------------------------------------------------------------------------
function buildOrderEmbed(order, creatorRep) {
  const isBuy = order.side === "BUY";
  const autoTag = isAutoCryptoRail(order.paymentRail)
    ? "⚡ 100% Auto-Escrow + Auto-Release"
    : "🔒 On-Chain Escrow Protected";

  const statusBadge = {
    OPEN: isBuy ? "🟢 OPEN BUY ORDER" : "🟠 OPEN SELL ORDER",
    IN_PROGRESS: "🟡 TRADE IN PROGRESS",
    COMPLETED: "✅ FILLED",
    CANCELLED: "⛔ CANCELLED",
  }[order.status];

  const color =
    order.status === "COMPLETED"
      ? 0x10b981
      : order.status === "CANCELLED"
        ? 0x64748b
        : order.status === "IN_PROGRESS"
          ? 0xf59e0b
          : isBuy
            ? 0x22c55e
            : 0xf97316;

  const unitPrice = (order.totalPrice / order.amount).toPrecision(4);

  const embed = new EmbedBuilder()
    .setTitle(`${statusBadge} — ${order.id}`)
    .setColor(color)
    .addFields(
      { name: "Amount", value: `**${order.amount} COIN**`, inline: true },
      {
        name: "Total Price",
        value: `**${order.priceDisplay}** (~${unitPrice}/COIN)`,
        inline: true,
      },
      { name: "Protection", value: autoTag, inline: true },
      {
        name: isBuy ? "Buyer" : "Seller",
        value: `<@${order.creatorId}> (${creatorRep.completedTrades} trades · ${creatorRep.totalCoinVolume} COIN vol)`,
        inline: true,
      },
      { name: "Status", value: order.status, inline: true }
    )
    .setFooter({ text: `Order ${order.id} • Automated On-Chain Escrow` })
    .setTimestamp(order.createdAt);

  if (order.verifiedBalance) {
    embed.addFields({
      name: "On-Chain Proof of Funds",
      value: `${order.verifiedBalance.sufficient ? "✅" : "⚠️"} Verified spendable balance: **${order.verifiedBalance.spendableFormatted}** ([Explorer](${explorerAddrUrl(order.sellerCoinAddress)}))`,
    });
  }

  if (order.notes) {
    embed.addFields({ name: "Notes", value: order.notes });
  }

  return embed;
}

function buildOrderButtons(order) {
  const isOpen = order.status === "OPEN";
  return [
    new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId(`otc:take:${order.id}`)
        .setLabel("🤝 Take Order (Escrow)")
        .setStyle(ButtonStyle.Success)
        .setDisabled(!isOpen),
      new ButtonBuilder()
        .setCustomId(`otc:cancel_order:${order.id}`)
        .setLabel("❌ Cancel Order")
        .setStyle(ButtonStyle.Secondary)
        .setDisabled(!isOpen)
    ),
  ];
}

function buildTradeTicketEmbed(trade) {
  const autoCrypto = isAutoCryptoRail(trade.paymentRail);
  const reqCoinStr = unitsToCoinString(trade.requiredEscrowUnits);

  const colorMap = {
    AWAITING_ESCROW: 0xef4444,
    ESCROW_LOCKED: 0x22c55e,
    PAYMENT_SENT: 0x3b82f6,
    DISPUTED: 0xdc2626,
    COMPLETED: 0x10b981,
    REFUNDED: 0x64748b,
    CANCELLED: 0x64748b,
  };

  let banner = "";
  if (trade.status === "AWAITING_ESCROW") {
    banner =
      `⛔ **BUYER: DO NOT SEND PAYMENT YET!**\n` +
      `Waiting for Seller (<@${trade.sellerId}>) to deposit **${reqCoinStr}** *(includes 0.0001 COIN network fee)* into the unique on-chain escrow address below.\n` +
      `The bot checks Mainnet v2 automatically every 15s and will notify you the instant escrow is locked!`;
  } else if (trade.status === "ESCROW_LOCKED") {
    banner = trade.sellerPayAddress
      ? `🔒 **ESCROW LOCKED ON-CHAIN!** Buyer (<@${trade.buyerId}>), it is now **SAFE** to send **${trade.priceDisplay}** to \`${trade.sellerPayAddress}\`.\n⚡ **100% Auto-Release Active:** The moment your ${trade.paymentLabel} payment confirms on-chain, the bot will **automatically send ${trade.amount} COIN** straight to your wallet!`
      : `🔒 **ESCROW LOCKED ON-CHAIN!** Waiting for Seller (<@${trade.sellerId}>) to click **💳 Set Seller Pay / Refund** and enter their **${trade.paymentLabel}** receive address so automatic payment tracking can begin.`;
  } else if (trade.status === "DISPUTED") {
    banner = `⚠️ **DISPUTE OPENED.** Funds remain safely locked in escrow (\`${trade.escrowAddress}\`). Staff / Official Escrow will review proof in this thread and release or refund on-chain.`;
  } else if (trade.status === "COMPLETED") {
    banner = `🎉 **TRADE COMPLETED!** COIN has been automatically sent on-chain to the Buyer's wallet.`;
  } else if (trade.status === "REFUNDED") {
    banner = `↩️ **ESCROW REFUNDED** back to the Seller's wallet on-chain.`;
  } else {
    banner = `🚫 **TRADE CANCELLED** (no funds locked).`;
  }

  const embed = new EmbedBuilder()
    .setTitle(`🔐 Automated Escrow Trade — ${trade.id} (${trade.orderId})`)
    .setColor(colorMap[trade.status] ?? 0xf59e0b)
    .setDescription(banner)
    .addFields(
      { name: "Buyer", value: `<@${trade.buyerId}>`, inline: true },
      { name: "Seller", value: `<@${trade.sellerId}>`, inline: true },
      { name: "Status", value: `**${trade.status}**`, inline: true },
      { name: "COIN Amount", value: `**${trade.amount} COIN**`, inline: true },
      { name: "Payment", value: `**${trade.priceDisplay}**`, inline: true },
      {
        name: "Release Mode",
        value: autoCrypto ? "⚡ Automatic on-chain" : "🔒 Escrow + Seller/Mod release",
        inline: true,
      },
      {
        name: "🏦 Unique On-Chain Escrow Address (Mainnet v2)",
        value: `\`${trade.escrowAddress}\` ([View on Explorer](${explorerAddrUrl(trade.escrowAddress)}))\nRequired deposit: **${reqCoinStr}**`,
      },
      {
        name: "📥 Buyer COIN Wallet (Destination)",
        value: trade.buyerCoinAddress
          ? `\`${trade.buyerCoinAddress}\``
          : "⚠️ *Not set yet — Buyer click **Set Buyer COIN Address***",
      },
      {
        name: "💳 Seller Payment Details",
        value: trade.sellerPayAddress
          ? `\`${trade.sellerPayAddress}\``
          : "⚠️ *Not set yet — Seller click **Set Seller Pay / Refund***",
      }
    )
    .setFooter({ text: `Trade ${trade.id} • Non-custodial P2P + Automated Escrow` })
    .setTimestamp(trade.createdAt);

  if (trade.externalPaymentTxid) {
    embed.addFields({
      name: "Verified External Payment",
      value: trade.externalPaymentUrl
        ? `[\`${trade.externalPaymentTxid.slice(0, 18)}...\`](${trade.externalPaymentUrl})`
        : `\`${trade.externalPaymentTxid}\``,
    });
  }
  if (trade.releaseTxid) {
    embed.addFields({
      name: "🚀 On-Chain COIN Release TXID",
      value: `[\`${trade.releaseTxid}\`](${explorerTxUrl(trade.releaseTxid)})`,
    });
  }
  if (trade.refundTxid) {
    embed.addFields({
      name: "↩️ On-Chain COIN Refund TXID",
      value: `[\`${trade.refundTxid}\`](${explorerTxUrl(trade.refundTxid)})`,
    });
  }

  return embed;
}

function buildTradeButtons(trade) {
  if (["COMPLETED", "REFUNDED", "CANCELLED"].includes(trade.status)) {
    return [];
  }

  const row1 = new ActionRowBuilder();
  const row2 = new ActionRowBuilder();

  if (trade.status === "AWAITING_ESCROW") {
    row1.addComponents(
      new ButtonBuilder()
        .setCustomId(`otc:set_buyer_addr:${trade.id}`)
        .setLabel("📥 Set Buyer COIN Address")
        .setStyle(ButtonStyle.Primary),
      new ButtonBuilder()
        .setCustomId(`otc:set_seller_info:${trade.id}`)
        .setLabel("💳 Set Seller Pay / Refund")
        .setStyle(ButtonStyle.Primary),
      new ButtonBuilder()
        .setCustomId(`otc:check_now:${trade.id}`)
        .setLabel("🔄 Check Escrow Now")
        .setStyle(ButtonStyle.Success),
      new ButtonBuilder()
        .setCustomId(`otc:cancel_trade:${trade.id}`)
        .setLabel("🚫 Cancel")
        .setStyle(ButtonStyle.Secondary)
    );
    return [row1];
  }

  if (trade.status === "ESCROW_LOCKED") {
    row1.addComponents(
      new ButtonBuilder()
        .setCustomId(`otc:set_buyer_addr:${trade.id}`)
        .setLabel("📥 Set Buyer COIN Address")
        .setStyle(ButtonStyle.Secondary),
      new ButtonBuilder()
        .setCustomId(`otc:set_seller_info:${trade.id}`)
        .setLabel("💳 Set Seller Pay / Refund")
        .setStyle(ButtonStyle.Secondary),
      new ButtonBuilder()
        .setCustomId(`otc:check_now:${trade.id}`)
        .setLabel("🔄 Check Payment Now")
        .setStyle(ButtonStyle.Primary),
      new ButtonBuilder()
        .setCustomId(`otc:release:${trade.id}`)
        .setLabel("🚀 Manual Release (Seller)")
        .setStyle(ButtonStyle.Success)
    );
    row2.addComponents(
      new ButtonBuilder()
        .setCustomId(`otc:refund:${trade.id}`)
        .setLabel("↩️ Refund Seller")
        .setStyle(ButtonStyle.Secondary),
      new ButtonBuilder()
        .setCustomId(`otc:dispute:${trade.id}`)
        .setLabel("⚠️ Dispute")
        .setStyle(ButtonStyle.Danger)
    );
    return [row1, row2];
  }

  if (trade.status === "DISPUTED") {
    row1.addComponents(
      new ButtonBuilder()
        .setCustomId(`otc:admin_release:${trade.id}`)
        .setLabel("⚖️ Admin Release to Buyer")
        .setStyle(ButtonStyle.Success),
      new ButtonBuilder()
        .setCustomId(`otc:admin_refund:${trade.id}`)
        .setLabel("⚖️ Admin Refund to Seller")
        .setStyle(ButtonStyle.Danger)
    );
    return [row1];
  }

  return [];
}

function buildTxEmbed(tx) {
  const isConfirmed = tx.status === "Confirmed" && (tx.confirmations ?? 0) > 0;
  const rbfWarn = !isConfirmed && tx.rbf;
  const outputsText =
    (tx.outputs ?? [])
      .slice(0, 5)
      .map(
        (o) =>
          `• \`${o.address ?? "OP_RETURN"}\` → **${o.value_formatted ?? "0 COIN"}**`
      )
      .join("\n") || "None";

  return new EmbedBuilder()
    .setTitle(
      isConfirmed
        ? `✅ Mainnet v2 Transaction Verified (${tx.confirmations} confs)`
        : "⏳ Unconfirmed Mempool Transaction"
    )
    .setColor(isConfirmed ? 0x10b981 : rbfWarn ? 0xef4444 : 0xf59e0b)
    .setURL(explorerTxUrl(tx.txid))
    .addFields(
      { name: "TXID", value: `[\`${tx.txid}\`](${explorerTxUrl(tx.txid)})` },
      { name: "Status", value: tx.status ?? "Unknown", inline: true },
      { name: "Confirmations", value: `${tx.confirmations ?? 0}`, inline: true },
      {
        name: "Block Height",
        value:
          tx.block_height !== undefined && tx.block_height !== null
            ? `#${tx.block_height}`
            : "Mempool",
        inline: true,
      },
      { name: "Total Output", value: tx.total_out_formatted ?? "Unknown", inline: true },
      {
        name: "RBF (Replaceable)",
        value: tx.rbf
          ? isConfirmed
            ? "Yes (already confirmed)"
            : "⚠️ Yes — wait for confirmations!"
          : "No",
        inline: true,
      },
      {
        name: "SPV Proof",
        value: tx.spv_proof?.valid ? "✅ Valid Merkle Proof" : "N/A",
        inline: true,
      },
      { name: "Outputs", value: outputsText }
    )
    .setFooter({ text: `Live data from ${DEFAULT_EXPLORER_URL}` })
    .setTimestamp();
}

// ---------------------------------------------------------------------------
// Controller + Background Automated Escrow Watcher
// ---------------------------------------------------------------------------
export class OtcController {
  constructor({
    client,
    store,
    logger,
    isStaff,
    escrowMasterKey,
    orderBookChannelId,
    otcChatChannelId,
    completedTradesChannelId,
    escrowRoleId,
  }) {
    this.client = client;
    this.store = store;
    this.logger = logger;
    this.isStaff = isStaff;
    this.escrowMasterKey = escrowMasterKey;
    this.orderBookChannelId = orderBookChannelId;
    this.otcChatChannelId = otcChatChannelId;
    this.completedTradesChannelId = completedTradesChannelId;
    this.escrowRoleId = escrowRoleId;
    this.inFlightPayouts = new Set();
    this.pendingNotified = new Set();
    this._timer = null;
  }

  startWatcher(intervalMs = 15_000) {
    if (this._timer) return;
    this._timer = setInterval(() => {
      this.pollActiveTrades().catch((err) =>
        console.error("[EscrowWatcher]", err.message)
      );
    }, intervalMs);
    this._timer.unref();
    console.log(`👁️ Automated On-Chain Escrow Watcher active (every ${intervalMs / 1000}s)`);
  }

  async _sendToThread(trade, payload) {
    if (!trade?.threadId) return;
    try {
      const thread = await this.client.channels.fetch(trade.threadId);
      if (thread?.isTextBased()) await thread.send(payload);
    } catch (err) {
      console.error("[OTC] Failed to post to thread:", err.message);
    }
  }

  async _refreshOrderCard(order) {
    if (!order?.channelId || !order?.messageId) return;
    try {
      const ch = await this.client.channels.fetch(order.channelId);
      if (!ch?.isTextBased()) return;
      const msg = await ch.messages.fetch(order.messageId);
      const rep = this.store.getReputation(order.creatorId);
      await msg.edit({
        embeds: [buildOrderEmbed(order, rep)],
        components: buildOrderButtons(order),
      });
    } catch (err) {
      console.error("[OTC] Failed to update order card:", err.message);
    }
  }

  async _refreshTradeTicket(trade) {
    if (!trade?.threadId || !trade?.ticketMessageId) return;
    try {
      const thread = await this.client.channels.fetch(trade.threadId);
      if (!thread?.isTextBased()) return;
      const msg = await thread.messages.fetch(trade.ticketMessageId);
      await msg.edit({
        embeds: [buildTradeTicketEmbed(trade)],
        components: buildTradeButtons(trade),
      });
    } catch (err) {
      console.error("[OTC] Failed to update trade ticket:", err.message);
    }
  }

  /**
   * Executes a real on-chain Mainnet v2 payout from the trade's deterministic escrow wallet.
   * mode: "RELEASE" (to buyer) | "REFUND" (to seller)
   */
  async executeEscrowPayout(
    trade,
    mode,
    { externalPaymentTxid = null, externalPaymentUrl = null, reason = "" } = {}
  ) {
    if (this.inFlightPayouts.has(trade.id)) {
      throw new Error("A payout for this trade is already broadcasting.");
    }

    const destination =
      mode === "RELEASE" ? trade.buyerCoinAddress : trade.sellerRefundAddress;
    if (!destination || !isValidCoinAddress(destination)) {
      throw new Error(
        mode === "RELEASE"
          ? "Buyer has not set a valid COIN receive address (`coin1q...`) yet!"
          : "Seller has not set a valid COIN refund address (`coin1q...`) yet!"
      );
    }

    this.inFlightPayouts.add(trade.id);
    try {
      const wallet = deriveTradeEscrowWallet(this.escrowMasterKey, trade.id);
      const bal = await getAddressBalance(wallet.address);
      if (!bal || !Array.isArray(bal.utxos) || bal.utxos.length === 0) {
        throw new Error("No spendable UTXOs found in the escrow address yet.");
      }

      const exactUnits = mode === "RELEASE" ? coinToUnits(trade.amount) : null;
      const changeAddr = mode === "RELEASE" ? trade.sellerRefundAddress : null;
      const plan = planEscrowPayout({
        utxos: bal.utxos,
        targetAddress: destination,
        exactAmountUnits: exactUnits,
        changeAddress: changeAddr && isValidCoinAddress(changeAddr) ? changeAddr : null,
      });

      const signed = buildAndSignP2wpkhTx({
        escrowWallet: wallet,
        utxos: plan.matureUtxos,
        outputs: plan.outputs,
      });

      const broadcast = await broadcastTx(signed.hex);
      const txid = broadcast.txid;

      if (mode === "RELEASE") {
        const res = this.store.markCompleted(trade.id, {
          releaseTxid: txid,
          externalPaymentTxid,
          externalPaymentUrl,
        });
        await this._refreshTradeTicket(res.trade);
        if (res.order) await this._refreshOrderCard(res.order);
        await this._publishCompletedTape(res.trade);
        return { txid, trade: res.trade, feeUnits: signed.feeUnits };
      } else {
        const res = this.store.markRefunded(trade.id, {
          refundTxid: txid,
          reopenOrder: false,
        });
        await this._refreshTradeTicket(res.trade);
        if (res.order) await this._refreshOrderCard(res.order);
        return { txid, trade: res.trade, feeUnits: signed.feeUnits };
      }
    } finally {
      this.inFlightPayouts.delete(trade.id);
    }
  }

  async _publishCompletedTape(trade) {
    if (!this.completedTradesChannelId) return;
    try {
      const tapeCh = await this.client.channels.fetch(this.completedTradesChannelId);
      if (!tapeCh?.isTextBased()) return;
      const receipt = new EmbedBuilder()
        .setTitle(`✅ Completed Escrow Trade — ${trade.id}`)
        .setColor(0x10b981)
        .addFields(
          { name: "Amount", value: `**${trade.amount} COIN**`, inline: true },
          { name: "Price", value: `**${trade.priceDisplay}**`, inline: true },
          { name: "Buyer", value: `<@${trade.buyerId}>`, inline: true },
          { name: "Seller", value: `<@${trade.sellerId}>`, inline: true },
          {
            name: "On-Chain COIN Delivery TX",
            value: trade.releaseTxid
              ? `[\`${trade.releaseTxid.slice(0, 16)}...\`](${explorerTxUrl(trade.releaseTxid)})`
              : "N/A",
          }
        )
        .setFooter({ text: `Automated On-Chain Escrow • Order ${trade.orderId}` })
        .setTimestamp();
      await tapeCh.send({ embeds: [receipt] });
    } catch (err) {
      console.error("[OTC] Failed to publish completed trade:", err.message);
    }
  }

  /**
   * Background poll loop:
   * 1. AWAITING_ESCROW -> checks Mainnet v2 Explorer for seller's COIN deposit.
   * 2. ESCROW_LOCKED / PAYMENT_SENT (for auto crypto rails) -> checks BTC/LTC/SOL/Base USDC
   *    and AUTOMATICALLY signs & broadcasts COIN to buyer the instant payment confirms!
   */
  async pollActiveTrades() {
    const active = this.store.listActiveTrades();
    for (const trade of active) {
      await this.checkSingleTrade(trade, { silent: true }).catch((err) =>
        console.error(`[EscrowWatcher] ${trade.id}:`, err.message)
      );
    }
  }

  async checkSingleTrade(trade, { silent = false } = {}) {
    if (trade.status === "AWAITING_ESCROW") {
      const res = await checkCoinEscrowFunding(
        trade.escrowAddress,
        trade.requiredEscrowUnits
      );
      if (res.funded) {
        const updated = this.store.markEscrowLocked(trade.id, res.spendableUnits);
        if (updated) {
          await this._refreshTradeTicket(updated);
          const autoLine =
            isAutoCryptoRail(updated.paymentRail) && updated.sellerPayAddress
              ? `\n⚡ **Auto-Release Active:** Send **${updated.priceDisplay}** to \`${updated.sellerPayAddress}\` — the bot will automatically send **${updated.amount} COIN** to your wallet as soon as it confirms!`
              : `\n💳 Seller: make sure your payment details are set. Buyer: send **${updated.priceDisplay}** and click **💸 I Have Paid**.`;
          await this._sendToThread(
            updated,
            `🔒 **ESCROW FUNDED & LOCKED ON-CHAIN!** <@${updated.buyerId}> <@${updated.sellerId}>\n` +
              `Verified **${unitsToCoinString(res.spendableUnits)}** locked in \`${updated.escrowAddress}\`.${autoLine}`
          );
        }
        return { changed: true, message: "🔒 Escrow is now FUNDED and LOCKED on-chain!" };
      }

      if (
        (res.pendingUnits > 0n || res.immatureUnits > 0n) &&
        !this.pendingNotified.has(trade.id)
      ) {
        this.pendingNotified.add(trade.id);
        await this._sendToThread(
          trade,
          `⏳ Incoming COIN deposit detected for \`${trade.escrowAddress}\` (pending: ${unitsToCoinString(res.pendingUnits)}, maturing: ${unitsToCoinString(res.immatureUnits)}). Waiting for confirmation before unlocking payment step...`
        );
      }
      return {
        changed: false,
        message: `⏳ Still awaiting confirmed deposit of **${unitsToCoinString(trade.requiredEscrowUnits)}** (currently spendable: ${unitsToCoinString(res.spendableUnits)}, pending: ${unitsToCoinString(res.pendingUnits)}).`,
      };
    }

    if (
      (trade.status === "ESCROW_LOCKED" || trade.status === "PAYMENT_SENT") &&
      isAutoCryptoRail(trade.paymentRail) &&
      trade.sellerPayAddress
    ) {
      const pay = await checkCryptoPayment({
        rail: trade.paymentRail,
        sellerPayAddress: trade.sellerPayAddress,
        expectedAmount: trade.totalPrice,
        sinceMs: trade.createdAt,
      });

      if (pay.paid) {
        if (!trade.buyerCoinAddress) {
          if (!silent) {
            return {
              changed: false,
              message:
                "✅ Payment confirmed on-chain, but Buyer hasn't set their `coin1q...` wallet address yet! Click **📥 Set Buyer COIN Address** to trigger instant release.",
            };
          }
          return { changed: false };
        }
        const payout = await this.executeEscrowPayout(trade, "RELEASE", {
          externalPaymentTxid: pay.txid,
          externalPaymentUrl: pay.explorerUrl,
        });
        await this._sendToThread(
          payout.trade,
          `🎉 **PAYMENT VERIFIED ON-CHAIN → COIN AUTOMATICALLY SENT!** <@${trade.buyerId}> <@${trade.sellerId}>\n` +
            `• External payment TX: ${pay.explorerUrl ? `[View TX](${pay.explorerUrl})` : `\`${pay.txid}\``}\n` +
            `• **COIN Delivery TXID:** [\`${payout.txid}\`](${explorerTxUrl(payout.txid)})\n` +
            `• Sent straight to Buyer's wallet: \`${trade.buyerCoinAddress}\`!`
        );
        return {
          changed: true,
          message: `🎉 Payment verified! Automatically sent COIN on-chain: ${explorerTxUrl(payout.txid)}`,
        };
      }

      if (pay.seenUnconfirmed && !silent) {
        return {
          changed: false,
          message: `⏳ Payment detected unconfirmed (\`${pay.txid}\`) — waiting for 1 confirmation to auto-release COIN!`,
        };
      }
      return {
        changed: false,
        message: `⏳ No confirmed **${trade.priceDisplay}** payment detected yet at \`${trade.sellerPayAddress}\`.`,
      };
    }

    return {
      changed: false,
      message: `ℹ️ Trade is **${trade.status}**. For fiat/P2P payments, Seller clicks **🚀 Release COIN to Buyer** once paid.`,
    };
  }

  // -------------------------------------------------------------------------
  // Discord Interaction Router
  // -------------------------------------------------------------------------
  async handleInteraction(interaction) {
    if (interaction.isChatInputCommand()) return this._handleSlash(interaction);
    if (interaction.isButton() && interaction.customId.startsWith("otc:")) {
      return this._handleButton(interaction);
    }
    if (interaction.isModalSubmit() && interaction.customId.startsWith("otc:")) {
      return this._handleModal(interaction);
    }
  }

  async _handleSlash(interaction) {
    const cmd = interaction.commandName;

    if (cmd === "wtb" || cmd === "wts") {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });

      const side = cmd === "wtb" ? "BUY" : "SELL";
      const amount = interaction.options.getNumber("amount", true);
      const totalPrice = interaction.options.getNumber("total_price", true);
      const paymentRail = interaction.options.getString("payment_method", true);
      const paymentLabel = RAIL_LABEL.get(paymentRail) ?? paymentRail;
      const notes = interaction.options.getString("notes");

      const myCoinAddr = interaction.options.getString("my_coin_address");
      const myPayAddr =
        side === "SELL"
          ? interaction.options.getString("my_payment_address")
          : null;

      if (myCoinAddr && !isValidCoinAddress(myCoinAddr)) {
        return interaction.editReply(
          "❌ Invalid COIN address (expected `coin1q...`, `coin1p...`, `C...`, or `P...`)."
        );
      }

      if (myPayAddr && isAutoCryptoRail(paymentRail) && !validateRailAddress(paymentRail, myPayAddr)) {
        return interaction.editReply(
          `❌ That doesn't look like a valid **${paymentLabel}** address for auto-release.`
        );
      }

      let verifiedBalance = null;
      if (side === "SELL" && myCoinAddr) {
        try {
          const bal = await getAddressBalance(myCoinAddr);
          if (bal) {
            const needed = coinToUnits(amount) + ESCROW_FEE_BUFFER_UNITS;
            verifiedBalance = {
              spendableUnits: String(bal.spendable_units ?? 0),
              spendableFormatted: bal.spendable_formatted ?? "0.00000000 COIN",
              sufficient: BigInt(bal.spendable_units ?? 0) >= needed,
            };
          }
        } catch (err) {
          return interaction.editReply(`⚠️ Could not check balance on Explorer: ${err.message}`);
        }
      }

      const orderBook = await this.client.channels
        .fetch(this.orderBookChannelId)
        .catch(() => null);
      if (!orderBook?.isTextBased()) {
        return interaction.editReply("❌ `#order-book` channel is not configured.");
      }

      const order = this.store.createOrder({
        side,
        creatorId: interaction.user.id,
        creatorTag: interaction.user.tag,
        amount,
        totalPrice,
        paymentRail,
        paymentLabel,
        buyerCoinAddress: side === "BUY" ? myCoinAddr : null,
        sellerCoinAddress: side === "SELL" ? myCoinAddr : null,
        sellerPayAddress: myPayAddr,
        verifiedBalance,
        notes,
      });

      const rep = this.store.getReputation(interaction.user.id);
      const posted = await orderBook.send({
        embeds: [buildOrderEmbed(order, rep)],
        components: buildOrderButtons(order),
      });
      this.store.setOrderMessage(order.id, orderBook.id, posted.id);

      return interaction.editReply(
        `✅ Posted **${side}** order **${order.id}** (**${amount} COIN** for **${order.priceDisplay}**) in <#${orderBook.id}> ([Jump to order](${posted.url})).`
      );
    }

    if (cmd === "orders") {
      const side = interaction.options.getString("side");
      const open = this.store.listOpenOrders(side);
      if (open.length === 0) {
        return interaction.reply({
          content: `No open ${side ? side + " " : ""}orders right now. Use \`/wtb\` or \`/wts\` to post one!`,
          flags: MessageFlags.Ephemeral,
        });
      }
      const lines = open.slice(0, 15).map((o) => {
        const icon = o.side === "BUY" ? "🟢" : "🟠";
        const auto = isAutoCryptoRail(o.paymentRail) ? " ⚡Auto" : " 🔒Escrow";
        const link =
          o.channelId && o.messageId
            ? `https://discord.com/channels/${interaction.guildId}/${o.channelId}/${o.messageId}`
            : null;
        return `${icon} **${o.id}** · **${o.side} ${o.amount} COIN** for **${o.priceDisplay}**${auto} — <@${o.creatorId}>${link ? ` · [Open](${link})` : ""}`;
      });
      const embed = new EmbedBuilder()
        .setTitle(`📖 Open COIN OTC Orders (${open.length})`)
        .setColor(0xf59e0b)
        .setDescription(lines.join("\n"))
        .setFooter({ text: "Click Take Order in #order-book to open an automated escrow trade" })
        .setTimestamp();
      return interaction.reply({ embeds: [embed] });
    }

    if (cmd === "verify-tx") {
      await interaction.deferReply();
      const txid = interaction.options.getString("txid", true).trim().toLowerCase();
      if (!isValidTxid(txid)) {
        return interaction.editReply("❌ Invalid TXID (expected 64 hex chars).");
      }
      const tx = await getTx(txid).catch((e) => ({ _err: e.message }));
      if (tx?._err) return interaction.editReply(`⚠️ Explorer error: ${tx._err}`);
      if (!tx) return interaction.editReply(`❌ TXID \`${txid}\` not found on Mainnet v2 yet.`);
      return interaction.editReply({ embeds: [buildTxEmbed(tx)] });
    }

    if (cmd === "rep") {
      const target = interaction.options.getUser("user") ?? interaction.user;
      const member = await interaction.guild.members.fetch(target.id).catch(() => null);
      const rep = this.store.getReputation(target.id);
      const ageDays = Math.floor((Date.now() - target.createdTimestamp) / 86_400_000);
      const isVerified = member?.roles?.cache?.some((r) => r.name === "Verified Trader") ?? false;
      const isEscrow = member?.roles?.cache?.some((r) => r.name === "Official Escrow") ?? false;
      const badges = [];
      if (isEscrow) badges.push("🛡️ Official Escrow");
      if (isVerified) badges.push("✅ Verified Trader");
      if (ageDays < 14) badges.push("⚠️ New Discord Account");

      const embed = new EmbedBuilder()
        .setTitle(`📊 OTC Trader Profile — ${target.tag}`)
        .setColor(isVerified || isEscrow ? 0x14b8a6 : 0x3b82f6)
        .setThumbnail(target.displayAvatarURL())
        .addFields(
          { name: "Completed Trades", value: `**${rep.completedTrades}**`, inline: true },
          { name: "Total Volume", value: `**${rep.totalCoinVolume} COIN**`, inline: true },
          { name: "Account Age", value: `${ageDays} days`, inline: true },
          { name: "Badges", value: badges.length ? badges.join(" • ") : "Standard Member" }
        )
        .setTimestamp();
      return interaction.reply({ embeds: [embed] });
    }

    if (cmd === "market") {
      await interaction.deferReply();
      const status = await getChainStatus().catch(() => null);
      const openBuys = this.store.listOpenOrders("BUY");
      const openSells = this.store.listOpenOrders("SELL");
      const recent = this.store.listRecentCompletedTrades(5);

      const embed = new EmbedBuilder()
        .setTitle("🪙 The Coin (COIN) — Live Mainnet v2 & Automated Escrow OTC")
        .setColor(0xf59e0b)
        .setURL(DEFAULT_EXPLORER_URL)
        .setTimestamp();

      if (status) {
        const throttleLabel = status.emission?.throttled
          ? `🔥 THROTTLED (${status.emission.throttle_factor}× PoW)`
          : "🟢 1× NORMAL";
        embed.addFields(
          { name: "Block Height", value: `#${status.height}`, inline: true },
          {
            name: "Circulating Supply",
            value: `${status.circulating_formatted} / ${status.max_supply_formatted} (${status.circulating_pct?.toFixed(2)}%)`,
            inline: true,
          },
          {
            name: "24h Emission Meter",
            value: `${status.emission?.mined_24h_formatted ?? "?"} / ${status.emission?.ceiling_24h_formatted ?? "?"} • ${throttleLabel}`,
          }
        );
      }

      embed.addFields(
        { name: "Open Buy Orders (WTB)", value: `${openBuys.length}`, inline: true },
        { name: "Open Sell Orders (WTS)", value: `${openSells.length}`, inline: true },
        {
          name: "Recent Completed Escrow Trades",
          value:
            recent.length > 0
              ? recent
                  .map(
                    (t) =>
                      `• **${t.amount} COIN** for **${t.priceDisplay}** — <t:${Math.floor(t.completedAt / 1000)}:R>`
                  )
                  .join("\n")
              : "No completed escrow trades yet — post one with `/wtb` or `/wts`!",
        }
      );

      return interaction.editReply({ embeds: [embed] });
    }
  }

  // -------------------------------------------------------------------------
  // Interactive Buttons
  // -------------------------------------------------------------------------
  async _handleButton(interaction) {
    const [, action, targetId] = interaction.customId.split(":");
    const staff =
      this.isStaff(interaction.member) ||
      (interaction.member?.roles?.cache?.some((r) => r.name === "Official Escrow") ?? false);

    if (action === "cancel_order") {
      const order = this.store.getOrder(targetId);
      if (!order) return interaction.reply({ content: "Order not found.", flags: MessageFlags.Ephemeral });
      if (order.creatorId !== interaction.user.id && !staff) {
        return interaction.reply({ content: "Only the creator or staff can cancel this order.", flags: MessageFlags.Ephemeral });
      }
      const res = this.store.cancelOrder(targetId);
      if (!res.ok) return interaction.reply({ content: `❌ ${res.error}`, flags: MessageFlags.Ephemeral });
      await this._refreshOrderCard(res.order);
      return interaction.reply({ content: `⛔ Cancelled order **${res.order.id}**.`, flags: MessageFlags.Ephemeral });
    }

    if (action === "take") {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const previewOrder = this.store.getOrder(targetId);
      if (!previewOrder) return interaction.editReply("❌ Order not found.");
      if (previewOrder.status !== "OPEN") {
        return interaction.editReply(`❌ Order ${targetId} is no longer open (${previewOrder.status}).`);
      }
      if (previewOrder.creatorId === interaction.user.id) {
        return interaction.editReply("❌ You cannot take your own order.");
      }

      // Predict next trade ID to derive deterministic unique Mainnet v2 SegWit escrow address
      const nextTradeId = `TRD-${String(this.store.state.nextTradeSeq).padStart(4, "0")}`;
      const escrowWallet = deriveTradeEscrowWallet(this.escrowMasterKey, nextTradeId);
      const requiredUnits = coinToUnits(previewOrder.amount) + ESCROW_FEE_BUFFER_UNITS;

      const res = this.store.startTrade(targetId, interaction.user.id, interaction.user.tag, {
        escrowAddress: escrowWallet.address,
        requiredEscrowUnits: requiredUnits,
      });
      if (!res.ok) return interaction.editReply(`❌ ${res.error}`);

      const { trade, order } = res;
      const otcChat = await this.client.channels.fetch(this.otcChatChannelId).catch(() => null);
      if (!otcChat?.isTextBased()) {
        this.store.cancelUnfundedTrade(trade.id, { reopenOrder: true });
        return interaction.editReply("❌ `#otc-chat` channel is not available.");
      }

      const thread = await otcChat.threads.create({
        name: `escrow-${trade.id.toLowerCase()}-${trade.amount}-coin`.slice(0, 95),
        autoArchiveDuration: 1440,
        type: ChannelType.PublicThread,
        reason: `Automated Escrow Trade ${trade.id}`,
      });

      const ticket = await thread.send({
        content: `<@${trade.buyerId}> <@${trade.sellerId}> — Automated Escrow Trade **${trade.id}** opened!`,
        embeds: [buildTradeTicketEmbed(trade)],
        components: buildTradeButtons(trade),
      });

      this.store.setTradeThread(trade.id, thread.id, ticket.id);
      await this._refreshOrderCard(order);

      return interaction.editReply(
        `🔐 Automated Escrow Trade **${trade.id}** opened! Go to <#${thread.id}> — Seller locks COIN in escrow first before Buyer pays.`
      );
    }

    const trade = this.store.getTrade(targetId);
    if (!trade) {
      return interaction.reply({ content: "Trade not found.", flags: MessageFlags.Ephemeral });
    }

    if (action === "set_buyer_addr") {
      if (interaction.user.id !== trade.buyerId && !staff) {
        return interaction.reply({ content: "Only the Buyer can set the receive COIN address.", flags: MessageFlags.Ephemeral });
      }
      const modal = new ModalBuilder()
        .setCustomId(`otc:modal_buyer_addr:${trade.id}`)
        .setTitle(`Buyer COIN Wallet — ${trade.id}`);
      const input = new TextInputBuilder()
        .setCustomId("coin_addr")
        .setLabel("Your COIN Receive Address (coin1q... / C...)")
        .setStyle(TextInputStyle.Short)
        .setValue(trade.buyerCoinAddress ?? "")
        .setRequired(true);
      modal.addComponents(new ActionRowBuilder().addComponents(input));
      return interaction.showModal(modal);
    }

    if (action === "set_seller_info") {
      if (interaction.user.id !== trade.sellerId && !staff) {
        return interaction.reply({ content: "Only the Seller can set payment & refund details.", flags: MessageFlags.Ephemeral });
      }
      const modal = new ModalBuilder()
        .setCustomId(`otc:modal_seller_info:${trade.id}`)
        .setTitle(`Seller Payment & Refund — ${trade.id}`);
      const payInput = new TextInputBuilder()
        .setCustomId("pay_addr")
        .setLabel(`Your ${trade.paymentLabel} Receive Address / Info`)
        .setStyle(TextInputStyle.Short)
        .setValue(trade.sellerPayAddress ?? "")
        .setRequired(true);
      const refInput = new TextInputBuilder()
        .setCustomId("refund_addr")
        .setLabel("Your COIN Refund/Change Address (coin1q...)")
        .setStyle(TextInputStyle.Short)
        .setValue(trade.sellerRefundAddress ?? "")
        .setRequired(false);
      modal.addComponents(
        new ActionRowBuilder().addComponents(payInput),
        new ActionRowBuilder().addComponents(refInput)
      );
      return interaction.showModal(modal);
    }

    if (action === "check_now") {
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      const res = await this.checkSingleTrade(trade, { silent: false });
      return interaction.editReply(res.message ?? "Checked.");
    }

    if (action === "mark_paid") {
      if (interaction.user.id !== trade.buyerId) {
        return interaction.reply({ content: "Only the Buyer can click I Have Paid.", flags: MessageFlags.Ephemeral });
      }
      const res = this.store.markPaymentSent(trade.id);
      if (!res.ok) return interaction.reply({ content: `❌ ${res.error}`, flags: MessageFlags.Ephemeral });
      await this._refreshTradeTicket(res.trade);
      return interaction.reply(
        `💸 <@${trade.buyerId}> marked **${trade.priceDisplay}** as PAID! <@${trade.sellerId}>, please verify receipt and click **🚀 Release COIN to Buyer** (the bot will automatically send the locked COIN on-chain).`
      );
    }

    if (action === "release") {
      if (interaction.user.id !== trade.sellerId) {
        return interaction.reply({
          content: "Only the Seller can click Release (or Staff via Admin Release in a dispute).",
          flags: MessageFlags.Ephemeral,
        });
      }
      if (!["ESCROW_LOCKED", "PAYMENT_SENT"].includes(trade.status)) {
        return interaction.reply({ content: `Cannot release while trade is ${trade.status}.`, flags: MessageFlags.Ephemeral });
      }
      await interaction.deferReply();
      try {
        const payout = await this.executeEscrowPayout(trade, "RELEASE");
        return interaction.editReply(
          `🚀 **COIN AUTOMATICALLY SENT ON-CHAIN!** <@${trade.buyerId}>\n` +
            `• Destination: \`${trade.buyerCoinAddress}\`\n` +
            `• **TXID:** [\`${payout.txid}\`](${explorerTxUrl(payout.txid)})\n` +
            `• Reputation updated & receipt published to <#${this.completedTradesChannelId}>!`
        );
      } catch (err) {
        return interaction.editReply(`❌ Could not release COIN: ${err.message}`);
      }
    }

    if (action === "refund") {
      if (interaction.user.id !== trade.sellerId && !staff) {
        return interaction.reply({ content: "Only the Seller (before buyer pays) or Staff can refund.", flags: MessageFlags.Ephemeral });
      }
      if (trade.status !== "ESCROW_LOCKED" && !staff) {
        return interaction.reply({
          content: "⚠️ Buyer already marked paid — open a **Dispute** if there's an issue.",
          flags: MessageFlags.Ephemeral,
        });
      }
      await interaction.deferReply();
      try {
        const payout = await this.executeEscrowPayout(trade, "REFUND");
        return interaction.editReply(
          `↩️ **ESCROW REFUNDED ON-CHAIN** back to Seller (\`${trade.sellerRefundAddress}\`).\n• **TXID:** [\`${payout.txid}\`](${explorerTxUrl(payout.txid)})`
        );
      } catch (err) {
        return interaction.editReply(`❌ Could not refund escrow: ${err.message}`);
      }
    }

    if (action === "cancel_trade") {
      if (interaction.user.id !== trade.buyerId && interaction.user.id !== trade.sellerId && !staff) {
        return interaction.reply({ content: "Only participants or staff can cancel.", flags: MessageFlags.Ephemeral });
      }
      const res = this.store.cancelUnfundedTrade(trade.id, { reopenOrder: true });
      if (!res.ok) return interaction.reply({ content: `❌ ${res.error}`, flags: MessageFlags.Ephemeral });
      await this._refreshTradeTicket(res.trade);
      if (res.order) await this._refreshOrderCard(res.order);
      return interaction.reply(
        `🚫 Trade **${trade.id}** cancelled (no COIN was locked). Order **${trade.orderId}** re-opened in <#${this.orderBookChannelId}>.`
      );
    }

    if (action === "dispute") {
      if (interaction.user.id !== trade.buyerId && interaction.user.id !== trade.sellerId && !staff) {
        return interaction.reply({ content: "Only trade participants can open a dispute.", flags: MessageFlags.Ephemeral });
      }
      const res = this.store.markDisputed(trade.id);
      if (!res.ok) return interaction.reply({ content: `❌ ${res.error}`, flags: MessageFlags.Ephemeral });
      await this._refreshTradeTicket(res.trade);
      const ping = this.escrowRoleId ? `<@&${this.escrowRoleId}>` : "**Official Escrow / Moderators**";
      return interaction.reply(
        `⚠️ ${ping} — Dispute opened on **${trade.id}** by <@${interaction.user.id}>. Escrow funds remain locked until reviewed.`
      );
    }

    if (action === "admin_release" || action === "admin_refund") {
      if (!staff) {
        return interaction.reply({
          content: "Only Core Maintainer, Moderator, or Official Escrow can resolve disputes.",
          flags: MessageFlags.Ephemeral,
        });
      }
      const mode = action === "admin_release" ? "RELEASE" : "REFUND";
      await interaction.deferReply();
      try {
        const payout = await this.executeEscrowPayout(trade, mode);
        return interaction.editReply(
          `⚖️ **Dispute Resolved by <@${interaction.user.id}> (${mode})!**\n• **On-Chain TXID:** [\`${payout.txid}\`](${explorerTxUrl(payout.txid)})`
        );
      } catch (err) {
        return interaction.editReply(`❌ Admin ${mode} failed: ${err.message}`);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Modal Submissions
  // -------------------------------------------------------------------------
  async _handleModal(interaction) {
    const [, action, tradeId] = interaction.customId.split(":");
    const trade = this.store.getTrade(tradeId);
    if (!trade) {
      return interaction.reply({ content: "Trade not found.", flags: MessageFlags.Ephemeral });
    }

    if (action === "modal_buyer_addr") {
      const addr = interaction.fields.getTextInputValue("coin_addr").trim();
      if (!isValidCoinAddress(addr)) {
        return interaction.reply({
          content: "❌ Invalid COIN address (expected `coin1q...`, `coin1p...`, `C...`, or `P...`).",
          flags: MessageFlags.Ephemeral,
        });
      }
      const updated = this.store.setBuyerCoinAddress(tradeId, addr);
      await this._refreshTradeTicket(updated);
      return interaction.reply(`📥 Buyer COIN destination wallet set to \`${addr}\`.`);
    }

    if (action === "modal_seller_info") {
      const payAddr = interaction.fields.getTextInputValue("pay_addr").trim();
      const refundAddr = interaction.fields.getTextInputValue("refund_addr").trim();
      if (isAutoCryptoRail(trade.paymentRail) && !validateRailAddress(trade.paymentRail, payAddr)) {
        return interaction.reply({
          content: `❌ That doesn't look like a valid **${trade.paymentLabel}** address for auto-verification.`,
          flags: MessageFlags.Ephemeral,
        });
      }
      if (refundAddr && !isValidCoinAddress(refundAddr)) {
        return interaction.reply({
          content: "❌ Invalid COIN refund address.",
          flags: MessageFlags.Ephemeral,
        });
      }
      const updated = this.store.setSellerDetails(tradeId, {
        sellerPayAddress: payAddr,
        sellerRefundAddress: refundAddr || undefined,
      });
      await this._refreshTradeTicket(updated);
      return interaction.reply(`💳 Seller payment details updated!`);
    }
  }
}
