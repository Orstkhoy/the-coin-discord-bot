/**
 * Persistent atomic JSON store for OTC orders, automated escrow trades, and trader reputation.
 * Note: Escrow private keys are NEVER stored here — they are derived deterministically
 * from ESCROW_MASTER_KEY + tradeId at runtime.
 */

import fs from "node:fs";
import path from "node:path";

const DEFAULT_STATE = () => ({
  nextOrderSeq: 1,
  nextTradeSeq: 1,
  orders: {},
  trades: {},
  reputation: {},
});

export class OtcStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.state = this._load();
  }

  _load() {
    try {
      if (!fs.existsSync(this.filePath)) return DEFAULT_STATE();
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      return { ...DEFAULT_STATE(), ...parsed };
    } catch {
      return DEFAULT_STATE();
    }
  }

  _save() {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
    fs.renameSync(tmp, this.filePath);
  }

  createOrder({
    side,
    creatorId,
    creatorTag,
    amount,
    totalPrice,
    paymentRail,
    paymentLabel,
    buyerCoinAddress = null,
    sellerCoinAddress = null,
    sellerPayAddress = null,
    verifiedBalance = null,
    notes = null,
    channelId = null,
    messageId = null,
  }) {
    const num = this.state.nextOrderSeq++;
    const id = `ORD-${String(num).padStart(4, "0")}`;
    const order = {
      id,
      side, // "BUY" | "SELL"
      creatorId,
      creatorTag,
      amount: Number(amount),
      totalPrice: Number(totalPrice),
      paymentRail, // "USDC_BASE" | "BTC" | "LTC" | "SOL" | "EUR_SEPA" | "USD_PAYPAL" | "REVOLUT" | "OTHER"
      paymentLabel,
      priceDisplay: `${Number(totalPrice)} ${paymentLabel}`,
      buyerCoinAddress: buyerCoinAddress?.trim() || null,
      sellerCoinAddress: sellerCoinAddress?.trim() || null,
      sellerPayAddress: sellerPayAddress?.trim() || null,
      verifiedBalance,
      notes: notes?.trim() || null,
      status: "OPEN",
      channelId,
      messageId,
      tradeId: null,
      createdAt: Date.now(),
    };
    this.state.orders[id] = order;
    this._save();
    return order;
  }

  setOrderMessage(orderId, channelId, messageId) {
    const order = this.state.orders[orderId];
    if (!order) return null;
    order.channelId = channelId;
    order.messageId = messageId;
    this._save();
    return order;
  }

  getOrder(orderId) {
    return this.state.orders[orderId] ?? null;
  }

  listOpenOrders(side = null) {
    return Object.values(this.state.orders)
      .filter((o) => o.status === "OPEN" && (!side || o.side === side))
      .sort((a, b) => b.createdAt - a.createdAt);
  }

  cancelOrder(orderId) {
    const order = this.state.orders[orderId];
    if (!order) return { ok: false, error: "Order not found." };
    if (order.status !== "OPEN") {
      return { ok: false, error: `Order is already ${order.status}.` };
    }
    order.status = "CANCELLED";
    this._save();
    return { ok: true, order };
  }

  startTrade(orderId, takerId, takerTag, { escrowAddress, requiredEscrowUnits }) {
    const order = this.state.orders[orderId];
    if (!order) return { ok: false, error: "Order not found." };
    if (order.status !== "OPEN") {
      return {
        ok: false,
        error: `Order ${orderId} is no longer open (${order.status}).`,
      };
    }
    if (order.creatorId === takerId) {
      return { ok: false, error: "You cannot take your own order." };
    }

    const num = this.state.nextTradeSeq++;
    const id = `TRD-${String(num).padStart(4, "0")}`;
    const isBuyOrder = order.side === "BUY";

    const trade = {
      id,
      orderId: order.id,
      side: order.side,
      buyerId: isBuyOrder ? order.creatorId : takerId,
      buyerTag: isBuyOrder ? order.creatorTag : takerTag,
      sellerId: isBuyOrder ? takerId : order.creatorId,
      sellerTag: isBuyOrder ? takerTag : order.creatorTag,
      amount: order.amount,
      totalPrice: order.totalPrice,
      paymentRail: order.paymentRail,
      paymentLabel: order.paymentLabel,
      priceDisplay: order.priceDisplay,
      // Automated on-chain escrow fields
      escrowAddress,
      requiredEscrowUnits: String(requiredEscrowUnits),
      escrowFundedUnits: "0",
      escrowFundedAt: null,
      buyerCoinAddress: order.buyerCoinAddress,
      sellerRefundAddress: order.sellerCoinAddress,
      sellerPayAddress: order.sellerPayAddress,
      // Payment & payout tracking
      externalPaymentTxid: null,
      externalPaymentUrl: null,
      releaseTxid: null,
      refundTxid: null,
      threadId: null,
      ticketMessageId: null,
      status: "AWAITING_ESCROW", // AWAITING_ESCROW -> ESCROW_LOCKED -> PAYMENT_SENT -> COMPLETED | REFUNDED | DISPUTED | CANCELLED
      createdAt: Date.now(),
      completedAt: null,
    };

    order.status = "IN_PROGRESS";
    order.tradeId = id;
    this.state.trades[id] = trade;
    this._save();
    return { ok: true, trade, order };
  }

  setTradeThread(tradeId, threadId, ticketMessageId) {
    const trade = this.state.trades[tradeId];
    if (!trade) return null;
    trade.threadId = threadId;
    trade.ticketMessageId = ticketMessageId;
    this._save();
    return trade;
  }

  getTrade(tradeId) {
    return this.state.trades[tradeId] ?? null;
  }

  getTradeByThread(threadId) {
    return (
      Object.values(this.state.trades).find((t) => t.threadId === threadId) ??
      null
    );
  }

  listActiveTrades() {
    return Object.values(this.state.trades).filter((t) =>
      ["AWAITING_ESCROW", "ESCROW_LOCKED", "PAYMENT_SENT"].includes(t.status)
    );
  }

  setBuyerCoinAddress(tradeId, address) {
    const trade = this.state.trades[tradeId];
    if (!trade) return null;
    trade.buyerCoinAddress = address.trim();
    this._save();
    return trade;
  }

  setSellerDetails(tradeId, { sellerPayAddress, sellerRefundAddress }) {
    const trade = this.state.trades[tradeId];
    if (!trade) return null;
    if (sellerPayAddress !== undefined && sellerPayAddress !== null) {
      trade.sellerPayAddress = sellerPayAddress.trim() || null;
    }
    if (sellerRefundAddress !== undefined && sellerRefundAddress !== null) {
      trade.sellerRefundAddress = sellerRefundAddress.trim() || null;
    }
    this._save();
    return trade;
  }

  markEscrowLocked(tradeId, fundedUnits) {
    const trade = this.state.trades[tradeId];
    if (!trade || trade.status !== "AWAITING_ESCROW") return null;
    trade.status = "ESCROW_LOCKED";
    trade.escrowFundedUnits = String(fundedUnits);
    trade.escrowFundedAt = Date.now();
    this._save();
    return trade;
  }

  markPaymentSent(tradeId) {
    const trade = this.state.trades[tradeId];
    if (!trade) return { ok: false, error: "Trade not found." };
    if (trade.status !== "ESCROW_LOCKED") {
      return {
        ok: false,
        error: `Cannot mark paid while trade is ${trade.status}.`,
      };
    }
    trade.status = "PAYMENT_SENT";
    this._save();
    return { ok: true, trade };
  }

  markCompleted(tradeId, { releaseTxid, externalPaymentTxid = null, externalPaymentUrl = null }) {
    const trade = this.state.trades[tradeId];
    if (!trade) return null;
    trade.status = "COMPLETED";
    trade.releaseTxid = releaseTxid;
    if (externalPaymentTxid) trade.externalPaymentTxid = externalPaymentTxid;
    if (externalPaymentUrl) trade.externalPaymentUrl = externalPaymentUrl;
    trade.completedAt = Date.now();

    const order = this.state.orders[trade.orderId];
    if (order) order.status = "COMPLETED";

    this._recordRep(trade.buyerId, trade.amount, true);
    this._recordRep(trade.sellerId, trade.amount, true);
    this._save();
    return { trade, order };
  }

  markRefunded(tradeId, { refundTxid, reopenOrder = false }) {
    const trade = this.state.trades[tradeId];
    if (!trade) return null;
    trade.status = "REFUNDED";
    trade.refundTxid = refundTxid;
    const order = this.state.orders[trade.orderId];
    if (order && order.status === "IN_PROGRESS") {
      order.status = reopenOrder ? "OPEN" : "CANCELLED";
      if (reopenOrder) order.tradeId = null;
    }
    this._save();
    return { trade, order };
  }

  cancelUnfundedTrade(tradeId, { reopenOrder = true } = {}) {
    const trade = this.state.trades[tradeId];
    if (!trade) return { ok: false, error: "Trade not found." };
    if (trade.status !== "AWAITING_ESCROW") {
      return {
        ok: false,
        error:
          "COIN is already locked in escrow — use Refund or Dispute instead of Cancel.",
      };
    }
    trade.status = "CANCELLED";
    const order = this.state.orders[trade.orderId];
    if (order && order.status === "IN_PROGRESS") {
      order.status = reopenOrder ? "OPEN" : "CANCELLED";
      if (reopenOrder) order.tradeId = null;
    }
    this._save();
    return { ok: true, trade, order };
  }

  markDisputed(tradeId) {
    const trade = this.state.trades[tradeId];
    if (!trade) return { ok: false, error: "Trade not found." };
    if (["COMPLETED", "REFUNDED", "CANCELLED"].includes(trade.status)) {
      return { ok: false, error: `Trade is already ${trade.status}.` };
    }
    trade.status = "DISPUTED";
    this._save();
    return { ok: true, trade };
  }

  _recordRep(userId, coinAmount, completed) {
    const cur = this.state.reputation[userId] ?? {
      completedTrades: 0,
      totalCoinVolume: 0,
      cancelledTrades: 0,
      lastTradeAt: null,
    };
    if (completed) {
      cur.completedTrades += 1;
      cur.totalCoinVolume = Number((cur.totalCoinVolume + coinAmount).toFixed(8));
      cur.lastTradeAt = Date.now();
    } else {
      cur.cancelledTrades += 1;
    }
    this.state.reputation[userId] = cur;
  }

  getReputation(userId) {
    return (
      this.state.reputation[userId] ?? {
        completedTrades: 0,
        totalCoinVolume: 0,
        cancelledTrades: 0,
        lastTradeAt: null,
      }
    );
  }

  listRecentCompletedTrades(limit = 5) {
    return Object.values(this.state.trades)
      .filter((t) => t.status === "COMPLETED")
      .sort((a, b) => (b.completedAt ?? 0) - (a.completedAt ?? 0))
      .slice(0, limit);
  }
}
