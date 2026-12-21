#!/usr/bin/env node
/**
 * The Coin (COIN) — Anti-Phishing, Secret-Leak Protection & Audit Logger Bot
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Client,
  Events,
  GatewayIntentBits,
  MessageFlags,
  Partials,
  PermissionFlagsBits,
} from "discord.js";
import {
  CrossChannelSpamTracker,
  PhishingFeed,
  analyzeMessage,
  extractUrls,
  isAllowedDomain,
} from "./detectors.mjs";
import { ModLogger } from "./logger.mjs";
import { OtcStore } from "./otc-store.mjs";
import { OtcController } from "./otc.mjs";
import { registerGuildCommands } from "./register-commands.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Load .env if present
// ---------------------------------------------------------------------------
function loadDotEnv() {
  const envPath = path.join(__dirname, "..", ".env");
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) process.env[key] = val;
  }
}

loadDotEnv();

const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN?.trim();
const TARGET_GUILD_ID = process.env.DISCORD_GUILD_ID?.trim();
const MOD_LOGS_CHANNEL_ID = process.env.MOD_LOGS_CHANNEL_ID?.trim();
const ORDER_BOOK_CHANNEL_ID = process.env.ORDER_BOOK_CHANNEL_ID?.trim();
const OTC_CHAT_CHANNEL_ID = process.env.OTC_CHAT_CHANNEL_ID?.trim();
const COMPLETED_TRADES_CHANNEL_ID =
  process.env.COMPLETED_TRADES_CHANNEL_ID?.trim();
const ESCROW_ROLE_ID = process.env.ESCROW_ROLE_ID?.trim();
const ESCROW_MASTER_KEY = process.env.ESCROW_MASTER_KEY?.trim();
const OTC_DATA_PATH =
  process.env.OTC_DATA_PATH?.trim() ||
  path.join(__dirname, "..", "data", "otc-store.json");
const TIMEOUT_MINUTES = Math.max(
  1,
  Number(process.env.PHISHING_TIMEOUT_MINUTES ?? 10) || 10
);
const ENABLE_FEED =
  (process.env.ENABLE_PHISHING_FEED ?? "true").toLowerCase() !== "false";

if (!BOT_TOKEN) {
  console.error("Missing DISCORD_BOT_TOKEN in .env or environment variables.");
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Staff Exemption Helper
// ---------------------------------------------------------------------------
const STAFF_ROLE_NAMES = new Set(["Core Maintainer", "Moderator"]);

function isStaff(member) {
  if (!member) return false;
  if (member.id === member.guild?.ownerId) return true;
  if (
    member.permissions?.has(PermissionFlagsBits.Administrator) ||
    member.permissions?.has(PermissionFlagsBits.ManageMessages)
  ) {
    return true;
  }
  return member.roles?.cache?.some((r) => STAFF_ROLE_NAMES.has(r.name)) ?? false;
}

// ---------------------------------------------------------------------------
// Initialize Client, Phishing Feed, Spam Tracker & Logger
// ---------------------------------------------------------------------------
const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
  ],
  partials: [Partials.Message, Partials.Channel, Partials.GuildMember],
});

const feed = new PhishingFeed();
const spamTracker = new CrossChannelSpamTracker({
  windowMs: 25_000,
  channelThreshold: 3,
});
const logger = new ModLogger(client, MOD_LOGS_CHANNEL_ID);
const otcStore = new OtcStore(OTC_DATA_PATH);
const otc = new OtcController({
  client,
  store: otcStore,
  logger,
  isStaff,
  escrowMasterKey: ESCROW_MASTER_KEY,
  orderBookChannelId: ORDER_BOOK_CHANNEL_ID,
  otcChatChannelId: OTC_CHAT_CHANNEL_ID,
  completedTradesChannelId: COMPLETED_TRADES_CHANNEL_ID,
  escrowRoleId: ESCROW_ROLE_ID,
});

// Track message IDs deleted by auto-mod so messageDelete doesn't double-log
const autoDeletedIds = new Set();
function markAutoDeleted(id) {
  autoDeletedIds.add(id);
  setTimeout(() => autoDeletedIds.delete(id), 30_000);
}

// ---------------------------------------------------------------------------
// Message Moderation Pipeline (Runs on Create AND Edit)
// ---------------------------------------------------------------------------
async function moderateMessage(message) {
  if (!message.guild) return;
  if (TARGET_GUILD_ID && message.guild.id !== TARGET_GUILD_ID) return;
  if (message.author?.bot || message.webhookId) return;
  if (!message.content) return;

  const member =
    message.member ??
    (await message.guild.members.fetch(message.author.id).catch(() => null));

  // Staff are never auto-moderated
  if (isStaff(member)) return;

  // 1. Check phishing links & accidental private key / seed phrase leaks
  const finding = analyzeMessage(message.content, feed);
  if (finding) {
    markAutoDeleted(message.id);
    await message.delete().catch(() => {});

    let actionTaken = "Message deleted";

    if (finding.category === "secret_leak") {
      // Gently warn user in-channel (auto-cleans after 20s) without repeating the secret
      const warn = await message.channel
        .send(
          `⚠️ <@${message.author.id}> Your message was automatically deleted because it looked like a **private key or recovery seed phrase**. For your safety, treat that wallet as compromised and move your funds to a brand-new wallet immediately.`
        )
        .catch(() => null);
      if (warn) setTimeout(() => warn.delete().catch(() => {}), 20_000);
      actionTaken = "Deleted & warned user (no timeout)";
    } else if (finding.shouldTimeout && member?.moderatable) {
      await member
        .timeout(
          TIMEOUT_MINUTES * 60 * 1000,
          `Auto-mod: ${finding.kind}`
        )
        .catch(() => {});
      actionTaken = `Deleted & timed out for ${TIMEOUT_MINUTES}m`;
    }

    await logger.logAutoMod({
      user: message.author,
      channel: message.channel,
      category: finding.category,
      detail: finding.detail,
      action: actionTaken,
      content: message.content,
    });
    return;
  }

  // 2. Check cross-channel compromised-account link spam bursts (3+ channels in 25s)
  const urls = extractUrls(message.content).filter(
    (u) => !isAllowedDomain(u.host)
  );
  const hasMassPing = /@(everyone|here)\b/.test(message.content);
  if (urls.length > 0 || hasMassPing) {
    const burst = spamTracker.record({
      userId: message.author.id,
      channelId: message.channel.id,
      messageId: message.id,
    });

    if (burst) {
      for (const item of burst) {
        markAutoDeleted(item.messageId);
        const ch =
          message.guild.channels.cache.get(item.channelId) ??
          (await message.guild.channels.fetch(item.channelId).catch(() => null));
        if (ch?.isTextBased()) {
          await ch.messages.delete(item.messageId).catch(() => {});
        }
      }

      let actionTaken = `Deleted ${burst.length} cross-channel spam messages`;
      if (member?.moderatable) {
        await member
          .timeout(
            TIMEOUT_MINUTES * 60 * 1000,
            "Auto-mod: Cross-channel link spam burst"
          )
          .catch(() => {});
        actionTaken += ` & timed out for ${TIMEOUT_MINUTES}m`;
      }

      await logger.logAutoMod({
        user: message.author,
        channel: message.channel,
        category: "phishing",
        detail: `Cross-channel link/ping burst across ${new Set(burst.map((b) => b.channelId)).size} channels in <25s`,
        action: actionTaken,
        content: message.content,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Event Listeners
// ---------------------------------------------------------------------------
client.once(Events.ClientReady, async (readyClient) => {
  console.log(`✅ Logged in as ${readyClient.user.tag}`);

  if (TARGET_GUILD_ID) {
    try {
      const cmds = await registerGuildCommands({
        token: BOT_TOKEN,
        clientId: readyClient.user.id,
        guildId: TARGET_GUILD_ID,
      });
      console.log(
        `💱 Synced ${cmds.length} OTC slash commands: ${cmds.map((c) => "/" + c.name).join(", ")}`
      );
    } catch (err) {
      console.error("⚠️ Failed to sync slash commands:", err.message);
    }
  }

  if (ESCROW_MASTER_KEY) {
    otc.startWatcher(15_000);
  } else {
    console.warn("⚠️ ESCROW_MASTER_KEY is not set — automated on-chain escrow watcher disabled.");
  }

  if (ENABLE_FEED) {
    const result = await feed.refresh();
    if (result.ok) {
      console.log(
        `🛡️ Loaded ${result.count.toLocaleString()} phishing domains from ${result.source}`
      );
    } else {
      console.log(
        "⚠️ Could not fetch remote phishing feed; heuristic & secret-leak detectors remain active."
      );
    }
    setInterval(() => feed.refresh(), 6 * 60 * 60 * 1000).unref();
  }
});

client.on(Events.InteractionCreate, async (interaction) => {
  try {
    await otc.handleInteraction(interaction);
  } catch (err) {
    console.error("[InteractionCreate]", err);
    if (interaction.isRepliable()) {
      const msg = "⚠️ Something went wrong handling that action. Please try again.";
      if (interaction.deferred || interaction.replied) {
        await interaction.followUp({ content: msg, flags: MessageFlags.Ephemeral }).catch(() => {});
      } else {
        await interaction.reply({ content: msg, flags: MessageFlags.Ephemeral }).catch(() => {});
      }
    }
  }
});

client.on(Events.MessageCreate, (message) => {
  moderateMessage(message).catch((err) =>
    console.error("[MessageCreate]", err.message)
  );
});

client.on(Events.MessageUpdate, async (oldMessage, newMessage) => {
  try {
    if (newMessage.partial) await newMessage.fetch().catch(() => {});
    if (!newMessage.guild) return;
    if (TARGET_GUILD_ID && newMessage.guild.id !== TARGET_GUILD_ID) return;
    if (newMessage.author?.bot) return;

    // Re-run anti-phishing / secret leak check on edited messages
    await moderateMessage(newMessage);

    // Log meaningful text edits (skip embed unfurls where content didn't change)
    if (
      oldMessage.content !== null &&
      oldMessage.content !== undefined &&
      oldMessage.content !== newMessage.content
    ) {
      await logger.logMessageEdit(oldMessage, newMessage);
    }
  } catch (err) {
    console.error("[MessageUpdate]", err.message);
  }
});

client.on(Events.MessageDelete, async (message) => {
  try {
    if (!message.guild) return;
    if (TARGET_GUILD_ID && message.guild.id !== TARGET_GUILD_ID) return;
    if (message.author?.bot) return;
    if (autoDeletedIds.has(message.id)) return;
    if (message.channelId === MOD_LOGS_CHANNEL_ID) return;
    await logger.logMessageDelete(message);
  } catch (err) {
    console.error("[MessageDelete]", err.message);
  }
});

client.on(Events.GuildMemberAdd, (member) => {
  if (TARGET_GUILD_ID && member.guild.id !== TARGET_GUILD_ID) return;
  logger.logMemberJoin(member).catch(() => {});
});

client.on(Events.GuildMemberRemove, (member) => {
  if (TARGET_GUILD_ID && member.guild.id !== TARGET_GUILD_ID) return;
  logger.logMemberLeave(member).catch(() => {});
});

client.on(Events.GuildBanAdd, (ban) => {
  if (TARGET_GUILD_ID && ban.guild.id !== TARGET_GUILD_ID) return;
  logger.logBan(ban, false).catch(() => {});
});

client.on(Events.GuildBanRemove, (ban) => {
  if (TARGET_GUILD_ID && ban.guild.id !== TARGET_GUILD_ID) return;
  logger.logBan(ban, true).catch(() => {});
});

client.on(Events.GuildMemberUpdate, (oldMember, newMember) => {
  if (TARGET_GUILD_ID && newMember.guild.id !== TARGET_GUILD_ID) return;
  logger.logMemberUpdate(oldMember, newMember).catch(() => {});
});

client.on(Events.ChannelCreate, (channel) => {
  if (TARGET_GUILD_ID && channel.guild?.id !== TARGET_GUILD_ID) return;
  logger.logChannelChange(channel, "create").catch(() => {});
});

client.on(Events.ChannelDelete, (channel) => {
  if (TARGET_GUILD_ID && channel.guild?.id !== TARGET_GUILD_ID) return;
  logger.logChannelChange(channel, "delete").catch(() => {});
});

// ---------------------------------------------------------------------------
// Login with Friendly Privileged-Intent Error Message
// ---------------------------------------------------------------------------
client.login(BOT_TOKEN).catch((err) => {
  if (String(err.message).includes("disallowed intents")) {
    console.error(
      "\n❌ Missing Privileged Gateway Intents!\n" +
        "Enable BOTH of these in Discord Developer Portal → Your App → Bot → Privileged Gateway Intents:\n" +
        "  1. Server Members Intent\n" +
        "  2. Message Content Intent\n" +
        "Then click Save Changes and restart the bot.\n"
    );
  } else {
    console.error("❌ Bot login failed:", err.message);
  }
  process.exit(1);
});
