/**
 * Structured Discord #mod-logs embed logger.
 */

import { EmbedBuilder } from "discord.js";
import { safePreview } from "./detectors.mjs";

export const COLOR = {
  RED: 0xef4444,
  ORANGE: 0xf97316,
  AMBER: 0xf59e0b,
  GREEN: 0x10b981,
  BLUE: 0x3b82f6,
  SLATE: 0x64748b,
  PURPLE: 0x8b5cf6,
};

export class ModLogger {
  constructor(client, modLogsChannelId) {
    this.client = client;
    this.modLogsChannelId = modLogsChannelId;
  }

  async send(embed) {
    if (!this.modLogsChannelId) return;
    try {
      const channel =
        this.client.channels.cache.get(this.modLogsChannelId) ??
        (await this.client.channels.fetch(this.modLogsChannelId));
      if (!channel?.isTextBased()) return;
      await channel.send({ embeds: [embed] });
    } catch (err) {
      console.error("[ModLogger] Failed to send log:", err.message);
    }
  }

  async logAutoMod({ user, channel, category, detail, action, content }) {
    const isSecret = category === "secret_leak";
    const embed = new EmbedBuilder()
      .setTitle(
        isSecret
          ? "🔐 Accidental Secret / Key Leak Removed"
          : "🛡️ Anti-Phishing / Scam Action"
      )
      .setColor(isSecret ? COLOR.AMBER : COLOR.RED)
      .addFields(
        { name: "User", value: `${user.tag} (<@${user.id}>)`, inline: true },
        { name: "Channel", value: `<#${channel.id}>`, inline: true },
        { name: "Action", value: action, inline: true },
        { name: "Reason", value: detail },
        {
          name: "Message Preview",
          value: isSecret
            ? "*[REDACTED for user safety]*"
            : `\`\`\`\n${safePreview(content, 500)}\n\`\`\``,
        }
      )
      .setTimestamp();
    await this.send(embed);
  }

  async logMessageDelete(message) {
    const author = message.author
      ? `${message.author.tag} (<@${message.author.id}>)`
      : "Unknown (uncached)";
    const attachments = message.attachments?.size
      ? [...message.attachments.values()].map((a) => a.name).join(", ")
      : null;

    const embed = new EmbedBuilder()
      .setTitle("🗑️ Message Deleted")
      .setColor(COLOR.ORANGE)
      .addFields(
        { name: "Author", value: author, inline: true },
        { name: "Channel", value: `<#${message.channelId}>`, inline: true },
        {
          name: "Content",
          value: safePreview(message.content, 800),
        }
      )
      .setTimestamp();

    if (attachments) {
      embed.addFields({ name: "Attachments", value: attachments });
    }

    await this.send(embed);
  }

  async logMessageEdit(oldMessage, newMessage) {
    const embed = new EmbedBuilder()
      .setTitle("✏️ Message Edited")
      .setColor(COLOR.BLUE)
      .addFields(
        {
          name: "Author",
          value: `${newMessage.author.tag} (<@${newMessage.author.id}>)`,
          inline: true,
        },
        { name: "Channel", value: `<#${newMessage.channelId}>`, inline: true },
        {
          name: "Jump",
          value: `[View Message](${newMessage.url})`,
          inline: true,
        },
        { name: "Before", value: safePreview(oldMessage.content, 450) },
        { name: "After", value: safePreview(newMessage.content, 450) }
      )
      .setTimestamp();

    await this.send(embed);
  }

  async logMemberJoin(member) {
    const ageDays = Math.floor(
      (Date.now() - member.user.createdTimestamp) / 86_400_000
    );
    const isFresh = ageDays < 7;
    const embed = new EmbedBuilder()
      .setTitle(isFresh ? "⚠️ Member Joined (New Account)" : "📥 Member Joined")
      .setColor(isFresh ? COLOR.AMBER : COLOR.GREEN)
      .setThumbnail(member.user.displayAvatarURL())
      .addFields(
        {
          name: "User",
          value: `${member.user.tag} (<@${member.id}>)`,
          inline: true,
        },
        {
          name: "Account Created",
          value: `<t:${Math.floor(member.user.createdTimestamp / 1000)}:R> (${ageDays}d old)`,
          inline: true,
        },
        {
          name: "Member Count",
          value: `${member.guild.memberCount}`,
          inline: true,
        }
      )
      .setFooter({ text: `User ID: ${member.id}` })
      .setTimestamp();

    await this.send(embed);
  }

  async logMemberLeave(member) {
    const roles =
      member.roles?.cache
        ?.filter((r) => r.id !== member.guild.id)
        .map((r) => r.name)
        .join(", ") || "None";

    const embed = new EmbedBuilder()
      .setTitle("📤 Member Left")
      .setColor(COLOR.SLATE)
      .addFields(
        {
          name: "User",
          value: `${member.user?.tag ?? "Unknown"} (<@${member.id}>)`,
          inline: true,
        },
        { name: "Roles", value: roles, inline: true }
      )
      .setFooter({ text: `User ID: ${member.id}` })
      .setTimestamp();

    await this.send(embed);
  }

  async logBan(ban, isUnban = false) {
    const embed = new EmbedBuilder()
      .setTitle(isUnban ? "🔓 Member Unbanned" : "🔨 Member Banned")
      .setColor(isUnban ? COLOR.GREEN : COLOR.RED)
      .addFields({
        name: "User",
        value: `${ban.user.tag} (<@${ban.user.id}>)`,
        inline: true,
      })
      .setFooter({ text: `User ID: ${ban.user.id}` })
      .setTimestamp();

    if (!isUnban && ban.reason) {
      embed.addFields({ name: "Reason", value: ban.reason });
    }

    await this.send(embed);
  }

  async logMemberUpdate(oldMember, newMember) {
    const addedRoles = newMember.roles.cache.filter(
      (r) => !oldMember.roles.cache.has(r.id)
    );
    const removedRoles = oldMember.roles.cache.filter(
      (r) => !newMember.roles.cache.has(r.id)
    );

    if (addedRoles.size > 0 || removedRoles.size > 0) {
      const embed = new EmbedBuilder()
        .setTitle("🎭 Member Roles Updated")
        .setColor(COLOR.PURPLE)
        .addFields({
          name: "User",
          value: `${newMember.user.tag} (<@${newMember.id}>)`,
        })
        .setTimestamp();

      if (addedRoles.size > 0) {
        embed.addFields({
          name: "Added",
          value: addedRoles.map((r) => `<@&${r.id}>`).join(", "),
          inline: true,
        });
      }
      if (removedRoles.size > 0) {
        embed.addFields({
          name: "Removed",
          value: removedRoles.map((r) => `<@&${r.id}>`).join(", "),
          inline: true,
        });
      }
      await this.send(embed);
    }

    // Timeout status change
    const oldTs = oldMember.communicationDisabledUntilTimestamp ?? 0;
    const newTs = newMember.communicationDisabledUntilTimestamp ?? 0;
    if (oldTs !== newTs) {
      const timedOut = newTs > Date.now();
      const embed = new EmbedBuilder()
        .setTitle(timedOut ? "⏱️ Member Timed Out" : "✅ Timeout Cleared")
        .setColor(timedOut ? COLOR.AMBER : COLOR.GREEN)
        .addFields(
          {
            name: "User",
            value: `${newMember.user.tag} (<@${newMember.id}>)`,
            inline: true,
          },
          {
            name: "Until",
            value: timedOut ? `<t:${Math.floor(newTs / 1000)}:R>` : "N/A",
            inline: true,
          }
        )
        .setTimestamp();
      await this.send(embed);
    }
  }

  async logChannelChange(channel, action) {
    const embed = new EmbedBuilder()
      .setTitle(
        action === "create" ? "📂 Channel Created" : "🗑️ Channel Deleted"
      )
      .setColor(action === "create" ? COLOR.GREEN : COLOR.ORANGE)
      .addFields(
        { name: "Name", value: `#${channel.name}`, inline: true },
        { name: "ID", value: channel.id, inline: true }
      )
      .setTimestamp();
    await this.send(embed);
  }
}
