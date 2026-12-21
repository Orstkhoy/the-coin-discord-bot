#!/usr/bin/env node
/**
 * Registers all guild slash commands (/wtb, /wts, /orders, /verify-tx, /rep, /market)
 * instantly via Discord REST API v10.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REST, Routes } from "discord.js";
import { OTC_COMMANDS } from "./otc.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function loadDotEnv() {
  const envPath = path.join(__dirname, "..", ".env");
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq === -1) continue;
    const k = t.slice(0, eq).trim();
    const v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    if (!process.env[k]) process.env[k] = v;
  }
}

export async function registerGuildCommands({ token, clientId, guildId }) {
  const rest = new REST({ version: "10" }).setToken(token);
  const body = OTC_COMMANDS.map((c) => c.toJSON());
  const registered = await rest.put(
    Routes.applicationGuildCommands(clientId, guildId),
    { body }
  );
  return registered;
}

// Allow running standalone via `node src/register-commands.mjs`
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  loadDotEnv();
  const token = process.env.DISCORD_BOT_TOKEN?.trim();
  const guildId = process.env.DISCORD_GUILD_ID?.trim();
  if (!token || !guildId) {
    console.error("Missing DISCORD_BOT_TOKEN or DISCORD_GUILD_ID.");
    process.exit(1);
  }
  const rest = new REST({ version: "10" }).setToken(token);
  const app = await rest.get(Routes.oauth2CurrentApplication());
  const res = await registerGuildCommands({ token, clientId: app.id, guildId });
  console.log(`✅ Registered ${res.length} guild slash commands: ${res.map((c) => "/" + c.name).join(", ")}`);
}
