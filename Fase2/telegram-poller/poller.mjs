// =============================================================================
// TELEGRAM LOCAL LONG-POLLING BRIDGE PARA N8N (FAIL-CLOSED, CERO EXPOSICIÓN)
// =============================================================================
// Hace long-polling saliente contra la API de Telegram (getUpdates) y reenvía
// los mensajes a n8n únicamente por la red interna de Docker, exigiendo lista
// blanca de chat IDs y secreto de webhook.

const TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const TARGET_URL = (process.env.N8N_WEBHOOK_TARGET || "http://wazuh_n8n:5678/webhook/telegram-bot").trim();
const WEBHOOK_SECRET = (process.env.TELEGRAM_WEBHOOK_SECRET || "").trim();
const ALLOWED_IDS = new Set(
  (process.env.TELEGRAM_ALLOWED_CHAT_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

// Modo fail-closed obligatorio: no arrancar sin token, allowlist y secreto webhook
if (!TOKEN) {
  console.error("[telegram-poller] Error fatal: define TELEGRAM_BOT_TOKEN en .env");
  process.exit(1);
}
if (ALLOWED_IDS.size === 0) {
  console.error("[telegram-poller] Error fatal (fail-closed): define TELEGRAM_ALLOWED_CHAT_IDS en .env");
  process.exit(1);
}
if (!WEBHOOK_SECRET || WEBHOOK_SECRET.length < 16) {
  console.error("[telegram-poller] Error fatal (fail-closed): define TELEGRAM_WEBHOOK_SECRET (mínimo 16 caracteres) en .env");
  process.exit(1);
}

const API_BASE = `https://api.telegram.org/bot${TOKEN}`;
let offset = 0;
let backoffMs = 2000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function isAllowed(update) {
  if (ALLOWED_IDS.size === 0) return false;
  const msg = update.message || update.edited_message || update.callback_query?.message;
  const chatId = msg?.chat?.id != null ? String(msg.chat.id) : "";
  const fromId = (update.message?.from?.id ?? update.callback_query?.from?.id) != null
    ? String(update.message?.from?.id ?? update.callback_query?.from?.id)
    : "";
  return ALLOWED_IDS.has(chatId) || ALLOWED_IDS.has(fromId);
}

async function clearWebhook() {
  const res = await fetch(`${API_BASE}/deleteWebhook`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ drop_pending_updates: false }),
  });
  if (!res.ok) {
    throw new Error(`deleteWebhook HTTP ${res.status}`);
  }
  console.log("[telegram-poller] Webhook limpiado; iniciando long-polling local (modo fail-closed)...");
}

async function forwardToN8n(update) {
  const headers = {
    "Content-Type": "application/json",
    "X-Webhook-Secret": WEBHOOK_SECRET,
  };
  const res = await fetch(TARGET_URL, {
    method: "POST",
    headers,
    body: JSON.stringify(update),
  });
  if (!res.ok) {
    console.error(`[telegram-poller] n8n devolvió HTTP ${res.status} para update_id=${update.update_id}`);
  }
}

async function pollLoop() {
  await clearWebhook();
  while (true) {
    try {
      const url = `${API_BASE}/getUpdates?timeout=30&offset=${offset}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(40000) });
      if (!res.ok) {
        throw new Error(`getUpdates HTTP ${res.status}`);
      }
      const data = await res.json();
      if (!data.ok || !Array.isArray(data.result)) {
        throw new Error("Respuesta inválida de Telegram getUpdates");
      }
      backoffMs = 2000;
      for (const update of data.result) {
        offset = update.update_id + 1;
        if (!isAllowed(update)) {
          console.warn(`[telegram-poller] Update ${update.update_id} bloqueado por TELEGRAM_ALLOWED_CHAT_IDS`);
          continue;
        }
        await forwardToN8n(update);
      }
    } catch (err) {
      console.error(`[telegram-poller] Error transitorio (${err.message}); reintentando en ${backoffMs}ms`);
      await sleep(backoffMs);
      backoffMs = Math.min(backoffMs * 2, 30000);
    }
  }
}

pollLoop().catch((err) => {
  console.error(`[telegram-poller] Error fatal: ${err.message}`);
  process.exit(1);
});
