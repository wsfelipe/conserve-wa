import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash, createHmac, randomBytes, randomUUID, createCipheriv, createDecipheriv } from "node:crypto";
import makeWASocket, { DisconnectReason, fetchLatestBaileysVersion, initAuthCreds, BufferJSON, makeCacheableSignalKeyStore, proto, generateWAMessageFromContent, jidNormalizedUser, type AuthenticationCreds, type AuthenticationState, type SignalDataTypeMap, type WASocket, type BinaryNode } from "@whiskeysockets/baileys";
import pino from "pino";
import QRCode from "qrcode";
import { createClient } from "@supabase/supabase-js";

const port = Number(process.env.PORT || 3000);
const apiKey = process.env.SERVICE_API_KEY || "";
const allowedOrigins = (process.env.CORS_ORIGINS || "").split(",").map((origin) => origin.trim()).filter(Boolean);
const encryptionKey = process.env.CREDENTIALS_ENCRYPTION_KEY || "";
const supabaseUrl = process.env.SUPABASE_URL || "";
const supabaseServiceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const supabase = createClient(supabaseUrl || "http://127.0.0.1", supabaseServiceRoleKey || "missing-service-role-key", { auth: { persistSession: false, autoRefreshToken: false } });
const logger = pino({ level: process.env.BAILEYS_LOG_LEVEL || "info" });
const sockets = new Map<string, { socket: WASocket; qr: string | null; status: string; closing: boolean; shutdown: boolean }>();
const trackedInteractiveMessages = new Map<string, { sessionId: string; targetJid: string }>();
const sessionStarts = new Map<string, Promise<void>>();
const statusWrites = new Map<string, Promise<void>>();
let shuttingDown = false;

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function dbData<T>(result: { data: T; error: { message: string; code?: string; details?: string; hint?: string } | null }): T {
  if (result.error) {
    const { code, message, details, hint } = result.error;
    const context = [code && `code=${code}`, details && `details=${details}`, hint && `hint=${hint}`].filter(Boolean).join("; ");
    throw new Error(`Supabase request failed: ${message}${context ? ` (${context})` : ""}`);
  }
  return result.data;
}

function errorDetails(error: unknown) {
  if (error instanceof Error) return { name: error.name, message: error.message, stack: error.stack };
  try { return JSON.stringify(error) ?? String(error); }
  catch { return String(error); }
}

function encrypt(value: string) {
  const key = Buffer.from(encryptionKey, "hex");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), encrypted].map((part) => part.toString("base64")).join(".");
}

function decrypt(value: string) {
  const [iv, tag, body] = value.split(".").map((part) => Buffer.from(part, "base64"));
  const decipher = createDecipheriv("aes-256-gcm", Buffer.from(encryptionKey, "hex"), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
}

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

async function persistSessionStatus(sessionId: string, status: string) {
  const previous = statusWrites.get(sessionId) ?? Promise.resolve();
  const next = previous.catch(() => undefined).then(async () => {
    const result = await supabase.from("Session").update({ status, qr: null, updatedAt: new Date().toISOString() }).eq("sessionId", sessionId);
    if (result.error) logger.error({ sessionId, status, error: result.error }, "Failed to persist session status");
  });
  statusWrites.set(sessionId, next);
  await next;
  if (statusWrites.get(sessionId) === next) statusWrites.delete(sessionId);
}

async function body(req: IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const part = Buffer.from(chunk);
    size += part.length;
    if (size > 1_000_000) throw new Error("Request body too large");
    chunks.push(part);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? JSON.parse(raw) as Record<string, any> : {};
}

function safeEqual(a: string, b: string) {
  const aa = Buffer.from(a), bb = Buffer.from(b);
  return aa.length === bb.length && createHash("sha256").update(aa).digest().equals(createHash("sha256").update(bb).digest());
}

async function authorized(req: IncomingMessage, sessionId?: string) {
  let tenantId: string | undefined;
  const serviceKey = req.headers["x-service-key"]?.toString() || "";
  if (apiKey && safeEqual(serviceKey, apiKey)) {
    tenantId = req.headers["x-tenant-id"]?.toString();
  } else {
    const token = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1];
    if (!token) return null;
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) return null;
    let appUser = dbData(await supabase.from("User").select("id,supabaseUserId").eq("supabaseUserId", data.user.id).maybeSingle());
    if (!appUser && data.user.email && data.user.email_confirmed_at) {
      const existingUser = dbData(await supabase.from("User").select("id,supabaseUserId").eq("email", data.user.email.toLowerCase()).maybeSingle());
      if (existingUser && !existingUser.supabaseUserId) {
        const linkedUser = dbData(await supabase.from("User").update({ supabaseUserId: data.user.id }).eq("id", existingUser.id).is("supabaseUserId", null).select("id,supabaseUserId").maybeSingle());
        appUser = linkedUser || dbData(await supabase.from("User").select("id,supabaseUserId").eq("supabaseUserId", data.user.id).maybeSingle());
      }
    }
    if (!appUser) throw new HttpError(403, "A conta Supabase não está vinculada a um usuário do WhatsApp. Vincule o e-mail ao usuário correspondente no WA-AKG.");
    tenantId = appUser.id;
  }
  if (!tenantId) return null;
  if (!sessionId) return { tenantId };
  const session = dbData(await supabase.from("Session").select("*").eq("sessionId", sessionId).maybeSingle());
  return session?.userId === tenantId ? { tenantId, session } : null;
}

function sessionParams(pathname: string) {
  const match = pathname.match(/^\/api\/sessions\/([^/]+)(?:\/([^/]+))?$/);
  return match ? { sessionId: decodeURIComponent(match[1]), action: match[2] } : null;
}

async function authorizedProfessional(req: IncomingMessage) {
  const token = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) return null;
  const { data, error } = await supabase.auth.getUser(token);
  return error || !data.user ? null : { professionalId: data.user.id, user: data.user };
}

function googleConfig() {
  const clientId = process.env.GOOGLE_CLIENT_ID || "";
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET || "";
  const redirectUri = process.env.GOOGLE_REDIRECT_URI || "";
  const appUrl = process.env.APP_URL || "";
  if (!clientId || !clientSecret || !redirectUri || !appUrl) throw new HttpError(503, "Google Agenda não está configurado no servidor.");
  return { clientId, clientSecret, redirectUri, appUrl };
}

function b64url(value: Buffer | Uint8Array) {
  return Buffer.from(value).toString("base64url");
}

function signGoogleState(payload: string, secret: string) {
  return createHmac("sha256", secret).update(payload).digest("base64url");
}

async function googleAccessToken(refreshToken: string) {
  const { clientId, clientSecret } = googleConfig();
  const response = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, refresh_token: refreshToken, grant_type: "refresh_token" }) });
  const tokens = await response.json() as { access_token?: string; error_description?: string };
  if (!response.ok || !tokens.access_token) throw new Error(tokens.error_description || "Não foi possível renovar a autorização do Google.");
  return tokens.access_token;
}

async function createGoogleAppointmentEvent(refreshToken: string, calendarId: string, event: Record<string, unknown>) {
  const accessToken = await googleAccessToken(decrypt(refreshToken));
  const response = await fetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calendarId)}/events`, { method: "POST", headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json" }, body: JSON.stringify(event) });
  const data = await response.json() as { id?: string; error?: { message?: string } };
  if (!response.ok || !data.id) throw new Error(data.error?.message || "O Google Agenda recusou o evento.");
  return data;
}

async function makeAuthState(sessionId: string) {
  const read = async (key: string) => {
    const row = dbData(await supabase.from("AuthState").select("value").eq("sessionId", sessionId).eq("key", key).maybeSingle());
    return row ? JSON.parse(decrypt(row.value), BufferJSON.reviver) : null;
  };
  const write = async (key: string, value: unknown) => {
    const encrypted = encrypt(JSON.stringify(value, BufferJSON.replacer));
    dbData(await supabase.from("AuthState").upsert({ id: randomUUID(), sessionId, key, value: encrypted }, { onConflict: "sessionId,key" }));
  };
  const creds = (await read("creds")) as AuthenticationCreds | null || initAuthCreds();
  const state: AuthenticationState = {
    creds,
    keys: {
      get: async (type, ids) => {
        const values: Record<string, SignalDataTypeMap[typeof type]> = {};
        await Promise.all(ids.map(async (id) => { const value = await read(`${type}-${id}`); if (value) values[id] = value; }));
        return values;
      },
      set: async (data) => {
        const work: Promise<unknown>[] = [];
        for (const [type, entries] of Object.entries(data)) {
          if (!entries) continue;
          for (const [id, value] of Object.entries(entries)) {
            const key = `${type}-${id}`;
            work.push(value ? write(key, value) : Promise.resolve(supabase.from("AuthState").delete().eq("sessionId", sessionId).eq("key", key).then((result) => { dbData(result); })));
          }
        }
        await Promise.all(work);
      },
    },
  };
  return { state, saveCreds: () => write("creds", creds) };
}

async function emitWebhook(sessionId: string, event: string, data: unknown) {
  const session = dbData(await supabase.from("Session").select("id").eq("sessionId", sessionId).maybeSingle());
  if (!session) return;
  const hooks = dbData(await supabase.from("Webhook").select("*").eq("sessionId", session.id).eq("isActive", true));
  const payload = JSON.stringify({ event, sessionId, timestamp: new Date().toISOString(), data });
  for (const hook of hooks ?? []) {
    const events = Array.isArray(hook.events) ? hook.events : [];
    if (!events.includes(event)) continue;
    const signature = hook.secret ? `sha256=${createHmac("sha256", hook.secret).update(payload).digest("hex")}` : "";
    let lastError: unknown;
    for (let attempt = 0; attempt < 4; attempt++) {
      if (attempt) await new Promise((resolve) => setTimeout(resolve, 500 * 2 ** attempt));
      try {
        const response = await fetch(hook.url, { method: "POST", headers: { "content-type": "application/json", ...(signature ? { "x-webhook-signature": signature } : {}) }, body: payload, signal: AbortSignal.timeout(8_000) });
        if (!response.ok) throw new Error(`Webhook returned HTTP ${response.status}`);
        lastError = null;
        break;
      } catch (error) { lastError = error; }
    }
    if (lastError) logger.warn({ sessionId, event, webhookId: hook.id, error: lastError }, "Webhook delivery failed after retries");
  }
}

function unwrapMessage(message: any): any {
  for (const key of ["ephemeralMessage", "viewOnceMessage", "viewOnceMessageV2", "documentWithCaptionMessage"])
    if (message?.[key]?.message) return unwrapMessage(message[key].message);
  return message || {};
}

function normalizeMessage(message: any) {
  const value = unwrapMessage(message);
  const interactive = value.interactiveResponseMessage?.nativeFlowResponseMessage;
  let interactiveResponse: Record<string, unknown> | null = null;
  if (interactive) {
    try { interactiveResponse = JSON.parse(interactive.paramsJson || "{}"); }
    catch { interactiveResponse = { paramsJson: interactive.paramsJson || "" }; }
  } else if (value.buttonsResponseMessage) interactiveResponse = { id: value.buttonsResponseMessage.selectedButtonId || null, displayText: value.buttonsResponseMessage.selectedDisplayText || null };
  else if (value.listResponseMessage) interactiveResponse = { id: value.listResponseMessage.singleSelectReply?.selectedRowId || null, title: value.listResponseMessage.title || null };
  const content = value.conversation || value.extendedTextMessage?.text || value.imageMessage?.caption || value.videoMessage?.caption || value.documentMessage?.caption || value.buttonsResponseMessage?.selectedDisplayText || value.listResponseMessage?.title || interactiveResponse?.id || interactiveResponse?.title || "";
  const type = value.imageMessage ? "IMAGE" : value.videoMessage ? "VIDEO" : value.audioMessage ? "AUDIO" : value.documentMessage ? "DOCUMENT" : value.stickerMessage ? "STICKER" : interactiveResponse ? "INTERACTIVE_RESPONSE" : "TEXT";
  return { type, content, caption: value.imageMessage?.caption || value.videoMessage?.caption || value.documentMessage?.caption || null, interactiveResponse };
}

function interactiveContent(input: Record<string, any>) {
  const buttons = input.buttons;
  if (!Array.isArray(buttons) || buttons.length < 1 || buttons.length > 10) throw new Error("buttons must contain between 1 and 10 items");
  const bodyText = String((typeof input.body === "object" ? input.body?.text : input.body) || input.title || "").trim();
  if (!bodyText) throw new Error("body or title is required");
  const footerText = typeof input.footer === "object" ? input.footer?.text : input.footer;
  let listCount = 0;
  const nativeButtons = buttons.map((button: any) => {
    if (!button || typeof button !== "object" || typeof button.type !== "string") throw new Error("Each button needs a type");
    const displayText = String(button.displayText || "").trim();
    if (button.type !== "single_select" && !displayText) throw new Error("Each action button needs displayText");
    let name: string, params: Record<string, unknown>;
    if (button.type === "quick_reply") {
      if (!String(button.id || "").trim()) throw new Error("quick_reply requires id");
      name = "quick_reply"; params = { display_text: displayText, id: String(button.id).trim() };
    } else if (button.type === "cta_url") {
      const url = new URL(button.url);
      if (!["https:", "http:"].includes(url.protocol)) throw new Error("cta_url requires an HTTP(S) URL");
      name = "cta_url"; params = { display_text: displayText, url: url.toString(), merchant_url: url.toString() };
    } else if (button.type === "cta_call") {
      const phone = String(button.phoneNumber || "").trim();
      if (!/^\+?[0-9]{8,15}$/.test(phone)) throw new Error("cta_call requires a valid phoneNumber");
      name = "cta_call"; params = { display_text: displayText, phone_number: phone.startsWith("+") ? phone : `+${phone}` };
    } else if (button.type === "cta_copy") {
      if (!String(button.copyCode || "").trim()) throw new Error("cta_copy requires copyCode");
      name = "cta_copy"; params = { display_text: displayText, copy_code: String(button.copyCode).trim() };
    } else if (button.type === "single_select") {
      listCount++;
      if (listCount > 1) throw new Error("Only one single_select list is supported per message");
      const sections = Array.isArray(button.sections) ? button.sections : [];
      if (!String(button.title || "").trim() || !sections.length || sections.some((section: any) => !Array.isArray(section.rows) || !section.rows.length)) throw new Error("single_select requires a title and non-empty sections");
      const rows = sections.flatMap((section: any) => section.rows);
      if (rows.length > 10 || rows.some((row: any) => !String(row.id || "").trim() || !String(row.title || "").trim())) throw new Error("single_select supports up to 10 rows with id and title");
      name = "single_select"; params = { title: String(button.title).trim(), sections: sections.map((section: any) => ({ title: String(section.title || "Opções"), rows: section.rows.map((row: any) => ({ id: String(row.id), title: String(row.title), description: String(row.description || "") })) })) };
    } else throw new Error(`Unsupported interactive button type: ${button.type}`);
    return { name, buttonParamsJson: JSON.stringify(params) };
  });
  const headerValue = input.header;
  const headerText = typeof headerValue === "string" ? headerValue : typeof headerValue === "object" && headerValue ? String(headerValue.title || "") : "";
  return {
    interactiveMessage: {
      body: { text: bodyText },
      footer: footerText ? { text: String(footerText) } : undefined,
      header: headerText ? { title: headerText, hasMediaAttachment: false, subtitle: "" } : undefined,
      nativeFlowMessage: { buttons: nativeButtons, messageVersion: 1 },
    },
  };
}

function normalizeTargetJid(jid: string) {
  if (!jid) return jid;
  if (jid.endsWith("@g.us") || jid.endsWith("@newsletter")) return jid;
  if (jid.includes("@")) return jidNormalizedUser(jid);
  const digits = jid.replace(/\D/g, "");
  return digits ? `${digits}@s.whatsapp.net` : jid;
}

async function startSession(sessionId: string) {
  if (shuttingDown) return;
  if (sockets.has(sessionId)) return;
  const pending = sessionStarts.get(sessionId);
  if (pending) return pending;
  const task = startSessionInternal(sessionId);
  sessionStarts.set(sessionId, task);
  try { await task; }
  finally { if (sessionStarts.get(sessionId) === task) sessionStarts.delete(sessionId); }
}

async function startSessionInternal(sessionId: string) {
  if (sockets.has(sessionId)) {
    logger.info({ sessionId, status: sockets.get(sessionId)?.status }, "Session start skipped; socket already exists");
    return;
  }
  logger.info({ sessionId }, "Starting WhatsApp session");
  const auth = await makeAuthState(sessionId);
  logger.info({ sessionId, registered: auth.state.creds.registered }, "Authentication state loaded");
  const { version } = await fetchLatestBaileysVersion();
  logger.info({ sessionId, version }, "Baileys version resolved");
  const runtime = { socket: null as unknown as WASocket, qr: null as string | null, status: "CONNECTING", closing: false, shutdown: false };
  const socket = makeWASocket({ version, auth: { creds: auth.state.creds, keys: makeCacheableSignalKeyStore(auth.state.keys, logger) }, logger, printQRInTerminal: false, syncFullHistory: false, shouldSyncHistoryMessage: ({ syncType }) => syncType === proto.HistorySync.HistorySyncType.INITIAL_BOOTSTRAP, markOnlineOnConnect: false });
  runtime.socket = socket;
  sockets.set(sessionId, runtime);
  const connectingUpdate = await supabase.from("Session").update({ status: "CONNECTING", qr: null, updatedAt: new Date().toISOString() }).eq("sessionId", sessionId);
  if (connectingUpdate.error) logger.error({ sessionId, error: connectingUpdate.error }, "Failed to persist connecting state");
  socket.ev.on("creds.update", () => {
    void auth.saveCreds().then(
      () => logger.debug({ sessionId }, "Authentication credentials saved"),
      (error) => logger.error({ sessionId, error: errorDetails(error) }, "Failed to save authentication credentials"),
    );
  });
  socket.ev.on("connection.update", async ({ connection, qr, lastDisconnect }) => {
    const disconnectError = lastDisconnect?.error;
    const statusCode = (disconnectError as any)?.output?.statusCode;
    logger.info({ sessionId, connection, hasQr: Boolean(qr), statusCode, disconnectError }, "WhatsApp connection update");
    if (qr) { runtime.qr = qr; runtime.status = "SCAN_QR"; }
    if (connection === "open") { runtime.qr = null; runtime.status = "CONNECTED"; }
    if (connection === "close") {
      const loggedOut = statusCode === DisconnectReason.loggedOut;
      sockets.delete(sessionId);
      runtime.status = loggedOut ? "LOGGED_OUT" : runtime.closing ? runtime.shutdown ? "DISCONNECTED" : "STOPPED" : "DISCONNECTED";
      if (loggedOut) {
        logger.warn({ sessionId }, "WhatsApp logged out; deleting saved authentication state");
        dbData(await supabase.from("AuthState").delete().eq("sessionId", sessionId));
      } else if (!runtime.closing) {
        logger.warn({ sessionId, delayMs: 2_000, statusCode }, "WhatsApp disconnected; scheduling reconnect");
        setTimeout(() => void startSession(sessionId).catch((error) => logger.error({ sessionId, error }, "Session reconnect failed")), 2_000);
      } else {
        logger.info({ sessionId }, "WhatsApp socket closed after requested stop");
      }
    }
    await persistSessionStatus(sessionId, runtime.status);
    try {
      await emitWebhook(sessionId, "connection.update", { status: runtime.status });
    } catch (error) {
      logger.error({ sessionId, error }, "Failed to emit connection update webhook");
    }
  });
  socket.ev.on("messages.upsert", ({ messages, type }) => {
    if (type !== "notify") return;
    for (const msg of messages) {
      if (msg.key.fromMe || !msg.key.remoteJid) continue;
      const normalized = normalizeMessage(msg.message);
      void emitWebhook(sessionId, "message.received", { key: msg.key, messageId: msg.key.id || null, from: msg.key.remoteJid, participant: msg.key.participant || null, pushName: msg.pushName || null, isGroup: msg.key.remoteJid.endsWith("@g.us"), chatType: msg.key.remoteJid.endsWith("@g.us") ? "GROUP" : "PERSONAL", type: normalized.type, content: normalized.content, caption: normalized.caption, interactiveResponse: normalized.interactiveResponse, quoted: msg.message?.extendedTextMessage?.contextInfo?.quotedMessage || null, timestamp: msg.messageTimestamp || null, fileUrl: null });
    }
  });
  socket.ev.on("messages.update", (updates) => {
    for (const { key, update } of updates) {
      const messageId = key.id;
      if (!messageId) continue;
      const tracked = trackedInteractiveMessages.get(messageId);
      if (!tracked || tracked.sessionId !== sessionId || update.status === undefined) continue;
      logger.info({ sessionId, targetJid: tracked.targetJid, messageId, status: update.status }, "Interactive WhatsApp delivery status updated");
      if (update.status != null && update.status >= 3) trackedInteractiveMessages.delete(messageId);
    }
  });
}

async function stopSession(sessionId: string, logout = false) {
  logger.info({ sessionId, logout }, "Stopping WhatsApp session");
  await sessionStarts.get(sessionId)?.catch(() => undefined);
  const runtime = sockets.get(sessionId);
  if (runtime) {
    runtime.closing = true;
    runtime.shutdown = false;
    sockets.delete(sessionId);
    if (logout) await runtime.socket.logout(); else runtime.socket.end(undefined);
  }
  if (logout) dbData(await supabase.from("AuthState").delete().eq("sessionId", sessionId));
  const status = logout ? "LOGGED_OUT" : "STOPPED";
  dbData(await supabase.from("Session").update({ status, qr: null, updatedAt: new Date().toISOString() }).eq("sessionId", sessionId));
  return status;
}

async function route(req: IncomingMessage, res: ServerResponse) {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const origin = req.headers.origin;
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader("access-control-allow-origin", origin);
    res.setHeader("vary", "Origin");
    res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
    res.setHeader("access-control-allow-headers", "Authorization,Content-Type");
  }
  if (req.method === "OPTIONS") {
    if (origin && !allowedOrigins.includes(origin)) return json(res, 403, { status: false, message: "Origin not allowed" });
    res.writeHead(204);
    return res.end();
  }
  if (req.method === "GET" && url.pathname === "/health") return json(res, 200, { ok: true });

  if (req.method === "GET" && url.pathname === "/api/google-calendar/callback") {
    const { appUrl, clientId, clientSecret, redirectUri } = googleConfig();
    const finish = (state: string) => { const target = new URL(appUrl); target.searchParams.set("google_calendar", state); res.writeHead(303, { location: target.toString(), "cache-control": "no-store" }); res.end(); };
    if (url.searchParams.has("error")) return finish("error");
    const code = url.searchParams.get("code"), state = url.searchParams.get("state") || "";
    const [payload, signature, extra] = state.split(".");
    if (!code || !payload || !signature || extra || !safeEqual(signature, signGoogleState(payload, clientSecret))) return finish("error");
    try {
      const stateData = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { sub?: string; exp?: number };
      if (!stateData.sub || !stateData.exp || stateData.exp < Math.floor(Date.now() / 1000)) return finish("error");
      const response = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ code, client_id: clientId, client_secret: clientSecret, redirect_uri: redirectUri, grant_type: "authorization_code" }) });
      const tokens = await response.json() as { refresh_token?: string };
      if (!response.ok || !tokens.refresh_token) return finish("error");
      const saved = await supabase.from("professional_secrets").upsert({ professional_id: stateData.sub, google_refresh_token: encrypt(tokens.refresh_token) }, { onConflict: "professional_id" });
      if (saved.error) return finish("error");
      const updated = await supabase.from("professionals").update({ google_connected: true, google_calendar_id: "primary" }).eq("id", stateData.sub);
      return finish(updated.error ? "error" : "connected");
    } catch (error) {
      logger.error({ error: errorDetails(error) }, "Google Calendar OAuth callback failed");
      return finish("error");
    }
  }

  if (req.method === "POST" && url.pathname === "/api/google-calendar/connect") {
    const access = await authorizedProfessional(req); if (!access) return json(res, 401, { status: false, message: "Sessão inválida." });
    const input = await body(req);
    if (input.action === "disconnect") {
      const removed = await supabase.from("professional_secrets").delete().eq("professional_id", access.professionalId);
      if (removed.error) return json(res, 500, { status: false, message: "Não foi possível remover a conexão Google." });
      const updated = await supabase.from("professionals").update({ google_connected: false }).eq("id", access.professionalId);
      return updated.error ? json(res, 500, { status: false, message: "Não foi possível atualizar a conexão Google." }) : json(res, 200, { status: true });
    }
    const { clientId, clientSecret, redirectUri } = googleConfig();
    const payload = b64url(Buffer.from(JSON.stringify({ sub: access.professionalId, exp: Math.floor(Date.now() / 1000) + 600 })));
    const state = `${payload}.${signGoogleState(payload, clientSecret)}`;
    const params = new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, response_type: "code", access_type: "offline", prompt: "consent", scope: "https://www.googleapis.com/auth/calendar.events", state });
    return json(res, 200, { status: true, url: `https://accounts.google.com/o/oauth2/v2/auth?${params}` });
  }

  if (req.method === "POST" && url.pathname === "/api/appointments") {
    const access = await authorizedProfessional(req); if (!access) return json(res, 401, { status: false, message: "Sessão inválida." });
    const input = await body(req);
    const name = typeof input.name === "string" ? input.name.trim() : "";
    const phone = typeof input.phone === "string" ? input.phone.trim() : "";
    const startsAt = new Date(input.startsAt);
    if (!name || !phone || typeof input.serviceId !== "string" || Number.isNaN(startsAt.getTime()) || startsAt <= new Date()) return json(res, 400, { status: false, message: "Informe cliente, telefone, serviço e um horário futuro válido." });
    const { data: service, error: serviceError } = await supabase.from("services").select("id,name,duration_minutes").eq("id", input.serviceId).eq("professional_id", access.professionalId).eq("offered", true).maybeSingle();
    if (serviceError || !service) return json(res, 400, { status: false, message: "Serviço não encontrado ou indisponível." });
    const { data: client, error: clientError } = await supabase.from("clients").upsert({ professional_id: access.professionalId, phone, name }, { onConflict: "professional_id,phone" }).select("id").single();
    if (clientError || !client) return json(res, 500, { status: false, message: "Não foi possível salvar os dados do cliente." });
    const endsAt = new Date(startsAt.getTime() + service.duration_minutes * 60_000);
    const { data: appointment, error: appointmentError } = await supabase.from("appointments").insert({ professional_id: access.professionalId, client_id: client.id, service_id: service.id, starts_at: startsAt.toISOString(), ends_at: endsAt.toISOString(), status: "pending" }).select("id,starts_at,ends_at").single();
    if (appointmentError || !appointment) {
      const conflict = appointmentError?.code === "23P01";
      return json(res, conflict ? 409 : 500, { status: false, message: conflict ? "Esse horário conflita com outro agendamento." : "Não foi possível salvar o agendamento." });
    }
    const { data: professional } = await supabase.from("professionals").select("name,business_name,google_connected,google_calendar_id").eq("id", access.professionalId).single();
    if (!professional?.google_connected) return json(res, 201, { status: true, data: { appointment, googleSynced: false } });
    const { data: secrets } = await supabase.from("professional_secrets").select("google_refresh_token").eq("professional_id", access.professionalId).maybeSingle();
    try {
      if (!secrets?.google_refresh_token) throw new Error("Reconecte o Google Agenda no Perfil.");
      const event = await createGoogleAppointmentEvent(secrets.google_refresh_token, professional.google_calendar_id || "primary", {
        summary: `Conserve · ${service.name} · ${name}`,
        description: `Agendamento criado pelo Conserve.\nCliente: ${name}\nTelefone: ${phone}\nProfissional: ${professional.business_name || professional.name || ""}`,
        start: { dateTime: startsAt.toISOString() }, end: { dateTime: endsAt.toISOString() }, colorId: "10",
      });
      const savedEvent = await supabase.from("appointments").update({ google_event_id: event.id }).eq("id", appointment.id).eq("professional_id", access.professionalId);
      if (savedEvent.error) logger.error({ appointmentId: appointment.id, error: savedEvent.error }, "Google event created but event ID could not be saved");
      return json(res, 201, { status: true, data: { appointment, googleSynced: true } });
    } catch (error) {
      const message = error instanceof Error ? error.message : "Erro ao sincronizar com o Google.";
      return json(res, 201, { status: true, data: { appointment, googleSynced: false, googleSyncError: message } });
    }
  }

  if (url.pathname === "/api/sessions" && req.method === "GET") {
    const access = await authorized(req); if (!access) return json(res, 401, { status: false, message: "Unauthorized" });
    const data = dbData(await supabase.from("Session").select("sessionId,name,status").eq("userId", access.tenantId));
    return json(res, 200, { status: true, message: "Sessions retrieved successfully", data });
  }
  if (url.pathname === "/api/sessions" && req.method === "POST") {
    const access = await authorized(req); if (!access) return json(res, 401, { status: false, message: "Unauthorized" });
    const input = await body(req); if (!input.name) return json(res, 400, { status: false, message: "Session name is required" });
    const sessionId = input.sessionId || randomUUID();
    const existing = dbData(await supabase.from("Session").select("*").eq("sessionId", sessionId).maybeSingle());
    if (existing && existing.userId !== access.tenantId) return json(res, 409, { status: false, message: "Session ID is already in use" });
    const now = new Date().toISOString();
    const data = existing || dbData(await supabase.from("Session").insert({ id: randomUUID(), userId: access.tenantId, name: input.name, sessionId, status: "STOPPED", qr: null, updatedAt: now }).select("*").single());
    const safeSession = { sessionId: data.sessionId, name: data.name, status: data.status, createdAt: data.createdAt, updatedAt: data.updatedAt };
    return json(res, existing ? 200 : 201, { status: true, message: existing ? "Session already exists" : "Session created successfully", data: safeSession });
  }

  const sessionRoute = sessionParams(url.pathname);
  if (sessionRoute) {
    const { sessionId, action } = sessionRoute;
    const access = await authorized(req, sessionId); if (!access) return json(res, 404, { status: false, message: "Sessão do WhatsApp não encontrada." });
    if (!action && req.method === "GET") {
      const runtime = sockets.get(sessionId);
      return json(res, 200, { status: true, data: { sessionId, name: access.session.name, status: runtime?.status ?? access.session.status, updatedAt: access.session.updatedAt } });
    }
    if (action === "qr" && req.method === "GET") {
      const runtime = sockets.get(sessionId);
      if (!runtime) return json(res, 404, { error: "QR code not available. Session may be connecting...", qr: null });
      if (runtime.status === "CONNECTED") return json(res, 400, { error: "Already connected", connected: true });
      if (!runtime.qr) return json(res, 404, { error: "QR code not available. Session may be connecting...", qr: null });
      return json(res, 200, { success: true, qr: runtime.qr, base64: await QRCode.toDataURL(runtime.qr) });
    }
    if (req.method === "POST" && action && ["start", "stop", "restart", "logout"].includes(action)) {
      logger.info({ sessionId, action }, "Session action requested");
      if (action === "start") await startSession(sessionId);
      if (action === "stop") await stopSession(sessionId);
      if (action === "logout") await stopSession(sessionId, true);
      if (action === "restart") { await stopSession(sessionId); await startSession(sessionId); }
      return json(res, 200, { status: true, message: `Session ${action}ed successfully` });
    }
  }

  const sendMatch = url.pathname.match(/^\/api\/messages\/([^/]+)\/([^/]+)\/send$/);
  if (req.method === "POST" && sendMatch) {
    const sessionId = decodeURIComponent(sendMatch[1]), jid = decodeURIComponent(sendMatch[2]);
    const access = await authorized(req, sessionId); if (!access) return json(res, 404, { status: false, message: "Sessão do WhatsApp não encontrada." });
    const runtime = sockets.get(sessionId); if (!runtime || runtime.status !== "CONNECTED") return json(res, 503, { status: false, message: "WhatsApp session is not connected" });
    const input = await body(req); if (!input.message) return json(res, 400, { status: false, message: "message is required" });
    const content = typeof input.message === "string" ? { text: input.message } : input.message;
    const sent = await runtime.socket.sendMessage(jid, content);
    void emitWebhook(sessionId, "message.sent", { key: sent?.key || sent || {}, from: runtime.socket.user?.id || null, receiver: jid, isGroup: jid.endsWith("@g.us"), chatType: jid.endsWith("@g.us") ? "GROUP" : "PERSONAL", type: typeof content.text === "string" ? "TEXT" : Object.keys(content)[0]?.toUpperCase() || "UNKNOWN", content: content.text || content.caption || "", fileUrl: null, caption: content.caption || null, quoted: null }).catch((error) => logger.error({ sessionId, error }, "Failed to persist sent-message event"));
    return json(res, 200, { status: true, message: "Message sent successfully", data: sent });
  }

  const interactiveMatch = url.pathname.match(/^\/api\/messages\/([^/]+)\/([^/]+)\/interactive$/);
  if (req.method === "POST" && interactiveMatch) {
    const sessionId = decodeURIComponent(interactiveMatch[1]);
    const requestedJid = normalizeTargetJid(decodeURIComponent(interactiveMatch[2]));
    const access = await authorized(req, sessionId); if (!access) return json(res, 404, { status: false, message: "Sessão do WhatsApp não encontrada." });
    const runtime = sockets.get(sessionId); if (!runtime || runtime.status !== "CONNECTED") return json(res, 503, { status: false, message: "WhatsApp session is not connected" });
    const jid = requestedJid;
    let content;
    try { content = interactiveContent(await body(req)); }
    catch (error) { return json(res, 400, { status: false, message: error instanceof Error ? error.message : "Invalid interactive message" }); }
    const userJid = runtime.socket.user?.id;
    if (!userJid) return json(res, 503, { status: false, message: "WhatsApp identity is not ready" });
    logger.info({ sessionId, requestedJid, targetJid: jid, buttonCount: (content as any).interactiveMessage?.nativeFlowMessage?.buttons?.length || 0 }, "Sending interactive WhatsApp message");
    const sent = await generateWAMessageFromContent(jid, content, { userJid: jidNormalizedUser(userJid) });
    const additionalNodes: BinaryNode[] = [{
      tag: "biz",
      attrs: {},
      content: [{
        tag: "interactive",
        attrs: { type: "native_flow", v: "1" },
        content: [{ tag: "native_flow", attrs: { v: "9", name: "mixed" } }],
      }],
    }];
    const messageId = sent.key.id!;
    trackedInteractiveMessages.set(messageId, { sessionId, targetJid: jid });
    setTimeout(() => trackedInteractiveMessages.delete(messageId), 10 * 60 * 1000).unref?.();
    try {
      await runtime.socket.relayMessage(jid, sent.message!, { messageId, additionalNodes });
    } catch (error) {
      trackedInteractiveMessages.delete(messageId);
      throw error;
    }
    logger.info({ sessionId, targetJid: jid, messageId: sent.key.id }, "Interactive WhatsApp message accepted by relay");
    try {
      runtime.socket.ev.emit("messages.upsert", { messages: [sent], type: "append" });
    } catch (error) {
      logger.warn({ sessionId, messageId, error: errorDetails(error) }, "Could not emit sent interactive message to the local message store");
    }
    void emitWebhook(sessionId, "message.sent", { key: sent.key, messageId: sent.key.id || null, from: runtime.socket.user?.id || null, receiver: jid, isGroup: jid.endsWith("@g.us"), chatType: jid.endsWith("@g.us") ? "GROUP" : "PERSONAL", type: "INTERACTIVE", content: String((content as any).interactiveMessage?.body?.text || "") }).catch((error) => logger.error({ sessionId, error }, "Failed to emit sent interactive event"));
    return json(res, 200, { status: true, accepted: true, displayConfirmed: false, message: "Interactive message relayed; WhatsApp client rendering is not confirmed", data: sent });
  }

  const hookMatch = url.pathname.match(/^\/api\/webhooks\/([^/]+)$/);
  if (req.method === "POST" && hookMatch) {
    const sessionId = decodeURIComponent(hookMatch[1]);
    const access = await authorized(req, sessionId); if (!access) return json(res, 404, { status: false, message: "Sessão do WhatsApp não encontrada." });
    const input = await body(req);
    try { const target = new URL(input.url); if (target.protocol !== "https:") throw new Error(); }
    catch { return json(res, 400, { status: false, message: "A valid HTTPS webhook URL is required" }); }
    if (!Array.isArray(input.events) || input.events.length === 0) return json(res, 400, { status: false, message: "At least one event is required" });
    if (!input.name) return json(res, 400, { status: false, message: "Webhook name is required" });
    const existing = dbData(await supabase.from("Webhook").select("id").eq("sessionId", access.session.id).eq("userId", access.tenantId).limit(1).maybeSingle());
    const webhook = existing
      ? dbData(await supabase.from("Webhook").update({ name: input.name, url: input.url, secret: input.secret || null, events: input.events, isActive: true, updatedAt: new Date().toISOString() }).eq("id", existing.id).select("*").single())
      : dbData(await supabase.from("Webhook").insert({ userId: access.tenantId, sessionId: access.session.id, name: input.name, url: input.url, secret: input.secret || null, events: input.events, isActive: true }).select("*").single());
    const safeWebhook = { ...webhook } as Record<string, unknown>; delete safeWebhook.secret;
    return json(res, 200, { status: true, message: "Webhook configured successfully", data: safeWebhook });
  }
  return json(res, 404, { status: false, message: "Not found" });
}

if (!apiKey || Buffer.from(encryptionKey, "hex").length !== 32 || !supabaseUrl || !supabaseServiceRoleKey) throw new Error("Set SERVICE_API_KEY, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and a 32-byte hex CREDENTIALS_ENCRYPTION_KEY before starting.");

const server = createServer((req, res) => {
  void route(req, res).catch((error) => {
    const message = error instanceof Error ? error.message : String(error);
    logger.error({ error: errorDetails(error) }, "Request failed");
    const status = error instanceof HttpError ? error.status : 500;
    json(res, status, { status: false, message: error instanceof HttpError || process.env.NODE_ENV !== "production" ? message : "Internal server error" });
  });
});

server.listen(port, () => {
  logger.info({ port, node: process.version, logLevel: process.env.BAILEYS_LOG_LEVEL || "info" }, "WhatsApp messaging service listening");
  void (async () => {
    logger.info("Scanning for saved WhatsApp sessions to recover");
    const authRows = dbData(await supabase.from("AuthState").select("sessionId").eq("key", "creds"));
    const sessionIds = [...new Set((authRows ?? []).map((row) => row.sessionId))];
    logger.info({ savedSessionCount: sessionIds.length }, "Saved WhatsApp sessions found");
    if (sessionIds.length) {
      const sessions = dbData(await supabase.from("Session").select("sessionId").in("sessionId", sessionIds).neq("status", "LOGGED_OUT").neq("status", "STOPPED"));
      logger.info({ recoveryCount: (sessions ?? []).length }, "WhatsApp sessions eligible for recovery");
      for (const session of sessions ?? []) void startSession(session.sessionId).catch((error) => logger.error({ sessionId: session.sessionId, error }, "Session recovery failed"));
    }
  })().catch((error) => logger.error({ error: errorDetails(error) }, "Session recovery scan failed"));
});
process.on("SIGTERM", async () => {
  shuttingDown = true;
  await Promise.all([...sessionStarts.values()].map((start) => start.catch(() => undefined)));
  for (const [id, runtime] of sockets) {
    runtime.closing = true;
    runtime.shutdown = true;
    sockets.delete(id);
    runtime.socket.end(undefined);
    const result = await supabase.from("Session").update({ status: "DISCONNECTED", qr: null, updatedAt: new Date().toISOString() }).eq("sessionId", id);
    if (result.error) logger.error({ sessionId: id, error: result.error }, "Failed to persist graceful shutdown state");
  }
  server.close();
});
