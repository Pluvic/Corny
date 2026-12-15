import { siteDomain } from "./domain.js";

const HOST = "corny";

async function callHost(payload) {
  try {
    return await browser.runtime.sendNativeMessage(HOST, payload);
  } catch {
    return { ok: false, code: "host" };
  }
}

// Le profil vient du content script (donc de la page) : on le revalide
function validProfile(p) {
  if (!p || typeof p !== "object") return null;
  const { length, lower, upper, digits, symbols } = p;
  if (!Number.isInteger(length) || length < 4 || length > 128) return null;
  if ([lower, upper, digits, symbols].some((b) => typeof b !== "boolean")) return null;
  if (!(lower || upper || digits || symbols)) return null;
  return { length, lower, upper, digits, symbols };
}

browser.runtime.onMessage.addListener(async (msg, sender) => {
  // Seuls nos propres scripts peuvent nous appeler
  if (sender.id !== browser.runtime.id || !msg) return;

  // Le domaine vient toujours de l'URL réelle de l'onglet
  const domain = siteDomain(sender.url);
  if (!domain) return { ok: false, code: "insecure" };

  if (msg.type === "pop" && typeof msg.memo === "string") {
    const r = await callHost({ cmd: "get", domain, memo: msg.memo });
    return { ok: r.ok, code: r.code, password: r.password, registered: r.registered, domain };
  }

  if (msg.type === "save") {
    const username = typeof msg.username === "string" ? msg.username.trim().slice(0, 256) : "";
    const profile = msg.profile == null ? null : validProfile(msg.profile);
    if (msg.profile != null && !profile) return { ok: false, code: "bad_request" };

    const r = await callHost({ cmd: "add", domain, username: username || null, profile });
    if (!r.ok) return { ok: false, code: r.code, error: r.error };

    // Régénération avec le profil qui vient d'être enregistré
    if (typeof msg.memo === "string" && msg.memo) {
      const g = await callHost({ cmd: "get", domain, memo: msg.memo });
      if (g.ok && typeof g.password === "string") {
        return { ok: true, password: g.password };
      }
      return { ok: true, regenFailed: true };
    }
    return { ok: true };
  }

  if (msg.type === "status") {
    const r = await callHost({ cmd: "status" });
    return { ok: r.ok, code: r.code, unlocked: r.unlocked };
  }

  if (msg.type === "unlock_open") {
    const r = await callHost({ cmd: "open_unlock" });
    return { ok: r.ok, code: r.code, unlocked: r.unlocked };
  }

  return { ok: false, code: "bad_request" };
});