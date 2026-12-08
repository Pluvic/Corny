import { siteDomain } from "./domain.js";

const HOST = "corny";

async function callHost(payload) {
  try {
    return await browser.runtime.sendNativeMessage(HOST, payload);
  } catch {
    return { ok: false, code: "host" };
  }
}

browser.runtime.onMessage.addListener(async (msg, sender) => {
  // Seuls nos propres scripts peuvent nous appeler
  if (sender.id !== browser.runtime.id || !msg) return;

  // Le domaine vient toujours de l'URL réelle de l'onglet
  const domain = siteDomain(sender.url);
  if (!domain) return { ok: false, code: "insecure" };

  if (msg.type === "pop" && typeof msg.memo === "string") {
    const r = await callHost({ cmd: "get", domain, memo: msg.memo });
    // On ne renvoie que le strict nécessaire (le domaine sert à l'affichage)
    return { ok: r.ok, code: r.code, password: r.password, registered: r.registered, domain };
  }

  if (msg.type === "save") {
    const username = typeof msg.username === "string" ? msg.username.trim().slice(0, 256) : "";
    const r = await callHost({ cmd: "add", domain, username: username || null });
    return { ok: r.ok, code: r.code, error: r.error };
  }

  return { ok: false, code: "bad_request" };
});