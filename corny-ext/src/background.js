import { siteDomain } from "./domain.js";

const HOST = "corny";

browser.runtime.onMessage.addListener(async (msg, sender) => {
  // Seuls nos propres scripts peuvent nous appeler
  if (sender.id !== browser.runtime.id) return;
  if (!msg || msg.type !== "pop" || typeof msg.memo !== "string") {
    return { ok: false, code: "bad_request" };
  }
  const domain = siteDomain(sender.url);
  if (!domain) return { ok: false, code: "insecure" };

  try {
    const r = await browser.runtime.sendNativeMessage(HOST, {
      cmd: "get",
      domain,
      memo: msg.memo,
    });
    // On ne renvoie que le strict nécessaire
    return { ok: r.ok, code: r.code, password: r.password };
  } catch {
    return { ok: false, code: "host" };
  }
});