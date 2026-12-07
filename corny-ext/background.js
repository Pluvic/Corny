const HOST = "corny";

// Domaine déduit de l'URL réelle de la page (jamais fourni par la page elle-même).
function domainFromUrl(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  const secure = u.protocol === "https:" || (u.protocol === "http:" && local);
  return secure ? u.hostname.toLowerCase() : null;
}

browser.runtime.onMessage.addListener(async (msg, sender) => {
  // Seuls nos propres scripts peuvent nous appeler
  if (sender.id !== browser.runtime.id) return;
  if (!msg || msg.type !== "pop" || typeof msg.memo !== "string") {
    return { ok: false, code: "bad_request" };
  }
  const domain = domainFromUrl(sender.url);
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