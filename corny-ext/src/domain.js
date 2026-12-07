import { parse } from "tldts";

/**
 * Domaine utilisé pour la dérivation, à partir de l'URL réelle de la page.
 * Renvoie null si la page n'est pas acceptable (pas en https, URL invalide).
 */
export function siteDomain(url) {
  let u;
  try { u = new URL(url); } catch { return null; }

  const host = u.hostname.replace(/\.$/, "").toLowerCase();
  const local = host === "localhost" || host === "127.0.0.1";
  const secure = u.protocol === "https:" || (u.protocol === "http:" && local);
  if (!secure || !host) return null;

  const r = parse(host, { allowPrivateDomains: true });
  // Pas de domaine enregistrable (localhost, IP, suffixe seul) : on garde l'hôte
  return (r.domain ?? host).toLowerCase();
}