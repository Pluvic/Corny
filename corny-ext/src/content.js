(() => {
  const MESSAGES = {
    locked: "Coffre verrouillé : lance « corny unlock » dans un terminal.",
    daemon: "Le démon ne tourne pas : lance « corny daemon ».",
    host: "Pont Corny injoignable (manifeste Native Messaging ?).",
    insecure: "Corny ne fonctionne que sur les pages https.",
    empty: "Tape d'abord ton mémo dans le champ.",
    bad_request: "Identifiant invalide.",
    launch: "Impossible d'ouvrir la fenêtre Corny (corny-gui installé à côté de corny-host ?).",
  };

  const attached = new Map();

  function setValue(input, value) {
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // ---------- Carte « Enregistrer ce site » ----------
  let card = null;
  let cardCleanup = null;
  let dismissed = false;

  function closeCard() {
    if (cardCleanup) { cardCleanup(); cardCleanup = null; }
    if (card) { card.remove(); card = null; }
  }

  // Dernier champ texte/email/tel rempli situé avant le champ mot de passe
  function findUsername(pwd) {
    const scope = pwd.form || document;
    const fields = [...scope.querySelectorAll("input")].filter((i) =>
      ["text", "email", "tel"].includes(i.type) &&
      i.value.trim() &&
      (pwd.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING));
    return fields.length ? fields[fields.length - 1].value.trim() : "";
  }

  const DEFAULT_PROFILE = { length: 20, lower: true, upper: true, digits: true, symbols: true };

  function showSaveCard(domain, username, memo, pwdInput) {
    if (dismissed || !domain) return;
    closeCard();

    const host = document.createElement("corny-save");
    host.style.cssText = "position:fixed;top:12px;right:12px;z-index:2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        .card { width: 290px; box-sizing: border-box; padding: 12px;
                font: 13px/1.4 sans-serif; color: #fff; background: #222;
                border-radius: 10px; box-shadow: 0 4px 16px rgba(0,0,0,.4); }
        .title { margin-bottom: 8px; }
        input.text { all: initial; display: block; box-sizing: border-box; width: 100%;
                margin: 4px 0 8px; padding: 6px 8px; font: 13px sans-serif;
                color: #000; background: #fff; border-radius: 6px; }
        input.len { width: 70px; display: inline-block; margin: 4px 0 8px 6px; }
        .rules { display: none; margin-bottom: 4px; }
        .rules.open { display: block; }
        .checks label { margin-right: 10px; white-space: nowrap; }
        .toggle { all: initial; cursor: pointer; color: #9cf; font: 12px sans-serif;
                  text-decoration: underline; }
        .msg { min-height: 1em; margin: 8px 0; }
        .row { display: flex; justify-content: flex-end; gap: 8px; }
        button.b { all: initial; cursor: pointer; padding: 6px 12px; border-radius: 6px;
                 font: 13px sans-serif; color: #fff; background: #444; }
        button.save { background: #e0a800; color: #000; }
      </style>
      <div class="card">
        <div class="title">🌽 Enregistrer <b class="dom"></b> dans Corny ?</div>
        <label>Identifiant (facultatif)
          <input class="text user" type="text" autocomplete="off"></label>
        <button class="toggle">Règles du site ▾</button>
        <div class="rules">
          <label>Longueur
            <input class="text len" type="number" min="4" max="128" value="20"></label>
          <div class="checks">
            <label><input type="checkbox" class="c-lower" checked> a-z</label>
            <label><input type="checkbox" class="c-upper" checked> A-Z</label>
            <label><input type="checkbox" class="c-digits" checked> 0-9</label>
            <label><input type="checkbox" class="c-symbols" checked> !@#…</label>
          </div>
        </div>
        <div class="msg"></div>
        <div class="row">
          <button class="b later">Plus tard</button>
          <button class="b save">Enregistrer</button>
        </div>
      </div>`;

    root.querySelector(".dom").textContent = domain; // textContent, jamais innerHTML
    const user = root.querySelector(".user");
    user.value = username;
    const len = root.querySelector(".len");
    const rules = root.querySelector(".rules");
    const msg = root.querySelector(".msg");
    const box = {
      lower: root.querySelector(".c-lower"),
      upper: root.querySelector(".c-upper"),
      digits: root.querySelector(".c-digits"),
      symbols: root.querySelector(".c-symbols"),
    };
    let busy = false;

    // Le mémo n'existe que tant que la carte est ouverte
    cardCleanup = () => { memo = ""; clearTimeout(expiry); };
    const expiry = setTimeout(closeCard, 2 * 60 * 1000);

    function readProfile() {
      return {
        length: Number.parseInt(len.value, 10),
        lower: box.lower.checked,
        upper: box.upper.checked,
        digits: box.digits.checked,
        symbols: box.symbols.checked,
      };
    }

    function problem(p) {
      if (!Number.isInteger(p.length) || p.length < 4 || p.length > 128) {
        return "Longueur : entre 4 et 128.";
      }
      if (!(p.lower || p.upper || p.digits || p.symbols)) {
        return "Choisis au moins un type de caractères.";
      }
      return null;
    }

    function dismiss() { dismissed = true; closeCard(); }

    async function doSave() {
      if (busy) return;
      const profile = readProfile();
      const err = problem(profile);
      if (err) { rules.classList.add("open"); msg.style.color = "#ffb4b4"; msg.textContent = err; return; }

      const changed = JSON.stringify(profile) !== JSON.stringify(DEFAULT_PROFILE);
      busy = true;
      let r;
      try {
        r = await browser.runtime.sendMessage({
          type: "save",
          username: user.value,
          profile: changed ? profile : null,
          memo: changed ? memo : null, // le mémo ne repart que si un nouveau calcul est nécessaire
        });
      } catch {
        r = { ok: false, code: "host" };
      }

      if (r && r.ok) {
        if (typeof r.password === "string" && pwdInput.isConnected) {
          setValue(pwdInput, r.password);
        }
        msg.style.color = r.regenFailed ? "#ffd27f" : "#b6f0b6";
        msg.textContent = r.regenFailed
          ? "Enregistré, mais le mot de passe n'a pas pu être recalculé : reclique sur 🌽."
          : "Site enregistré ✓";
        memo = "";
        setTimeout(closeCard, r.regenFailed ? 4000 : 1500);
      } else {
        msg.style.color = "#ffb4b4";
        msg.textContent = MESSAGES[r && r.code] || (r && r.error) || "Erreur Corny.";
        busy = false;
      }
    }

    root.querySelector(".toggle").addEventListener("click", (e) => {
      if (e.isTrusted) rules.classList.toggle("open");
    });
    root.querySelector(".later").addEventListener("click", (e) => { if (e.isTrusted) dismiss(); });
    root.querySelector(".save").addEventListener("click", (e) => { if (e.isTrusted) doSave(); });
    host.addEventListener("keydown", (e) => {
      if (!e.isTrusted) return;
      if (e.key === "Enter") doSave();
      if (e.key === "Escape") dismiss();
    });

    document.documentElement.appendChild(host);
    card = host;
  }

  function attach(input) {
    if (attached.has(input) || input.type !== "password") return;

    const host = document.createElement("corny-pop");
    host.style.cssText = "position:fixed;z-index:2147483647;display:none;";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        button { all: initial; cursor: pointer; font-size: 16px; line-height: 1;
                 padding: 2px; border-radius: 4px; }
        button:hover { background: rgba(128,128,128,.25); }
        .tip { position: absolute; right: 0; top: 26px; width: 220px;
               font: 12px/1.3 sans-serif; background: #222; color: #fff;
               padding: 6px 8px; border-radius: 6px; display: none; }
      </style>
      <button title="Corny : transformer le mémo en mot de passe">🌽</button>
      <div class="tip"></div>`;
    const btn = root.querySelector("button");
    const tip = root.querySelector(".tip");

    let popped = false;
    let tipTimer;

    function flash(icon, text) {
      btn.textContent = icon;
      tip.style.display = text ? "block" : "none";
      tip.textContent = text || "";
      clearTimeout(tipTimer);
      if (text) tipTimer = setTimeout(() => { tip.style.display = "none"; }, 5000);
    }

    // ----- Attente du déverrouillage -----
    let waitTimer = null;

    function stopWaiting() {
      clearInterval(waitTimer);
      waitTimer = null;
    }

    function waitForUnlock() {
      stopWaiting();
      let tries = 0;
      waitTimer = setInterval(async () => {
        if (++tries > 80 || !input.isConnected) { stopWaiting(); return; } // ~2 min
        let r;
        try {
          r = await browser.runtime.sendMessage({ type: "status" });
        } catch {
          stopWaiting();
          return;
        }
        if (r && r.ok && r.unlocked) {
          stopWaiting();
          flash("🌽", "Déverrouillé : reclique sur 🌽.");
        }
      }, 1500);
    }

    async function openUnlock() {
      let r;
      try {
        r = await browser.runtime.sendMessage({ type: "unlock_open" });
      } catch {
        r = { ok: false, code: "host" };
      }
      if (r && r.ok && r.unlocked) {
        flash("🌽", "Déverrouillé : reclique sur 🌽.");
      } else if (r && r.ok) {
        flash("🔒", "Déverrouille Corny dans la fenêtre qui s'ouvre.");
        waitForUnlock();
      } else {
        flash("⚠️", MESSAGES[r && r.code] || "Erreur Corny.");
      }
    }

    // Garde le focus dans le champ au moment du clic
    btn.addEventListener("mousedown", (e) => e.preventDefault());

    btn.addEventListener("click", async (e) => {
      if (!e.isTrusted) return; // clic simulé par la page : ignoré
      e.preventDefault();
      e.stopPropagation();
      if (popped) return;
      stopWaiting();

      const memo = input.value;
      if (!memo) { flash("⚠️", MESSAGES.empty); return; }

      let resp;
      try {
        resp = await browser.runtime.sendMessage({ type: "pop", memo });
      } catch {
        resp = { ok: false, code: "host" };
      }

      if (resp && resp.ok && typeof resp.password === "string") {
        setValue(input, resp.password);
        popped = true;
        flash("🍿", "");
        if (resp.registered === false) {
          showSaveCard(resp.domain, findUsername(input), memo, input);
        }
      } else if (resp && resp.code === "locked") {
        await openUnlock();
      } else {
        flash("⚠️", MESSAGES[resp && resp.code] || "Erreur Corny.");
      }
      resp = null;
    });

    // Une vraie modification du champ réarme le bouton
    // (nos propres événements ne sont pas "trusted")
    input.addEventListener("input", (e) => {
      if (e.isTrusted && popped) { popped = false; flash("🌽", ""); }
    });

    function place() {
      const r = input.getBoundingClientRect();
      const visible = input.isConnected && r.width > 40 && r.height > 10 &&
        getComputedStyle(input).visibility !== "hidden";
      host.style.display = visible ? "block" : "none";
      if (visible) {
        host.style.left = `${r.right - 28}px`;
        host.style.top = `${r.top + (r.height - 20) / 2}px`;
      }
    }

    document.documentElement.appendChild(host);
    attached.set(input, { host, place });
    place();
  }

  function scan() {
    document.querySelectorAll('input[type="password"]').forEach(attach);
    for (const [input, { host, place }] of attached) {
      if (!input.isConnected) { host.remove(); attached.delete(input); }
      else place();
    }
  }

  let queued = false;
  const schedule = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; scan(); });
  };

  new MutationObserver(schedule).observe(document.documentElement, {
    childList: true, subtree: true,
  });
  window.addEventListener("scroll", schedule, true);
  window.addEventListener("resize", schedule);
  scan();
})();