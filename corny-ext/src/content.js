(() => {
  const MESSAGES = {
    locked: "Coffre verrouillé : lance « corny unlock » dans un terminal.",
    daemon: "Le démon ne tourne pas : lance « corny daemon ».",
    host: "Pont Corny injoignable (manifeste Native Messaging ?).",
    insecure: "Corny ne fonctionne que sur les pages https.",
    empty: "Tape d'abord ton mémo dans le champ.",
  };

  const attached = new Map();

  function setValue(input, value) {
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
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

    // Garde le focus dans le champ au moment du clic
    btn.addEventListener("mousedown", (e) => e.preventDefault());

    btn.addEventListener("click", async (e) => {
      if (!e.isTrusted) return; // clic simulé par la page : ignoré
      e.preventDefault();
      e.stopPropagation();
      if (popped) return;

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