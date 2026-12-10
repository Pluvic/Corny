const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

let unlocked = null; // null = démon injoignable
let secondsLeft = 0;
let sites = [];
let editing = null;  // site en cours d'édition, ou null pour un ajout
let confirmingDelete = false;

function setBanner(text) {
  const b = $("banner");
  b.hidden = !text;
  b.textContent = text || "";
}

function setNote(text) {
  const n = $("note");
  n.hidden = !text;
  n.textContent = text || "";
}

function render() {
  $("locked-view").hidden = unlocked !== false;
  $("unlocked-view").hidden = unlocked !== true;
  const s = $("state");
  s.textContent = unlocked === true ? "Déverrouillé"
                : unlocked === false ? "Verrouillé" : "Démon injoignable";
  s.className = "pill " + (unlocked === true ? "on" : "off");
  if (unlocked === true) {
    const m = Math.floor(secondsLeft / 60);
    const sec = String(secondsLeft % 60).padStart(2, "0");
    $("timer").textContent = `Verrouillage auto dans ${m} min ${sec} s`;
  }
}

// ---------- Liste ----------

function renderSites() {
  const body = $("sites");
  body.replaceChildren();
  for (const s of sites) {
    const tr = document.createElement("tr");
    for (const v of [s.domain, s.username ?? "–", s.folder ?? "Dump", `v${s.version}`, String(s.profile.length)]) {
      const td = document.createElement("td");
      td.textContent = v; // jamais innerHTML
      tr.appendChild(td);
    }
    const act = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Modifier";
    btn.addEventListener("click", () => openEditor(s));
    act.appendChild(btn);
    tr.appendChild(act);
    body.appendChild(tr);
  }
  $("empty").hidden = sites.length > 0;

  // Suggestions de dossiers pour le formulaire
  const list = $("folder-list");
  list.replaceChildren();
  for (const f of [...new Set(sites.map((s) => s.folder).filter(Boolean))].sort()) {
    const o = document.createElement("option");
    o.value = f;
    list.appendChild(o);
  }
}

async function loadSites() {
  try {
    sites = await invoke("list_sites");
    renderSites();
  } catch (e) {
    setBanner(String(e));
  }
}

async function refreshStatus() {
  try {
    const s = await invoke("status");
    const was = unlocked;
    unlocked = s.unlocked;
    secondsLeft = s.seconds_left;
    setBanner("");
    if (unlocked && was !== true) await loadSites();
    if (!unlocked) { sites = []; renderSites(); setNote(""); }
  } catch (e) {
    unlocked = null;
    setBanner(String(e));
  }
  render();
}

// ---------- Éditeur ----------

const normProfile = (p) => ({
  length: p.length, lower: p.lower, upper: p.upper, digits: p.digits, symbols: p.symbols,
});

function readSpec() {
  const folder = $("f-folder").value.trim();
  const user = $("f-user").value.trim();
  return {
    username: user || null,
    folder: folder || null,
    version: Number.parseInt($("f-version").value, 10),
    profile: normProfile({
      length: Number.parseInt($("f-length").value, 10),
      lower: $("c-lower").checked,
      upper: $("c-upper").checked,
      digits: $("c-digits").checked,
      symbols: $("c-symbols").checked,
    }),
  };
}

function problem(spec) {
  if (!Number.isInteger(spec.version) || spec.version < 1) return "Version : un entier d'au moins 1.";
  const p = spec.profile;
  if (!Number.isInteger(p.length) || p.length < 4 || p.length > 128) return "Longueur : entre 4 et 128.";
  if (!(p.lower || p.upper || p.digits || p.symbols)) return "Choisis au moins un type de caractères.";
  return null;
}

function passwordWillChange(spec) {
  if (!editing) return false;
  return spec.version !== editing.version ||
    JSON.stringify(spec.profile) !== JSON.stringify(normProfile(editing.profile));
}

function updateWarning() {
  const change = passwordWillChange(readSpec());
  $("warn").hidden = !change;
  if (!change) $("ack").checked = false;
}

function resetDelete() {
  confirmingDelete = false;
  $("delete-btn").textContent = "Supprimer";
}

function openEditor(site) {
  editing = site;
  resetDelete();
  $("dlg-title").textContent = site ? "Modifier le site" : "Ajouter un site";
  $("f-domain").value = site ? site.domain : "";
  $("f-domain").readOnly = !!site; // le domaine fait partie de la dérivation
  $("domain-hint").hidden = !!site;
  $("f-user").value = site?.username ?? "";
  $("f-folder").value = site?.folder ?? "";
  $("f-version").value = site ? site.version : 1;
  const p = site ? site.profile : { length: 20, lower: true, upper: true, digits: true, symbols: true };
  $("f-length").value = p.length;
  $("c-lower").checked = p.lower;
  $("c-upper").checked = p.upper;
  $("c-digits").checked = p.digits;
  $("c-symbols").checked = p.symbols;
  $("ack").checked = false;
  $("editor-msg").textContent = "";
  $("delete-btn").hidden = !site;
  updateWarning();
  $("editor").showModal();
}

for (const id of ["f-version", "f-length", "c-lower", "c-upper", "c-digits", "c-symbols"]) {
  $(id).addEventListener("input", updateWarning);
}

$("cancel-btn").addEventListener("click", () => $("editor").close());

$("editor-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const msg = $("editor-msg");
  const spec = readSpec();
  const err = problem(spec);
  if (err) { msg.textContent = err; return; }
  if (passwordWillChange(spec) && !$("ack").checked) {
    msg.textContent = "Coche « Je comprends » pour confirmer le changement.";
    return;
  }
  const btn = $("save-btn");
  btn.disabled = true;
  try {
    if (editing) {
      const changed = await invoke("edit_site", { domain: editing.domain, spec });
      setNote(changed
        ? `Le mot de passe de ${editing.domain} a changé : mets-le à jour sur le site lui-même.`
        : "");
    } else {
      await invoke("create_site", { domain: $("f-domain").value, spec });
      setNote("");
    }
    $("editor").close();
    await loadSites();
  } catch (e) {
    msg.textContent = String(e);
    await refreshStatus(); // le coffre a peut-être été verrouillé entre-temps
  }
  btn.disabled = false;
});

$("delete-btn").addEventListener("click", async () => {
  const msg = $("editor-msg");
  if (!confirmingDelete) {
    confirmingDelete = true;
    $("delete-btn").textContent = "Confirmer la suppression";
    msg.textContent = "Corny oubliera ce site, y compris ses règles personnalisées : " +
      "le mot de passe généré ensuite risque de différer de l'actuel.";
    return;
  }
  try {
    await invoke("remove_site", { domain: editing.domain });
    setNote("");
    $("editor").close();
    await loadSites();
  } catch (e) {
    msg.textContent = String(e);
    resetDelete();
  }
});

$("add-btn").addEventListener("click", () => openEditor(null));

// ---------- Déverrouillage, verrouillage, rafraîchissement ----------

$("unlock-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const pass = $("pass");
  const btn = $("unlock-btn");
  const msg = $("unlock-msg");
  btn.disabled = true;
  msg.textContent = "Déverrouillage…";
  try {
    await invoke("unlock", { passphrase: pass.value });
    msg.textContent = "";
  } catch (e) {
    msg.textContent = String(e);
  }
  pass.value = ""; // vidé dans tous les cas
  btn.disabled = false;
  await refreshStatus();
});

$("lock-btn").addEventListener("click", async () => {
  try { await invoke("lock"); } catch (e) { setBanner(String(e)); }
  await refreshStatus();
});

$("refresh-btn").addEventListener("click", loadSites);

// Compte à rebours local, resynchronisé toutes les 5 s avec le démon
setInterval(() => {
  if (unlocked === true && secondsLeft > 0) { secondsLeft--; render(); }
}, 1000);
setInterval(refreshStatus, 5000);

refreshStatus();