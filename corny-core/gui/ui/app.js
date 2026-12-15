const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const DUMP = "Dump";

let unlocked = null; // null = démon injoignable
let secondsLeft = 0;
let sites = [];
let folders = [];
const collapsed = new Set(); // dossiers repliés (en mémoire seulement)
let editing = null;          // site en cours d'édition, ou null pour un ajout
let confirmingDelete = false;
let folderEditing = null;    // nom du dossier géré, ou null pour une création
let confirmingFolderDelete = false;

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

// ---------- Liste groupée par dossier ----------

function button(label, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}

function siteTable(list) {
  const table = document.createElement("table");
  const head = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const h of ["Site", "Identifiant", "Version", "Long.", ""]) {
    const th = document.createElement("th");
    th.textContent = h;
    hr.appendChild(th);
  }
  head.appendChild(hr);
  table.appendChild(head);

  const body = document.createElement("tbody");
  for (const s of list) {
    const tr = document.createElement("tr");
    for (const v of [s.domain, s.username ?? "–", `v${s.version}`, String(s.profile.length)]) {
      const td = document.createElement("td");
      td.textContent = v; // jamais innerHTML
      tr.appendChild(td);
    }
    const act = document.createElement("td");
    act.appendChild(button("Modifier", () => openEditor(s)));
    tr.appendChild(act);
    body.appendChild(tr);
  }
  table.appendChild(body);
  return table;
}

function renderGroups() {
  // Dump d'abord, puis les dossiers par ordre alphabétique (même vides)
  const groups = new Map([[DUMP, []]]);
  for (const f of [...folders].sort((a, b) => a.localeCompare(b))) groups.set(f, []);
  for (const s of sites) {
    const key = s.folder ?? DUMP;
    if (!groups.has(key)) groups.set(key, []); // par prudence
    groups.get(key).push(s);
  }

  const root = $("groups");
  root.replaceChildren();
  for (const [name, list] of groups) {
    const det = document.createElement("details");
    det.open = !collapsed.has(name);
    det.addEventListener("toggle", () => {
      if (det.open) collapsed.delete(name); else collapsed.add(name);
    });

    const sum = document.createElement("summary");
    const title = document.createElement("b");
    title.textContent = name;
    const count = document.createElement("span");
    count.className = "count";
    count.textContent = `${list.length} site${list.length > 1 ? "s" : ""}`;
    const spacer = document.createElement("span");
    spacer.className = "spacer";
    sum.append(title, count, spacer);
    if (name !== DUMP) {
      sum.appendChild(button("Renommer / supprimer", (ev) => {
        ev.preventDefault();   // ne pas replier le bloc
        ev.stopPropagation();
        openFolderDialog(name);
      }));
    }
    det.appendChild(sum);

    if (list.length) {
      det.appendChild(siteTable(list));
    } else {
      const p = document.createElement("p");
      p.className = "msg";
      p.textContent = "Dossier vide.";
      det.appendChild(p);
    }
    root.appendChild(det);
  }
  $("empty").hidden = sites.length > 0;
  fillFolderSelect();
}

function fillFolderSelect() {
  const sel = $("f-folder");
  sel.replaceChildren();
  const opts = [["", DUMP], ...[...folders].sort((a, b) => a.localeCompare(b)).map((f) => [f, f])];
  for (const [value, label] of opts) {
    const o = document.createElement("option");
    o.value = value;
    o.textContent = label;
    sel.appendChild(o);
  }
}

async function loadSites() {
  try {
    [sites, folders] = await Promise.all([invoke("list_sites"), invoke("list_folders")]);
    renderGroups();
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
    if (!unlocked) { sites = []; folders = []; renderGroups(); setNote(""); }
  } catch (e) {
    unlocked = null;
    setBanner(String(e));
  }
  render();
}

// ---------- Éditeur de site ----------

const normProfile = (p) => ({
  length: p.length, lower: p.lower, upper: p.upper, digits: p.digits, symbols: p.symbols,
});

function readSpec() {
  const user = $("f-user").value.trim();
  return {
    username: user || null,
    folder: $("f-folder").value || null, // "" = Dump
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
  fillFolderSelect();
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

// ---------- Dossiers ----------

function openFolderDialog(name) {
  folderEditing = name;
  confirmingFolderDelete = false;
  $("fd-title").textContent = name ? "Gérer le dossier" : "Nouveau dossier";
  $("fd-name").value = name ?? "";
  $("fd-msg").textContent = "";
  $("fd-delete").hidden = !name;
  $("fd-delete").textContent = "Supprimer le dossier";
  $("folder-dlg").showModal();
}

$("newfolder-btn").addEventListener("click", () => openFolderDialog(null));
$("fd-cancel").addEventListener("click", () => $("folder-dlg").close());

$("folder-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const msg = $("fd-msg");
  const name = $("fd-name").value.trim();
  if (!name) { msg.textContent = "Donne un nom au dossier."; return; }
  const btn = $("fd-save");
  btn.disabled = true;
  try {
    if (!folderEditing) {
      await invoke("create_folder", { name });
    } else if (name !== folderEditing) {
      await invoke("rename_folder", { old: folderEditing, new: name });
      if (collapsed.delete(folderEditing)) collapsed.add(name); // garde l'état replié
    }
    $("folder-dlg").close();
    await loadSites();
  } catch (e) {
    msg.textContent = String(e);
    await refreshStatus();
  }
  btn.disabled = false;
});

$("fd-delete").addEventListener("click", async () => {
  const msg = $("fd-msg");
  if (!confirmingFolderDelete) {
    confirmingFolderDelete = true;
    const n = sites.filter((s) => s.folder === folderEditing).length;
    $("fd-delete").textContent = "Confirmer la suppression";
    msg.textContent = n
      ? `${n} site${n > 1 ? "s" : ""} retournera${n > 1 ? "ont" : ""} dans Dump. ` +
        "Aucun site n'est supprimé et aucun mot de passe ne change."
      : "Ce dossier est vide.";
    return;
  }
  try {
    const moved = await invoke("delete_folder", { name: folderEditing });
    collapsed.delete(folderEditing);
    setNote(moved ? `${moved} site${moved > 1 ? "s" : ""} déplacé${moved > 1 ? "s" : ""} dans Dump.` : "");
    $("folder-dlg").close();
    await loadSites();
  } catch (e) {
    msg.textContent = String(e);
    confirmingFolderDelete = false;
    $("fd-delete").textContent = "Supprimer le dossier";
  }
});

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


window.addEventListener("focus", async () => {
  await refreshStatus();
  if (unlocked === false) $("pass").focus();
});
refreshStatus();