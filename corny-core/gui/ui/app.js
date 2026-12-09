const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

let unlocked = null; // null = démon injoignable
let secondsLeft = 0;

function setBanner(text) {
  const b = $("banner");
  b.hidden = !text;
  b.textContent = text || "";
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

async function loadSites() {
  try {
    const sites = await invoke("list_sites");
    const body = $("sites");
    body.replaceChildren();
    for (const s of sites) {
      const tr = document.createElement("tr");
      for (const v of [s.domain, s.username ?? "–", `v${s.version}`, String(s.length)]) {
        const td = document.createElement("td");
        td.textContent = v;
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
    $("empty").hidden = sites.length > 0;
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
    if (!unlocked) $("sites").replaceChildren();
  } catch (e) {
    unlocked = null;
    setBanner(String(e));
  }
  render();
}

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
  pass.value = "";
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