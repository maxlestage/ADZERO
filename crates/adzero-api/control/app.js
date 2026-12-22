// ADZERO — centre de contrôle. Aucune bibliothèque, aucun appel extérieur :
// la page ne parle qu'à la passerelle qui la sert (/api/v1).
"use strict";

const TOKEN_KEY = "adzero.token";
const CACHE_PREFIX = "adzero.cache:";
const REFRESH_MS = 15000;
const $ = (id) => document.getElementById(id);

const state = {
  tab: "home",
  historyLimit: 50,
  devices: [],
  timer: null,
  codeTimer: null,
  loading: null,
  again: false,
  leaving: false,
};

// ---- Outils ----------------------------------------------------------------

/** Crée un élément ; les textes passent par textContent (aucun HTML injecté). */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key === "class") el.className = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const number = new Intl.NumberFormat("fr-FR");
const clock = new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit" });
const dayClock = new Intl.DateTimeFormat("fr-FR", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function ago(unix) {
  if (!unix) return "jamais";
  const s = Math.max(0, Date.now() / 1000 - unix);
  if (s < 60) return "à l'instant";
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
  if (s < 7 * 86400) return `il y a ${Math.floor(s / 86400)} j`;
  return dayClock.format(new Date(unix * 1000));
}

function until(unix) {
  const date = new Date(unix * 1000);
  const today = new Date();
  return date.toDateString() === today.toDateString() ? clock.format(date) : dayClock.format(date);
}

function duration(seconds) {
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.round((seconds % 3600) / 60);
  return minutes ? `${hours} h ${minutes}` : `${hours} h`;
}

let toastTimer = null;
function toast(message) {
  const el = $("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 3500);
}

// ---- API -------------------------------------------------------------------

/** Délai maximal d'une requête à la passerelle. */
const API_TIMEOUT_MS = 10000;
/** Délai d'une mise à jour de liste : la passerelle la télécharge (liste et
 * signature, jusqu'à 2 minutes chacune) avant de répondre. */
const LIST_UPDATE_TIMEOUT_MS = 5 * 60 * 1000;

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function api(method, path, body, timeout = API_TIMEOUT_MS) {
  const headers = { Accept: "application/json" };
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  // Hors de la maison, l'adresse privée de la passerelle peut ne jamais
  // répondre : sans délai maximal, la requête resterait pendante.
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), timeout);
  let response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
      signal: abort.signal,
    });
  } catch {
    throw new ApiError(0, "Passerelle injoignable : vérifie que tu es sur le réseau de la maison.");
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await response.json(); } catch { data = null; }
  if (response.status === 401 && path !== "/pair") {
    signOut();
    throw new ApiError(401, "Cet appareil n'est plus appairé.");
  }
  if (!response.ok) throw new ApiError(response.status, (data && data.error) || `Erreur ${response.status}`);
  return data;
}

/** Lecture avec repli : en cas d'échec réseau, la dernière réponse connue. */
async function read(path) {
  try {
    const data = await api("GET", path);
    try { localStorage.setItem(CACHE_PREFIX + path, JSON.stringify({ at: Date.now(), data })); } catch { /* plein */ }
    return { data, stale: null };
  } catch (error) {
    if (error.status !== 0) throw error;
    const saved = localStorage.getItem(CACHE_PREFIX + path);
    if (!saved) throw error;
    const { at, data } = JSON.parse(saved);
    return { data, stale: at };
  }
}

function showStale(stale) {
  const banner = $("offline");
  if (stale) {
    $("offline-detail").textContent = `données du ${dayClock.format(new Date(stale))}`;
    banner.hidden = false;
  } else {
    banner.hidden = true;
  }
}

/** Exécute une action ; le bouton est désactivé le temps de la requête. */
async function act(button, work) {
  if (button) button.disabled = true;
  try {
    await work();
  } catch (error) {
    toast(error.message);
  } finally {
    if (button) button.disabled = false;
  }
}

// ---- Appairage ---------------------------------------------------------------

function standalone() {
  return window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
}

function signOut() {
  localStorage.removeItem(TOKEN_KEY);
  state.leaving = false;
  for (const key of Object.keys(localStorage)) if (key.startsWith(CACHE_PREFIX)) localStorage.removeItem(key);
  showPairing();
}

function showPairing() {
  clearInterval(state.timer);
  document.body.classList.add("paired-out");
  for (const view of document.querySelectorAll(".view")) view.hidden = view.id !== "view-pair";
  $("tabs").hidden = true;
  $("refresh").hidden = true;
  $("offline").hidden = true;
  $("title").textContent = "ADZERO";
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  $("install-hint").hidden = !ios || standalone();
  if (!$("pair-name").value) {
    $("pair-name").value = /iPad/.test(navigator.userAgent) ? "iPad" : /iPhone/.test(navigator.userAgent) ? "iPhone" : "";
  }
}

$("pair-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const button = event.submitter;
  const error = $("pair-error");
  error.hidden = true;
  act(button, async () => {
    try {
      const result = await api("POST", "/pair", {
        code: $("pair-code").value.trim(),
        name: $("pair-name").value.trim(),
      });
      localStorage.setItem(TOKEN_KEY, result.token);
      $("pair-code").value = "";
      toast("Appareil appairé.");
      start();
    } catch (e) {
      error.textContent = e.message;
      error.hidden = false;
    }
  });
});

// ---- Onglets -----------------------------------------------------------------

const TITLES = { home: "Accueil", history: "Historique", devices: "Appareils", settings: "Réglages" };

function showTab(tab, focus) {
  state.tab = TITLES[tab] ? tab : "home";
  for (const view of document.querySelectorAll(".view")) view.hidden = view.id !== `view-${state.tab}`;
  for (const button of document.querySelectorAll("[data-tab]")) {
    if (button.dataset.tab === state.tab) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  $("title").textContent = TITLES[state.tab];
  if (focus) $("title").focus();
  if (location.hash !== `#${state.tab}`) history.replaceState(null, "", `#${state.tab}`);
  window.scrollTo(0, 0);
  refresh();
}

for (const button of document.querySelectorAll("[data-tab]")) {
  button.addEventListener("click", () => showTab(button.dataset.tab, true));
}

/** Recharge l'onglet affiché. Pendant un chargement, la demande n'est pas
    perdue : un nouveau chargement suit, pour montrer l'état après l'action. */
async function refresh() {
  if (!localStorage.getItem(TOKEN_KEY) || state.leaving) return;
  if (state.loading) {
    state.again = true;
    return state.loading;
  }
  $("refresh").classList.add("spin");
  state.loading = (async () => {
    do {
      state.again = false;
      try {
        const stale = await ({ home: loadHome, history: loadHistory, devices: loadDevices, settings: loadSettings })[state.tab]();
        showStale(stale);
      } catch (error) {
        if (error.status !== 401) toast(error.message);
      }
    } while (state.again && localStorage.getItem(TOKEN_KEY) && !state.leaving);
  })();
  try {
    await state.loading;
  } finally {
    state.loading = null;
    $("refresh").classList.remove("spin");
  }
}

$("refresh").addEventListener("click", refresh);

// ---- Accueil -------------------------------------------------------------------

function renderStatus(status) {
  const card = $("status");
  const active = status.protection.active;
  card.classList.toggle("on", active);
  card.classList.toggle("paused", !active);
  $("status-title").textContent = active ? "Protection active" : "Protection en pause";
  $("status-detail").textContent = active
    ? `${status.devices.total} appareil${status.devices.total > 1 ? "s" : ""} déclaré${status.devices.total > 1 ? "s" : ""}${status.devices.excluded ? `, ${status.devices.excluded} exclu${status.devices.excluded > 1 ? "s" : ""}` : ""}`
    : `Reprise automatique à ${until(status.protection.paused_until)}`;
  $("pause-buttons").hidden = !active;
  $("resume").hidden = active;
  const s = status.statistics;
  const tiles = [
    ["Traqueurs bloqués", number.format(s.trackers_blocked)],
    ["Publicités détectées", number.format(s.ads_detected)],
    ["Publicités neutralisées", number.format(s.ads_neutralized)],
    ["Temps gagné", duration(s.time_saved_seconds)],
  ];
  $("stats").replaceChildren(...tiles.map(([label, value]) => h("div", {}, h("dt", {}, label), h("dd", {}, value))));
  $("version").textContent = status.version;
}

function detectionItem(d, withAction) {
  const blocked = d.action === "block-request" && d.blocked_host;
  const device = state.devices.find((x) => x.id === d.device);
  const meta = [ago(d.at), d.platform, device && device.name].filter(Boolean).join(" · ");
  const button = withAction && blocked
    ? h("button", {
        type: "button",
        class: "link",
        "aria-label": `Débloquer ${d.blocked_host}`,
        onclick: (event) => falsePositive(event.currentTarget, d),
      }, "Débloquer")
    : null;
  return h("li", {},
    h("div", { class: "grow" },
      h("div", { class: "title" }, blocked ? d.blocked_host : d.kind_label),
      h("div", { class: "sub" }, `${d.explanation} — ${meta}`)),
    button);
}

function emptyItem(text) {
  return h("li", { class: "empty" }, text);
}

async function loadHome() {
  const [status, recent] = await Promise.all([read("/status"), read("/detections?limit=5")]);
  renderStatus(status.data);
  const items = recent.data.detections.map((d) => detectionItem(d, false));
  $("recent").replaceChildren(...(items.length ? items : [emptyItem("Rien de bloqué pour l'instant.")]));
  return status.stale || recent.stale;
}

for (const button of document.querySelectorAll("[data-pause]")) {
  button.addEventListener("click", () => act(button, async () => {
    const minutes = Number(button.dataset.pause);
    await api("PUT", "/pause", { minutes });
    toast(`Protection en pause pour ${duration(minutes * 60)}.`);
    await refresh();
  }));
}

$("resume").addEventListener("click", (event) => act(event.currentTarget, async () => {
  await api("DELETE", "/pause");
  toast("Protection active.");
  await refresh();
}));

// ---- Historique ------------------------------------------------------------------

async function falsePositive(button, d) {
  if (!confirm(`Ne plus bloquer ${d.blocked_host} ? Le domaine passera sur la liste blanche.`)) return;
  await act(button, async () => {
    const result = await api("POST", `/detections/${encodeURIComponent(d.id)}/false-positive`);
    toast(result.allowlisted ? `${result.allowlisted} n'est plus bloqué.` : "Rien à débloquer.");
    await refresh();
  });
}

async function loadHistory() {
  const [devices, detections] = await Promise.all([read("/devices"), read(`/detections?limit=${state.historyLimit}`)]);
  state.devices = devices.data.devices;
  const list = detections.data.detections;
  const items = list.map((d) => detectionItem(d, true));
  $("history").replaceChildren(...(items.length ? items : [emptyItem("Aucune détection pour l'instant.")]));
  $("history-more").hidden = list.length < state.historyLimit || state.historyLimit >= 500;
  return devices.stale || detections.stale;
}

$("history-more").addEventListener("click", () => {
  state.historyLimit = Math.min(500, state.historyLimit + 100);
  refresh();
});

// ---- Appareils -------------------------------------------------------------------

function toggle(label, checked, onchange) {
  return h("label", { class: "switch" },
    h("input", { type: "checkbox", role: "switch", "aria-label": label, checked, onchange }),
    h("span", { "aria-hidden": "true" }));
}

function deviceItem(d) {
  const sub = [d.kind_label, d.address || "adresse non renseignée", d.excluded ? "non filtré" : null].filter(Boolean).join(" · ");
  return h("li", {},
    h("div", { class: "grow" }, h("div", { class: "title" }, d.name), h("div", { class: "sub" }, sub)),
    toggle(`Filtrer ${d.name}`, !d.excluded, (event) => {
      const input = event.currentTarget;
      act(input, async () => {
        try {
          await api("PATCH", `/devices/${encodeURIComponent(d.id)}`, { excluded: !input.checked });
        } catch (error) {
          input.checked = !input.checked;
          throw error;
        }
        toast(input.checked ? `${d.name} est filtré.` : `${d.name} n'est plus filtré.`);
        // La ligne (« non filtré ») suit l'interrupteur.
        await refresh();
      });
    }),
    h("div", { class: "actions" },
      h("button", {
        type: "button",
        class: "link",
        "aria-label": `Renommer ${d.name}`,
        onclick: (event) => {
          const answer = prompt(`Nouveau nom de ${d.name} :`, d.name);
          const name = answer === null ? "" : answer.trim();
          if (!name || name === d.name) return;
          act(event.currentTarget, async () => {
            const device = await api("PATCH", `/devices/${encodeURIComponent(d.id)}`, { name });
            toast(`${d.name} s'appelle maintenant ${device.name}.`);
            await refresh();
          });
        },
      }, "Renommer"),
      h("button", {
        type: "button",
        class: "link danger",
        "aria-label": `Supprimer ${d.name}`,
        onclick: (event) => {
          if (!confirm(`Supprimer ${d.name} ?`)) return;
          act(event.currentTarget, async () => {
            await api("DELETE", `/devices/${encodeURIComponent(d.id)}`);
            toast(`${d.name} supprimé.`);
            await refresh();
          });
        },
      }, "Supprimer")));
}

function clientItem(c) {
  const sub = `appairé ${ago(c.created_at)} · vu ${ago(c.last_seen)}`;
  return h("li", {},
    h("div", { class: "grow" },
      h("div", { class: "title" }, c.name, " ", c.current ? h("span", { class: "badge" }, "cet appareil") : null),
      h("div", { class: "sub" }, sub)),
    h("button", {
      type: "button",
      class: "link danger",
      "aria-label": `Révoquer ${c.name}`,
      onclick: (event) => {
        const question = c.current
          ? "Déconnecter cet appareil ? Il faudra un nouveau code pour revenir."
          : `Révoquer ${c.name} ? Son accès cessera aussitôt.`;
        if (!confirm(question)) return;
        act(event.currentTarget, async () => {
          await api("DELETE", `/clients/${encodeURIComponent(c.id)}`);
          if (c.current) signOut();
          else { toast(`${c.name} révoqué.`); await refresh(); }
        });
      },
    }, c.current ? "Déconnecter" : "Révoquer"));
}

async function loadDevices() {
  const [devices, clients, seen] = await Promise.all([read("/devices"), read("/clients"), read("/network/clients")]);
  state.devices = devices.data.devices;
  const items = state.devices.map(deviceItem);
  $("devices").replaceChildren(...(items.length ? items : [emptyItem("Aucun appareil déclaré. Les appareils non déclarés sont filtrés quand même.")]));
  const fresh = seen.data.clients.filter((c) => !c.device).map(seenItem);
  $("seen").replaceChildren(...(fresh.length ? fresh : [emptyItem("Aucun nouvel appareil vu sur le réseau.")]));
  $("clients").replaceChildren(...clients.data.clients.map(clientItem));
  return devices.stale || clients.stale || seen.stale;
}

/** Un appareil vu sur le réseau, pas encore déclaré : à déclarer d'un geste. */
function seenItem(c) {
  const name = c.hostname ? c.suggested_name : c.address;
  const sub = [c.hostname ? c.address : null, c.mac, `vu ${ago(c.last_seen)}`, `${number.format(c.queries)} requêtes`]
    .filter(Boolean).join(" · ");
  return h("li", {},
    h("div", { class: "grow" }, h("div", { class: "title" }, name), h("div", { class: "sub" }, sub)),
    h("button", {
      type: "button",
      class: "link",
      "aria-label": `Déclarer ${name}`,
      onclick: (event) => act(event.currentTarget, async () => {
        const device = await api("POST", "/devices", { name: c.suggested_name, kind: c.suggested_kind, address: c.address });
        toast(`${device.name} déclaré (${device.kind_label}) : tu peux le renommer ou l'exclure du filtrage dans « Appareils du réseau ».`);
        await refresh();
      }),
    }, "Déclarer"));
}

$("device-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const body = { name: data.get("name").trim(), kind: data.get("kind") };
  const address = data.get("address").trim();
  if (address) body.address = address;
  act(event.submitter, async () => {
    const device = await api("POST", "/devices", body);
    form.reset();
    form.closest("details").open = false;
    toast(`${device.name} ajouté.`);
    await refresh();
  });
});

$("new-code").addEventListener("click", (event) => act(event.currentTarget, async () => {
  const result = await api("POST", "/pairing");
  $("code").textContent = result.code;
  $("code-card").hidden = false;
  clearInterval(state.codeTimer);
  const tick = () => {
    const left = Math.round(result.expires_at - Date.now() / 1000);
    if (left <= 0) {
      $("code-expiry").textContent = "Code expiré.";
      clearInterval(state.codeTimer);
      return;
    }
    $("code-expiry").textContent = `Valable encore ${Math.floor(left / 60)} min ${String(left % 60).padStart(2, "0")} s, une seule fois.`;
  };
  tick();
  state.codeTimer = setInterval(tick, 1000);
}));

// ---- Réglages ----------------------------------------------------------------------

function allowItem(domain) {
  return h("li", {},
    h("div", { class: "grow title" }, domain),
    h("button", {
      type: "button",
      class: "link danger",
      "aria-label": `Retirer ${domain}`,
      onclick: (event) => act(event.currentTarget, async () => {
        await api("DELETE", `/allowlist/${encodeURIComponent(domain)}`);
        toast(`${domain} retiré de la liste blanche.`);
        await refresh();
      }),
    }, "Retirer"));
}

function platformItem(p) {
  return h("li", {},
    h("div", { class: "grow" }, h("div", { class: "title" }, p.name), h("div", { class: "sub" }, p.allowlisted ? "jamais filtrée" : "filtrée normalement")),
    toggle(`Autoriser ${p.name}`, p.allowlisted, (event) => {
      const input = event.currentTarget;
      act(input, async () => {
        try {
          await api("PUT", `/platforms/${encodeURIComponent(p.slug)}/allowlisted`, { allowlisted: input.checked });
          toast(input.checked ? `${p.name} ne sera plus filtrée.` : `${p.name} est filtrée normalement.`);
          await refresh();
        } catch (error) {
          input.checked = !input.checked;
          throw error;
        }
      });
    }));
}

function listItem(l) {
  const badge = l.rolled_back
    ? h("span", { class: "badge warn" }, "retour arrière")
    : l.last_error
      ? h("span", { class: "badge no" }, "erreur")
      : l.enabled ? h("span", { class: "badge" }, "active") : h("span", { class: "badge warn" }, "désactivée");
  const sub = [
    `${number.format(l.rules)} règles`,
    l.category === "ads" ? "publicités" : "traqueurs",
    `mise à jour ${ago(l.last_updated)}`,
    l.signing_key_id ? `signée (clé ${l.signing_key_id})` : null,
    l.rolled_back
      ? "retour arrière en vigueur : la version annulée n'est pas réinstallée (voulu)"
      : l.last_error ? `dernière erreur : ${l.last_error}` : null,
  ].filter(Boolean).join(" · ");
  const update = (event) => act(event.currentTarget, async () => {
    toast(`${l.name} : téléchargement en cours…`);
    const result = await api("POST", `/lists/${encodeURIComponent(l.name)}/update`, undefined, LIST_UPDATE_TIMEOUT_MS);
    const messages = {
      installed: `${l.name} : ${number.format(result.rules)} règles installées.`,
      unchanged: `${l.name} est déjà à jour.`,
      rejected: `${l.name} : nouvelle version refusée (${result.reason}).`,
      failed: `${l.name} : téléchargement impossible (${result.reason}).`,
    };
    toast(messages[result.result] || "Fait.");
    await refresh();
  });
  const rollback = (event) => {
    if (!confirm(`Remettre la version précédente de ${l.name} ?`)) return;
    act(event.currentTarget, async () => {
      const result = await api("POST", `/lists/${encodeURIComponent(l.name)}/rollback`);
      toast(`${l.name} : version précédente remise (${number.format(result.rules)} règles).`);
      await refresh();
    });
  };
  return h("li", {},
    h("div", { class: "grow" }, h("div", { class: "title" }, l.name, " ", badge), h("div", { class: "sub" }, sub)),
    h("div", { class: "actions" },
      h("button", { type: "button", class: "link", "aria-label": `Mettre à jour ${l.name}`, onclick: update }, "Mettre à jour"),
      h("button", { type: "button", class: "link", "aria-label": `Version précédente de ${l.name}`, onclick: rollback }, "Revenir")));
}

/** Une vérification du diagnostic : constat, et quoi faire s'il y a lieu. */
function diagnosticItem(c) {
  const badge = { ok: ["badge", "ok"], warning: ["badge warn", "à surveiller"], error: ["badge no", "à corriger"] }[c.level];
  return h("li", { class: `diagnostic ${c.level}` },
    h("div", { class: "grow" },
      h("div", { class: "title" }, c.summary),
      c.remedy ? h("div", { class: "sub" }, c.remedy) : null),
    h("span", { class: badge[0] }, badge[1]));
}

async function loadSettings() {
  const [allow, platforms, lists, events, status, diagnostics] = await Promise.all([
    read("/allowlist"), read("/platforms"), read("/lists"), read("/security-events?limit=20"), read("/status"),
    read("/diagnostics"),
  ]);
  $("diagnostics").replaceChildren(...diagnostics.data.checks.map(diagnosticItem));
  $("allowlist").replaceChildren(...(allow.data.domains.length ? allow.data.domains.map(allowItem) : [emptyItem("Aucun domaine autorisé.")]));
  $("platforms").replaceChildren(...platforms.data.platforms.map(platformItem));
  $("lists").replaceChildren(...(lists.data.lists.length
    ? lists.data.lists.map(listItem)
    : [emptyItem("Aucune liste téléchargée (adzero lists add sur la passerelle).")]));
  $("events").replaceChildren(...(events.data.events.length
    ? events.data.events.map((e) => h("li", {}, h("div", { class: "grow" }, h("div", { class: "title" }, e.detail), h("div", { class: "sub" }, `${e.kind} · ${ago(e.at)}`))))
    : [emptyItem("Rien à signaler.")]));
  $("version").textContent = status.data.version;
  return allow.stale || platforms.stale || lists.stale || events.stale || diagnostics.stale;
}

$("allow-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = $("allow-domain");
  act(event.submitter, async () => {
    const result = await api("POST", "/allowlist", { domain: input.value.trim().toLowerCase() });
    input.value = "";
    toast(result.added ? `${result.domain} ne sera plus bloqué.` : `${result.domain} était déjà autorisé.`);
    await refresh();
  });
});

$("logout").addEventListener("click", (event) => {
  if (!confirm("Déconnecter cet appareil ? Il faudra un nouveau code pour revenir.")) return;
  act(event.currentTarget, async () => {
    // Plus aucune lecture une fois l'accès révoqué : on attend celles déjà
    // lancées et on n'en lance plus.
    state.leaving = true;
    clearInterval(state.timer);
    await state.loading;
    try {
      const { clients } = await api("GET", "/clients");
      const me = clients.find((c) => c.current);
      if (me) await api("DELETE", `/clients/${encodeURIComponent(me.id)}`);
    } finally {
      signOut();
    }
  });
});

// ---- Démarrage ---------------------------------------------------------------------

function start() {
  if (!localStorage.getItem(TOKEN_KEY)) {
    showPairing();
    return;
  }
  document.body.classList.remove("paired-out");
  $("tabs").hidden = false;
  $("refresh").hidden = false;
  showTab(location.hash.slice(1) || "home", false);
  clearInterval(state.timer);
  state.timer = setInterval(() => {
    if (document.visibilityState === "visible" && (state.tab === "home" || state.tab === "history")) refresh();
  }, REFRESH_MS);
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") refresh();
});
window.addEventListener("online", refresh);

// Mise à jour hors ligne : la nouvelle version attend l'accord de l'utilisateur.
if ("serviceWorker" in navigator) {
  let accepted = false;
  navigator.serviceWorker.register("sw.js").then((registration) => {
    const offer = (worker) => {
      $("update").hidden = false;
      $("reload").onclick = () => {
        accepted = true;
        worker.postMessage("skip-waiting");
      };
    };
    if (registration.waiting && navigator.serviceWorker.controller) offer(registration.waiting);
    registration.addEventListener("updatefound", () => {
      const worker = registration.installing;
      worker.addEventListener("statechange", () => {
        if (worker.state === "installed" && navigator.serviceWorker.controller) offer(worker);
      });
    });
  }).catch(() => { /* sans service worker, la page marche quand même */ });
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (accepted) location.reload();
  });
}

start();
