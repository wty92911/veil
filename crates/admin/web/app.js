"use strict";

// veil dashboard. No framework, no build step; everything untrusted is set via
// textContent. Polls /api/network once a second while the tab is visible.

const STRINGS = {
  en: {
    online: "Devices online", throughput: "Throughput", transferred: "Transferred", uptime: "Server uptime",
    devices: "Devices", addDevice: "Add device", colDevice: "Device", colAddress: "Tunnel IP",
    colPlatform: "Platform · endpoint", colLatency: "Latency", colRate: "Rate", colTraffic: "Traffic",
    colStatus: "Status", emptyTitle: "No devices yet",
    emptyBody: "Add a device, then issue its certificate with veil keygen --add.",
    fieldName: "Name", fieldAddress: "Tunnel IP", fieldId: "Device ID",
    idHint: "Must match the device certificate (letters, digits, . _ -).",
    addressAuto: "Leave empty to use the next free address.", remove: "Remove device",
    cancel: "Cancel", save: "Save", add: "Add", copy: "Copy", done: "Done", copied: "Copied",
    addedTitle: "Device added",
    addedBody: "Issue its certificate from the existing CA on this server, then copy ca.crt, the .crt and the .key to the device:",
    tokenTitle: "Sign in", tokenBody: "This dashboard is protected by the admin token from server.toml.",
    signIn: "Sign in", badToken: "Token rejected.", live: "Live", reconnecting: "Reconnecting…",
    connecting: "Connecting…", editTitle: "Edit device", saved: "Saved", removed: "Device removed",
    confirmRemove: (n) => `Remove ${n}? It is disconnected now and can no longer connect.`,
    hintAddress: (s) => `Inside ${s}. Changing it reconnects the device.`,
    edit: "Edit", connectedFor: (d) => `Online · ${d}`, lastSeen: (d) => `Seen ${d} ago`,
    never: "Never connected", offline: "Offline", subnet: (s, ip, mtu) => `Subnet ${s} · server ${ip} · MTU ${mtu}`,
    foot: (v) => `veil ${v} · refreshes every second`, of: (n) => `/ ${n}`,
    lblAddress: "Tunnel IP", lblPlatform: "Platform", lblLatency: "Latency", lblRate: "Rate",
    lblTraffic: "Traffic", lblStatus: "Status",
  },
  zh: {
    online: "在线设备", throughput: "实时速率", transferred: "累计流量", uptime: "服务运行时长",
    devices: "设备", addDevice: "添加设备", colDevice: "设备", colAddress: "隧道 IP",
    colPlatform: "平台 · 来源地址", colLatency: "延迟", colRate: "速率", colTraffic: "流量",
    colStatus: "状态", emptyTitle: "还没有设备",
    emptyBody: "先添加设备，再用 veil keygen --add 为它签发证书。",
    fieldName: "名称", fieldAddress: "隧道 IP", fieldId: "设备 ID",
    idHint: "需与设备证书一致（字母、数字、. _ -）。",
    addressAuto: "留空则自动分配下一个空闲地址。", remove: "移除设备",
    cancel: "取消", save: "保存", add: "添加", copy: "复制", done: "完成", copied: "已复制",
    addedTitle: "设备已添加",
    addedBody: "在本服务器上用现有 CA 签发证书，然后把 ca.crt、.crt 和 .key 拷贝到该设备：",
    tokenTitle: "登录", tokenBody: "此面板受 server.toml 中的 admin token 保护。",
    signIn: "登录", badToken: "Token 不正确。", live: "实时", reconnecting: "重新连接中…",
    connecting: "连接中…", editTitle: "编辑设备", saved: "已保存", removed: "设备已移除",
    confirmRemove: (n) => `确定移除 ${n}？它会立即断开，且之后无法再连接。`,
    hintAddress: (s) => `须在 ${s} 内。修改后设备会自动重连并使用新地址。`,
    edit: "编辑", connectedFor: (d) => `在线 · ${d}`, lastSeen: (d) => `${d}前在线`,
    never: "从未连接", offline: "离线", subnet: (s, ip, mtu) => `子网 ${s} · 服务端 ${ip} · MTU ${mtu}`,
    foot: (v) => `veil ${v} · 每秒刷新`, of: (n) => `/ ${n}`,
    lblAddress: "隧道 IP", lblPlatform: "平台", lblLatency: "延迟", lblRate: "速率",
    lblTraffic: "流量", lblStatus: "状态",
  },
};
const LANG = (navigator.language || "en").toLowerCase().startsWith("zh") ? "zh" : "en";
const T = STRINGS[LANG];
const $ = (id) => document.getElementById(id);
const TOKEN_KEY = "veil.token";
const HISTORY = 60;

const state = {
  data: null,
  samples: new Map(), // device_id -> {at, connectedAt, rx, tx, rates: [{down, up}]}
  totals: null,       // {at, rx, tx}
  totalRate: { down: 0, up: 0 },
  editing: null,
  timer: null,
};

// ---------- formatting ----------
function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}
function fmtRate(bitsPerSec) {
  const units = ["b/s", "Kb/s", "Mb/s", "Gb/s"];
  let n = bitsPerSec, i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}
function fmtDuration(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  const zh = LANG === "zh";
  if (d > 0) return zh ? `${d} 天 ${h} 小时` : `${d}d ${h}h`;
  if (h > 0) return zh ? `${h} 小时 ${m} 分` : `${h}h ${m}m`;
  if (m > 0) return zh ? `${m} 分钟` : `${m}m`;
  return zh ? `${s} 秒` : `${s}s`;
}
function fmtPlatform(info) {
  if (!info) return "";
  const [osArch] = info.split(" ");
  const [os, arch] = (osArch || "").split("/");
  const names = { macos: "macOS", windows: "Windows", linux: "Linux", android: "Android", ios: "iOS" };
  return [names[os] || os, arch].filter(Boolean).join(" · ");
}

// ---------- DOM helpers ----------
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
const SVG_NS = "http://www.w3.org/2000/svg";
function sparkline(values) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "spark");
  svg.setAttribute("viewBox", `0 0 ${HISTORY - 1} 28`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");
  // Scrolls in from the right: pad missing history with zeros so the line
  // always spans the full width.
  const padded = Array(Math.max(0, HISTORY - values.length)).fill(0).concat(values.slice(-HISTORY));
  const max = Math.max(...padded, 1);
  const pts = padded.map((v, i) => `${i},${(27 - (v / max) * 24).toFixed(2)}`);
  const area = document.createElementNS(SVG_NS, "path");
  area.setAttribute("class", "area");
  area.setAttribute("d", `M0,28 L${pts.join(" L")} L${HISTORY - 1},28 Z`);
  const line = document.createElementNS(SVG_NS, "path");
  line.setAttribute("class", "line");
  line.setAttribute("d", `M${pts.join(" L")}`);
  svg.append(area, line);
  return svg;
}
let toastTimer = null;
function toast(msg, isError = false) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.toggle("error", isError);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, isError ? 5000 : 2200);
}
function showError(id, msg) {
  const e = $(id);
  e.textContent = msg || "";
  e.hidden = !msg;
}

// ---------- API ----------
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
async function api(method, path, body) {
  const headers = { "X-Veil-Request": "1" };
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store",
  });
  if (res.status === 204) return null;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401) askToken();
    throw new HttpError(res.status, json.error || res.statusText);
  }
  return json;
}

// ---------- sampling ----------
function updateSamples(data) {
  const seen = new Set();
  for (const d of data.devices) {
    seen.add(d.device_id);
    const s = d.session;
    let entry = state.samples.get(d.device_id);
    if (!s) { if (entry) entry.rates.push({ down: 0, up: 0 }); trim(entry); continue; }
    const rx = s.traffic.rx_bytes, tx = s.traffic.tx_bytes;
    if (!entry || entry.connectedAt !== s.connected_at) {
      entry = { at: data.now, connectedAt: s.connected_at, rx, tx, rates: entry ? entry.rates : [] };
      state.samples.set(d.device_id, entry);
      continue;
    }
    const dt = (data.now - entry.at) / 1000;
    if (dt > 0) {
      // Server rx = from the device (its upload); tx = to the device (its download).
      entry.rates.push({
        down: Math.max(0, ((tx - entry.tx) * 8) / dt),
        up: Math.max(0, ((rx - entry.rx) * 8) / dt),
      });
      trim(entry);
    }
    Object.assign(entry, { at: data.now, rx, tx });
  }
  for (const id of state.samples.keys()) if (!seen.has(id)) state.samples.delete(id);

  const t = data.totals;
  if (state.totals && data.now > state.totals.at) {
    const dt = (data.now - state.totals.at) / 1000;
    state.totalRate = {
      down: Math.max(0, ((t.tx_bytes - state.totals.tx) * 8) / dt),
      up: Math.max(0, ((t.rx_bytes - state.totals.rx) * 8) / dt),
    };
  }
  state.totals = { at: data.now, rx: t.rx_bytes, tx: t.tx_bytes };
}
function trim(entry) {
  if (entry && entry.rates.length > HISTORY) entry.rates.splice(0, entry.rates.length - HISTORY);
}

// ---------- rendering ----------
function render() {
  const data = state.data;
  if (!data) return;
  const srv = data.server;
  $("server-meta").textContent = `${srv.address} · ${srv.subnet}`;
  $("subnet-line").textContent = T.subnet(srv.subnet, srv.address, srv.mtu);
  $("foot").textContent = T.foot(srv.version);
  const online = data.devices.filter((d) => d.online).length;
  $("st-online").textContent = String(online);
  $("st-total").textContent = T.of(data.devices.length);
  $("st-down").textContent = fmtRate(state.totalRate.down);
  $("st-up").textContent = fmtRate(state.totalRate.up);
  $("st-down-total").textContent = fmtBytes(data.totals.tx_bytes);
  $("st-up-total").textContent = fmtBytes(data.totals.rx_bytes);
  $("st-uptime").textContent = fmtDuration(data.now - srv.started_at);

  const rows = $("rows");
  rows.replaceChildren(...data.devices.map((d) => deviceRow(d, data.now)));
  $("empty").hidden = data.devices.length > 0;
}

function cell(label, ...children) {
  const c = el("div");
  c.setAttribute("role", "cell");
  if (label) c.dataset.label = label;
  c.append(...children);
  return c;
}

function deviceRow(d, now) {
  const s = d.session;
  const row = el("div", "row");
  row.setAttribute("role", "row");

  const dot = el("span", `status-dot${s ? " on" : ""}`);
  const ident = el("div", "stack");
  ident.append(el("div", "name", d.name || d.device_id), el("div", "sub mono", d.device_id));
  const main = el("div", "cell-main");
  main.append(dot, ident);
  row.append(cell(null, main));

  row.append(cell(T.lblAddress, el("span", "mono", d.address)));

  const plat = el("div", "stack");
  plat.append(
    el("div", s ? "" : "dim", s ? fmtPlatform(s.client_info) || "—" : "—"),
    el("div", "sub mono", s ? s.remote : ""),
  );
  row.append(cell(T.lblPlatform, plat));

  row.append(cell(T.lblLatency, el("span", s ? "" : "dim", s ? `${s.rtt_ms.toFixed(s.rtt_ms < 10 ? 1 : 0)} ms` : "—")));

  const sample = state.samples.get(d.device_id);
  const last = sample && sample.rates.length ? sample.rates[sample.rates.length - 1] : { down: 0, up: 0 };
  const rate = el("div", "rate-cell");
  const nums = el("div", `rate-nums${s ? "" : " dim"}`);
  nums.append(el("div", "", `↓ ${fmtRate(s ? last.down : 0)}`), el("div", "", `↑ ${fmtRate(s ? last.up : 0)}`));
  rate.append(nums);
  if (s) rate.append(sparkline(sample ? sample.rates.map((r) => r.down + r.up) : []));
  row.append(cell(T.lblRate, rate));

  const traffic = el("div", `rate-nums${s ? "" : " dim"}`);
  traffic.append(
    el("div", "", `↓ ${s ? fmtBytes(s.traffic.tx_bytes) : "—"}`),
    el("div", "", `↑ ${s ? fmtBytes(s.traffic.rx_bytes) : "—"}`),
  );
  row.append(cell(T.lblTraffic, traffic));

  let status;
  if (s) status = T.connectedFor(fmtDuration(now - s.connected_at));
  else if (d.last_seen) status = T.lastSeen(fmtDuration(now - d.last_seen));
  else status = T.never;
  row.append(cell(T.lblStatus, el("span", s ? "" : "muted", status)));

  const btn = el("button", "btn ghost", T.edit);
  btn.type = "button";
  btn.addEventListener("click", () => openEdit(d));
  const actions = cell(null, btn);
  actions.classList.add("actions");
  row.append(actions);
  return row;
}

function setLive(kind) {
  $("live").dataset.state = kind;
  $("live-text").textContent = kind === "live" ? T.live : kind === "error" ? T.reconnecting : T.connecting;
}

// ---------- polling ----------
async function poll() {
  try {
    const data = await api("GET", "/network");
    updateSamples(data);
    state.data = data;
    render();
    setLive("live");
  } catch (e) {
    setLive("error");
  }
}
function schedule() {
  clearInterval(state.timer);
  state.timer = null;
  if (document.visibilityState === "visible") {
    poll();
    state.timer = setInterval(poll, 1000);
  }
}

// ---------- dialogs ----------
function openEdit(d) {
  state.editing = d.device_id;
  $("edit-title").textContent = T.editTitle;
  $("edit-id").textContent = d.device_id;
  $("edit-name").value = d.name || "";
  $("edit-name").placeholder = d.device_id;
  $("edit-address").value = d.address;
  $("edit-hint").textContent = T.hintAddress(state.data ? state.data.server.subnet : "");
  showError("edit-error", "");
  $("edit-dialog").showModal();
  $("edit-name").focus();
}

async function submitEdit(ev) {
  ev.preventDefault();
  const id = state.editing;
  const current = state.data.devices.find((d) => d.device_id === id);
  const body = {};
  const name = $("edit-name").value.trim();
  if (name !== (current?.name || "")) body.name = name;
  const address = $("edit-address").value.trim();
  if (address !== current?.address) body.address = address;
  if (Object.keys(body).length === 0) { $("edit-dialog").close(); return; }
  try {
    await api("PATCH", `/devices/${encodeURIComponent(id)}`, body);
    $("edit-dialog").close();
    toast(T.saved);
    poll();
  } catch (e) {
    showError("edit-error", e.message);
  }
}

async function removeDevice() {
  const id = state.editing;
  const d = state.data.devices.find((x) => x.device_id === id);
  if (!confirm(T.confirmRemove(d?.name || id))) return;
  try {
    await api("DELETE", `/devices/${encodeURIComponent(id)}`);
    $("edit-dialog").close();
    toast(T.removed);
    poll();
  } catch (e) {
    showError("edit-error", e.message);
  }
}

function openAdd() {
  $("add-form").reset();
  $("add-address").placeholder = state.data?.next_free_address || "";
  showError("add-error", "");
  $("add-dialog").showModal();
  $("add-id").focus();
}

async function submitAdd(ev) {
  ev.preventDefault();
  const body = { device_id: $("add-id").value.trim() };
  const name = $("add-name").value.trim();
  const address = $("add-address").value.trim();
  if (name) body.name = name;
  if (address) body.address = address;
  try {
    const dev = await api("POST", "/devices", body);
    $("add-dialog").close();
    $("added-cmd").textContent = `veil keygen --add --out <pki dir> --clients ${dev.device_id}`;
    $("added-dialog").showModal();
    poll();
  } catch (e) {
    showError("add-error", e.message);
  }
}

function askToken() {
  const dlg = $("token-dialog");
  if (dlg.open) return;
  showError("token-error", localStorage.getItem(TOKEN_KEY) ? T.badToken : "");
  $("token-input").value = "";
  dlg.showModal();
}

function init() {
  document.documentElement.lang = LANG === "zh" ? "zh-CN" : "en";
  for (const node of document.querySelectorAll("[data-i18n]")) {
    const v = T[node.dataset.i18n];
    if (typeof v === "string") node.textContent = v;
  }
  setLive("connecting");
  $("add-btn").addEventListener("click", openAdd);
  $("edit-form").addEventListener("submit", submitEdit);
  $("edit-remove").addEventListener("click", removeDevice);
  $("add-form").addEventListener("submit", submitAdd);
  $("token-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    localStorage.setItem(TOKEN_KEY, $("token-input").value.trim());
    $("token-dialog").close();
    poll();
  });
  $("copy-cmd").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("added-cmd").textContent); toast(T.copied); } catch (_) { /* insecure origin */ }
  });
  for (const b of document.querySelectorAll("[data-close]")) {
    b.addEventListener("click", () => b.closest("dialog").close());
  }
  document.addEventListener("visibilitychange", schedule);
  schedule();
}

document.addEventListener("DOMContentLoaded", init);
