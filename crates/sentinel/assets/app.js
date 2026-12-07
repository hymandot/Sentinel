"use strict";

const element = (id) => document.getElementById(id);
const number = new Intl.NumberFormat();
const rateNumber = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const ranges = { Critical: [85, 100], High: [65, 84], Medium: [40, 64], Low: [0, 39] };
const signals = {
  syn_fanout: "TCP SYN fan-out",
  syn_burst: "TCP SYN burst",
  dns_encoded_labels: "Encoded DNS labels",
  dns_nxdomain: "DNS NXDOMAIN burst",
  flow_anomaly: "Flow anomaly",
};
const statuses = { running: "Running", completed: "Completed", failed: "Failed", interrupted: "Interrupted" };
const state = { mode: "alerts", before: null, next: null, incident: null, selected: null, activeRun: null, running: false, samples: [], previous: null, refresh: 0, runOptions: "" };
const chart = element("traffic-chart");
let detailOpener;

const localTime = (milliseconds) => new Date(milliseconds).toLocaleString();
const observedTime = (nanoseconds) => nanoseconds > 0 ? localTime(nanoseconds / 1e6) : "Unspecified";
const humanSignal = (signal) => signals[signal] || signal;
const prettyKey = (key) => key.replaceAll("_", " ").replace(/^./, (first) => first.toUpperCase());

function bytes(amount) {
  if (amount < 1024) return `${number.format(amount)} B`;
  let unit = 0;
  do {
    amount /= 1024;
    unit++;
  } while (amount >= 1024 && unit < 4);
  return `${rateNumber.format(amount)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
}

async function get(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json();
}

function notice(text) {
  element("notice").textContent = text || "";
  element("notice").hidden = !text;
}

function chartDraw() {
  const bounds = chart.getBoundingClientRect();
  if (!bounds.width || !bounds.height) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const width = bounds.width;
  const height = bounds.height;
  chart.width = Math.round(width * dpr);
  chart.height = Math.round(height * dpr);
  const ctx = chart.getContext("2d");
  ctx.scale(dpr, dpr);
  const inside = { left: state.samples.length ? 47 : 7, right: width - 9, top: 12, bottom: height - 20 };
  const peak = state.samples.reduce((max, point) => Math.max(max, point), 1);
  const order = 10 ** Math.floor(Math.log10(peak));
  const ceiling = Math.ceil(peak / order) * order;
  ctx.strokeStyle = "#e4ecef";
  ctx.fillStyle = "#506574";
  ctx.font = "10px ui-monospace, monospace";
  for (let i = 0; i < 5; i++) {
    const y = inside.top + ((inside.bottom - inside.top) * i) / 4;
    ctx.beginPath();
    ctx.moveTo(inside.left, y);
    ctx.lineTo(inside.right, y);
    ctx.stroke();
    if (state.samples.length) ctx.fillText(rateNumber.format(ceiling * (1 - i / 4)), 1, y + 3);
  }
  if (!state.samples.length || inside.right <= inside.left) return;
  const points = state.samples.map((sample, index) => [
    inside.right - ((state.samples.length - 1 - index) / 29) * (inside.right - inside.left),
    inside.bottom - (sample / ceiling) * (inside.bottom - inside.top),
  ]);
  ctx.beginPath();
  ctx.moveTo(points[0][0], inside.bottom);
  for (const [x, y] of points) ctx.lineTo(x, y);
  ctx.lineTo(inside.right, inside.bottom);
  ctx.closePath();
  ctx.fillStyle = "#def4eb";
  ctx.fill();
  ctx.strokeStyle = "#148266";
  ctx.lineWidth = 2;
  ctx.beginPath();
  points.forEach(([x, y], index) => index === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y));
  ctx.stroke();
  const [lastX, lastY] = points.at(-1);
  ctx.beginPath();
  ctx.arc(lastX, lastY, 3, 0, Math.PI * 2);
  ctx.fillStyle = "#148266";
  ctx.fill();
}

function renderMetrics(run) {
  if (state.activeRun !== run?.id) {
    state.activeRun = run?.id;
    state.samples = [];
    state.previous = null;
  }
  const m = run?.metrics;
  state.running = run?.status === "running";
  element("run-caption").textContent = run
    ? `Run #${run.id} · ${run.mode === "live" ? "Live" : "Offline"} · ${statuses[run.status] || run.status}`
    : "No captures have been analyzed";
  const current = { time: performance.now(), packets: m?.packets };
  if (m && state.previous && current.packets >= state.previous.packets
    && (run.status === "running" || current.packets > state.previous.packets)) {
    const elapsed = (current.time - state.previous.time) / 1000;
    if (elapsed >= 0.4) {
      state.samples.push((current.packets - state.previous.packets) / elapsed);
      if (state.samples.length > 30) state.samples.shift();
      state.previous = current;
    }
  } else if (m) {
    state.previous = current;
  }
  const headline = { packets: m?.packets, flows: m?.active_flows, "alert-count": m?.alerts };
  for (const [id, value] of Object.entries(headline)) {
    element(id).textContent = value == null ? "—" : number.format(value);
  }
  element("bytes").textContent = m ? bytes(m.ip_bytes) : "—";
  const annotations = {
    frames: [m?.frames, "frames read"],
    dns: [m?.dns, "DNS messages"],
    completed: [m?.completed_flows, "completed flows"],
    ignored: [m ? m.malformed + m.unsupported + m.fragmented + m.out_of_scope : null, "malformed or skipped frames"],
  };
  for (const [id, [value, label]] of Object.entries(annotations)) {
    element(id).textContent = value == null ? label : `${number.format(value)} ${label}`;
  }
  for (const protocol of ["tcp", "udp", "icmp"]) {
    const percent = m?.packets ? (m[protocol] / m.packets) * 100 : 0;
    element(`${protocol}-bar`).value = percent;
    element(`${protocol}-value`).textContent = m ? `${rateNumber.format(percent)}%` : "—";
  }
  const latest = state.samples.at(-1);
  element("rate").textContent = latest == null ? "—" : `${rateNumber.format(latest)} pkt/s`;
  element("chart-empty").hidden = state.samples.length > 0;
  chart.setAttribute("aria-label", latest == null ? "Packet rate chart, awaiting samples" : `Packet rate chart, most recent ${rateNumber.format(latest)} packets per second`);
  chartDraw();
}

function filter(runId, withCursor) {
  const params = new URLSearchParams();
  if (runId) params.set("run_id", runId);
  if (state.incident) params.set("incident_id", state.incident);
  if (withCursor) {
    params.set("limit", "25");
    if (state.before) params.set("before", state.before);
  }
  const range = ranges[element("severity").value];
  if (range) {
    params.set("min_score", range[0]);
    params.set("max_score", range[1]);
  }
  return params;
}

function populateRuns(runs) {
  const select = element("run-select");
  const desired = "" + (state.selected || "");
  const signature = JSON.stringify([desired, ...runs.map((run) => [run.id, run.status])]);
  if (signature === state.runOptions) return;
  state.runOptions = signature;
  const options = runs.map((run) => new Option(`#${run.id} · ${run.mode} · ${statuses[run.status] || run.status}`, run.id));
  if (desired && !options.some((option) => option.value === desired)) options.push(new Option(`#${desired}`, desired));
  select.replaceChildren(new Option("Latest run", ""), ...options);
  select.value = desired;
}

function textCell(value, className) {
  const cell = document.createElement("td");
  cell.textContent = value;
  if (className) cell.className = className;
  return cell;
}

function renderRows(items) {
  const incidentView = state.mode === "incidents";
  element("signal-column").textContent = incidentView ? "Signals" : "Detection";
  element("alerts-tab").setAttribute("aria-pressed", String(!incidentView));
  element("incidents-tab").setAttribute("aria-pressed", String(incidentView));
  element("incident-filter").hidden = !state.incident;
  if (state.incident) element("incident-filter").textContent = `Incident #${state.incident} ×`;
  const body = element("records");
  const focusedId = body.contains(document.activeElement) ? document.activeElement.id : "";
  const rows = items.map((record) => {
    const row = document.createElement("tr");
    const badge = document.createElement("span");
    badge.className = `severity ${record.severity}`;
    badge.textContent = record.severity;
    const severityCell = document.createElement("td");
    severityCell.append(badge);
    const show = document.createElement("button");
    show.type = "button";
    show.id = `detail-${incidentView ? "incident" : "alert"}-${record.id}`;
    show.textContent = "Details";
    show.setAttribute("aria-label", `View ${incidentView ? "incident" : "alert"} ${record.id}`);
    show.addEventListener("click", () => {
      detailOpener = show.id;
      showDetails(record, incidentView);
    });
    const actions = document.createElement("td");
    actions.append(show);
    row.append(
      textCell(observedTime(incidentView ? record.last_ns : record.time_ns)),
      severityCell,
      textCell(incidentView ? record.signals.map(humanSignal).join(", ") : humanSignal(record.signal)),
      textCell(record.source),
      textCell(record.score, "number"),
      actions,
    );
    return row;
  });
  body.replaceChildren(...rows);
  if (focusedId) (element(focusedId) || element("evidence-table")).focus({ preventScroll: true });
  element("table-empty").hidden = rows.length > 0;
  element("table-empty").textContent = state.activeRun ? "No records match this view." : "Analyze a capture to see detection evidence.";
  element("page-label").textContent = rows.length ? `${rows.length} ${incidentView ? "incidents" : "alerts"}` : "";
  element("newest").disabled = !state.before;
  element("older").disabled = !state.next;
}

function showDetails(record, incidentView) {
  element("detail-title").textContent = incidentView ? `Incident #${record.id}` : humanSignal(record.signal);
  const fields = [["Source", record.source], ["Severity", record.severity], ["Score", record.score], ["Capture run", `#${record.run_id}`]];
  if (incidentView) {
    fields.push(["First observed", observedTime(record.first_ns)], ["Last observed", observedTime(record.last_ns)],
      ["Alerts", record.alert_count], ["Signals", record.signals.map(humanSignal).join(", ")]);
  } else {
    fields.push(["Observed", observedTime(record.time_ns)], ["Protocol", record.protocol],
      ["Incident", `#${record.incident_id}`]);
    if (record.peer) fields.push(["Peer", record.peer]);
    for (const [key, value] of Object.entries(record.evidence)) {
      if (key !== "type") fields.push([prettyKey(key.replace(/_x100$/, "")), key.endsWith("_x100") ? rateNumber.format(value / 100) : value]);
    }
  }
  const list = element("detail-fields");
  list.replaceChildren(...fields.flatMap(([title, value]) => {
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = title;
    description.textContent = value;
    return [term, description];
  }));
  const related = element("related-alerts");
  related.hidden = !incidentView;
  related.onclick = () => {
    element("details").close();
    state.mode = "alerts";
    state.incident = record.id;
    element("severity").value = "";
    restartPage();
  };
  element("details").showModal();
}

async function refresh() {
  const revision = ++state.refresh;
  try {
    const runQuery = state.selected ? `?run_id=${state.selected}` : "";
    const [run, runList] = await Promise.all([get(`/api/metrics${runQuery}`), get("/api/runs?limit=50")]);
    if (revision !== state.refresh) return;
    if (run?.id !== state.activeRun) {
      state.before = null;
      state.incident = null;
    }
    const page = run ? await get(`/api/${state.mode}?${filter(run.id, true)}`) : { items: [], next_before: null };
    if (revision !== state.refresh) return;
    populateRuns(runList.items);
    renderMetrics(run);
    state.next = page.next_before;
    renderRows(page.items);
    for (const format of ["json", "csv"]) {
      const query = filter(run?.id, false);
      if (state.mode === "incidents") {
        query.delete("min_score");
        query.delete("max_score");
      }
      const link = element(`download-${format}`);
      link.hidden = !run;
      link.href = `/api/export/${format}?${query}`;
    }
    const messages = [];
    if (run?.status === "failed") messages.push("This capture ended with an error. Partial metrics and evidence may be available.");
    if (run?.metrics.kernel_dropped > 0) messages.push(`The capture buffer dropped ${number.format(run.metrics.kernel_dropped)} packets.`);
    notice(messages.join(" "));
  } catch {
    if (revision === state.refresh) notice("Capture data is temporarily unavailable.");
  }
}

function restartPage() {
  state.before = null;
  void refresh();
}

element("run-select").addEventListener("change", (event) => {
  state.selected = event.target.value || null;
  state.incident = null;
  restartPage();
});
element("severity").addEventListener("change", restartPage);
element("incident-filter").addEventListener("click", () => { state.incident = null; restartPage(); });
element("newest").addEventListener("click", restartPage);
element("older").addEventListener("click", () => {
  if (state.next) {
    state.before = state.next;
    void refresh();
  }
});
for (const mode of ["alerts", "incidents"]) {
  element(`${mode}-tab`).addEventListener("click", () => {
    state.mode = mode;
    state.incident = null;
    restartPage();
  });
}
element("close-detail").addEventListener("click", () => element("details").close());
element("details").addEventListener("close", () => {
  (element(detailOpener) || element("evidence-table")).focus({ preventScroll: true });
  detailOpener = undefined;
});

function connection(online) {
  element("connection-dot").classList.toggle("online", online);
  element("connection").textContent = online ? "Live updates connected" : "Reconnecting";
}

const events = new EventSource("/api/stream");
events.onopen = () => connection(true);
events.onerror = () => connection(false);
events.addEventListener("update", () => { void refresh(); });
setInterval(() => {
  if (state.running || events.readyState !== EventSource.OPEN) void refresh();
}, 3000);
new ResizeObserver(chartDraw).observe(chart);
void refresh();
