import * as Plot from "https://cdn.jsdelivr.net/npm/@observablehq/plot@0.6/+esm";

const DAY = 86400000;
// The trace categories of jam-test-vectors, in the order of its traces README.
const WORKLOADS = {
  fallback: "No work reports, no Safrole.",
  safrole: "No work reports, Safrole enabled.",
  storage: "At most 6 storage work items per report, no Safrole.",
  storage_light: "At most 1 storage work item per report, no Safrole.",
  preimages: "At most 6 preimage work items per report, no Safrole.",
  preimages_light: "At most 1 preimage work item per report, no Safrole.",
  fuzzy: "Fuzzy service with a random profile, at most 6 work items per report, no Safrole.",
  fuzzy_light: "Fuzzy service with an empty profile, at most 1 work item per report, no Safrole.",
};
const WORKLOAD_ORDER = Object.keys(WORKLOADS);
// The workload menu entry that ranks the teams over all workloads.
const SCORE = "weighted score";
const SCORE_WEIGHTS = [
  ["import_p50", 0.35],
  ["import_p90", 0.25],
  ["import_mean", 0.2],
  ["import_p99", 0.1],
  ["import_std_dev", 0.1],
];
// Heatmap classes: a cell's median over the fastest median of its workload.
const HEAT_BINS = [
  { max: 1.5, label: "up to 1.5× the fastest" },
  { max: 3, label: "up to 3×" },
  { max: 10, label: "up to 10×" },
  { max: Infinity, label: "over 10×" },
];
const PASS_BINS = [
  { min: 1, label: "100%" },
  { min: 0.95, label: "95% to 99%" },
  { min: 0.8, label: "80% to 94%" },
  { min: 0.5, label: "50% to 79%" },
  { min: 0, label: "below 50%" },
];

const state = {
  data: null,
  today: null,
  conformance: new Map(),
  gp: null,
  benchGp: null,
  benchWorkload: null,
  sort: { key: "first_seen", dir: 1 },
  filter: "",
};

// ---------------------------------------------------------------------------------------------
// Helpers

const $ = (id) => document.getElementById(id);
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const parseDate = (s) => (s ? new Date(`${s}T00:00:00Z`) : null);
const isoDate = (d) => d.toISOString().slice(0, 10);
const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function versionKey(gp) {
  return gp ? gp.split(".").map(Number) : [-1];
}

function compareVersions(a, b) {
  const ka = versionKey(a);
  const kb = versionKey(b);
  for (let i = 0; i < Math.max(ka.length, kb.length); i++) {
    const d = (ka[i] ?? 0) - (kb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

function versionLabel(gp) {
  return gp ? `GP ${gp}` : "not declared";
}

function percent(rate) {
  // Never round a failure up to 100%.
  if (rate >= 1) return "100%";
  return `${Math.min(99, Math.floor(rate * 100))}%`;
}

function days(ms) {
  const n = Math.round(ms / DAY);
  return `${n} day${n === 1 ? "" : "s"}`;
}

function ms(value) {
  if (value == null) return "–";
  return `${value < 10 ? value.toFixed(2) : value < 100 ? value.toFixed(1) : Math.round(value)} ms`;
}

function width(el) {
  return Math.max(280, el.clientWidth);
}

function render(el, node) {
  el.replaceChildren(node);
}

function emptyNote(text) {
  const p = document.createElement("p");
  p.className = "empty";
  p.textContent = text;
  return p;
}

/** Colors of the Gray Paper versions: categorical slots 1-8, oldest first. */
function versionPalette() {
  const versions = state.data.versions.map((v) => v.gp);
  const slotted = versions.slice(-8);
  const neutral = { color: css("--neutral"), ink: css("--neutral-ink") };
  const palette = new Map([[null, neutral]]);
  for (const gp of versions) {
    const slot = slotted.indexOf(gp);
    palette.set(gp, slot < 0 ? neutral : { color: css(`--series-${slot + 1}`), ink: css(`--series-ink-${slot + 1}`) });
  }
  return palette;
}

function passBin(rate) {
  const index = PASS_BINS.findIndex((b) => rate >= b.min);
  const n = PASS_BINS.length - index; // 5 = 100%, 1 = below 50%
  return { color: css(`--bin-${n}`), ink: css(`--bin-ink-${n}`), label: PASS_BINS[index].label };
}

/** Teams with a period in targets.json, the oldest first. */
function timelineTeams() {
  return state.data.teams
    .filter((t) => t.segments.length)
    .sort((a, b) => a.first_seen.localeCompare(b.first_seen) || a.id.localeCompare(b.id));
}

function allTeamsOrdered() {
  const listed = timelineTeams();
  const rest = state.data.teams.filter((t) => !t.segments.length).sort((a, b) => a.id.localeCompare(b.id));
  return [...listed, ...rest];
}

function plotStyle() {
  return { fontSize: "12px", fontFamily: "system-ui, -apple-system, 'Segoe UI', sans-serif", overflow: "visible" };
}

// ---------------------------------------------------------------------------------------------
// Header, key figures and legends

function renderStamp() {
  const { meta } = state.data;
  const commit = meta.source_commit.slice(0, 7);
  $("data-stamp").innerHTML =
    `Data from <a href="${escapeHtml(meta.source_url)}/tree/${escapeHtml(meta.source_commit)}">jam-fuzzing@${escapeHtml(commit)}</a>` +
    ` (${escapeHtml(meta.source_date.slice(0, 10))}), generated ${escapeHtml(meta.generated_at.slice(0, 10))}.`;
}

function renderKpis() {
  const { teams, versions } = state.data;
  const active = teams.filter((t) => t.active);
  const declared = active.map((t) => t.current_gp).filter(Boolean).sort(compareVersions);
  const latest = declared.at(-1);
  const onLatest = active.filter((t) => t.current_gp === latest).length;
  const traces = versions.reduce((sum, v) => sum + v.traces, 0);
  const tiles = [
    [active.length, "teams in targets.json now"],
    [teams.filter((t) => t.segments.length).length, "teams listed since " + (state.data.meta.targets_first_commit ?? "the start")],
    [latest ? `GP ${latest}` : "–", "newest Gray Paper version declared"],
    [onLatest, `teams on GP ${latest ?? "–"}`],
    [versions.filter((v) => v.reports).length, "Gray Paper versions with reports"],
    [traces.toLocaleString("en"), "published traces, all versions"],
  ];
  $("kpis").innerHTML = tiles
    .map(([value, label]) => `<div class="kpi"><div class="kpi-value">${escapeHtml(value)}</div><div class="kpi-label">${escapeHtml(label)}</div></div>`)
    .join("");
}

function renderNotes() {
  const first = state.data.teams
    .flatMap((t) => t.segments)
    .filter((s) => s.gp)
    .map((s) => s.start)
    .sort()[0];
  $("declared-note").textContent = first
    ? `Entries declare a version since ${first}; before that date the version is not declared.`
    : "";
  const notes = [];
  const current = state.data.versions.find((v) => v.status === "current");
  if (current) notes.push(`GP ${current.gp} is the version of the current campaign.`);
  const accepted = state.data.versions.filter((v) => v.conformance).map((v) => `GP ${v.gp}`);
  if (accepted.length) notes.push(`The conformance programme accepts ${listText(accepted)}.`);
  const noSummary = state.data.versions.filter((v) => v.reports && !v.teams_with_summary).map((v) => `GP ${v.gp}`);
  if (noSummary.length) {
    notes.push(`${listText(noSummary)} ${noSummary.length > 1 ? "have" : "has"} failure reports but no summaries, so the pass rates are unknown there.`);
  }
  $("matrix-note").textContent = notes.join(" ");
}

function listText(items) {
  return items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items.join("");
}

function versionTitle(v) {
  const parts = [`GP ${v.gp}`];
  if (v.status) parts.push(v.status === "current" ? "current campaign" : "archived");
  if (v.conformance !== null && v.conformance !== undefined) {
    parts.push(v.conformance ? "accepted for conformance" : "not accepted for conformance");
  }
  if (v.spec) parts.push(`${v.spec} spec`);
  if (v.fuzzer) parts.push(`fuzzer ${v.fuzzer}`);
  return parts.join(", ");
}

function renderVersionLegend(palette) {
  const used = new Set(state.data.teams.flatMap((t) => t.segments.map((s) => s.gp)));
  const items = state.data.versions
    .filter((v) => used.has(v.gp))
    .map((v) => [palette.get(v.gp).color, versionLabel(v.gp)]);
  if (used.has(null)) items.push([palette.get(null).color, "not declared"]);
  $("version-legend").innerHTML = items
    .map(([color, label]) => `<span class="key"><span class="swatch" style="background:${color}"></span>${escapeHtml(label)}</span>`)
    .join("");
}

function renderMatrixLegend() {
  const bins = PASS_BINS.map((b) => {
    const { color } = passBin(b.min);
    return `<span class="key"><span class="swatch" style="background:${color}"></span>${b.label}</span>`;
  });
  bins.push(`<span class="key"><span class="swatch" style="background:${css("--neutral-soft")}"></span>failure reports, no summary</span>`);
  bins.push(`<span class="key"><span class="swatch outline"></span>declared in targets.json, no results</span>`);
  $("matrix-legend").innerHTML = bins.join("");
}

function renderStatusLegend() {
  $("status-legend").innerHTML = [
    [css("--good"), "0.45", "✔ pass"],
    [css("--critical"), "1", "✕ fail"],
    [css("--neutral-soft"), "1", "? no result"],
  ]
    .map(([color, opacity, label]) => `<span class="key"><span class="swatch" style="background:${color};opacity:${opacity}"></span>${label}</span>`)
    .join("");
}

// ---------------------------------------------------------------------------------------------
// Teams over time

function segmentRows() {
  return timelineTeams().flatMap((t) =>
    t.segments.map((s) => ({
      team: t.id,
      gp: s.gp,
      start: parseDate(s.start),
      end: s.end ? parseDate(s.end) : state.today,
      open: !s.end,
    })),
  );
}

function renderTimeline(palette) {
  const el = $("timeline");
  const teams = timelineTeams();
  const rows = segmentRows();
  if (!rows.length) return render(el, emptyNote("No team history."));
  const w = width(el);
  const marginLeft = 130;
  const marginRight = 72;
  const x0 = new Date(Math.min(...rows.map((r) => +r.start)));
  const pxPerMs = (w - marginLeft - marginRight) / (state.today - x0);
  const labelled = rows.filter((r) => (r.end - r.start) * pxPerMs > versionLabel(r.gp).length * 6.4 + 12);
  const removed = teams.filter((t) => !t.active);
  const releases = state.data.versions
    .filter((v) => v.first_trace && parseDate(v.first_trace) >= x0)
    .map((v) => ({ gp: v.gp, date: parseDate(v.first_trace) }));

  const title = (r) =>
    `${r.team}\n${versionLabel(r.gp)}\n${isoDate(r.start)} to ${r.open ? "now" : isoDate(r.end)} (${days(r.end - r.start)})`;

  const chart = Plot.plot({
    width: w,
    height: teams.length * 24 + 56,
    marginLeft,
    marginRight,
    marginTop: 28,
    style: plotStyle(),
    x: { type: "utc", domain: [x0, state.today], grid: true, label: null },
    y: { domain: teams.map((t) => t.id), label: null, tickSize: 0, padding: 0.2 },
    color: { type: "identity" },
    marks: [
      Plot.ruleX(releases, { x: "date", stroke: css("--axis"), strokeWidth: 1 }),
      Plot.text(releases, {
        x: "date",
        text: (d) => `first ${d.gp} trace`,
        frameAnchor: "top",
        dy: -16,
        fontSize: 11,
        fill: css("--text-secondary"),
      }),
      Plot.barX(rows, {
        x1: "start",
        x2: "end",
        y: "team",
        fill: (r) => palette.get(r.gp).color,
        insetLeft: 1,
        insetRight: 1,
        rx: 3,
        title,
        tip: true,
      }),
      Plot.text(labelled, {
        x: (r) => new Date((+r.start + +r.end) / 2),
        y: "team",
        text: (r) => versionLabel(r.gp),
        fill: (r) => palette.get(r.gp).ink,
        fontSize: 11,
        pointerEvents: "none",
      }),
      Plot.text(removed, {
        x: (t) => parseDate(t.removed),
        y: "id",
        text: () => "removed",
        textAnchor: "start",
        dx: 6,
        fontSize: 11,
        fill: css("--text-secondary"),
      }),
    ],
  });
  render(el, chart);
}

function renderActiveArea(palette) {
  const el = $("active-area");
  const rows = segmentRows();
  if (!rows.length) return render(el, emptyNote("No team history."));
  const keyOf = (gp) => gp ?? "none";
  const keys = [null, ...state.data.versions.map((v) => v.gp)].filter((gp) => rows.some((r) => r.gp === gp));
  const times = [...new Set(rows.flatMap((r) => [+r.start, +r.end]))].sort((a, b) => a - b);
  const long = [];
  const wide = [];
  for (const t of times) {
    const counts = new Map(keys.map((gp) => [keyOf(gp), 0]));
    for (const r of rows) {
      if (+r.start <= t && (t < +r.end || (r.open && t === +state.today))) counts.set(keyOf(r.gp), counts.get(keyOf(r.gp)) + 1);
    }
    const date = new Date(t);
    let total = 0;
    const lines = [];
    for (const gp of keys) {
      const count = counts.get(keyOf(gp));
      long.push({ date, key: keyOf(gp), gp, count });
      total += count;
      if (count) lines.push(`${versionLabel(gp)}: ${count}`);
    }
    wide.push({ date, total, text: `${isoDate(date)}\n${lines.reverse().join("\n")}\ntotal: ${total}` });
  }
  const chart = Plot.plot({
    width: width(el),
    height: 240,
    marginLeft: 40,
    marginRight: 20,
    style: plotStyle(),
    x: { type: "utc", label: null, grid: false },
    y: { grid: true, label: "teams", labelAnchor: "top" },
    color: { type: "identity" },
    marks: [
      Plot.areaY(long, {
        x: "date",
        y: "count",
        z: "key",
        order: keys.map(keyOf),
        fill: (d) => palette.get(d.gp).color,
        stroke: css("--surface-1"),
        strokeWidth: 1,
        curve: "step-after",
      }),
      Plot.ruleY([0], { stroke: css("--axis") }),
      Plot.ruleX(wide, Plot.pointerX({ x: "date", stroke: css("--text-secondary"), strokeWidth: 1 })),
      Plot.tip(wide, Plot.pointerX({ x: "date", y: "total", title: "text" })),
    ],
  });
  render(el, chart);
}

// ---------------------------------------------------------------------------------------------
// Version support matrix

function renderMatrix() {
  const el = $("matrix");
  const versions = state.data.versions.map((v) => v.gp);
  const teams = allTeamsOrdered();
  const cells = [];
  const declaredOnly = [];
  for (const t of teams) {
    for (const gp of versions) {
      const c = t.conformance[gp];
      const declared = t.segments.some((s) => s.gp === gp);
      if (c?.summary) {
        const rate = c.total ? c.passed / c.total : 0;
        const bin = passBin(rate);
        cells.push({
          team: t.id, gp, fill: bin.color, ink: bin.ink, text: percent(rate),
          title: `${t.id}, GP ${gp}\n${c.passed} of ${c.total} traces pass (${percent(rate)})` +
            (c.no_result ? `\n${c.no_result} trace${c.no_result === 1 ? "" : "s"} with no result` : ""),
        });
      } else if (c) {
        cells.push({
          team: t.id, gp, fill: css("--neutral-soft"), ink: css("--text-primary"), text: `${c.failed} ✕`,
          title: `${t.id}, GP ${gp}\n${c.failed} failure report${c.failed === 1 ? "" : "s"}, no summary: pass rate unknown`,
        });
      } else if (declared) {
        declaredOnly.push({ team: t.id, gp, title: `${t.id}, GP ${gp}\ndeclared in targets.json, no published results` });
      }
    }
  }
  const marginLeft = 130;
  const w = Math.min(width(el), marginLeft + versions.length * 96 + 20);
  const chart = Plot.plot({
    width: w,
    height: teams.length * 24 + 40,
    marginLeft,
    marginTop: 28,
    style: plotStyle(),
    x: { domain: versions, axis: "top", label: null, tickSize: 0, tickFormat: (gp) => `GP ${gp}`, padding: 0.06 },
    y: { domain: teams.map((t) => t.id), label: null, tickSize: 0, padding: 0.12 },
    color: { type: "identity" },
    marks: [
      Plot.cell(cells, { x: "gp", y: "team", fill: "fill", rx: 3, title: "title", tip: true }),
      Plot.text(cells, { x: "gp", y: "team", text: "text", fill: "ink", fontSize: 11, pointerEvents: "none" }),
      Plot.cell(declaredOnly, {
        x: "gp", y: "team", fill: css("--surface-1"), stroke: css("--axis"), strokeWidth: 1.5, inset: 1.5, rx: 3,
        title: "title", tip: true,
      }),
    ],
  });
  render(el, chart);
}

// ---------------------------------------------------------------------------------------------
// Conformance results of one version

async function loadConformance(gp) {
  if (!state.conformance.has(gp)) {
    const response = await fetch(`data/conformance/${gp}.json`);
    if (!response.ok) throw new Error(`data/conformance/${gp}.json: HTTP ${response.status}`);
    state.conformance.set(gp, await response.json());
  }
  return state.conformance.get(gp);
}

function renderGpPicker() {
  const versions = state.data.versions.filter((v) => v.reports);
  const picker = $("gp-picker");
  picker.innerHTML = versions
    .map((v) => `<button type="button" data-gp="${escapeHtml(v.gp)}" title="${escapeHtml(versionTitle(v))}" aria-pressed="${v.gp === state.gp}">${escapeHtml(v.gp)}${v.status === "current" ? " ★" : ""}</button>`)
    .join("");
  picker.onclick = (event) => {
    const gp = event.target.closest("button")?.dataset.gp;
    if (gp && gp !== state.gp) {
      state.gp = gp;
      for (const b of picker.querySelectorAll("button")) b.setAttribute("aria-pressed", b.dataset.gp === gp);
      renderConformance();
    }
  };
}

async function renderConformance() {
  const gp = state.gp;
  if (!gp) {
    render($("pass-bars"), emptyNote("No published results."));
    render($("trace-heatmap"), emptyNote("No published results."));
    return;
  }
  let data;
  try {
    data = await loadConformance(gp);
  } catch (err) {
    render($("pass-bars"), emptyNote(String(err)));
    return;
  }
  if (gp !== state.gp) return; // a newer selection won
  const rows = data.teams.map((team) => {
    const results = data.results[team];
    const known = results.filter((r) => r !== null);
    const passed = known.filter((r) => r === 1).length;
    const hasSummary = state.data.teams.find((t) => t.id === team)?.conformance[gp]?.summary ?? false;
    return {
      team, passed, failed: known.length - passed, total: known.length, hasSummary,
      rate: hasSummary && known.length ? passed / known.length : null,
    };
  });
  rows.sort((a, b) => (b.rate ?? -1) - (a.rate ?? -1) || a.team.localeCompare(b.team));
  renderPassBars(rows);
  renderHeatmap(data, rows.map((r) => r.team));
}

function renderPassBars(rows) {
  const el = $("pass-bars");
  if (!rows.length) return render(el, emptyNote("No team results."));
  const scored = rows.filter((r) => r.rate !== null);
  const chart = Plot.plot({
    width: width(el),
    height: rows.length * 26 + 44,
    marginLeft: 130,
    marginRight: 70,
    style: plotStyle(),
    x: { domain: [0, 1], grid: true, label: null, tickFormat: (v) => `${Math.round(v * 100)}%`, ticks: 4 },
    y: { domain: rows.map((r) => r.team), label: null, tickSize: 0, padding: 0.25 },
    marks: [
      Plot.barX(scored, {
        x: "rate", y: "team", fill: css("--series-1"), rx: 3,
        title: (r) => `${r.team}\n${r.passed} of ${r.total} traces pass (${percent(r.rate)})`,
        tip: true,
      }),
      Plot.ruleX([0], { stroke: css("--axis") }),
      Plot.text(rows, {
        x: (r) => r.rate ?? 0,
        y: "team",
        text: (r) => (r.hasSummary ? `${r.passed}/${r.total}` : `${r.failed} ✕, no summary`),
        textAnchor: "start",
        dx: 6,
        fill: css("--text-secondary"),
        fontSize: 11,
      }),
    ],
  });
  render(el, chart);
}

function renderHeatmap(data, teamOrder) {
  const el = $("trace-heatmap");
  if (!data.traces.length || !teamOrder.length) return render(el, emptyNote("No traces."));
  const { meta } = state.data;
  const base = `${meta.source_url}/tree/${meta.source_commit}/reports/${data.gp}`;
  const cells = [];
  for (const team of teamOrder) {
    data.results[team].forEach((result, i) => {
      const trace = data.traces[i];
      let href = null;
      if (!data.archived) {
        if (result === 0) href = `${base}/reports/${team}/${trace.id}`;
        else if (trace.published) href = `${base}/traces/${trace.id}`;
      }
      cells.push({
        team,
        trace: trace.id,
        result,
        href,
        title: `${team}\ntrace ${trace.id}${trace.date ? ` (${trace.date})` : ""}\n${result === 1 ? "✔ pass" : result === 0 ? "✕ fail" : "? no result"}`,
      });
    });
  }
  // One tick at the first trace of each month.
  const ticks = [];
  let lastMonth = null;
  for (const trace of data.traces) {
    const month = trace.date?.slice(0, 7);
    if (month && month !== lastMonth) {
      ticks.push(trace.id);
      lastMonth = month;
    }
  }
  const dateOf = new Map(data.traces.map((t) => [t.id, t.date]));
  const monthName = (id) => {
    const d = parseDate(dateOf.get(id));
    return d ? d.toLocaleDateString("en", { month: "short", year: "numeric", timeZone: "UTC" }) : "";
  };
  const w = width(el);
  const marginLeft = 130;
  const minLabelGap = 64;
  const step = (w - marginLeft - 10) / data.traces.length;
  const shownTicks = ticks.filter((id, i) => {
    if (i === 0) return true;
    const prev = data.traces.findIndex((t) => t.id === ticks[i - 1]);
    const here = data.traces.findIndex((t) => t.id === id);
    return (here - prev) * step >= minLabelGap;
  });
  const chart = Plot.plot({
    width: w,
    height: teamOrder.length * 26 + 44,
    marginLeft,
    marginRight: 10,
    style: plotStyle(),
    x: { domain: data.traces.map((t) => t.id), label: null, ticks: shownTicks, tickFormat: monthName, tickSize: 4, padding: 0 },
    y: { domain: teamOrder, label: null, tickSize: 0, padding: 0.25 },
    color: { type: "identity" },
    marks: [
      Plot.cell(cells, {
        x: "trace",
        y: "team",
        fill: (d) => (d.result === 1 ? css("--good") : d.result === 0 ? css("--critical") : css("--neutral-soft")),
        fillOpacity: (d) => (d.result === 1 ? 0.45 : 1),
        inset: data.traces.length > 120 ? 0 : 0.5,
        href: "href",
        target: "_blank",
        title: "title",
        tip: true,
      }),
    ],
  });
  render(el, chart);
}

// ---------------------------------------------------------------------------------------------
// Benchmarks

function setupBenchFilters() {
  const records = state.data.benchmarks;
  const versions = [...new Set(records.map((r) => r.gp))].sort(compareVersions);
  state.benchGp = versions.at(-1) ?? null;
  const gpSelect = $("bench-gp");
  gpSelect.innerHTML = versions.map((gp) => `<option value="${escapeHtml(gp)}">GP ${escapeHtml(gp)}</option>`).join("");
  gpSelect.value = state.benchGp ?? "";
  gpSelect.onchange = () => {
    state.benchGp = gpSelect.value;
    fillWorkloads();
    renderBenchmarks();
  };
  $("bench-workload").onchange = () => {
    state.benchWorkload = $("bench-workload").value;
    renderBenchmarks();
  };
  fillWorkloads();
}

function workloadRank(workload) {
  const i = WORKLOAD_ORDER.indexOf(workload);
  return i < 0 ? WORKLOAD_ORDER.length : i;
}

function fillWorkloads() {
  const workloads = [...new Set(state.data.benchmarks.filter((r) => r.gp === state.benchGp).map((r) => r.workload))].sort(
    (a, b) => workloadRank(a) - workloadRank(b) || a.localeCompare(b),
  );
  const options = workloads.length > 1 ? [SCORE, ...workloads] : workloads;
  if (!options.includes(state.benchWorkload)) state.benchWorkload = options[0] ?? null;
  const select = $("bench-workload");
  select.innerHTML = options
    .map((w) => `<option value="${escapeHtml(w)}">${escapeHtml(w === SCORE ? "weighted score (all workloads)" : w)}</option>`)
    .join("");
  select.value = state.benchWorkload ?? "";
}

function geomean(values) {
  return Math.exp(values.reduce((sum, v) => sum + Math.log(v), 0) / values.length);
}

function times(value) {
  return value >= 10 ? value.toFixed(0) : value.toFixed(1);
}

/** The benchmark reports of the selected GP version and its workloads, in the usual order. */
function benchVersion() {
  const records = state.data.benchmarks.filter((r) => r.gp === state.benchGp && r.stats.import_p50 != null);
  const workloads = [...new Set(records.map((r) => r.workload))].sort(
    (a, b) => workloadRank(a) - workloadRank(b) || a.localeCompare(b),
  );
  return { records, workloads };
}

/**
 * Per team, the weighted score of each workload (35% p50, 25% p90, 20% mean, 10% p99, 10% standard
 * deviation) and their geometric mean. Only teams with a report for every workload are ranked.
 */
function scoreRows() {
  const { records, workloads } = benchVersion();
  const byTeam = new Map();
  for (const r of records) {
    if (!byTeam.has(r.team)) byTeam.set(r.team, []);
    byTeam.get(r.team).push(r);
  }
  const rows = [];
  const partial = [];
  for (const [team, reports] of byTeam) {
    const weighted = reports.map((r) =>
      SCORE_WEIGHTS.every(([key]) => r.stats[key] != null)
        ? SCORE_WEIGHTS.reduce((sum, [key, w]) => sum + w * r.stats[key], 0)
        : null,
    );
    if (reports.length < workloads.length || weighted.some((w) => w == null || w <= 0)) {
      partial.push(team);
      continue;
    }
    const mean = (key) => geomean(reports.map((r) => r.stats[key]));
    rows.push({
      team,
      app_version: reports[0].app_version,
      score: geomean(weighted),
      import_p50: mean("import_p50"),
      import_p90: mean("import_p90"),
      import_p99: mean("import_p99"),
      imported: reports.reduce((sum, r) => sum + (r.stats.imported ?? 0), 0),
      steps: reports.reduce((sum, r) => sum + (r.stats.steps ?? 0), 0),
    });
  }
  rows.sort((a, b) => a.score - b.score || a.team.localeCompare(b.team));
  rows.forEach((r, i) => {
    r.rank = i + 1;
    r.relative = r.score / rows[0].score;
  });
  return { rows, partial: partial.sort(), workloads };
}

function heatClass(ratio) {
  return `heat-${HEAT_BINS.findIndex((b) => ratio <= b.max) + 1}`;
}

function selectWorkload(workload) {
  state.benchWorkload = workload;
  $("bench-workload").value = workload;
  renderBenchmarks();
}

function renderScoreChart(el) {
  const { rows, partial, workloads } = scoreRows();
  $("bench-caption").textContent = "Weighted score: import time per block over all workloads (ms)";
  $("bench-legend").innerHTML =
    `<span>Per workload 35% p50 + 25% p90 + 20% mean + 10% p99 + 10% standard deviation, then the geometric mean over the ${workloads.length} workloads. Lower is better.</span>` +
    (partial.length ? `<span>Not ranked, no report for every workload: ${escapeHtml(partial.join(", "))}.</span>` : "");
  if (!rows.length) {
    render(el, emptyNote("No team has a report for every workload."));
    $("bench-table").replaceChildren();
    return;
  }
  const label = (r) => `${ms(r.score)} · ${r.rank === 1 ? "fastest" : `${times(r.relative)}× the fastest`}`;
  const title = (r) =>
    `${r.rank}. ${r.team}${r.app_version ? ` ${r.app_version}` : ""}\nscore ${ms(r.score)}${r.rank === 1 ? "" : ` (${times(r.relative)}× the fastest)`}\np50 ${ms(r.import_p50)} · p90 ${ms(r.import_p90)} · p99 ${ms(r.import_p99)} (geometric means)\n${r.imported} of ${r.steps} blocks imported`;
  const low = rows[0].score / 1.6;
  const high = rows.at(-1).score;
  const chart = Plot.plot({
    width: width(el),
    height: rows.length * 26 + 50,
    marginLeft: 130,
    marginRight: 170,
    style: plotStyle(),
    x: { type: "log", domain: [low, high], grid: true, tickFormat: (d) => `${+d.toPrecision(2)}`, label: "weighted score (ms) →", labelAnchor: "right" },
    y: { domain: rows.map((r) => r.team), label: null, tickSize: 0 },
    marks: [
      Plot.barX(rows, { y: "team", x1: () => low, x2: "score", fill: css("--series-1"), insetTop: 4, insetBottom: 4, title, tip: true }),
      Plot.text(rows, { y: "team", x: "score", text: label, dx: 6, textAnchor: "start", fill: css("--text-secondary") }),
    ],
  });
  render(el, chart);
  $("bench-table").innerHTML = `<table class="data-table"><thead><tr><th class="num">#</th><th>Team</th><th>Version</th><th class="num">Score</th><th class="num">× fastest</th><th class="num">p50</th><th class="num">p90</th><th class="num">p99</th><th class="num">Imported</th></tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr><td class="num">${r.rank}</td><td>${escapeHtml(r.team)}</td><td class="muted">${escapeHtml(r.app_version ?? "")}</td><td class="num">${ms(r.score)}</td><td class="num">${r.relative.toFixed(2)}</td><td class="num">${ms(r.import_p50)}</td><td class="num">${ms(r.import_p90)}</td><td class="num">${ms(r.import_p99)}</td><td class="num">${r.imported}/${r.steps}</td></tr>`,
    )
    .join("")}</tbody></table>`;
}

function renderBenchHeat() {
  const el = $("bench-heat");
  const { records, workloads } = benchVersion();
  $("bench-heat-legend").innerHTML = HEAT_BINS.map(
    (b) => `<span class="key"><span class="swatch ${heatClass(b.max)}"></span>${b.label}</span>`,
  ).join("");
  if (!records.length) {
    render(el, emptyNote("No benchmark reports."));
    return;
  }
  const cell = new Map(records.map((r) => [`${r.team}|${r.workload}`, r]));
  const fastest = new Map(workloads.map((w) => [w, Math.min(...records.filter((r) => r.workload === w).map((r) => r.stats.import_p50))]));
  const { rows, partial } = scoreRows();
  const score = new Map(rows.map((r) => [r.team, r]));
  const teams = [...rows.map((r) => r.team), ...partial];
  const head = workloads
    .map((w) => `<th class="workload${w === state.benchWorkload ? " selected" : ""}" data-workload="${escapeHtml(w)}" title="${escapeHtml(WORKLOADS[w] ?? "")}">${escapeHtml(w)}</th>`)
    .join("");
  const body = teams
    .map((team) => {
      const cells = workloads
        .map((w) => {
          const r = cell.get(`${team}|${w}`);
          if (!r) return `<td class="empty">–</td>`;
          const ratio = r.stats.import_p50 / fastest.get(w);
          const tip = `${team}, ${w}: median ${ms(r.stats.import_p50)}, ${ratio <= 1 ? "the fastest" : `${times(ratio)}× the fastest`}`;
          return `<td class="${heatClass(ratio)}" title="${escapeHtml(tip)}">${r.stats.import_p50.toFixed(2)}</td>`;
        })
        .join("");
      const s = score.get(team);
      const scoreCell = s ? `<td class="score${state.benchWorkload === SCORE ? " selected" : ""}">${s.score.toFixed(2)}</td>` : `<td class="empty">–</td>`;
      return `<tr><td class="team">${s ? `${s.rank}. ` : ""}${escapeHtml(team)}</td>${cells}${scoreCell}</tr>`;
    })
    .join("");
  el.innerHTML = `<table class="heat-table"><thead><tr><th class="team">Team</th>${head}<th class="workload${state.benchWorkload === SCORE ? " selected" : ""}" data-workload="${escapeHtml(SCORE)}">score</th></tr></thead><tbody>${body}</tbody></table>`;
  for (const th of el.querySelectorAll("th[data-workload]")) th.onclick = () => selectWorkload(th.dataset.workload);
}

function renderBenchEnv() {
  const { meta, versions } = state.data;
  const env = versions.find((v) => v.gp === state.benchGp)?.bench_env;
  if (!env) {
    $("bench-env").textContent = "This GP version has no record of its benchmark host.";
    return;
  }
  const facts = env.facts.map((f) => `${escapeHtml(f.label)}: ${escapeHtml(f.value)}`).join(" · ");
  const href = `${meta.source_url}/blob/${meta.source_commit}/${env.path}`;
  $("bench-env").innerHTML =
    `${facts ? `Benchmark host: ${facts}. ` : ""}` +
    `<a href="${escapeHtml(href)}">${facts ? "Full record" : "Record of the benchmark host"}</a>.`;
}

const POINT_LEGEND = `
  <span class="key"><svg width="14" height="14" aria-hidden="true"><circle cx="7" cy="7" r="4.5" class="key-dot"/></svg>median (p50)</span>
  <span class="key"><svg width="22" height="14" aria-hidden="true"><line x1="1" x2="21" y1="7" y2="7" class="key-range"/></svg>median to p99</span>
  <span class="key"><svg width="10" height="14" aria-hidden="true"><line x1="5" x2="5" y1="1" y2="13" class="key-max"/></svg>max</span>`;

function renderBenchmarks() {
  const el = $("bench-chart");
  $("bench-workload-help").textContent = WORKLOADS[state.benchWorkload] ?? "";
  renderBenchEnv();
  renderBenchHeat();
  if (state.benchWorkload === SCORE) {
    renderScoreChart(el);
    return;
  }
  $("bench-caption").textContent = "Import time per block (ms)";
  $("bench-legend").innerHTML = POINT_LEGEND;
  const rows = state.data.benchmarks
    .filter((r) => r.gp === state.benchGp && r.workload === state.benchWorkload && r.stats.import_p50 != null)
    .map((r) => ({ ...r, ...r.stats }))
    .sort((a, b) => a.import_p50 - b.import_p50 || a.team.localeCompare(b.team));
  if (!rows.length) {
    render(el, emptyNote("No benchmark reports."));
    $("bench-table").replaceChildren();
    return;
  }
  const title = (r) =>
    `${r.team}${r.app_version ? ` ${r.app_version}` : ""}\nmedian ${ms(r.import_p50)} · mean ${ms(r.import_mean)}\np99 ${ms(r.import_p99)}\nmin ${ms(r.import_min)} · max ${ms(r.import_max)}\n${r.imported ?? "?"} of ${r.steps ?? "?"} blocks imported`;
  const series = css("--series-1");
  const chart = Plot.plot({
    width: width(el),
    height: rows.length * 24 + 50,
    marginLeft: 130,
    marginRight: 20,
    style: plotStyle(),
    x: { type: "log", grid: true, label: "import time per block (ms) →", labelAnchor: "right" },
    y: { domain: rows.map((r) => r.team), label: null, tickSize: 0 },
    marks: [
      Plot.ruleY(rows, { y: "team", x1: "import_p50", x2: "import_p99", stroke: series, strokeWidth: 2, strokeLinecap: "round" }),
      Plot.tickX(rows, { x: "import_max", y: "team", stroke: css("--text-secondary"), strokeWidth: 1.5, inset: 5 }),
      Plot.dot(rows, {
        x: "import_p50", y: "team", r: 4.5, fill: series, stroke: css("--surface-1"), strokeWidth: 2,
        title, tip: true,
      }),
    ],
  });
  render(el, chart);
  $("bench-table").innerHTML = `<table class="data-table"><thead><tr><th>Team</th><th>Version</th><th class="num">Median</th><th class="num">Mean</th><th class="num">p99</th><th class="num">Max</th><th class="num">Imported</th></tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.team)}</td><td class="muted">${escapeHtml(r.app_version ?? "")}</td><td class="num">${ms(r.import_p50)}</td><td class="num">${ms(r.import_mean)}</td><td class="num">${ms(r.import_p99)}</td><td class="num">${ms(r.import_max)}</td><td class="num">${r.imported ?? "?"}/${r.steps ?? "?"}</td></tr>`,
    )
    .join("")}</tbody></table>`;
}

// ---------------------------------------------------------------------------------------------
// Languages

function renderLanguages() {
  const el = $("languages");
  const groups = new Map();
  for (const t of state.data.teams) {
    if (t.variant_of) continue; // a second target of the same team
    const language = t.language ?? "not listed";
    if (!groups.has(language)) groups.set(language, []);
    groups.get(language).push(t.id);
  }
  const rows = [...groups].map(([language, teams]) => ({ language, teams, count: teams.length }));
  rows.sort((a, b) => (a.language === "not listed") - (b.language === "not listed") || b.count - a.count || a.language.localeCompare(b.language));
  const chart = Plot.plot({
    width: Math.min(width(el), 600),
    height: rows.length * 26 + 30,
    marginLeft: 100,
    marginRight: 40,
    style: plotStyle(),
    x: { axis: null },
    y: { domain: rows.map((r) => r.language), label: null, tickSize: 0, padding: 0.25 },
    marks: [
      Plot.barX(rows, {
        x: "count", y: "language", rx: 3,
        fill: (r) => (r.language === "not listed" ? css("--neutral") : css("--series-1")),
        title: (r) => `${r.language}: ${r.count}\n${r.teams.join(", ")}`,
        tip: true,
      }),
      Plot.ruleX([0], { stroke: css("--axis") }),
      Plot.text(rows, { x: "count", y: "language", text: "count", textAnchor: "start", dx: 6, fill: css("--text-secondary") }),
    ],
  });
  render(el, chart);
}

// ---------------------------------------------------------------------------------------------
// Team table

function latestResult(team) {
  const entries = Object.entries(team.conformance).filter(([, c]) => c.summary).sort(([a], [b]) => compareVersions(a, b));
  const last = entries.at(-1);
  if (!last) return null;
  const [gp, c] = last;
  return { gp, passed: c.passed, total: c.total, rate: c.total ? c.passed / c.total : 0 };
}

const COLUMNS = [
  { key: "id", label: "Team", value: (t) => t.id },
  { key: "language", label: "Language", value: (t) => t.language ?? "" },
  { key: "status", label: "Status", value: (t) => (t.active ? 0 : 1) },
  { key: "first_seen", label: "In targets since", value: (t) => t.first_seen ?? "9999" },
  { key: "current_gp", label: "Declared GP", value: (t) => versionKey(t.current_gp) },
  { key: "versions", label: "Results for", value: (t) => Object.keys(t.conformance).length },
  { key: "latest", label: "Latest result", value: (t) => { const r = latestResult(t); return r ? [...versionKey(r.gp), r.rate] : [-2]; } },
  { key: "last_activity", label: "Last report", value: (t) => t.last_activity ?? "" },
  { key: "activity", label: "Reports per month", value: (t) => Object.values(t.activity).reduce((a, b) => a + b, 0) },
];

function compareValues(a, b) {
  if (Array.isArray(a)) {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const d = (a[i] ?? -1) - (b[i] ?? -1);
      if (d) return d;
    }
    return 0;
  }
  return typeof a === "number" ? a - b : String(a).localeCompare(String(b));
}

function sparkline(team, months) {
  const w = 120;
  const h = 20;
  const step = w / months.length;
  const max = Math.max(1, ...months.map((m) => team.activity[m] ?? 0));
  const bars = months
    .map((m, i) => {
      const n = team.activity[m] ?? 0;
      if (!n) return "";
      const bh = Math.max(2, (n / max) * (h - 2));
      return `<rect x="${(i * step + 0.5).toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${Math.max(1, step - 1).toFixed(1)}" height="${bh.toFixed(1)}" rx="1"><title>${m}: ${n}</title></rect>`;
    })
    .join("");
  const total = Object.values(team.activity).reduce((a, b) => a + b, 0);
  return `<svg class="spark" width="${w}" height="${h}" role="img" aria-label="${total} report commits"><rect class="spark-base" x="0" y="${h - 1}" width="${w}" height="1"></rect>${bars}</svg>`;
}

function activityMonths() {
  const all = state.data.teams.flatMap((t) => Object.keys(t.activity)).sort();
  if (!all.length) return [];
  const months = [];
  let [y, m] = all[0].split("-").map(Number);
  const [ey, em] = isoDate(state.today).slice(0, 7).split("-").map(Number);
  while (y < ey || (y === ey && m <= em)) {
    months.push(`${y}-${String(m).padStart(2, "0")}`);
    m += 1;
    if (m > 12) { m = 1; y += 1; }
  }
  return months;
}

function renderTable(palette) {
  const table = $("team-table");
  const { key, dir } = state.sort;
  const column = COLUMNS.find((c) => c.key === key);
  const query = state.filter.trim().toLowerCase();
  const months = activityMonths();
  const teams = state.data.teams
    .filter((t) => !query || t.id.toLowerCase().includes(query) || (t.language ?? "").toLowerCase().includes(query))
    .sort((a, b) => dir * compareValues(column.value(a), column.value(b)) || a.id.localeCompare(b.id));

  const head = COLUMNS.map((c) => {
    const sort = c.key === key ? (dir > 0 ? "ascending" : "descending") : "none";
    return `<th aria-sort="${sort}" class="${c.key === "activity" ? "" : ""}"><button type="button" data-key="${c.key}">${c.label}</button></th>`;
  }).join("");

  const body = teams
    .map((t) => {
      const latest = latestResult(t);
      const chips = Object.entries(t.conformance)
        .sort(([a], [b]) => compareVersions(a, b))
        .map(([gp, c]) => {
          const tip = c.summary ? `${c.passed} of ${c.total} traces pass` : `${c.failed} failure reports, no summary`;
          return `<span class="chip" title="GP ${escapeHtml(gp)}: ${tip}"><span class="swatch" style="background:${palette.get(gp)?.color ?? css("--neutral")}"></span>${escapeHtml(gp)}</span>`;
        })
        .join("");
      const status = t.active
        ? `<span class="badge">active</span>`
        : t.removed
          ? `<span class="badge removed">removed ${escapeHtml(t.removed)}</span>`
          : `<span class="muted">not in targets.json</span>`;
      const target = t.target?.image ?? t.target?.repo ?? "";
      return `<tr>
        <td>${t.url ? `<a class="team-name" href="${escapeHtml(t.url)}" title="${escapeHtml(target)}">${escapeHtml(t.id)}</a>` : `<span class="team-name" title="${escapeHtml(target)}">${escapeHtml(t.id)}</span>`}${t.variant_of ? ` <span class="variant">(also ${escapeHtml(t.variant_of)})</span>` : ""}</td>
        <td>${t.language ? escapeHtml(t.language) : `<span class="muted">–</span>`}</td>
        <td>${status}</td>
        <td class="date">${escapeHtml(t.first_seen ?? "–")}</td>
        <td>${t.current_gp ? `GP ${escapeHtml(t.current_gp)}` : `<span class="muted">–</span>`}</td>
        <td><span class="chips">${chips || `<span class="muted">–</span>`}</span></td>
        <td class="num">${latest ? `${latest.passed}/${latest.total} <span class="muted">in ${escapeHtml(latest.gp)}</span>` : `<span class="muted">–</span>`}</td>
        <td class="date">${escapeHtml(t.last_activity ?? "–")}</td>
        <td>${months.length ? sparkline(t, months) : ""}</td>
      </tr>`;
    })
    .join("");

  table.innerHTML = `<thead><tr>${head}</tr></thead><tbody>${body}</tbody>`;
  table.querySelector("thead").onclick = (event) => {
    const k = event.target.closest("button")?.dataset.key;
    if (!k) return;
    state.sort = { key: k, dir: state.sort.key === k ? -state.sort.dir : 1 };
    renderTable(palette);
  };
}

// ---------------------------------------------------------------------------------------------
// Theme and wiring

function setupTheme() {
  const button = $("theme-toggle");
  const label = () => {
    button.textContent = `Theme: ${document.documentElement.dataset.theme ?? "auto"}`;
  };
  label();
  button.onclick = () => {
    const order = [undefined, "light", "dark"];
    const next = order[(order.indexOf(document.documentElement.dataset.theme) + 1) % order.length];
    if (next) document.documentElement.dataset.theme = next;
    else delete document.documentElement.dataset.theme;
    try {
      if (next) localStorage.setItem("theme", next);
      else localStorage.removeItem("theme");
    } catch (e) {}
    label();
    renderAll();
  };
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", renderAll);
}

function renderAll() {
  const palette = versionPalette();
  renderVersionLegend(palette);
  renderMatrixLegend();
  renderStatusLegend();
  renderTimeline(palette);
  renderActiveArea(palette);
  renderMatrix();
  renderConformance();
  renderBenchmarks();
  renderLanguages();
  renderTable(palette);
}

async function main() {
  setupTheme();
  try {
    const response = await fetch("data/observatory.json");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.data = await response.json();
  } catch (err) {
    const box = $("load-error");
    box.hidden = false;
    box.textContent = `The data could not be loaded (${err.message}). Generate it with: python3 extractor/extract.py --repo ../jam-fuzzing --out site/data`;
    return;
  }
  state.today = parseDate(state.data.meta.generated_at.slice(0, 10));
  const withReports = state.data.versions.filter((v) => v.reports);
  state.gp = (withReports.find((v) => v.status === "current") ?? withReports.at(-1))?.gp ?? null;

  renderStamp();
  renderKpis();
  renderNotes();
  renderGpPicker();
  setupBenchFilters();
  $("team-filter").oninput = (event) => {
    state.filter = event.target.value;
    renderTable(versionPalette());
  };
  renderAll();

  let lastWidth = document.documentElement.clientWidth;
  let timer;
  window.addEventListener("resize", () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (document.documentElement.clientWidth !== lastWidth) {
        lastWidth = document.documentElement.clientWidth;
        renderAll();
      }
    }, 150);
  });
}

main();
