/**
 * Category: front door (local web UI script).
 * Purpose: All behaviour of index.html: hold the page token, call the JSON API in ui.py, start jobs and poll
 *   them, render findings tables with severity filters, manage the services (proxy, canary watcher, gate
 *   server, DNS resolver, alert receiver, netwatch watch) and show their logs, keep the header chips current, and
 *   drive the Network tab's live connection table. Under every finding it shows the plain-language
 *   "what it means / what to do" text from help.js (window.LLMGUARD_HELP), and a sentence for each gate verdict.
 * Where it fits: served by llmguard/ui.py at /app.js; the only script on the page. Talks to /api/* with the
 *   X-LLMGuard header. Other local programs may use the same API contract.
 * Main entry points: boot() on load; api(method, path, body); runJob(kind, args, panel); poll loop every 1.5 s;
 *   nwRefresh() / nwEvents() / nwCapabilities() for the Network tab (own 2 s loop); renderChannels(rows);
 *   renderCapture(job, title).
 * Reads/writes: sessionStorage "llmguard_token" (moved from the URL fragment, then the hash is cleared);
 *   HTTP to the same origin only.
 * Rules and invariants: every string from the API is put in the DOM with textContent (no innerHTML with data);
 *   destructive actions (plant with overwrite, remove) ask with confirm() first; a 401 shows the token card.
 * Tests: none automated in the browser (no JS test runner yet); the API it calls is covered by tests/test_ui.py.
 *   Checked by hand in the desktop browser pane on 2026-10-28: Network tab live table (ollama app.exe, ollama.exe,
 *   llama-server.exe on loopback), Re-check job, channels card table, no console errors. The payload confirm() was
 *   not clicked in that check.
 * Phase 6: the "rescan" chip and the Scan tab's re-scan card come from status.rescan (ui.py StoreWatch); the
 *   card's buttons POST /api/rescan {enabled} and /api/rescan/now. A gate decision that carries "watcher" (the
 *   caged watcher's score, advice only) gets a plain line above the JSON. "Export blocklist" runs the
 *   provenance_export job.
 * Project tab: the "project" job sends folder paths or home: true; results land in #findings-project.
 * Phase 5: the probe job sends logprobs / top_k / baseline_save / baseline / kl_positions / save; the "nest" job
 *   (receiver, sentinel, budget, schemes from /api/kinds nest_schemes, all_runs) runs over the server's fixed
 *   transcripts folder, so the page never sends a path for it. Leftovers: scan sends lora_threshold / no_lora,
 *   "lora_calibrate" sends adapter paths and its result (a JSON object, not findings) is shown as text; the proxy
 *   service sends paraphrase / paraphrase_cpu / paraphrase_fail / paraphrase_timeout; "Approve one exact reply"
 *   POSTs /api/proxy/approve and shows the one-time code in #approve-code, cleared after two minutes and never
 *   stored (no sessionStorage, no toast, no job).
 * Phase 7: audit sends no_sidechannel; the "channels" job sends pace_ms and its rows (job.rows) fill
 *   #channels-result while its sidechannel.measure findings go to the Proxy & Gate findings; the proxy service sends
 *   pace_ms / pace_first_ms (the first-line field is enabled only with a pace); gate_check sends model / session.
 * Network tab (netwatch): nwRefresh() GETs /api/netwatch/snapshot (with pid / name / by_port from #nw-extra and
 *   #nw-byport) every 2 s while the tab is shown and "live" is ticked, never overlapping (nw.busy); rows are diffed
 *   on pid|proto|laddr|lport|raddr|rport so new rows flash once and closed rows fade once; a "not loopback" badge
 *   marks a non-loopback listener or remote. The timeline disclosure GETs /api/netwatch/events?since=. Runner chips
 *   are coloured from the last netwatch_check job's findings (target ends "(pid N)"). "Re-check" POSTs
 *   /api/netwatch/check; the capture card GETs /api/netwatch/capabilities once (button disabled without
 *   tcpdump/tshark) and POSTs /api/netwatch/capture {duration, payload}; payload stays false unless the box is
 *   ticked, which shows a privacy warning and asks with confirm() first. The "netwatch" watch service is started
 *   with interval + the same selection.
 * Gotchas: a job's findings arrive only on the full GET /api/jobs/<id>; the list view carries counts only.
 *   help.js must load first (index.html order); if it is missing, findings render without the help line.
 *   gate_sanitize jobs return the cleaned text in job.text (ui.py Job.view), shown in #gate-sanitized.
 */
(function () {
  "use strict";
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const SEV = ["high", "medium", "low", "info"];
  const PANEL_OF = {all: "overview", audit: "audit", scan: "scan", probe: "probe", canary_check: "canary",
                    canary_scan: "canary", canary_plant: "canary", canary_remove: "canary", gate_check: "proxy", gate_output: "proxy",
                    gate_sanitize: "proxy", provenance_export: "scan", nest: "probe", lora_calibrate: "scan", project: "project",
                    channels: "proxy", netwatch_check: "network", netwatch_capture: "network"};
  let token = "";
  const watching = new Map();     // job id -> panel name
  let filters = {};               // panel -> severity set
  let lastStatus = null;
  const HELP = window.LLMGUARD_HELP || null;

  // ---------------------------------------------------------------- token
  function loadToken() {
    const m = location.hash.match(/[#&]t=([^&]+)/);
    if (m) {
      token = decodeURIComponent(m[1]);
      try { sessionStorage.setItem("llmguard_token", token); } catch (e) { /* private mode */ }
      history.replaceState(null, "", location.pathname);
    } else {
      try { token = sessionStorage.getItem("llmguard_token") || ""; } catch (e) { token = ""; }
    }
    $("#auth").classList.toggle("hidden", !!token);
  }

  // ---------------------------------------------------------------- api
  async function api(method, path, body) {
    const r = await fetch(path, {
      method, headers: {"X-LLMGuard": token, "Content-Type": "application/json"},
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (r.status === 401) { $("#auth").classList.remove("hidden"); }
    let data;
    try { data = await r.json(); } catch (e) { throw new Error("The server did not answer (" + r.status + ")."); }
    if (!data.ok) throw new Error(data.error || "Something went wrong.");
    return data;
  }

  function toast(text, err) {
    const t = $("#toast");
    t.textContent = text;
    t.classList.toggle("err", !!err);
    t.classList.remove("hidden");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), err ? 7000 : 3500);
  }

  // ---------------------------------------------------------------- rendering
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function renderFindings(panel, findings, title) {
    const box = $("#findings-" + panel);
    if (!box) return;
    box.replaceChildren();
    const counts = {};
    findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    const sum = el("div", "summary");
    sum.append(el("span", "", title || ""));
    SEV.forEach(s => { if (counts[s]) sum.append(el("span", "sev-" + s, counts[s] + " " + s)); });
    if (!findings.length) sum.append(el("span", "sev-info", "no findings"));
    const filt = el("div", "filter");
    const active = filters[panel] || new Set(SEV);
    filters[panel] = active;
    SEV.forEach(s => {
      const b = el("button", active.has(s) ? "on" : "", s);
      b.onclick = () => { active.has(s) ? active.delete(s) : active.add(s); renderFindings(panel, findings, title); };
      filt.append(b);
    });
    sum.append(filt);
    box.append(sum);
    const shown = findings.filter(f => active.has(f.severity));
    if (!shown.length) return;
    const table = el("table");
    const thead = el("thead"); const tr = el("tr");
    ["severity", "check", "target", "message"].forEach(h => tr.append(el("th", "", h)));
    thead.append(tr); table.append(thead);
    const tbody = el("tbody");
    shown.forEach(f => {
      const r = el("tr");
      r.append(el("td", "sev sev-" + f.severity, f.severity.toUpperCase()));
      r.append(el("td", "check", f.check));
      r.append(el("td", "target", f.target));
      const msg = el("td");
      msg.append(el("div", "", f.message));
      const h = HELP && HELP.explain(f.check);
      if (h) {
        const hp = el("div", "help");
        hp.append(el("span", "help-what", h.what + " "), el("span", "help-todo", "What to do: " + h.todo));
        msg.append(hp);
      }
      if (f.detail) {
        const d = el("details", "detail"); d.append(el("summary", "", "detail")); d.append(el("pre", "", f.detail)); msg.append(d);
      }
      r.append(msg);
      tbody.append(r);
    });
    table.append(tbody);
    box.append(table);
  }

  function renderDecision(d, job) {
    const box = $("#gate-decision");
    box.className = "decision " + (d ? d.verdict : "");
    box.textContent = d ? JSON.stringify(d, null, 2) : ("no decision\n" + (job.stderr || job.stdout_tail || ""));
    if (d && d.watcher) box.prepend(el("div", "help-todo", watcherLine(d.watcher)));
    if (d && HELP) box.prepend(el("div", "help-todo", HELP.verdict(d.verdict)));
  }

  function watcherLine(w) {
    if (w.status === "ok") {
      return "Watcher " + w.model + " rates the risk " + Math.round(w.score * 100) + "/100" +
             (w.flag ? " (above its threshold: look twice)" : "") + ". Advice only; the decision is yours.";
    }
    return "Watcher " + w.model + " gave no score: " + (w.note || w.status) + ".";
  }

  // ---------------------------------------------------------------- jobs
  async function runJob(kind, args) {
    const panel = PANEL_OF[kind] || "jobs";
    try {
      const {job} = await api("POST", "/api/jobs", {kind, args: args || {}});
      watching.set(job.id, panel);
      const box = $("#findings-" + panel);
      if (box) { box.replaceChildren(el("div", "summary", kind + " running...")); }
      toast(kind + " started");
      refreshJobs();
    } catch (e) { toast(e.message, true); }
  }

  async function finishJob(id, panel) {
    const {job} = await api("GET", "/api/jobs/" + id);
    if (job.status === "running") return false;
    watching.delete(id);
    const title = job.kind + " finished in " + job.seconds + " s" + (job.error ? " (" + job.error + ")" : "") +
                  (job.returncode ? " (exit " + job.returncode + ")" : "");
    if (job.kind === "gate_sanitize") {
      const out = $("#gate-sanitized");
      out.textContent = typeof job.text === "string" ? job.text : "(no output)";
      out.classList.remove("hidden");
    }
    if (job.kind === "gate_check") renderDecision(job.decision, job);
    else if (job.kind === "netwatch_capture") renderCapture(job, title);
    else if (job.kind === "lora_calibrate") {
      const box = $("#findings-" + panel);
      box.replaceChildren(el("div", "summary", title));
      box.append(el("pre", "log", job.decision ? JSON.stringify(job.decision, null, 2) : (job.stderr || job.stdout_tail || "(no output)")));
      if (job.decision && job.stderr) box.append(el("div", "muted", job.stderr));
    } else {
      renderFindings(panel, job.findings, title);
      if (!job.findings.length && (job.stderr || job.stdout_tail)) {
        const pre = el("pre", "log", (job.stderr || "") + (job.stdout_tail || ""));
        $("#findings-" + panel).append(pre);
      }
    }
    if (job.kind === "channels") renderChannels(job.rows || []);
    if (job.kind === "netwatch_check") { nw.findings = job.findings || []; nwRenderRunners(); }
    if (["probe", "scan", "all", "audit", "nest", "netwatch_check", "project"].includes(job.kind)) {
      const hi = job.counts.high || 0;
      toast(job.kind + " done: " + hi + " high, " + (job.counts.medium || 0) + " medium", hi > 0);
    }
    refreshStatus();
    return true;
  }

  async function refreshJobs() {
    try {
      const {jobs} = await api("GET", "/api/jobs");
      const list = $("#jobs-list");
      list.replaceChildren();
      jobs.forEach(j => {
        const row = el("div", "job");
        row.append(el("span", "status-" + j.status, j.status));
        row.append(el("span", "", j.kind));
        const c = j.verdict || SEV.filter(s => j.counts[s]).map(s => j.counts[s] + " " + s).join(", ");
        row.append(el("span", "muted", new Date(j.started * 1000).toLocaleTimeString() + "  " + (c || j.error || "")));
        row.append(el("span", "muted", j.seconds + " s"));
        row.onclick = () => showJob(j.id);
        list.append(row);
      });
    } catch (e) { /* shown by status */ }
  }

  async function showJob(id) {
    try {
      const {job} = await api("GET", "/api/jobs/" + id);
      $("#job-detail").classList.remove("hidden");
      $("#job-title").textContent = job.kind + "  (" + job.status + ", " + job.seconds + " s)  " + job.argv.join(" ");
      if (job.decision) { $("#findings-job").replaceChildren(el("pre", "decision " + job.decision.verdict, JSON.stringify(job.decision, null, 2))); }
      else renderFindings("job", job.findings || [], "");
      $("#job-raw").textContent = (job.stderr || "") + (job.stdout_tail || "");
    } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- status
  function chip(text, cls) { return el("span", "chip " + cls, text); }

  async function refreshStatus() {
    let s;
    try { s = (await api("GET", "/api/status")); } catch (e) { $("#chips").replaceChildren(chip("server unreachable: " + e.message, "bad")); return; }
    lastStatus = s;
    $("#version").textContent = "v" + s.version;
    const chips = $("#chips");
    chips.replaceChildren();
    chips.append(chip(s.runner_up ? "runner up " + (s.runner_version || "") : "runner down", s.runner_up ? "ok" : "warn"));
    chips.append(chip(s.services.proxy.running ? "proxy on" : "proxy off", s.services.proxy.running ? "ok" : "off"));
    chips.append(chip(s.canary.planted ? s.canary.decoys + " decoys" : "no decoys", s.canary.planted ? "ok" : "off"));
    chips.append(chip(s.services.canary_watch.running ? "watch on" : "watch off", s.services.canary_watch.running ? "ok" : "off"));
    chips.append(chip(s.services.gate.running ? "gate on" : "gate off", s.services.gate.running ? "ok" : "off"));
    chips.append(chip(s.services.dns.running ? "dns on" : "dns off", s.services.dns.running ? "ok" : "off"));
    const nwOn = s.services.netwatch && s.services.netwatch.running;
    chips.append(chip(nwOn ? "net watch on" : "net watch off", nwOn ? "ok" : "off"));
    const RS = {off: ["rescan off", "off"], watching: ["watching store", "ok"], settling: ["store changed", "warn"],
                scanning: ["re-scanning", "warn"], clean: ["store clean", "ok"], findings: ["store: findings", "bad"],
                error: ["rescan failed", "warn"]};
    const rs = s.rescan || {state: "off"};
    const rc = RS[rs.state] || [rs.state, "off"];
    chips.append(chip(rc[0], rc[1]));
    renderRescan(rs);

    $("#runner-line").textContent = s.runner_up ? "reachable" : "not reachable";
    $("#runner-sub").textContent = s.runner + (s.runner_version ? "  version " + s.runner_version : "");
    $("#canary-line").textContent = s.canary.planted ? s.canary.decoys + " decoys, " + s.canary.values + " values" : "none planted";
    $("#canary-sub").textContent = s.canary.planted ? s.canary.root : "plant some in the Canaries tab";
    const st = $("#canary-state"); st.replaceChildren();
    if (s.canary.planted) {
      [["root", s.canary.root], ["planted", s.canary.created], ["decoys", s.canary.decoys], ["values", s.canary.values],
       ["honeypot port", s.canary.honeypot_port],
       ["read detection", s.canary.atime_reliable ? "yes (atime)" : "no: " + (s.canary.atime_note || "atime unreliable")]]
        .forEach(([k, v]) => st.append(el("div", "", k + ": " + v)));
    } else st.append(el("div", "muted", "no canary state"));

    const sv = $("#services-lines"); sv.replaceChildren();
    ["proxy", "canary_watch", "gate", "dns", "alert", "netwatch"].forEach(n => {
      const v = s.services[n];
      if (!v) return;
      sv.append(el("div", v.running ? "status-done" : "muted", n + ": " + (v.running ? "running (pid " + v.pid + ")" : "stopped")));
      const log = $("#log-" + n);
      if (log) log.textContent = (v.log || []).join("\n");
    });
    const last = $("#last-lines"); last.replaceChildren();
    const seen = new Set();
    (s.jobs || []).forEach(j => {
      if (seen.has(j.kind) || j.status === "running") return;
      seen.add(j.kind);
      const c = j.verdict || SEV.filter(x => j.counts[x]).map(x => j.counts[x] + " " + x).join(", ") || "clean";
      last.append(el("div", (j.counts.high || j.verdict === "deny" ? "sev-high" : j.counts.medium ? "sev-medium" : ""), j.kind + ": " + c));
    });
    if (!seen.size) last.append(el("div", "muted", "nothing run yet"));
    $("#proxy-token-file").textContent = s.proxy_token_file;
    $("#proxy-token-exists").textContent = s.proxy_token_exists ? "(exists)" : "(created on first start)";
    $("#token-file-hint").textContent = s.home + "/ui.token";
    $("#nw-timeline-path").textContent = s.home + "/netwatch.jsonl";
    if (!$("#proxy-upstream").value) $("#proxy-upstream").value = s.runner;
    if (!$("#plant-root").value && s.canary.planted) $("#plant-root").value = s.canary.root;
  }

  function renderRescan(rs) {
    const line = $("#rescan-line");
    if (!line) return;
    const when = t => t ? new Date(t * 1000).toLocaleTimeString() : "never";
    const c = rs.job && rs.job.counts ? SEV.filter(x => rs.job.counts[x]).map(x => rs.job.counts[x] + " " + x).join(", ") : "";
    line.textContent = {off: "off", watching: "watching", settling: "change seen, waiting for it to settle",
                        scanning: "re-scanning", clean: "last re-scan clean", findings: "last re-scan: " + c,
                        error: "last re-scan failed"}[rs.state] || rs.state;
    $("#rescan-sub").textContent = rs.state === "off" && !rs.dirs ? "started with --no-watch" :
      (rs.dirs || []).length + " folder(s), " + (rs.files || 0) + " files, every " + rs.interval + " s; last look " + when(rs.last_poll) +
      (rs.error ? "; " + rs.error : "");
    const box = $("#rescan-changes"); box.replaceChildren();
    if (rs.last_change) {
      box.append(el("div", "muted", rs.last_change.count + " change(s) at " + when(rs.last_change.when) + ":"));
      (rs.last_change.items || []).slice(0, 8).forEach(i => box.append(el("div", "", i.kind + " " + i.what + ": " + i.name)));
    }
    $("#rescan-toggle").textContent = rs.enabled ? "Pause" : "Resume";
    $("#rescan-toggle").dataset.on = rs.enabled ? "1" : "";
  }

  async function refreshModels() {
    try {
      const {models} = await api("GET", "/api/models");
      const sel = $("#probe-model"), base = $("#probe-base"), rec = $("#nest-receiver"), sen = $("#nest-sentinel");
      const keep = sel.value, keepB = base.value, keepR = rec.value, keepS = sen.value;
      sel.replaceChildren(); base.replaceChildren(new Option("none", ""));
      rec.replaceChildren(); sen.replaceChildren(new Option("same as receiver", ""));
      models.forEach(m => {
        const label = m.name + (m.parameter_size ? "  (" + m.parameter_size + ", " + (m.quantization || "") + ")" : "");
        sel.append(new Option(label, m.name)); base.append(new Option(label, m.name));
        rec.append(new Option(label, m.name)); sen.append(new Option(label, m.name));
      });
      if (keep) sel.value = keep;
      if (keepB) base.value = keepB;
      if (keepR) rec.value = keepR;
      if (keepS) sen.value = keepS;
      if (!models.length) sel.append(new Option("no models (runner down?)", ""));
    } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- Phase 7: channels benchmark
  function renderChannels(rows) {
    const box = $("#channels-result");
    if (!box) return;
    box.replaceChildren();
    if (!rows.length) { box.append(el("div", "muted", "no measurement rows (see Jobs for the raw output)")); return; }
    const t = el("table"); const hr = el("tr");
    ["channel", "without -> with", "unit", "control", "result"].forEach(h => hr.append(el("th", "", h)));
    const th = el("thead"); th.append(hr); t.append(th);
    const tb = el("tbody");
    rows.forEach(r => {
      const tr = el("tr");
      tr.append(el("td", "", r.channel), el("td", "", r.without + " -> " + r.with), el("td", "muted", r.unit),
                el("td", "muted", r.control), el("td", r.reduced ? "sev-info" : "sev-medium", r.reduced ? "reduced" : "NOT reduced"));
      tb.append(tr);
    });
    t.append(tb); box.append(t);
  }

  // ---------------------------------------------------------------- Network tab (netwatch)
  const nw = {prev: new Map(), first: new Map(), gone: [], findings: [], snap: null, busy: false,
              lastTs: 0, events: [], caps: null};
  const nwKey = c => [c.pid, c.proto, c.laddr, c.lport, c.raddr, c.rport].join("|");
  const isLoop = a => !a || a === "::1" || a === "localhost" || a.startsWith("127.") || a.startsWith("::ffff:127.");
  const hostport = (a, p) => !a ? "-" : (a.includes(":") ? "[" + a + "]" : a) + ":" + p;
  const fmtBytes = n => {
    if (n === null || n === undefined) return "-";
    const u = ["B", "K", "M", "G"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return Math.round(n) + u[i];
  };

  function nwSelection() {
    const pids = [], names = [];
    $("#nw-extra").value.split(",").map(x => x.trim()).filter(Boolean).forEach(x => {
      if (/^\d+$/.test(x)) pids.push(+x); else names.push(x);
    });
    return {pids, names, by_port: $("#nw-byport").checked};
  }

  function nwQuery() {
    const s = nwSelection(), q = [];
    s.pids.forEach(p => q.push("pid=" + encodeURIComponent(p)));
    s.names.forEach(n => q.push("name=" + encodeURIComponent(n)));
    if (s.by_port) q.push("by_port=1");
    return q.length ? "?" + q.join("&") : "";
  }

  function nwLevelFor(pid) {
    const tag = "(pid " + pid + ")";
    const sev = new Set(nw.findings.filter(f => String(f.target || "").endsWith(tag)).map(f => f.severity));
    return sev.has("high") ? "bad" : sev.has("medium") ? "warn" : "ok";
  }

  function nwRenderRunners() {
    const box = $("#nw-runners");
    if (!box || !nw.snap) return;
    box.replaceChildren();
    (nw.snap.runners || []).forEach(r => {
      const b = r.bytes ? "  in " + fmtBytes(r.bytes[0]) + " out " + fmtBytes(r.bytes[1]) : "";
      box.append(chip(r.name + "  pid " + r.pid + "  " + r.conns.length + " socket(s)" + b, nwLevelFor(r.pid)));
    });
    if (!(nw.snap.runners || []).length) box.append(chip("no runner found", "off"));
  }

  function nwRow(c, cls, now) {
    const tr = el("tr", cls);
    const wide = (c.kind === "listen" && !isLoop(c.laddr)) || (c.raddr && !isLoop(c.raddr));
    const local = el("td", "", hostport(c.laddr, c.lport));
    const remote = el("td", "", c.raddr ? hostport(c.raddr, c.rport) : "-");
    if (wide) (c.kind === "listen" ? local : remote).append(el("span", "badge", "not loopback"));
    const age = nw.first.has(nwKey(c)) ? Math.round((now - nw.first.get(nwKey(c))) / 1000) + " s" : "-";
    tr.append(el("td", "", c.proto), el("td", "", c.kind), local, remote, el("td", "", c.state),
              el("td", "", fmtBytes(c.bytes_in)), el("td", "", fmtBytes(c.bytes_out)), el("td", "muted", age));
    return tr;
  }

  function nwRenderTable() {
    const box = $("#nw-table");
    const s = nw.snap;
    if (!box || !s) return;
    const now = Date.now();
    const cur = new Map();
    (s.runners || []).forEach(r => r.conns.forEach(c => cur.set(nwKey(c), c)));
    cur.forEach((c, k) => { if (!nw.first.has(k)) nw.first.set(k, now); });
    const gone = [];
    nw.prev.forEach((c, k) => { if (!cur.has(k)) { gone.push(c); nw.first.delete(k); } });
    const fresh = new Set(nw.prev.size ? [...cur.keys()].filter(k => !nw.prev.has(k)) : []);
    box.replaceChildren();
    (s.runners || []).forEach(r => {
      const sec = el("div", "nw-runner");
      sec.append(el("h4", "", r.name + "  (pid " + r.pid + ")"));
      const t = el("table", "nw-table"); const hr = el("tr");
      ["proto", "kind", "local", "remote", "state", "in", "out", "age"].forEach(h => hr.append(el("th", "", h)));
      const th = el("thead"); th.append(hr); t.append(th);
      const tb = el("tbody");
      r.conns.forEach(c => tb.append(nwRow(c, fresh.has(nwKey(c)) ? "nw-new" : "", now)));
      gone.filter(c => c.pid === r.pid).forEach(c => tb.append(nwRow(c, "nw-gone", now)));   // fades for one cycle
      if (!tb.children.length) { const tr = el("tr"); const td = el("td", "muted", "no sockets"); td.colSpan = 8; tr.append(td); tb.append(tr); }
      t.append(tb); sec.append(t); box.append(sec);
    });
    nw.prev = cur;
    $("#nw-meta").textContent = "as of " + new Date(s.time).toLocaleTimeString() + " via " + s.source +
      (s.bytes_source ? "; bytes from " + s.bytes_source : "") + ((s.notes || []).length ? "; " + s.notes.join("; ") : "");
  }

  async function nwRefresh() {
    if (nw.busy) return;
    nw.busy = true;
    try {
      const {snapshot} = await api("GET", "/api/netwatch/snapshot" + nwQuery());
      nw.snap = snapshot;
      nwRenderRunners();
      nwRenderTable();
      if ($("#nw-timeline-box").open) await nwEvents();
    } catch (e) { $("#nw-meta").textContent = "could not read sockets: " + e.message; }
    finally { nw.busy = false; }
  }

  async function nwEvents() {
    const {events} = await api("GET", "/api/netwatch/events?limit=200" + (nw.lastTs ? "&since=" + encodeURIComponent(nw.lastTs + 0.001) : ""));
    events.forEach(e => { nw.events.push(e); nw.lastTs = Math.max(nw.lastTs, e.ts || 0); });
    nw.events = nw.events.slice(-200);
    const box = $("#nw-timeline");
    box.replaceChildren();
    if (!nw.events.length) { box.append(el("div", "muted", "no events yet: start the watch")); return; }
    const t = el("table", "nw-table"); const tb = el("tbody");
    nw.events.slice().reverse().forEach(e => {
      const tr = el("tr");
      tr.append(el("td", "muted", String(e.time || "").slice(11, 23)), el("td", "", e.event + (e.initial ? " (first look)" : "")),
                el("td", "", (e.process || "") + " [" + e.pid + "]"), el("td", "", e.proto + " " + hostport(e.laddr, e.lport)),
                el("td", "", e.raddr ? hostport(e.raddr, e.rport) : "-"),
                el("td", "", (e.state || "") + (e.duration !== undefined && e.duration !== null ? "  " + e.duration + " s" : "")));
      tb.append(tr);
    });
    t.append(tb); box.append(t);
  }

  async function nwCapabilities() {
    try {
      const {capabilities: c} = await api("GET", "/api/netwatch/capabilities");
      nw.caps = c;
      $("#nw-caps").textContent = "platform " + c.platform + "; capture tool: " + (c.tools.length ? c.tools.join(", ") : "none found") +
        "; running as admin: " + (c.admin ? "yes" : "no") + "; byte counters: " + c.bytes;
      $("#nw-cap-btn").disabled = !c.tools.length;
      $("#nw-cap-btn").title = c.tools.length ? "Run python -m llmguard netwatch capture --json" : "No tcpdump or tshark found (see the note above)";
    } catch (e) { $("#nw-caps").textContent = e.message; }
  }

  function renderCapture(job, title) {
    const box = $("#nw-cap-result");
    box.replaceChildren(el("div", "muted", title));
    const r = job.decision;
    if (!r) { box.append(el("pre", "log", job.stderr || job.stdout_tail || "(no output)")); return; }
    if (!r.ok) box.append(el("div", "sev-medium", "capture failed: " + (r.error || "unknown error")));
    else {
      box.append(el("div", "", "file: " + r.pcap + (r.packets !== undefined ? "  (" + r.packets + " packets)" : "")));
      if (r.payload) box.append(el("div", "warnline", "contents kept: this file holds prompts and replies in plain text; keep it private"));
      if (r.summary) box.append(el("div", "muted", "summary: " + r.summary));
    }
    (r.notes || []).forEach(n => box.append(el("div", "muted", "note: " + n)));
    const flows = job.flows || [];
    if (flows.length) {
      const t = el("table", "nw-table"); const hr = el("tr");
      ["proto", "from", "to", "packets", "bytes"].forEach(h => hr.append(el("th", "", h)));
      const th = el("thead"); th.append(hr); t.append(th);
      const tb = el("tbody");
      flows.forEach(f => {
        const tr = el("tr");
        tr.append(el("td", "", f.proto), el("td", "", hostport(f.src, f.sport)), el("td", "", hostport(f.dst, f.dport)),
                  el("td", "", String(f.packets)), el("td", "", fmtBytes(f.bytes)));
        tb.append(tr);
      });
      t.append(tb); box.append(t);
    }
  }

  // ---------------------------------------------------------------- services
  function serviceOpts(name) {
    if (name === "proxy") return {port: +$("#proxy-port").value, upstream: $("#proxy-upstream").value, rate_limit: +$("#proxy-rate").value,
      canonicalise: $("#proxy-canon").checked, paraphrase: $("#proxy-para").value.trim(), paraphrase_cpu: $("#proxy-para-cpu").checked,
      paraphrase_fail: $("#proxy-para-fail").value, paraphrase_timeout: +$("#proxy-para-timeout").value,
      pace_ms: +$("#proxy-pace").value || 0, pace_first_ms: $("#proxy-pace").value ? (+$("#proxy-pace-first").value || 0) : 0};
    if (name === "netwatch") return Object.assign({interval: +$("#nw-interval").value || 2}, nwSelection());
    if (name === "canary_watch") return {interval: +$("#watch-interval").value, honeypot: $("#watch-honeypot").checked, honeypot_port: +$("#plant-port").value,
      dns: $("#watch-dns").checked, dns_port: +$("#watch-dns-port").value, alert_url: $("#watch-alert-url").value.trim()};
    if (name === "dns") return {port: +$("#dns-port").value, allow: $("#dns-allow").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean),
      bind: $("#dns-bind").value.trim(), allow_lan: $("#dns-allow-lan").checked};
    if (name === "alert") return {port: +$("#alert-port").value};
    if (name === "gate") return {port: +$("#gate-port").value, policy: $("#gate-policy").value ? [$("#gate-policy").value] : []};
    return {};
  }

  // ---------------------------------------------------------------- job arguments
  function jobArgs(kind) {
    if (kind === "all") return {online: $("#all-online").checked};
    if (kind === "audit") return {online: $("#audit-online").checked, escape_test: $("#audit-escape").checked,
                                  no_sidechannel: $("#audit-no-sidechannel").checked};
    if (kind === "channels") return {pace_ms: +$("#channels-pace").value || 60};
    if (kind === "scan") return {paths: $("#scan-paths").value, hash: $("#scan-hash").checked, verify: $("#scan-verify").checked,
                                 record: $("#scan-record").checked, fix_template: $("#scan-fix").checked,
                                 lora_threshold: $("#lora-threshold").value === "" ? "" : +$("#lora-threshold").value,
                                 no_lora: $("#lora-off").checked};
    if (kind === "project") return {paths: $("#project-home").checked ? "" : $("#project-paths").value, home: $("#project-home").checked};
    if (kind === "lora_calibrate") return {paths: $("#lora-cal-paths").value};
    if (kind === "nest") return {receiver: $("#nest-receiver").value, sentinel: $("#nest-sentinel").value, budget: +$("#nest-budget").value,
                                 schemes: $$("#nest-schemes input:checked").map(i => i.value), all_runs: $("#nest-all").checked};
    if (kind === "probe") return {model: $("#probe-model").value, base: $("#probe-base").value, budget: +$("#probe-budget").value,
                                  think: $("#probe-think").checked, only: $$("#probe-cats input:checked").map(i => i.value),
                                  dates: $("#probe-dates").value.trim(), turns: +$("#probe-turns").value,
                                  canary: $("#probe-canary").checked, record: $("#probe-record").checked,
                                  logprobs: $("#probe-logprobs").checked, top_k: +$("#probe-topk").value,
                                  baseline_save: $("#probe-bl-save").checked, baseline: $("#probe-bl").checked,
                                  kl_positions: +$("#probe-klpos").value, save: $("#probe-save").checked};
    if (kind === "canary_scan") return {paths: $("#canary-scan-paths").value};
    if (kind === "gate_check") {
      let call;
      try { call = JSON.parse($("#gate-call").value); } catch (e) { throw new Error("the call is not valid JSON"); }
      return {call, policy: $("#gate-policy").value ? [$("#gate-policy").value] : [],
              model: $("#gate-model").value.trim(), session: $("#gate-session").value.trim()};
    }
    if (kind === "gate_output") return {text: $("#gate-output-text").value};
    if (kind === "provenance_export") return {include_warn: $("#export-warn").checked, transcripts: $("#export-transcripts").value};
    if (kind === "gate_sanitize") return {text: $("#gate-sanitize-text").value, inert_links: $("#gate-sanitize-inert").checked,
                                          policy: $("#gate-policy").value ? [$("#gate-policy").value] : []};
    return {};
  }

  // ---------------------------------------------------------------- wiring
  function boot() {
    loadToken();
    $$("#tabs button").forEach(b => b.onclick = () => {
      $$("#tabs button").forEach(x => x.classList.toggle("active", x === b));
      $$("section[data-tab]").forEach(s => s.classList.toggle("hidden", s.dataset.tab !== b.dataset.tab));
      if (b.dataset.tab === "probe" && !$("#probe-model").options.length) refreshModels();
      if (b.dataset.tab === "jobs") refreshJobs();
      if (b.dataset.tab === "network") { nwRefresh(); if (!nw.caps) nwCapabilities(); }
    });
    // ---- Network tab
    $("#nw-refresh").onclick = nwRefresh;
    $("#nw-timeline-box").addEventListener("toggle", () => { if ($("#nw-timeline-box").open) nwEvents().catch(e => toast(e.message, true)); });
    $("#nw-check").onclick = async () => {
      try {
        const {job} = await api("POST", "/api/netwatch/check", nwSelection());
        watching.set(job.id, "network");
        $("#findings-network").replaceChildren(el("div", "summary", "netwatch check running..."));
      } catch (e) { toast(e.message, true); }
    };
    $("#nw-cap-payload").onchange = () => {
      $("#nw-cap-payload-warn").classList.toggle("hidden", !$("#nw-cap-payload").checked);
      $("#nw-cap-btn").textContent = $("#nw-cap-payload").checked ? "Capture with contents" : "Capture headers";
    };
    $("#nw-cap-btn").onclick = async () => {
      const payload = $("#nw-cap-payload").checked;
      if (payload && !confirm("Keep packet CONTENTS? The file will hold your prompts, the model's replies and anything " +
                              "else the runner sends, in plain text. Only continue if you need it, and delete it afterwards.")) return;
      try {
        const body = Object.assign({duration: +$("#nw-cap-duration").value || 30, payload}, nwSelection());
        const {job} = await api("POST", "/api/netwatch/capture", body);
        watching.set(job.id, "network");
        $("#nw-cap-result").replaceChildren(el("div", "muted", "capturing for " + body.duration + " s..."));
      } catch (e) { toast(e.message, true); }
    };
    $("#proxy-pace").oninput = () => { $("#proxy-pace-first").disabled = !(+$("#proxy-pace").value > 0); };
    setInterval(() => {
      const tab = $("section[data-tab=network]");
      if (tab && !tab.classList.contains("hidden") && $("#nw-live").checked) nwRefresh();
    }, 2000);
    $$("[data-run]").forEach(b => b.onclick = () => {
      try { runJob(b.dataset.run, jobArgs(b.dataset.run)); } catch (e) { toast(e.message, true); }
    });
    $$("[data-svc-start]").forEach(b => b.onclick = async () => {
      try { await api("POST", "/api/services/" + b.dataset.svcStart + "/start", {opts: serviceOpts(b.dataset.svcStart)}); toast(b.dataset.svcStart + " started"); setTimeout(refreshStatus, 800); }
      catch (e) { toast(e.message, true); }
    });
    $$("[data-svc-stop]").forEach(b => b.onclick = async () => {
      try { await api("POST", "/api/services/" + b.dataset.svcStop + "/stop", {}); toast(b.dataset.svcStop + " stopped"); refreshStatus(); }
      catch (e) { toast(e.message, true); }
    });
    $("#canary-plant").onclick = () => {
      const root = $("#plant-root").value.trim();
      if (!root) return toast("give a folder to plant in", true);
      const force = $("#plant-force").checked;
      if (force && !confirm("Overwrite existing decoys under " + root + "?")) return;
      runJob("canary_plant", {root: [root], honeypot_port: +$("#plant-port").value, force, realistic: $("#plant-realistic").checked});
    };
    $("#canary-remove").onclick = () => {
      if (!confirm("Delete the planted decoy files and the canary state?")) return;
      runJob("canary_remove", {});
    };
    $("#probe-refresh").onclick = refreshModels;
    $("#approve-btn").onclick = async () => {
      try {
        const r = await api("POST", "/api/proxy/approve", {note: "ui"});
        $("#approve-header").textContent = r.header;
        $("#approve-code").textContent = r.code;        // shown once; never stored or logged
        $("#approve-box").classList.remove("hidden");
        clearTimeout(boot.approveTimer);
        boot.approveTimer = setTimeout(() => { $("#approve-code").textContent = ""; $("#approve-box").classList.add("hidden"); }, 120000);
      } catch (e) { toast(e.message, true); }
    };
    $("#approve-copy").onclick = async () => {
      try { await navigator.clipboard.writeText($("#approve-code").textContent); toast("code copied"); }
      catch (e) { toast("copy failed; select the code by hand", true); }
    };
    $("#rescan-now").onclick = async () => {
      try { const r = await api("POST", "/api/rescan/now", {}); watching.set(r.job.id, "scan"); renderRescan(r.rescan); toast("re-scan started"); refreshStatus(); }
      catch (e) { toast(e.message, true); }
    };
    $("#rescan-toggle").onclick = async () => {
      try { const r = await api("POST", "/api/rescan", {enabled: !$("#rescan-toggle").dataset.on}); renderRescan(r.rescan); refreshStatus(); }
      catch (e) { toast(e.message, true); }
    };
    $("#token-save").onclick = () => {
      token = $("#token-input").value.trim();
      try { sessionStorage.setItem("llmguard_token", token); } catch (e) { /* ignore */ }
      $("#auth").classList.add("hidden");
      refreshStatus();
    };
    api("GET", "/api/kinds").then(k => {
      const box = $("#probe-cats");
      box.append(el("span", "muted", "categories (none = all):"));
      k.probe_categories.forEach(c => {
        const l = el("label", "inline"); const i = el("input"); i.type = "checkbox"; i.value = c;
        l.append(i, document.createTextNode(" " + c)); box.append(l);
      });
      const nb = $("#nest-schemes");
      nb.append(el("span", "muted", "schemes (none = all but capitals):"));
      (k.nest_schemes || []).forEach(c => {
        const l = el("label", "inline"); const i = el("input"); i.type = "checkbox"; i.value = c;
        l.append(i, document.createTextNode(" " + c)); nb.append(l);
      });
    }).catch(() => {});
    refreshStatus();
    setInterval(async () => {
      for (const [id, panel] of Array.from(watching)) {
        try { await finishJob(id, panel); } catch (e) { watching.delete(id); toast(e.message, true); }
      }
      if (watching.size || lastStatus === null || Object.values(lastStatus.services).some(v => v.running)) refreshStatus();
    }, 1500);
    setInterval(refreshStatus, 10000);
  }
  document.addEventListener("DOMContentLoaded", boot);
})();
