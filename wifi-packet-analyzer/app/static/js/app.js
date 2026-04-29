// PCAP.SCAN - frontend logic
const $ = (id) => document.getElementById(id);

const dropZone   = $("drop-zone");
const fileInput  = $("file-input");
const fileMeta   = $("file-meta");
const analyzeBtn = $("analyze-btn");
const results    = $("results");
const loader     = $("loader");
const loaderText = $("loader-text");
const statusText = $("status-text");

let selectedFile = null;
let lastReport   = null;

// ===== File pick =====
dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", (e) => handleFile(e.target.files[0]));

["dragenter", "dragover"].forEach((evt) =>
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.add("drag");
  })
);
["dragleave", "drop"].forEach((evt) =>
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag");
  })
);
dropZone.addEventListener("drop", (e) => handleFile(e.dataTransfer.files[0]));

function handleFile(file) {
  if (!file) return;
  selectedFile = file;
  const sizeKb = (file.size / 1024).toFixed(1);
  fileMeta.textContent = `${file.name} · ${sizeKb} KB`;
  analyzeBtn.disabled = false;
  setStatus("FILE LOADED");
}

function setStatus(msg) {
  statusText.textContent = msg;
}

// ===== Analyze =====
let _analyzeAbort = null;

analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;
  showLoader("PARSING CAPTURE...");
  setStatus("ANALYZING");

  _analyzeAbort = new AbortController();
  const timeoutId = setTimeout(() => _analyzeAbort.abort(), 300000); // 5-min timeout

  try {
    const fd = new FormData();
    fd.append("file", selectedFile);
    const res = await fetch("/api/analyze", {
      method: "POST",
      body: fd,
      signal: _analyzeAbort.signal,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Analysis failed");

    lastReport = data;
    renderReport(data);
    results.hidden = false;
    setStatus("ANALYSIS COMPLETE");
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    if (err.name === "AbortError") {
      alert("Analysis cancelled or timed out. Try a smaller PCAP file.");
    } else {
      alert("Error: " + err.message);
    }
    setStatus("ERROR");
  } finally {
    clearTimeout(timeoutId);
    _analyzeAbort = null;
    hideLoader();
  }
});

// ===== Render =====
function renderReport(d) {
  // Stats
  const stats = d.stats;
  $("stats-grid").innerHTML = [
    statCard("PACKETS", stats.total_packets, ""),
    statCard("DURATION", stats.duration_seconds, "sec"),
    statCard("UNIQUE SRC IPS", stats.unique_src_ips, ""),
    statCard("UNIQUE SRC MACS", stats.unique_src_macs, ""),
    statCard("UNIQUE DST IPS", stats.unique_dst_ips, ""),
    statCard("DEAUTH FRAMES", d.wifi_summary.deauth_frames, ""),
  ].join("");

  // Threats
  const threats = d.threats || [];
  $("threat-count").textContent = threats.length;
  $("threats-list").innerHTML = threats
    .map(
      (t) => `
    <div class="threat">
      <div class="threat-bar bar-${t.severity}"></div>
      <div class="threat-content">
        <h3>${escape(t.name)}</h3>
        <p>${escape(t.description)}</p>
        ${
          t.evidence && Object.keys(t.evidence).length
            ? `<details><summary>VIEW EVIDENCE</summary><pre>${escape(
                JSON.stringify(t.evidence, null, 2)
              )}</pre></details>`
            : ""
        }
      </div>
      <div class="threat-sev sev-${t.severity}">${t.severity.toUpperCase()}</div>
    </div>`
    )
    .join("");

  // Protocols
  const proto = d.protocols || {};
  const total = Object.values(proto).reduce((a, b) => a + b, 0) || 1;
  $("proto-bars").innerHTML = Object.entries(proto)
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => {
      const pct = ((count / total) * 100).toFixed(1);
      return `
      <div class="proto-row">
        <div class="name">${escape(name)}</div>
        <div class="bar-wrap"><div class="bar-fill" style="width:${pct}%"></div></div>
        <div class="count">${count}</div>
      </div>`;
    })
    .join("");

  // Top talkers
  const talkers = d.top_talkers || {};
  $("top-talkers").innerHTML = `
    ${talkerGroup("SOURCE IPS", talkers.src_ips)}
    ${talkerGroup("DEST PORTS", talkers.dst_ports)}
  `;

  // Timeline
  const tl = d.timeline || [];
  const max = Math.max(...tl.map((p) => p.count), 1);
  $("timeline").innerHTML = tl
    .map(
      (p) =>
        `<div class="bar" style="height:${
          (p.count / max) * 100
        }%" title="t=${p.t}s · ${p.count} pkts"></div>`
    )
    .join("");

  // Reset AI summary box
  $("ai-summary").innerHTML =
    '<span class="ai-placeholder">// click GENERATE to invoke Hugging Face summarizer</span>';
}

function statCard(label, value, unit) {
  return `<div class="stat">
    <div class="stat-label">${label}</div>
    <div class="stat-value">${value ?? "0"}</div>
    <div class="stat-unit">${unit}</div>
  </div>`;
}

function talkerGroup(title, list) {
  if (!list || !list.length) return "";
  return `<div class="talker-group">
    <h4>${title}</h4>
    ${list
      .slice(0, 5)
      .map(
        (row) =>
          `<div class="talker-row"><span class="id">${escape(
            String(row[0])
          )}</span><span class="cnt">${row[1]}</span></div>`
      )
      .join("")}
  </div>`;
}

function escape(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

// ===== AI summary =====
$("summarize-btn").addEventListener("click", async () => {
  if (!lastReport) return;
  const btn = $("summarize-btn");
  btn.disabled = true;
  btn.textContent = "PROCESSING...";
  $("ai-summary").innerHTML =
    '<span class="ai-placeholder">// loading transformer model — first run downloads weights, please wait...</span>';

  try {
    const res = await fetch("/api/summarize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        threats: lastReport.threats,
        stats: lastReport.stats,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Summarization failed");
    $("ai-summary").textContent = data.summary;
  } catch (err) {
    $("ai-summary").innerHTML =
      `<span class="ai-placeholder" style="color:var(--crit)">// ${escape(
        err.message
      )}</span>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "GENERATE";
  }
});

function showLoader(msg) {
  loaderText.textContent = msg;
  loader.hidden = false;
  loader.style.display = "flex";
}
function hideLoader() {
  loader.hidden = true;
  loader.style.display = "none";
}

$("loader-cancel").addEventListener("click", () => {
  hideLoader();              // immediately close the modal
  setStatus("CANCELLED");
  if (_analyzeAbort) _analyzeAbort.abort();
});

// ===== Live Capture =====
let _livePoller = null;

async function loadInterfaces() {
  try {
    const res = await fetch("/api/interfaces");
    const data = await res.json();
    const sel = $("iface-select");
    const ifaces = data.interfaces || [];
    if (!ifaces.length) {
      sel.innerHTML = '<option value="">— no capturable interfaces found —</option>';
      if (data.npcap_hint) {
        $("live-note").innerHTML =
          `// <span style="color:var(--crit)">No interfaces detected.</span> ` +
          `Install <a href="https://npcap.com" target="_blank" rel="noopener">Npcap</a> ` +
          `and restart the server <b>as Administrator</b>.`;
      }
      return;
    }
    sel.innerHTML = ifaces
      .map(
        (i) =>
          `<option value="${escape(i.id)}">${escape(i.name)}${
            i.ip ? " · " + escape(i.ip) : ""
          }</option>`
      )
      .join("");
  } catch {
    $("iface-select").innerHTML = '<option value="">— could not load —</option>';
  }
}

loadInterfaces();

$("live-start-btn").addEventListener("click", async () => {
  const iface = $("iface-select").value;
  if (!iface) { alert("Select a network interface first."); return; }

  try {
    const res = await fetch("/api/live-capture/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ iface }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to start capture");

    $("live-badge").textContent = "CAPTURING";
    $("live-badge").classList.add("badge-live");
    $("live-start-btn").disabled = true;
    $("live-stop-btn").disabled = false;
    $("iface-select").disabled = true;
    $("live-stats").hidden = false;
    $("live-protocols").hidden = false;
    $("live-note").hidden = true;
    setStatus("LIVE CAPTURE");

    _livePoller = setInterval(pollLive, 2000);
  } catch (err) {
    alert("Error: " + err.message);
  }
});

$("live-stop-btn").addEventListener("click", async () => {
  clearInterval(_livePoller);
  _livePoller = null;

  try {
    showLoader("ANALYZING CAPTURE...");
    const res = await fetch("/api/live-capture/stop", { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Stop failed");

    lastReport = data;
    renderReport(data);
    results.hidden = false;
    setStatus("ANALYSIS COMPLETE");
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    alert("Error stopping capture: " + err.message);
    setStatus("ERROR");
  } finally {
    hideLoader();
    $("live-badge").textContent = "OFFLINE";
    $("live-badge").classList.remove("badge-live");
    $("live-start-btn").disabled = false;
    $("live-stop-btn").disabled = true;
    $("iface-select").disabled = false;
    $("live-note").hidden = false;
  }
});

async function pollLive() {
  try {
    const res = await fetch("/api/live-capture/poll");
    if (!res.ok) return;
    const d = await res.json();

    // If the capture thread died with an error, surface it
    if (d.error) {
      clearInterval(_livePoller);
      _livePoller = null;
      $("live-badge").textContent = "ERROR";
      $("live-badge").classList.remove("badge-live");
      $("live-start-btn").disabled = false;
      $("live-stop-btn").disabled = true;
      $("iface-select").disabled = false;
      $("live-note").hidden = false;
      $("live-note").innerHTML =
        `<span style="color:var(--crit)">// Capture error: ${escape(d.error)}</span><br>` +
        `<span>// Try selecting a different interface or run the server as Administrator.</span>`;
      setStatus("ERROR");
      return;
    }

    $("ls-packets").textContent = d.packet_count ?? 0;
    $("ls-duration").textContent = (d.duration_seconds ?? 0) + "s";
    $("ls-ips").textContent = d.unique_src_ips ?? 0;
    $("ls-deauth").textContent = d.deauth_frames ?? 0;

    const protos = d.protocols || {};
    const total = Object.values(protos).reduce((a, b) => a + b, 0) || 1;
    $("live-proto-bars").innerHTML = Object.entries(protos)
      .sort((a, b) => b[1] - a[1])
      .map(([name, count]) => {
        const pct = ((count / total) * 100).toFixed(1);
        return `<div class="proto-row">
          <div class="name">${escape(name)}</div>
          <div class="bar-wrap"><div class="bar-fill" style="width:${pct}%"></div></div>
          <div class="count">${count}</div>
        </div>`;
      })
      .join("");
  } catch {
    // transient network error — keep polling
  }
}
