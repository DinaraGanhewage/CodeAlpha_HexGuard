/* HexGuard Live Monitor WebSocket & Telemetry Controller */

(function () {
  document.addEventListener("DOMContentLoaded", () => {
    const startBtn = document.getElementById("hgMonStartBtn");
    if (!startBtn) return;

    const projSel = document.getElementById("hgMonitorProjectSelect");
    const dirInput = document.getElementById("hgMonitorDirInput");
    const errBox = document.getElementById("hgMonitorError");

    if (projSel && dirInput) {
      projSel.addEventListener("change", () => {
        const opt = projSel.options[projSel.selectedIndex];
        const path = opt?.getAttribute("data-path");
        if (path) dirInput.value = path;
      });
    }

    function showError(msg) {
      if (!errBox) return;
      errBox.textContent = msg;
      errBox.classList.remove("hg-hidden");
    }

    function clearError() {
      if (errBox) errBox.classList.add("hg-hidden");
    }

    function renderStatus(status) {
      const badge = document.getElementById("hgMonitorStateBadge");
      if (badge) {
        badge.textContent = (status.state || "idle").toUpperCase();
        badge.className = "hg-badge " + (
          status.state === "monitoring" ? "hg-status-ok" :
          status.state === "paused" ? "hg-sev-medium" : "hg-status-muted"
        );
      }
      const curFile = document.getElementById("hgMonCurrentFile");
      const actScan = document.getElementById("hgMonActiveScanner");
      const scanned = document.getElementById("hgMonScannedCount");
      const rem = document.getElementById("hgMonRemainingCount");
      if (curFile) curFile.textContent = status.current_file || (status.state === "monitoring" ? "Watching for changes..." : "Idle");
      if (actScan) actScan.textContent = status.active_scanner || status.directory || "Waiting";
      if (scanned) scanned.textContent = String(status.files_scanned || 0);
      if (rem) rem.textContent = String(status.files_remaining || 0);

      const sc = status.severity_counts || {};
      const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val || 0); };
      setTxt("hgMonCrit", sc.Critical);
      setTxt("hgMonHigh", sc.High);
      setTxt("hgMonMed", sc.Medium);
      setTxt("hgMonLow", sc.Low);

      const esc = window.HexGuardUI.escapeHtml;
      const evBody = document.getElementById("hgMonEventsBody");
      if (evBody && Array.isArray(status.recent_events)) {
        evBody.innerHTML = status.recent_events.length
          ? status.recent_events.map((ev) =>
              `<tr>
                <td><span class="hg-badge hg-status-accent">${esc(ev.event_type)}</span></td>
                <td class="mono" style="font-size:12px;">${esc(ev.file_path)}</td>
                <td>${esc(ev.language)}</td>
                <td style="font-size:12px;">${esc(ev.scanner)}</td>
                <td>${Number(ev.findings_count || 0)}</td>
              </tr>`
            ).join("")
          : '<tr><td colspan="5" style="color:var(--text-secondary);">Waiting for file save events...</td></tr>';
      }

      const fBody = document.getElementById("hgMonFindingsBody");
      if (fBody && Array.isArray(status.recent_findings)) {
        fBody.innerHTML = status.recent_findings.length
          ? status.recent_findings.map((f) =>
              `<tr>
                <td><span class="hg-badge hg-sev-${esc(String(f.severity).toLowerCase())}">${esc(f.severity)}</span></td>
                <td><a href="/findings/${Number(f.id)}"><strong>${esc(f.title)}</strong></a></td>
                <td class="mono" style="font-size:12px;">${esc(f.file_path)}:${Number(f.line_start)}</td>
                <td class="mono" style="font-size:12px;">${esc(f.cwe_id || "-")}</td>
              </tr>`
            ).join("")
          : '<tr><td colspan="4" style="color:var(--text-secondary);">No findings detected in this session.</td></tr>';
      }
    }

    async function postControl(url, bodyObj) {
      clearError();
      try {
        const resp = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(bodyObj || {}),
        });
        const data = await resp.json();
        if (!resp.ok) return showError(data.error || "Monitor request failed.");
        renderStatus(data);
      } catch (err) {
        showError(String(err));
      }
    }

    startBtn.addEventListener("click", () => {
      postControl("/api/monitor/start", {
        project_id: projSel.value || null,
        directory: dirInput.value.trim(),
      });
    });
    document.getElementById("hgMonPauseBtn")?.addEventListener("click", () => postControl("/api/monitor/pause"));
    document.getElementById("hgMonResumeBtn")?.addEventListener("click", () => postControl("/api/monitor/resume"));
    document.getElementById("hgMonStopBtn")?.addEventListener("click", () => postControl("/api/monitor/stop"));

    if (typeof io !== "undefined") {
      try {
        const socket = io();
        socket.on("monitor_status", renderStatus);
        socket.on("monitor_file_event", () => {
          fetch("/api/monitor/status").then((r) => r.json()).then(renderStatus).catch(() => {});
        });
      } catch (_) {}
    }

    setInterval(() => {
      fetch("/api/monitor/status").then((r) => r.json()).then(renderStatus).catch(() => {});
    }, 2500);
  });
})();
