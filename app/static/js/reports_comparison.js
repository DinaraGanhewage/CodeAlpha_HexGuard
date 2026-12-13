/* HexGuard Phase 9 JS: Scan History Re-run, Comparison Engine UI, and Reports Builder */

(function () {
  "use strict";

  async function postJson(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || "Operation failed");
    }
    return data;
  }

  function showMsg(elId, msg, isError) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.classList.remove("hg-hidden", "hg-alert-error", "hg-alert-info");
    el.classList.add(isError ? "hg-alert-error" : "hg-alert-info");
    el.textContent = msg;
  }

  function initHistoryRerun() {
    document.querySelectorAll(".hg-rerun-scan-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const scanCode = btn.dataset.scanCode;
        btn.disabled = true;
        try {
          const data = await postJson(`/api/history/${scanCode}/rerun`, { background: false });
          showMsg("hgHistoryAlert", `Re-executed configuration as ${data.scan_code} (${data.status}).`, false);
          window.setTimeout(() => {
            window.location.href = data.detail_url;
          }, 600);
        } catch (err) {
          showMsg("hgHistoryAlert", err.message, true);
          btn.disabled = false;
        }
      });
    });
  }

  function initComparisonPage() {
    const exportBtn = document.getElementById("hgExportCompareReportBtn");
    if (!exportBtn) return;

    exportBtn.addEventListener("click", async () => {
      const baseId = exportBtn.dataset.baselineId;
      const targetId = exportBtn.dataset.targetId;
      const fmtSel = document.getElementById("hgCompareExportFmt");
      const fmt = fmtSel ? fmtSel.value : "pdf";
      exportBtn.disabled = true;
      try {
        const data = await postJson("/api/reports/generate", {
          scope: "comparison",
          report_format: fmt,
          baseline_scan_id: baseId,
          target_scan_id: targetId,
        });
        showMsg("hgCompareAlert", `Generated ${data.report_code} (${data.report_format.toUpperCase()}). Starting download...`, false);
        window.location.href = data.download_url;
      } catch (err) {
        showMsg("hgCompareAlert", err.message, true);
      } finally {
        exportBtn.disabled = false;
      }
    });
  }

  function initReportsBuilder() {
    const form = document.getElementById("hgReportBuilderForm");
    if (!form) return;

    const scopeSel = document.getElementById("hgRptScope");
    const scanWrap = document.getElementById("hgRptScanWrap");
    const compWrap = document.getElementById("hgRptCompWrap");
    const filterWrap = document.getElementById("hgRptFilterWrap");

    function updateVisibility() {
      const scope = scopeSel ? scopeSel.value : "scan";
      if (scanWrap) scanWrap.classList.toggle("hg-hidden", scope !== "scan" && scope !== "sbom");
      if (compWrap) compWrap.classList.toggle("hg-hidden", scope !== "comparison");
      if (filterWrap) filterWrap.classList.toggle("hg-hidden", scope !== "filtered");
    }

    if (scopeSel) {
      scopeSel.addEventListener("change", updateVisibility);
      updateVisibility();
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const scope = scopeSel ? scopeSel.value : "scan";
      const payload = {
        report_format: document.getElementById("hgRptFormat").value,
        scope: scope,
        title: document.getElementById("hgRptTitle").value,
        project_id: document.getElementById("hgRptProject").value || null,
        scan_id: document.getElementById("hgRptScanId").value || null,
        baseline_scan_id: document.getElementById("hgRptBaseScan").value || null,
        target_scan_id: document.getElementById("hgRptTargetScan").value || null,
        severity: document.getElementById("hgRptSevFilter").value || null,
        status: document.getElementById("hgRptStatusFilter").value || null,
      };
      try {
        const res = await postJson("/api/reports/generate", payload);
        showMsg("hgReportsAlert", `Report ${res.report_code} (${res.report_format.toUpperCase()}, ${res.file_size_bytes} bytes) generated successfully.`, false);
        window.setTimeout(() => window.location.reload(), 700);
      } catch (err) {
        showMsg("hgReportsAlert", err.message, true);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initHistoryRerun();
    initComparisonPage();
    initReportsBuilder();
  });
})();
