/* HexGuard Interactive Security Operations JS (Findings, Triage, Manual Review, Rules) */

(function () {
  "use strict";

  async function postJson(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || "Request failed");
    }
    return data;
  }

  function showBanner(elId, message, isError) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.classList.remove("hg-hidden", "hg-alert-error", "hg-alert-info");
    el.classList.add(isError ? "hg-alert-error" : "hg-alert-info");
    el.textContent = message;
  }

  function initBulkFindingsTriage() {
    const selectAll = document.getElementById("hgSelectAllFindings");
    const bulkBtn = document.getElementById("hgBulkApplyBtn");
    const statusSel = document.getElementById("hgBulkStatusSel");
    const reasonInput = document.getElementById("hgBulkReasonInput");
    const countLabel = document.getElementById("hgBulkSelectedCount");
    const boxes = Array.from(document.querySelectorAll(".hg-finding-check"));

    if (!boxes.length || !bulkBtn) return;

    function updateSelectedCount() {
      const checked = boxes.filter((b) => b.checked);
      if (countLabel) {
        countLabel.textContent = checked.length + " selected";
      }
      bulkBtn.disabled = checked.length === 0;
    }

    if (selectAll) {
      selectAll.addEventListener("change", () => {
        boxes.forEach((b) => {
          b.checked = selectAll.checked;
        });
        updateSelectedCount();
      });
    }

    boxes.forEach((b) => b.addEventListener("change", updateSelectedCount));
    updateSelectedCount();

    bulkBtn.addEventListener("click", async () => {
      const ids = boxes.filter((b) => b.checked).map((b) => Number(b.value));
      if (!ids.length || !statusSel) return;
      bulkBtn.disabled = true;
      try {
        await postJson("/api/findings/bulk-status", {
          finding_ids: ids,
          status: statusSel.value,
          reason: reasonInput ? reasonInput.value : "",
        });
        window.location.reload();
      } catch (err) {
        showBanner("hgBulkFeedback", err.message, true);
        bulkBtn.disabled = false;
      }
    });
  }

  function initFindingDetail() {
    const form = document.getElementById("hgStatusForm");
    if (form) {
      const findingId = form.dataset.findingId;
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await postJson(`/api/findings/${findingId}/status`, {
            status: document.getElementById("hgFindingStatusSel").value,
            reason: document.getElementById("hgFindingReason").value,
            note: document.getElementById("hgFindingNote").value,
          });
          window.location.reload();
        } catch (err) {
          showBanner("hgFindingDetailAlert", err.message, true);
        }
      });
    }

    if (window.hljs && typeof window.hljs.highlightAll === "function") {
      document.querySelectorAll("pre code[data-highlight='1']").forEach((block) => {
        window.hljs.highlightElement(block);
      });
    }
  }

  function initInlineQuickTriage() {
    document.querySelectorAll(".hg-quick-status-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const fid = btn.dataset.findingId;
        const targetStatus = btn.dataset.status;
        btn.disabled = true;
        try {
          await postJson(`/api/findings/${fid}/status`, {
            status: targetStatus,
            note: `Triaged via ${btn.dataset.context || "operations"} panel.`,
          });
          window.location.reload();
        } catch (err) {
          showBanner("hgOpsAlert", err.message, true);
          btn.disabled = false;
        }
      });
    });
  }

  function initManualReview() {
    const form = document.getElementById("hgManualReviewForm");
    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const payload = {
          project_id: document.getElementById("mrProjectId").value,
          scan_id: document.getElementById("mrScanId").value || null,
          checklist_domain: document.getElementById("mrDomain").value,
          title: document.getElementById("mrTitle").value,
          severity: document.getElementById("mrSeverity").value,
          review_status: document.getElementById("mrReviewStatus").value,
          language: document.getElementById("mrLanguage").value || "Manual Review",
          file_path: document.getElementById("mrFilePath").value,
          line_number: document.getElementById("mrLineNumber").value || null,
          cwe_id: document.getElementById("mrCweId").value,
          evidence_snippet: document.getElementById("mrEvidence").value,
          technical_explanation: document.getElementById("mrExplanation").value,
          recommendation: document.getElementById("mrRecommendation").value,
          reviewer_comments: document.getElementById("mrComments").value,
          create_finding: document.getElementById("mrCreateFinding").checked,
        };
        try {
          await postJson("/api/manual-reviews", payload);
          window.location.reload();
        } catch (err) {
          showBanner("hgManualReviewAlert", err.message, true);
        }
      });
    }

    document.querySelectorAll(".hg-mr-status-save").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const revId = btn.dataset.reviewId;
        const sel = document.getElementById(`mrRowStatus-${revId}`);
        if (!sel) return;
        btn.disabled = true;
        try {
          await postJson(`/api/manual-reviews/${revId}/update`, {
            review_status: sel.value,
          });
          window.location.reload();
        } catch (err) {
          showBanner("hgManualReviewAlert", err.message, true);
          btn.disabled = false;
        }
      });
    });
  }

  function initRulesConsole() {
    document.querySelectorAll(".hg-rule-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ruleDbId = btn.dataset.ruleId;
        const nextEnabled = btn.dataset.enabled !== "1";
        btn.disabled = true;
        try {
          await postJson(`/api/rules/${ruleDbId}/toggle`, { is_enabled: nextEnabled });
          window.location.reload();
        } catch (err) {
          showBanner("hgRuleFeedback", err.message, true);
          btn.disabled = false;
        }
      });
    });

    document.querySelectorAll(".hg-rule-sev-select").forEach((sel) => {
      sel.addEventListener("change", async () => {
        const ruleDbId = sel.dataset.ruleId;
        try {
          await postJson(`/api/rules/${ruleDbId}/severity`, { severity: sel.value });
          showBanner("hgRuleFeedback", `Updated severity to ${sel.value}.`, false);
        } catch (err) {
          showBanner("hgRuleFeedback", err.message, true);
        }
      });
    });

    const sampleBtn = document.getElementById("hgLoadSampleRuleBtn");
    const yamlInput = document.getElementById("hgCustomRuleYaml");
    if (sampleBtn && yamlInput) {
      sampleBtn.addEventListener("click", () => {
        yamlInput.value = [
          "rule_id: HG-CUSTOM-001",
          'name: "Unsafe Assert in Production Auth Check"',
          "languages: [Python]",
          "category: Authentication",
          "severity: Medium",
          "cwe_id: CWE-617",
          'pattern: "\\bassert\\s+.*(?:admin|auth|user|role|token)"',
          'description: "Python assert statements can be stripped when executed with python -O."',
        ].join("\n");
      });
    }

    const customForm = document.getElementById("hgCustomRuleForm");
    if (customForm && yamlInput) {
      customForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const created = await postJson("/api/rules/custom", { yaml_text: yamlInput.value });
          showBanner("hgRuleFeedback", `Saved custom rule ${created.rule_id}. Reloading...`, false);
          window.setTimeout(() => window.location.reload(), 650);
        } catch (err) {
          showBanner("hgRuleFeedback", err.message, true);
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initBulkFindingsTriage();
    initFindingDetail();
    initInlineQuickTriage();
    initManualReview();
    initRulesConsole();
  });
})();
