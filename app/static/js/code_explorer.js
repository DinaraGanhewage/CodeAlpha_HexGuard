/* HexGuard Code Explorer Controller */

(function () {
  function syncHighlightTheme() {
    const isLight = (window.HexGuardTheme?.getEffectiveTheme() || "dark") === "light";
    const darkLink = document.getElementById("hgHljsThemeDark");
    const lightLink = document.getElementById("hgHljsThemeLight");
    if (darkLink) darkLink.disabled = isLight;
    if (lightLink) lightLink.disabled = !isLight;
  }

  document.addEventListener("DOMContentLoaded", () => {
    const treeBox = document.getElementById("hgExplorerFileTree");
    if (!treeBox) return;

    syncHighlightTheme();
    window.addEventListener("hexguard:theme-changed", syncHighlightTheme);

    const projSel = document.getElementById("hgExplorerProjSel");
    const scanBadge = document.getElementById("hgExplorerScanBadge");
    const codeBox = document.getElementById("hgExpCodeContainer");
    const diffBox = document.getElementById("hgExpDiffContainer");
    const diffBtn = document.getElementById("hgExpToggleDiffBtn");
    const findingsBox = document.getElementById("hgExpFindingsPanel");
    const patchModal = document.getElementById("hgExpPatchModal");
    const patchBody = document.getElementById("hgExpPatchBody");
    const esc = window.HexGuardUI.escapeHtml;

    let currentScanId = null;

    document.getElementById("hgExpPatchClose")?.addEventListener("click", () => patchModal?.classList.remove("open"));
    document.getElementById("hgExplorerCloseSearch")?.addEventListener("click", () => {
      document.getElementById("hgExplorerSearchPanel")?.classList.add("hg-hidden");
    });

    async function loadTree() {
      const pid = projSel?.value || "";
      const resp = await fetch(`/api/code-explorer/tree?project_id=${encodeURIComponent(pid)}`);
      const data = await resp.json();
      currentScanId = data.scan_id;
      if (scanBadge) scanBadge.textContent = data.scan_code || "No Scan";

      if (!data.files || !data.files.length) {
        treeBox.innerHTML = '<div style="padding:12px;color:var(--text-secondary);">No scanned files found for this project.</div>';
        return;
      }

      treeBox.innerHTML = data.files
        .map((f) => {
          const sevBadge = f.findings_count > 0
            ? `<span class="hg-badge hg-sev-${esc(f.max_severity.toLowerCase())}">${f.findings_count}</span>`
            : '<span class="hg-badge hg-status-ok">0</span>';
          return `<button type="button" class="hg-nav-item" data-file-path="${esc(f.path)}" style="width:100%;border:none;background:transparent;text-align:left;cursor:pointer;">
              <span class="mono" style="font-size:12px;overflow:hidden;text-overflow:ellipsis;">${esc(f.path)}</span>
              <span style="margin-left:auto;">${sevBadge}</span>
            </button>`;
        })
        .join("");

      treeBox.querySelectorAll("[data-file-path]").forEach((btn) => {
        btn.addEventListener("click", () => {
          treeBox.querySelectorAll("[data-file-path]").forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          loadFile(btn.getAttribute("data-file-path"));
        });
      });

      const firstWithFindings = data.files.find((f) => f.findings_count > 0) || data.files[0];
      if (firstWithFindings) loadFile(firstWithFindings.path);
    }

    async function loadFile(relPath, jumpToLine) {
      const pid = projSel?.value || "";
      const url = `/api/code-explorer/file?project_id=${encodeURIComponent(pid)}&scan_id=${encodeURIComponent(currentScanId || "")}&path=${encodeURIComponent(relPath)}`;
      const resp = await fetch(url);
      const data = await resp.json();
      if (!resp.ok) return;

      document.getElementById("hgExpFileTitle").textContent = data.path;
      document.getElementById("hgExpFileMeta").textContent = `${data.language} • Coverage: ${data.coverage_status}`;

      const findingsByLine = {};
      (data.findings || []).forEach((f) => {
        for (let ln = f.line_start; ln <= Math.max(f.line_start, f.line_end); ln++) {
          findingsByLine[ln] = findingsByLine[ln] || [];
          findingsByLine[ln].push(f);
        }
      });

      const lines = (data.content || "").split(/\r?\n/);
      const rowsHtml = lines
        .map((lineText, i) => {
          const lineNo = i + 1;
          const lineFindings = findingsByLine[lineNo] || [];
          const rowCls = lineFindings.length ? "hg-code-row-vuln" : "";
          const marker = lineFindings.length
            ? `<span class="hg-badge hg-sev-${esc(lineFindings[0].severity.toLowerCase())}" title="${esc(lineFindings[0].title)}">!</span>`
            : "";
          let rendered = esc(lineText);
          if (typeof hljs !== "undefined" && !data.is_binary) {
            try {
              rendered = hljs.highlightAuto(lineText).value;
            } catch (_) {}
          }
          return `<tr id="hg-line-${lineNo}" class="${rowCls}">
              <td class="hg-code-line-num">${marker} ${lineNo}</td>
              <td class="hg-code-line-text">${rendered || " "}</td>
            </tr>`;
        })
        .join("");

      codeBox.innerHTML = `<table class="hg-code-table"><tbody>${rowsHtml}</tbody></table>`;
      codeBox.classList.remove("hg-hidden");
      diffBox.classList.add("hg-hidden");

      if (data.diff_lines && data.diff_lines.length) {
        diffBtn.classList.remove("hg-hidden");
        diffBtn.textContent = `Diff vs ${data.previous_scan_code}`;
        diffBox.innerHTML = `<pre class="mono" style="margin:0;font-size:12px;">${esc(data.diff_lines.join("\n"))}</pre>`;
        diffBtn.onclick = () => {
          const showingDiff = !diffBox.classList.contains("hg-hidden");
          diffBox.classList.toggle("hg-hidden", showingDiff);
          codeBox.classList.toggle("hg-hidden", !showingDiff);
        };
      } else {
        diffBtn.classList.add("hg-hidden");
      }

      if (!data.findings || !data.findings.length) {
        findingsBox.innerHTML = '<div class="hg-alert hg-alert-info" style="margin:0;">No issues detected in this file.</div>';
      } else {
        findingsBox.innerHTML = data.findings
          .map(
            (f) =>
              `<div class="hg-card-secondary" style="padding:12px;margin-bottom:10px;">
                <div style="display:flex;justify-content:space-between;gap:6px;align-items:center;">
                  <span class="hg-badge hg-sev-${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span>
                  <button type="button" class="hg-btn hg-btn-sm hg-jump-btn" data-line="${f.line_start}">Line ${f.line_start}</button>
                </div>
                <div style="margin-top:6px;"><a href="/findings/${f.id}"><strong>${esc(f.title)}</strong></a></div>
                <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">${esc(f.description)}</div>
                <div style="margin-top:8px;display:flex;gap:6px;">
                  <button type="button" class="hg-btn hg-btn-sm hg-preview-fix-btn" data-fid="${f.id}">Preview Fix</button>
                </div>
              </div>`
          )
          .join("");

        findingsBox.querySelectorAll(".hg-jump-btn").forEach((b) => {
          b.onclick = () => jumpLine(Number(b.getAttribute("data-line")));
        });
        findingsBox.querySelectorAll(".hg-preview-fix-btn").forEach((b) => {
          b.onclick = () => {
            const found = data.findings.find((x) => x.id === Number(b.getAttribute("data-fid")));
            if (found && patchModal && patchBody) {
              patchBody.innerHTML = `
                <p><strong>${esc(found.title)}</strong> (${esc(found.cwe_id || "")})</p>
                <p style="color:var(--text-secondary);font-size:13px;">${esc(found.recommendation)}</p>
                <p class="hg-label">Current Code (Line ${found.line_start})</p>
                <pre class="mono" style="background:var(--sev-critical-bg);padding:10px;border-radius:6px;overflow-x:auto;">${esc(found.code_snippet || "")}</pre>
                <p class="hg-label">Recommended Secure Alternative</p>
                <pre class="mono" style="background:var(--status-success-bg);padding:10px;border-radius:6px;overflow-x:auto;">${esc(found.secure_code_example || "# Review manually")}</pre>
              `;
              patchModal.classList.add("open");
            }
          };
        });
      }

      if (jumpToLine) jumpLine(jumpToLine);
    }

    function jumpLine(lineNo) {
      document.querySelectorAll(".hg-code-row-highlight").forEach((el) => el.classList.remove("hg-code-row-highlight"));
      const row = document.getElementById(`hg-line-${lineNo}`);
      if (row) {
        row.classList.add("hg-code-row-highlight");
        row.scrollIntoView({ block: "center", behavior: "smooth" });
      }
    }

    document.getElementById("hgExplorerSearchBtn")?.addEventListener("click", async () => {
      const q = document.getElementById("hgExplorerSearchInput")?.value.trim() || "";
      if (q.length < 2) return;
      const pid = projSel?.value || "";
      const resp = await fetch(`/api/code-explorer/search?project_id=${encodeURIComponent(pid)}&scan_id=${encodeURIComponent(currentScanId || "")}&q=${encodeURIComponent(q)}`);
      const data = await resp.json();
      const panel = document.getElementById("hgExplorerSearchPanel");
      const box = document.getElementById("hgExplorerSearchResults");
      panel.classList.remove("hg-hidden");
      box.innerHTML = data.matches?.length
        ? data.matches.map((m) =>
            `<div class="hg-feed-item">
              <button type="button" class="hg-btn hg-btn-sm hg-search-hit" data-path="${esc(m.path)}" data-line="${m.line}">${esc(m.path)}:${m.line}</button>
              <span class="mono" style="font-size:12px;color:var(--text-secondary);">${esc(m.preview)}</span>
            </div>`
          ).join("")
        : '<span style="color:var(--text-secondary);">No matching code lines found.</span>';
      box.querySelectorAll(".hg-search-hit").forEach((btn) => {
        btn.onclick = () => loadFile(btn.getAttribute("data-path"), Number(btn.getAttribute("data-line")));
      });
    });

    projSel?.addEventListener("change", loadTree);
    loadTree();
  });
})();
