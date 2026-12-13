/* HexGuard Security Scan Center Controller (Eager In-Memory Folder/File Drops & Path Support) */

(function () {
  "use strict";

  const IGNORED_DIRS = new Set([
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".terraform",
    ".idea",
    ".vscode",
  ]);

  const BINARY_MEDIA_EXTS = new Set([
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
    ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".o", ".a", ".lib",
    ".pyc", ".pyo", ".class", ".jar", ".war", ".ear",
    ".db", ".sqlite", ".sqlite3", ".pcap", ".pcapng",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".tar", ".gz", ".7z", ".rar", ".iso",
  ]);

  const MAX_BROWSER_FILE_BYTES = 10 * 1024 * 1024;
  const MAX_BROWSER_TOTAL_BYTES = 35 * 1024 * 1024;

  function hasExcludedExt(filename) {
    const lower = filename.toLowerCase();
    const dot = lower.lastIndexOf(".");
    if (dot < 0) return false;
    return BINARY_MEDIA_EXTS.has(lower.slice(dot));
  }

  function shouldSkipFolderItem(relPath, file) {
    const parts = relPath.replace(/\\/g, "/").split("/");
    for (let i = 0; i < parts.length - 1; i++) {
      if (IGNORED_DIRS.has(parts[i].toLowerCase())) {
        return true;
      }
    }
    if (hasExcludedExt(file.name)) return true;
    if ((file.size || 0) > MAX_BROWSER_FILE_BYTES) return true;
    return false;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunkSize = 0x8000;
    let binary = "";
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  async function materializeUploadItem(relPath, file) {
    const buf = await file.arrayBuffer();
    if (file.name.toLowerCase().endsWith(".zip") && !relPath.includes("/")) {
      return {
        relPath: relPath.replace(/\\/g, "/"),
        name: file.name,
        size: buf.byteLength,
        zipBlob: new Blob([buf], { type: "application/zip" }),
        b64: null,
      };
    }
    return {
      relPath: relPath.replace(/\\/g, "/"),
      name: file.name,
      size: buf.byteLength,
      zipBlob: null,
      b64: arrayBufferToBase64(buf),
    };
  }

  function readAllDirectoryEntries(reader) {
    return new Promise((resolve, reject) => {
      const entries = [];
      function readBatch() {
        reader.readEntries(
          (batch) => {
            if (!batch.length) {
              resolve(entries);
            } else {
              entries.push(...batch);
              readBatch();
            }
          },
          (err) => reject(err)
        );
      }
      readBatch();
    });
  }

  async function collectEntryFiles(entry, prefix, outList, stats) {
    if (!entry) return;
    if (entry.isFile) {
      await new Promise((resolve) => {
        entry.file(
          (file) => {
            const rel = prefix ? `${prefix}/${file.name}` : file.name;
            if (prefix && shouldSkipFolderItem(rel, file)) {
              stats.skipped += 1;
            } else {
              outList.push({ relPath: rel, file });
            }
            resolve();
          },
          () => {
            stats.skipped += 1;
            resolve();
          }
        );
      });
    } else if (entry.isDirectory) {
      if (IGNORED_DIRS.has(entry.name.toLowerCase())) {
        stats.skipped += 1;
        return;
      }
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const children = await readAllDirectoryEntries(entry.createReader());
      for (const child of children) {
        await collectEntryFiles(child, nextPrefix, outList, stats);
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("hgNewScanForm");
    if (!form) return;

    let currentSourceTab = "files_folders";
    let activeScanId = null;
    let pollTimer = null;
    let skippedCount = 0;
    let isReadingFiles = false;
    let lastSmartOrigin = "upload";
    let queueListVisible = false;
    let inMemoryZip = null; // { name, size, blob }
    const queuedFiles = new Map(); // relPath -> { relPath, name, size, b64, zipBlob }

    const tabs = document.querySelectorAll("[data-source-tab]");
    const panels = document.querySelectorAll("[data-source-panel]");

    const dropZone = document.getElementById("hgDropZone");
    const multiFileInput = document.getElementById("hgMultiFileInput");
    const folderInput = document.getElementById("hgFolderInput");
    const selectFilesBtn = document.getElementById("hgSelectFilesBtn");
    const selectFolderBtn = document.getElementById("hgSelectFolderBtn");
    const clearQueueBtn = document.getElementById("hgClearQueueBtn");
    const queueWrap = document.getElementById("hgDropQueueWrap");
    const queueMeta = document.getElementById("hgDropQueueMeta");
    const queueList = document.getElementById("hgDropQueueList");
    const toggleQueueBtn = document.getElementById("hgToggleQueueListBtn");
    const dirInput = document.getElementById("hgDirInput");
    const startBtn = document.getElementById("hgStartScanBtn");

    const zipDropZone = document.getElementById("hgZipDropZone");
    const zipInput = document.getElementById("hgZipInput");
    const selectZipBtn = document.getElementById("hgSelectZipBtn");
    const zipSelectedName = document.getElementById("hgZipSelectedName");

    function switchSourceTab(sourceTab) {
      currentSourceTab = sourceTab;
      tabs.forEach((b) => b.classList.toggle("active", b.getAttribute("data-source-tab") === sourceTab));
      panels.forEach((p) => {
        p.style.display = p.getAttribute("data-source-panel") === sourceTab ? "block" : "none";
      });
      updateSummary();
    }

    tabs.forEach((btn) => {
      btn.addEventListener("click", () => switchSourceTab(btn.getAttribute("data-source-tab")));
    });

    if (toggleQueueBtn && queueList) {
      toggleQueueBtn.addEventListener("click", () => {
        queueListVisible = !queueListVisible;
        queueList.style.display = queueListVisible ? "block" : "none";
        toggleQueueBtn.textContent = queueListVisible ? "Hide Files" : "Show Files";
      });
    }

    function renderQueue() {
      if (!queueWrap || !queueList || !queueMeta) return;
      const count = queuedFiles.size;
      if (count === 0) {
        queueWrap.style.display = skippedCount > 0 ? "block" : "none";
        if (clearQueueBtn) clearQueueBtn.style.display = "none";
        queueMeta.textContent = skippedCount > 0
          ? `0 scannable source files found (skipped ${skippedCount} binary/ignored items).`
          : "";
        queueList.innerHTML = "";
        updateSummary();
        return;
      }

      queueWrap.style.display = "block";
      if (clearQueueBtn) clearQueueBtn.style.display = "inline-flex";

      let totalBytes = 0;
      queuedFiles.forEach((item) => {
        totalBytes += item.size || 0;
      });
      const skipNote = skippedCount > 0 ? ` • Skipped ${skippedCount} binary/ignored` : "";
      queueMeta.textContent = `Ready to scan ${count} file(s) (${formatBytes(totalBytes)})${skipNote}`;

      queueList.innerHTML = "";
      let shown = 0;
      queuedFiles.forEach((item, relPath) => {
        if (shown >= 80) return;
        shown += 1;
        const row = document.createElement("div");
        row.className = "hg-file-queue-item";
        row.innerHTML = `<span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${window.HexGuardUI.escapeHtml(relPath)}</span>
          <span style="display:flex;align-items:center;gap:8px;flex-shrink:0;">
            <span style="color:var(--text-muted);">${formatBytes(item.size || 0)}</span>
            <button type="button" class="hg-btn hg-btn-sm" style="padding:1px 7px;" title="Remove">x</button>
          </span>`;
        row.querySelector("button").addEventListener("click", () => {
          queuedFiles.delete(relPath);
          renderQueue();
        });
        queueList.appendChild(row);
      });

      if (count > 80) {
        const more = document.createElement("div");
        more.className = "hg-file-queue-item";
        more.style.color = "var(--text-secondary)";
        more.textContent = `...and ${count - 80} more queued file(s).`;
        queueList.appendChild(more);
      }

      updateSummary();
    }

    async function ingestRawPairs(rawPairs) {
      if (!rawPairs.length) {
        renderQueue();
        return;
      }
      isReadingFiles = true;
      if (startBtn) {
        startBtn.disabled = true;
        startBtn.textContent = "Reading files...";
      }
      if (queueWrap && queueMeta) {
        queueWrap.style.display = "block";
        queueMeta.textContent = `Loading ${rawPairs.length} file(s) into memory...`;
      }

      let currentTotal = 0;
      queuedFiles.forEach((it) => {
        currentTotal += it.size || 0;
      });

      for (const pair of rawPairs) {
        if (currentTotal + (pair.file.size || 0) > MAX_BROWSER_TOTAL_BYTES) {
          skippedCount += 1;
          continue;
        }
        try {
          const item = await materializeUploadItem(pair.relPath, pair.file);
          queuedFiles.set(item.relPath, item);
          currentTotal += item.size;
        } catch (_) {
          skippedCount += 1;
        }
      }

      isReadingFiles = false;
      if (startBtn) startBtn.disabled = false;
      if (queuedFiles.size > 0) lastSmartOrigin = "upload";
      renderQueue();
    }

    async function addFileListToQueue(fileList, isFolderSelection) {
      if (!fileList || !fileList.length) return;
      const rawPairs = [];
      Array.from(fileList).forEach((file) => {
        const rel = file.webkitRelativePath && file.webkitRelativePath.trim() ? file.webkitRelativePath : file.name;
        if (isFolderSelection && shouldSkipFolderItem(rel, file)) {
          skippedCount += 1;
          return;
        }
        rawPairs.push({ relPath: rel, file });
      });
      await ingestRawPairs(rawPairs);
    }

    if (selectFilesBtn && multiFileInput) {
      selectFilesBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        multiFileInput.click();
      });
      multiFileInput.addEventListener("change", async () => {
        await addFileListToQueue(multiFileInput.files, false);
        multiFileInput.value = "";
      });
    }

    if (selectFolderBtn && folderInput) {
      selectFolderBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        folderInput.click();
      });
      folderInput.addEventListener("change", async () => {
        await addFileListToQueue(folderInput.files, true);
        folderInput.value = "";
      });
    }

    if (clearQueueBtn) {
      clearQueueBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        queuedFiles.clear();
        skippedCount = 0;
        queueListVisible = false;
        if (queueList) queueList.style.display = "none";
        if (dirInput && dirInput.value.trim()) lastSmartOrigin = "local_path";
        renderQueue();
      });
    }

    if (dropZone) {
      dropZone.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        multiFileInput?.click();
      });
      ["dragenter", "dragover"].forEach((evt) => {
        dropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          dropZone.classList.add("dragover");
        });
      });
      ["dragleave", "drop"].forEach((evt) => {
        dropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          dropZone.classList.remove("dragover");
        });
      });
      dropZone.addEventListener("drop", async (e) => {
        e.preventDefault();
        const items = e.dataTransfer?.items;
        if (items && items.length && typeof items[0].webkitGetAsEntry === "function") {
          const collected = [];
          const stats = { skipped: 0 };
          const entries = [];
          for (const item of items) {
            const entry = item.webkitGetAsEntry();
            if (entry) entries.push(entry);
          }
          for (const entry of entries) {
            await collectEntryFiles(entry, "", collected, stats);
          }
          skippedCount += stats.skipped;
          await ingestRawPairs(collected);
        } else {
          await addFileListToQueue(e.dataTransfer?.files, false);
        }
      });
    }

    if (dirInput) {
      dirInput.addEventListener("input", () => {
        if (dirInput.value.trim()) lastSmartOrigin = "local_path";
        else if (queuedFiles.size > 0) lastSmartOrigin = "upload";
        updateSummary();
      });
    }

    // Dedicated ZIP Drop Zone (eager read into memory Blob)
    async function loadZipFile(file) {
      if (!file) return;
      try {
        const buf = await file.arrayBuffer();
        inMemoryZip = { name: file.name, size: buf.byteLength, blob: new Blob([buf], { type: "application/zip" }) };
        if (zipSelectedName) zipSelectedName.textContent = `Selected: ${file.name} (${formatBytes(buf.byteLength)})`;
      } catch (err) {
        showError(`Unable to read ZIP file: ${err.message || err}`);
      }
      updateSummary();
    }

    if (selectZipBtn && zipInput) {
      selectZipBtn.addEventListener("click", () => zipInput.click());
      zipInput.addEventListener("change", () => loadZipFile(zipInput.files?.[0]));
    }
    if (zipDropZone && zipInput) {
      ["dragenter", "dragover"].forEach((evt) => {
        zipDropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          zipDropZone.classList.add("dragover");
        });
      });
      ["dragleave", "drop"].forEach((evt) => {
        zipDropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          zipDropZone.classList.remove("dragover");
        });
      });
      zipDropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        loadZipFile(e.dataTransfer?.files?.[0]);
      });
    }

    function updateSummary() {
      const sumTarget = document.getElementById("hgSumTarget");
      const sumProfile = document.getElementById("hgSumProfile");
      const sumLangs = document.getElementById("hgSumLangs");
      const sumEngines = document.getElementById("hgSumEngines");
      if (!sumTarget) return;

      let targetDesc = "No target selected yet";
      let readyLabel = "Start Security Scan";
      if (currentSourceTab === "files_folders") {
        const pathVal = dirInput?.value.trim() || "";
        if (lastSmartOrigin === "upload" && queuedFiles.size > 0) {
          targetDesc = `Ready: ${queuedFiles.size} file(s)`;
          readyLabel = `Start Scan (${queuedFiles.size} file${queuedFiles.size > 1 ? "s" : ""})`;
        } else if (pathVal) {
          targetDesc = `Path: ${pathVal}`;
          readyLabel = "Start Path Scan";
        } else if (queuedFiles.size > 0) {
          targetDesc = `Ready: ${queuedFiles.size} file(s)`;
          readyLabel = `Start Scan (${queuedFiles.size} file${queuedFiles.size > 1 ? "s" : ""})`;
        }
      } else if (currentSourceTab === "zip") {
        targetDesc = inMemoryZip ? `ZIP: ${inMemoryZip.name}` : "Select a ZIP archive";
        if (inMemoryZip) readyLabel = "Start ZIP Scan";
      } else if (currentSourceTab === "existing_project") {
        const sel = document.getElementById("hgExistingProjectSelect");
        targetDesc = `Project: ${sel?.options[sel.selectedIndex]?.text || "(none)"}`;
        readyLabel = "Scan Project";
      } else if (currentSourceTab === "git") {
        const g = document.getElementById("hgGitUrlInput")?.value.trim() || "";
        targetDesc = g ? `Git: ${g}` : "Enter Git URL";
        if (g) readyLabel = "Clone & Scan Repo";
      }

      sumTarget.textContent = targetDesc;
      if (startBtn && !isReadingFiles) startBtn.textContent = readyLabel;
      if (sumProfile) sumProfile.textContent = document.getElementById("hgScanProfile")?.value || "standard";

      if (sumLangs) {
        const autoDetect = document.getElementById("hgAutoDetectLang")?.checked;
        if (autoDetect) {
          sumLangs.textContent = "Auto";
        } else {
          const checkedLangs = Array.from(document.querySelectorAll("input[name='languages']:checked")).map((i) => i.value);
          sumLangs.textContent = checkedLangs.length ? checkedLangs.join(", ") : "All";
        }
      }

      if (sumEngines) {
        const engines = Array.from(document.querySelectorAll("input[name='scanners']:checked")).map((i) => i.value);
        sumEngines.textContent = engines.length ? engines.join(", ") : "Defaults";
      }
    }

    form.addEventListener("input", updateSummary);
    form.addEventListener("change", updateSummary);

    const autoCheck = document.getElementById("hgAutoDetectLang");
    const manualLangWrap = document.getElementById("hgManualLangWrap");
    if (autoCheck && manualLangWrap) {
      autoCheck.addEventListener("change", () => {
        manualLangWrap.style.display = autoCheck.checked ? "none" : "block";
        updateSummary();
      });
    }

    // Local Directory Browser Modal
    const browseBtn = document.getElementById("hgBrowseDirBtn");
    const dirModal = document.getElementById("hgDirBrowserModal");
    const dirClose = document.getElementById("hgDirBrowserClose");
    const dirList = document.getElementById("hgDirBrowserList");
    const dirCurrent = document.getElementById("hgDirBrowserCurrent");
    const dirSelectCurrent = document.getElementById("hgDirSelectCurrentBtn");

    async function loadDirBrowser(path) {
      try {
        const resp = await fetch(`/api/filesystem/browse?path=${encodeURIComponent(path || "")}`);
        const data = await resp.json();
        if (!resp.ok) return;
        dirCurrent.textContent = data.current_path;
        dirList.innerHTML = "";
        if (data.parent_path) {
          const upBtn = document.createElement("button");
          upBtn.type = "button";
          upBtn.className = "hg-btn hg-btn-sm";
          upBtn.style.marginBottom = "8px";
          upBtn.textContent = ".. (Parent Folder)";
          upBtn.onclick = () => loadDirBrowser(data.parent_path);
          dirList.appendChild(upBtn);
        }
        (data.directories || []).forEach((d) => {
          const row = document.createElement("div");
          row.className = "hg-feed-item";
          row.innerHTML = `<span class="mono" style="font-size:12.5px;">${window.HexGuardUI.escapeHtml(d.name)}</span>
            <div style="display:flex;gap:6px;">
              <button type="button" class="hg-btn hg-btn-sm">Open</button>
              <button type="button" class="hg-btn hg-btn-sm hg-btn-primary">Select</button>
            </div>`;
          const btns = row.querySelectorAll("button");
          btns[0].onclick = () => loadDirBrowser(d.path);
          btns[1].onclick = () => {
            dirInput.value = d.path;
            lastSmartOrigin = "local_path";
            dirModal.classList.remove("open");
            updateSummary();
          };
          dirList.appendChild(row);
        });
      } catch (_) {}
    }

    if (browseBtn && dirModal) {
      browseBtn.addEventListener("click", () => {
        dirModal.classList.add("open");
        loadDirBrowser(dirInput?.value.trim() || "");
      });
      if (dirClose) dirClose.addEventListener("click", () => dirModal.classList.remove("open"));
      if (dirSelectCurrent) {
        dirSelectCurrent.addEventListener("click", () => {
          dirInput.value = dirCurrent.textContent;
          lastSmartOrigin = "local_path";
          dirModal.classList.remove("open");
          updateSummary();
        });
      }
    }

    // Progress & Cancel
    const progressCard = document.getElementById("hgScanProgressCard");
    const progressBar = document.getElementById("hgScanProgressBar");
    const progressText = document.getElementById("hgScanProgressText");
    const cancelBtn = document.getElementById("hgCancelScanBtn");
    const viewResultsBtn = document.getElementById("hgViewScanResultsBtn");
    const viewDashboardBtn = document.getElementById("hgViewDashboardBtn");
    const errorBanner = document.getElementById("hgScanErrorBanner");

    function showError(msg) {
      if (!errorBanner) return;
      errorBanner.textContent = msg;
      errorBanner.style.display = "block";
      errorBanner.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    async function pollStatus(scanId) {
      try {
        const resp = await fetch(`/api/scans/${scanId}/status`);
        if (!resp.ok) return;
        const data = await resp.json();
        updateProgressUI(data);
        if (["completed", "failed", "cancelled", "interrupted"].includes(data.status)) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
      } catch (_) {}
    }

    function updateProgressUI(data) {
      if (!progressCard) return;
      progressCard.style.display = "block";
      const pct = Number(data.progress_percent || 0);
      progressBar.style.width = `${pct}%`;
      progressText.textContent = `${data.scan_code || ""} — ${data.status.toUpperCase()} (${pct}%) ${data.current_file ? "• " + data.current_file : ""}`;

      if (data.status === "completed") {
        cancelBtn.style.display = "none";
        viewResultsBtn.style.display = "inline-flex";
        viewResultsBtn.href = `/projects/${data.project_id}`;
        if (viewDashboardBtn) viewDashboardBtn.style.display = "inline-flex";
      } else if (data.status === "failed") {
        cancelBtn.style.display = "none";
        showError(data.error_message || "Scan failed.");
      } else if (data.status === "cancelled") {
        cancelBtn.style.display = "none";
      }
    }

    if (typeof io !== "undefined") {
      try {
        const socket = io();
        socket.on("scan_progress", (payload) => {
          if (activeScanId && payload.scan_id === activeScanId) {
            updateProgressUI(payload);
          }
        });
      } catch (_) {}
    }

    if (cancelBtn) {
      cancelBtn.addEventListener("click", async () => {
        if (!activeScanId) return;
        await fetch(`/api/scans/${activeScanId}/cancel`, { method: "POST" });
        pollStatus(activeScanId);
      });
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (isReadingFiles) return showError("Still reading dropped files into memory. Please wait a moment.");
      if (errorBanner) errorBanner.style.display = "none";
      viewResultsBtn.style.display = "none";
      if (viewDashboardBtn) viewDashboardBtn.style.display = "none";

      const commonOptions = {
        project_name: document.getElementById("hgProjectNameInput")?.value.trim() || "",
        profile: document.getElementById("hgScanProfile")?.value || "standard",
        auto_detect_languages: Boolean(document.getElementById("hgAutoDetectLang")?.checked),
        enable_dependency_scan: Boolean(document.getElementById("hgOptDep")?.checked),
        enable_secret_scan: Boolean(document.getElementById("hgOptSecret")?.checked),
        enable_config_scan: Boolean(document.getElementById("hgOptConfig")?.checked),
        enable_custom_rules: Boolean(document.getElementById("hgOptCustom")?.checked),
        excluded_dirs: document.getElementById("hgExclDirs")?.value || "",
        excluded_extensions: document.getElementById("hgExclExts")?.value || "",
        languages: Array.from(document.querySelectorAll("input[name='languages']:checked")).map((el) => el.value),
        categories: Array.from(document.querySelectorAll("input[name='categories']:checked")).map((el) => el.value),
        severities: Array.from(document.querySelectorAll("input[name='severities']:checked")).map((el) => el.value),
        scanners: Array.from(document.querySelectorAll("input[name='scanners']:checked")).map((el) => el.value),
        background: true,
      };

      let fetchOpts = null;

      if (currentSourceTab === "files_folders") {
        const pathVal = dirInput?.value.trim() || "";
        const useUpload = queuedFiles.size > 0 && (lastSmartOrigin === "upload" || !pathVal);
        if (useUpload) {
          const items = Array.from(queuedFiles.values());
          if (items.length === 1 && items[0].zipBlob) {
            const fd = new FormData();
            Object.entries(commonOptions).forEach(([k, v]) => {
              if (Array.isArray(v)) v.forEach((x) => fd.append(k, x));
              else fd.append(k, String(v));
            });
            fd.append("source_type", "zip");
            fd.append("zip_file", items[0].zipBlob, items[0].name);
            fetchOpts = { method: "POST", body: fd, credentials: "same-origin" };
          } else {
            fetchOpts = {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              credentials: "same-origin",
              body: JSON.stringify({
                ...commonOptions,
                source_type: "upload",
                uploaded_files: items.map((it) => ({ path: it.relPath, content_b64: it.b64 })),
              }),
            };
          }
        } else if (pathVal) {
          fetchOpts = {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "same-origin",
            body: JSON.stringify({ ...commonOptions, source_type: "local_path", target_path: pathVal }),
          };
        } else {
          return showError("Drag & drop files/folders, select from your device, or enter a local path first.");
        }
      } else if (currentSourceTab === "zip") {
        if (!inMemoryZip) return showError("Please drop or select a ZIP archive.");
        const fd = new FormData();
        Object.entries(commonOptions).forEach(([k, v]) => {
          if (Array.isArray(v)) v.forEach((x) => fd.append(k, x));
          else fd.append(k, String(v));
        });
        fd.append("source_type", "zip");
        fd.append("zip_file", inMemoryZip.blob, inMemoryZip.name);
        fetchOpts = { method: "POST", body: fd, credentials: "same-origin" };
      } else if (currentSourceTab === "existing_project") {
        const sel = document.getElementById("hgExistingProjectSelect");
        const opt = sel?.options[sel.selectedIndex];
        const savedId = sel?.value || "";
        const savedPath = opt?.getAttribute("data-path") || "";
        const savedSource = opt?.getAttribute("data-source") || "directory";
        if (!savedId) {
          return showError("Please select a saved project or choose a folder/ZIP to scan.");
        }
        if (!savedPath) {
          return showError("This saved project originated from an upload or ZIP without a local path. Drop the updated files or enter a folder path in 'Files & Folders'.");
        }
        const payload = savedSource === "git"
          ? { ...commonOptions, source_type: "git", project_id: savedId, git_url: savedPath }
          : { ...commonOptions, source_type: "directory", project_id: savedId, target_path: savedPath };
        fetchOpts = {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify(payload),
        };
      } else if (currentSourceTab === "git") {
        fetchOpts = {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({
            ...commonOptions,
            source_type: "git",
            git_url: document.getElementById("hgGitUrlInput")?.value.trim() || "",
            git_branch: document.getElementById("hgGitBranchInput")?.value.trim() || "",
          }),
        };
      }

      if (startBtn) startBtn.disabled = true;
      try {
        const resp = await fetch("/api/scans", fetchOpts);
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          return showError(data.error || `Unable to start scan (HTTP ${resp.status}).`);
        }
        activeScanId = data.scan_id;
        cancelBtn.style.display = "inline-flex";
        updateProgressUI(data);
        progressCard?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = setInterval(() => pollStatus(activeScanId), 600);
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        if (msg.includes("Failed to fetch")) {
          showError("Could not reach HexGuard server (127.0.0.1:5000). Verify 'python run.py' is running in your terminal and refresh the page.");
        } else {
          showError(msg);
        }
      } finally {
        if (startBtn) startBtn.disabled = false;
      }
    });

    updateSummary();
  });
})();
