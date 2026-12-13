/* HexGuard Global Shell: Sidebar, Search, Notifications, Quick Scan, System Status */

(function () {
  function debounce(fn, delay) {
    let timer = null;
    return function (...args) {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), delay);
    };
  }

  function initSidebar() {
    const shell = document.getElementById("hgAppShell");
    const collapseBtn = document.getElementById("hgSidebarCollapseBtn");
    const mobileBtn = document.getElementById("hgMobileMenuBtn");
    const backdrop = document.getElementById("hgSidebarBackdrop");
    if (!shell) return;

    if (collapseBtn) {
      collapseBtn.addEventListener("click", () => {
        const collapsed = shell.classList.toggle("sidebar-collapsed");
        fetch("/api/settings/preferences", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ sidebar_collapsed: collapsed }),
        }).catch(() => {});
      });
    }

    if (mobileBtn) {
      mobileBtn.addEventListener("click", () => shell.classList.toggle("mobile-nav-open"));
    }
    if (backdrop) {
      backdrop.addEventListener("click", () => shell.classList.remove("mobile-nav-open"));
    }
  }

  function initProjectSelector() {
    const sel = document.getElementById("hgTopProjectSelector");
    if (!sel) return;
    sel.addEventListener("change", () => {
      const val = sel.value;
      const url = new URL(window.location.href);
      if (val) {
        url.searchParams.set("project_id", val);
      } else {
        url.searchParams.delete("project_id");
      }
      window.location.href = url.toString();
    });
  }

  function initGlobalSearch() {
    const input = document.getElementById("hgGlobalSearchInput");
    const box = document.getElementById("hgGlobalSearchResults");
    if (!input || !box) return;

    const runSearch = debounce(async () => {
      const q = input.value.trim();
      if (q.length < 2) {
        box.classList.remove("open");
        box.innerHTML = "";
        return;
      }
      try {
        const resp = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
        if (!resp.ok) return;
        const data = await resp.json();
        const items = data.results || [];
        if (!items.length) {
          box.innerHTML = '<div class="hg-search-item" style="color:var(--text-secondary)">No matching projects, scans, or findings</div>';
        } else {
          box.innerHTML = items
            .map(
              (item) =>
                `<a class="hg-search-item" href="${item.url}">
                  <span><strong>${escapeHtml(item.label)}</strong><br><small style="color:var(--text-secondary)">${escapeHtml(item.subtitle || "")}</small></span>
                  <span class="hg-badge hg-status-accent">${escapeHtml(item.kind)}</span>
                </a>`
            )
            .join("");
        }
        box.classList.add("open");
      } catch (_) {}
    }, 220);

    input.addEventListener("input", runSearch);
    document.addEventListener("click", (evt) => {
      if (!box.contains(evt.target) && evt.target !== input) {
        box.classList.remove("open");
      }
    });
  }

  function initNotificationsPopover() {
    const btn = document.getElementById("hgNotifToggleBtn");
    const pop = document.getElementById("hgNotifPopover");
    const list = document.getElementById("hgNotifList");
    const badge = document.getElementById("hgNotifBadge");
    const markAllBtn = document.getElementById("hgNotifMarkAllBtn");
    if (!btn || !pop) return;

    async function loadNotifications() {
      try {
        const resp = await fetch("/api/notifications?limit=8");
        if (!resp.ok) return;
        const data = await resp.json();
        if (badge) {
          badge.textContent = String(data.unread_count || 0);
          badge.classList.toggle("hg-hidden", !(data.unread_count > 0));
        }
        if (list) {
          const items = data.notifications || [];
          if (!items.length) {
            list.innerHTML = '<div style="padding:18px;text-align:center;color:var(--text-secondary)">No notifications yet.</div>';
          } else {
            list.innerHTML = items
              .map(
                (n) =>
                  `<div style="padding:10px 14px;border-bottom:1px solid var(--border-subtle);${n.is_read ? "opacity:0.7;" : ""}">
                    <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
                      <strong style="font-size:12.5px;">${escapeHtml(n.title)}</strong>
                      <span class="hg-badge hg-sev-${n.severity.toLowerCase()}">${escapeHtml(n.severity)}</span>
                    </div>
                    <div style="font-size:12px;color:var(--text-secondary);margin-top:3px;">${escapeHtml(n.message)}</div>
                  </div>`
              )
              .join("");
          }
        }
      } catch (_) {}
    }

    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !pop.classList.contains("open");
      pop.classList.toggle("open", willOpen);
      if (willOpen) loadNotifications();
    });

    if (markAllBtn) {
      markAllBtn.addEventListener("click", async () => {
        await fetch("/api/notifications/mark-all-read", { method: "POST" });
        loadNotifications();
      });
    }

    document.addEventListener("click", (evt) => {
      if (!pop.contains(evt.target) && evt.target !== btn) {
        pop.classList.remove("open");
      }
    });
  }

  function initQuickScanModal() {
    const openBtn = document.getElementById("hgQuickScanBtn");
    const modal = document.getElementById("hgQuickScanModal");
    const closeBtn = document.getElementById("hgQuickScanClose");
    const form = document.getElementById("hgQuickScanForm");
    if (!openBtn || !modal) return;

    openBtn.addEventListener("click", () => modal.classList.add("open"));
    if (closeBtn) closeBtn.addEventListener("click", () => modal.classList.remove("open"));
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.remove("open");
    });

    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const errBox = document.getElementById("hgQuickScanError");
        if (errBox) errBox.style.display = "none";

        const dirVal = document.getElementById("hgQuickScanPath").value.trim();
        const nameVal = document.getElementById("hgQuickScanName").value.trim();
        try {
          const resp = await fetch("/api/scans", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              source_type: "local_path",
              target_path: dirVal,
              project_name: nameVal || undefined,
              profile: "quick",
              background: false,
            }),
          });
          const data = await resp.json();
          if (!resp.ok) {
            if (errBox) {
              errBox.textContent = data.error || "Quick scan failed.";
              errBox.style.display = "block";
            }
            return;
          }
          window.location.href = `/projects/${data.project_id}`;
        } catch (err) {
          if (errBox) {
            errBox.textContent = String(err);
            errBox.style.display = "block";
          }
        }
      });
    }
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  window.HexGuardUI = { escapeHtml };

  document.addEventListener("DOMContentLoaded", () => {
    initSidebar();
    initProjectSelector();
    initGlobalSearch();
    initNotificationsPopover();
    initQuickScanModal();
  });
})();
