/* HexGuard Centralized Theme Manager (Dark / Light / System Default) */

(function () {
  const STORAGE_KEY = "hexguard_theme";
  const VALID_THEMES = new Set(["dark", "light", "system"]);

  function resolveEffectiveTheme(pref) {
    if (pref === "system") {
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark";
    }
    return pref === "light" ? "light" : "dark";
  }

  function applyTheme(pref, persistRemote) {
    const normalized = VALID_THEMES.has(pref) ? pref : "dark";
    const effective = resolveEffectiveTheme(normalized);
    document.documentElement.setAttribute("data-theme", effective);
    document.documentElement.setAttribute("data-theme-pref", normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {}

    document.querySelectorAll("[data-theme-choice]").forEach((el) => {
      el.classList.toggle("active", el.getAttribute("data-theme-choice") === normalized);
    });

    const toggleLabel = document.getElementById("hgThemeLabel");
    if (toggleLabel) {
      toggleLabel.textContent = normalized.charAt(0).toUpperCase() + normalized.slice(1);
    }

    window.dispatchEvent(
      new CustomEvent("hexguard:theme-changed", {
        detail: { preference: normalized, effective },
      })
    );

    if (persistRemote) {
      fetch("/api/settings/preferences", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ theme: normalized }),
      }).catch(() => {});
    }
  }

  function initTheme() {
    const serverPref = document.documentElement.getAttribute("data-theme-pref");
    let localPref = null;
    try {
      localPref = localStorage.getItem(STORAGE_KEY);
    } catch (_) {}
    const initial = VALID_THEMES.has(serverPref)
      ? serverPref
      : VALID_THEMES.has(localPref)
      ? localPref
      : "dark";

    applyTheme(initial, false);

    if (window.matchMedia) {
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      const listener = () => {
        const cur = document.documentElement.getAttribute("data-theme-pref");
        if (cur === "system") {
          applyTheme("system", false);
        }
      };
      if (mq.addEventListener) mq.addEventListener("change", listener);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();

    const cycleBtn = document.getElementById("hgThemeCycleBtn");
    if (cycleBtn) {
      cycleBtn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme-pref") || "dark";
        const order = ["dark", "light", "system"];
        const next = order[(order.indexOf(current) + 1) % order.length];
        applyTheme(next, true);
      });
    }

    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTheme(btn.getAttribute("data-theme-choice") || "dark", true);
      });
    });
  });

  window.HexGuardTheme = {
    applyTheme,
    getEffectiveTheme: () => document.documentElement.getAttribute("data-theme") || "dark",
  };
})();
