/* HexGuard Theme-Aware Chart.js Analytics Renderer */

(function () {
  const chartRegistry = {};

  function getPalette() {
    const styles = getComputedStyle(document.documentElement);
    const val = (name, fallback) => styles.getPropertyValue(name).trim() || fallback;
    return {
      textPrimary: val("--text-primary", "#F8FAFC"),
      textSecondary: val("--text-secondary", "#94A3B8"),
      grid: val("--chart-grid", "rgba(148,163,184,0.12)"),
      accent: val("--accent-primary", "#3B82F6"),
      critical: val("--sev-critical", "#EF4444"),
      high: val("--sev-high", "#F97316"),
      medium: val("--sev-medium", "#F59E0B"),
      low: val("--sev-low", "#3B82F6"),
      info: val("--sev-info", "#64748B"),
      success: val("--status-success", "#10B981"),
      cardBg: val("--bg-card", "#111827"),
    };
  }

  function destroyChart(id) {
    if (chartRegistry[id]) {
      chartRegistry[id].destroy();
      delete chartRegistry[id];
    }
  }

  function baseScales(palette) {
    return {
      x: {
        ticks: { color: palette.textSecondary, font: { size: 11 } },
        grid: { color: palette.grid },
      },
      y: {
        beginAtZero: true,
        ticks: { color: palette.textSecondary, precision: 0, font: { size: 11 } },
        grid: { color: palette.grid },
      },
    };
  }

  function renderCharts(chartsData) {
    if (typeof Chart === "undefined" || !chartsData) return;
    const p = getPalette();
    Chart.defaults.color = p.textSecondary;
    Chart.defaults.font.family = '"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';

    // 1. Vulnerabilities by Severity
    const sevCtx = document.getElementById("chartBySeverity");
    if (sevCtx) {
      destroyChart("chartBySeverity");
      chartRegistry.chartBySeverity = new Chart(sevCtx, {
        type: "doughnut",
        data: {
          labels: chartsData.by_severity.labels,
          datasets: [
            {
              data: chartsData.by_severity.values,
              backgroundColor: [p.critical, p.high, p.medium, p.low, p.info],
              borderColor: p.cardBg,
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "right", labels: { color: p.textSecondary, boxWidth: 12 } } },
        },
      });
    }

    // 2. Vulnerabilities by Language
    const langCtx = document.getElementById("chartByLanguage");
    if (langCtx) {
      destroyChart("chartByLanguage");
      chartRegistry.chartByLanguage = new Chart(langCtx, {
        type: "bar",
        data: {
          labels: chartsData.by_language.labels.length ? chartsData.by_language.labels : ["No Data"],
          datasets: [
            {
              label: "Findings",
              data: chartsData.by_language.values.length ? chartsData.by_language.values : [0],
              backgroundColor: p.accent,
              borderRadius: 5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          indexAxis: "y",
          plugins: { legend: { display: false } },
          scales: baseScales(p),
        },
      });
    }

    // 3. Vulnerabilities by Category
    const catCtx = document.getElementById("chartByCategory");
    if (catCtx) {
      destroyChart("chartByCategory");
      chartRegistry.chartByCategory = new Chart(catCtx, {
        type: "bar",
        data: {
          labels: chartsData.by_category.labels.length ? chartsData.by_category.labels : ["No Data"],
          datasets: [
            {
              label: "Findings",
              data: chartsData.by_category.values.length ? chartsData.by_category.values : [0],
              backgroundColor: p.high,
              borderRadius: 5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: baseScales(p),
        },
      });
    }

    // 4. Scan Activity Over Time
    const timeCtx = document.getElementById("chartActivityTime");
    if (timeCtx) {
      destroyChart("chartActivityTime");
      const labels = chartsData.activity_over_time.labels;
      chartRegistry.chartActivityTime = new Chart(timeCtx, {
        type: "line",
        data: {
          labels: labels.length ? labels : ["No Scans"],
          datasets: [
            {
              label: "Scans",
              data: labels.length ? chartsData.activity_over_time.scans : [0],
              borderColor: p.accent,
              backgroundColor: "rgba(59,130,246,0.16)",
              fill: true,
              tension: 0.25,
            },
            {
              label: "Findings",
              data: labels.length ? chartsData.activity_over_time.findings : [0],
              borderColor: p.medium,
              tension: 0.25,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: baseScales(p),
        },
      });
    }

    // 5. Open vs Resolved Findings
    const openCtx = document.getElementById("chartOpenResolved");
    if (openCtx) {
      destroyChart("chartOpenResolved");
      chartRegistry.chartOpenResolved = new Chart(openCtx, {
        type: "doughnut",
        data: {
          labels: chartsData.open_vs_resolved.labels,
          datasets: [
            {
              data: chartsData.open_vs_resolved.values,
              backgroundColor: [p.high, p.success, p.info, p.medium],
              borderColor: p.cardBg,
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "right", labels: { color: p.textSecondary, boxWidth: 12 } } },
        },
      });
    }

    // 6. Project Security Overview
    const projCtx = document.getElementById("chartProjectOverview");
    if (projCtx) {
      destroyChart("chartProjectOverview");
      const projects = chartsData.project_overview || [];
      chartRegistry.chartProjectOverview = new Chart(projCtx, {
        type: "bar",
        data: {
          labels: projects.length ? projects.map((x) => x.name) : ["No Projects"],
          datasets: [
            {
              label: "Risk Score",
              data: projects.length ? projects.map((x) => x.risk_score) : [0],
              backgroundColor: p.accent,
              borderRadius: 5,
            },
            {
              label: "Total Findings",
              data: projects.length ? projects.map((x) => x.total) : [0],
              backgroundColor: p.medium,
              borderRadius: 5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: baseScales(p),
        },
      });
    }

    // 7. Most Vulnerable Projects
    const vulnProjCtx = document.getElementById("chartMostVulnerable");
    if (vulnProjCtx) {
      destroyChart("chartMostVulnerable");
      const vprojs = chartsData.most_vulnerable_projects || [];
      chartRegistry.chartMostVulnerable = new Chart(vulnProjCtx, {
        type: "bar",
        data: {
          labels: vprojs.length ? vprojs.map((x) => x.name) : ["No Projects"],
          datasets: [
            {
              label: "Critical + High",
              data: vprojs.length ? vprojs.map((x) => x.critical_high) : [0],
              backgroundColor: p.critical,
              borderRadius: 5,
            },
            {
              label: "Risk Score",
              data: vprojs.length ? vprojs.map((x) => x.risk_score) : [0],
              backgroundColor: p.high,
              borderRadius: 5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          indexAxis: "y",
          scales: baseScales(p),
        },
      });
    }
  }

  window.HexGuardCharts = { renderCharts };
})();
