/* HexGuard Dashboard Overview Controller */

(function () {
  document.addEventListener("DOMContentLoaded", () => {
    const dataNode = document.getElementById("hgDashboardChartsPayload");
    if (!dataNode) return;

    let chartsPayload = null;
    try {
      chartsPayload = JSON.parse(dataNode.textContent || "{}");
    } catch (_) {
      return;
    }

    if (window.HexGuardCharts) {
      window.HexGuardCharts.renderCharts(chartsPayload);
    }

    window.addEventListener("hexguard:theme-changed", () => {
      if (window.HexGuardCharts && chartsPayload) {
        window.HexGuardCharts.renderCharts(chartsPayload);
      }
    });
  });
})();
