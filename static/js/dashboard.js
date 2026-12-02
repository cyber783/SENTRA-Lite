// Draws the three dashboard charts with Chart.js.
// The numbers come from the server, hidden in <script type="application/json" id="chart-data">.
(function () {
  "use strict";

  var dataElement = document.getElementById("chart-data");
  if (!dataElement) {
    return;                                   // no data on this page (e.g. nothing uploaded yet)
  }

  if (typeof Chart === "undefined") {         // chart.umd.js was not downloaded
    var note = document.getElementById("chart-missing");
    if (note) { note.hidden = false; }
    return;
  }

  var data = JSON.parse(dataElement.textContent);

  var GREEN = "#22c55e";
  var RED = "#f43f5e";
  var CYAN = "#22d3ee";
  Chart.defaults.color = "#cbd5e1";
  Chart.defaults.borderColor = "rgba(148, 163, 184, 0.15)";

  // 1. Doughnut: successful vs failed logins
  new Chart(document.getElementById("chartOutcome"), {
    type: "doughnut",
    data: {
      labels: ["Successful", "Failed"],
      datasets: [{ data: [data.success, data.failed], backgroundColor: [GREEN, RED], borderWidth: 0 }]
    },
    options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } }
  });

  // 2. Bar: the IP addresses with the most failed logins
  new Chart(document.getElementById("chartTopIps"), {
    type: "bar",
    data: {
      labels: data.top_ips.labels,
      datasets: [{ label: "Failed logins", data: data.top_ips.counts, backgroundColor: RED, borderRadius: 6 }]
    },
    options: {
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
    }
  });

  // 3. Line: successful and failed logins per hour
  new Chart(document.getElementById("chartTimeline"), {
    type: "line",
    data: {
      labels: data.timeline.labels,
      datasets: [
        { label: "Successful", data: data.timeline.success, borderColor: GREEN, backgroundColor: GREEN, tension: 0.3 },
        { label: "Failed", data: data.timeline.failed, borderColor: RED, backgroundColor: RED, tension: 0.3 }
      ]
    },
    options: {
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom" } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
    }
  });
})();
