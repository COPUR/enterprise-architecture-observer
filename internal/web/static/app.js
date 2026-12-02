(function () {
  "use strict";

  var cachedRepos = [];

  function textCell(text) {
    var td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  function badgeSpan(label, ok) {
    var span = document.createElement("span");
    span.className = "badge " + (ok ? "badge-ok" : "badge-bad");
    span.textContent = label;
    return span;
  }

  function renderKPIs(data) {
    var grid = document.getElementById("kpi-grid");
    grid.replaceChildren();
    var items = [
      ["Total Tracked Repos", String(data.total_repos || 0)],
      ["Zero-Python Conformance", String(data.zero_python_passed || 0) + " / " + String(data.zero_python_required || 0)],
      ["CVE Gate Passed", String(data.cve_passed_count || 0) + " / " + String(data.total_repos || 0)],
      ["Gitignore Guardrails", String(data.gitignore_passed || 0) + " / " + String(data.total_repos || 0)],
      ["Backlog Tasks (Open)", String(data.open_backlog_items || 0)],
      ["Backlog Tasks (Done)", String(data.done_backlog_items || 0)]
    ];
    items.forEach(function (pair) {
      var card = document.createElement("div");
      card.className = "kpi-card";
      var label = document.createElement("div");
      label.className = "kpi-label";
      label.textContent = pair[0];
      var val = document.createElement("div");
      val.className = "kpi-value";
      val.textContent = pair[1];
      card.appendChild(label);
      card.appendChild(val);
      grid.appendChild(card);
    });
  }

  function renderRows(category) {
    var tbody = document.getElementById("repo-tbody");
    tbody.replaceChildren();
    cachedRepos.filter(function (row) {
      return category === "all" || (row.profile && row.profile.category === category);
    }).forEach(function (row) {
      var tr = document.createElement("tr");
      var p = row.profile || {};
      var g = row.guardrails || {};
      var b = row.backlog || {};

      tr.appendChild(textCell(p.name || ""));
      tr.appendChild(textCell(p.domain || ""));
      tr.appendChild(textCell(p.adm_phase || ""));
      tr.appendChild(textCell(p.bdat_layer || ""));
      tr.appendChild(textCell(p.target_stack || ""));

      var pyTd = document.createElement("td");
      var pyLabel = p.zero_python_required ? (g.zero_python_ok ? "PASS (0 .py)" : "FAIL (" + String(g.python_files || 0) + ")") : "N/A";
      pyTd.appendChild(badgeSpan(pyLabel, !p.zero_python_required || Boolean(g.zero_python_ok)));
      tr.appendChild(pyTd);

      var cveTd = document.createElement("td");
      var cveLabel = g.cve_scanned ? (g.cve_passed ? "PASS (0 CRIT/KEV)" : "FAIL (" + String(g.blocking_count || 0) + ")") : "FAIL (UNSCANNED)";
      cveTd.appendChild(badgeSpan(cveLabel, Boolean(g.cve_scanned && g.cve_passed)));
      tr.appendChild(cveTd);

      tr.appendChild(textCell(String(b.open_count || 0) + " / " + String(b.done_count || 0)));
      tbody.appendChild(tr);
    });
  }

  function load() {
    fetch("/api/v1/status")
      .then(function (r) { return r.json(); })
      .then(function (data) {
        document.getElementById("generated-badge").textContent = "Updated: " + (data.generated_at || "n/a");
        cachedRepos = data.repos || [];
        renderKPIs(data);
        renderRows(document.getElementById("category-filter").value);
        document.getElementById("strategy-md").textContent = data.strategy_markdown || "No strategy report generated yet.";
      })
      .catch(function (err) {
        document.getElementById("generated-badge").textContent = "Error: " + String(err);
      });
  }

  document.getElementById("category-filter").addEventListener("change", function (ev) {
    renderRows(ev.target.value);
  });

  load();
})();
