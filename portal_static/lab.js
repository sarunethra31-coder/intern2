document.addEventListener("DOMContentLoaded", function () {
  let currentTarget = document.getElementById("target-vulnerable")?.classList.contains("active-vuln")
    ? "vulnerable"
    : "secured";

  function updateMeterVisual(score, complete, level) {
    const fill = document.getElementById("risk-meter-fill");
    if (!fill) return;
    fill.style.width = Math.max(0, Math.min(100, score)) + "%";
    if (!complete) {
      fill.style.backgroundColor = "#64748b";
    } else if (level === "Critical") {
      fill.style.backgroundColor = "#dc2626";
    } else if (level === "High") {
      fill.style.backgroundColor = "#ea580c";
    } else if (level === "Medium") {
      fill.style.backgroundColor = "#ca8a04";
    } else {
      fill.style.backgroundColor = "#16a34a";
    }
  }

  function applyAssessment(assessment) {
    if (!assessment) return;
    currentTarget = assessment.target || currentTarget;

    const secBtn = document.getElementById("target-secured");
    const vulnBtn = document.getElementById("target-vulnerable");
    if (secBtn && vulnBtn) {
      secBtn.className = "target-btn" + (currentTarget === "secured" ? " active-sec" : "");
      vulnBtn.className = "target-btn" + (currentTarget === "vulnerable" ? " active-vuln" : "");
    }

    const testedEl = document.getElementById("kpi-tested");
    const vulnEl = document.getElementById("kpi-vulnerable");
    const protEl = document.getElementById("kpi-protected");
    const untestEl = document.getElementById("kpi-untested");
    const scoreEl = document.getElementById("risk-score");
    const levelEl = document.getElementById("risk-level-badge");

    if (testedEl) testedEl.textContent = assessment.total_tested + " / " + assessment.total_tests;
    if (vulnEl) vulnEl.textContent = String(assessment.vulnerable_count);
    if (protEl) protEl.textContent = String(assessment.protected_count);
    if (untestEl) untestEl.textContent = String(assessment.not_tested_count);
    if (scoreEl) scoreEl.textContent = String(assessment.risk_score);

    if (levelEl) {
      levelEl.textContent = assessment.risk_level;
      levelEl.className =
        "risk-pill " +
        (assessment.complete ? "risk-" + assessment.risk_level : "risk-Incomplete");
    }
    updateMeterVisual(assessment.risk_score, assessment.complete, assessment.risk_level);
  }

  function applyModuleResult(res, target) {
    const statusEl = document.getElementById("status-" + res.key);
    const resultEl = document.getElementById("result-" + res.key);
    const compareEl = document.getElementById("compare-" + res.key);
    const btnEl = document.getElementById("btn-" + res.key);

    const activeOutcome = target === "vulnerable" ? res.vulnerable : res.secured;
    const isVuln =
      target === "vulnerable" ? res.vulnerable.is_vulnerable : !res.secured.is_protected;

    if (statusEl) {
      statusEl.textContent = isVuln ? "VULNERABLE" : "PROTECTED";
      statusEl.className = "badge " + (isVuln ? "badge-vuln" : "badge-prot");
    }
    if (resultEl) {
      resultEl.textContent = "";
      const strong = document.createElement("strong");
      strong.textContent = "Result: ";
      resultEl.appendChild(strong);
      resultEl.appendChild(document.createTextNode(activeOutcome.detail));
    }
    if (compareEl) {
      compareEl.textContent =
        "Vulnerable App: " +
        res.vulnerable.status +
        " (" +
        res.vulnerable.detail +
        ") • Secured App: " +
        res.secured.status +
        " (" +
        res.secured.detail +
        ")";
    }
    if (btnEl) {
      btnEl.textContent = "Retest";
    }
  }

  function resetTableToUntested() {
    document.querySelectorAll("[id^='status-']").forEach(function (el) {
      el.textContent = "NOT TESTED";
      el.className = "badge badge-untested";
    });
    document.querySelectorAll("[id^='btn-']").forEach(function (el) {
      el.textContent = "Test";
    });
    document.querySelectorAll("[id^='result-']").forEach(function (el) {
      el.textContent = "Not tested yet. Click Test to run check.";
    });
    document.querySelectorAll("[id^='compare-']").forEach(function (el) {
      el.textContent = "";
    });
  }

  // Initialize meter fill on load
  const initFill = document.getElementById("risk-meter-fill");
  if (initFill) {
    updateMeterVisual(
      Number(initFill.getAttribute("data-score") || 0),
      initFill.getAttribute("data-complete") === "1",
      initFill.getAttribute("data-level") || "Incomplete Assessment"
    );
  }

  document.querySelectorAll(".lab-form").forEach(function (form) {
    form.addEventListener("submit", async function (evt) {
      evt.preventDefault();
      const key = form.getAttribute("data-key");
      const input = form.querySelector('input[name="payload"]');
      const btn = document.getElementById("btn-" + key);
      const payload = input ? input.value : "";

      if (btn) btn.disabled = true;
      try {
        const resp = await fetch("/api/lab/test/" + encodeURIComponent(key), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ payload: payload, target: currentTarget }),
        });
        if (resp.ok) {
          const data = await resp.json();
          applyModuleResult(data, currentTarget);
          applyAssessment(data.assessment);
        }
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  });

  const testAllBtn = document.getElementById("test-all-btn");
  if (testAllBtn) {
    testAllBtn.addEventListener("click", async function () {
      testAllBtn.disabled = true;
      testAllBtn.textContent = "Testing All 7...";
      const payloads = {};
      document.querySelectorAll(".lab-form").forEach(function (form) {
        const key = form.getAttribute("data-key");
        const input = form.querySelector('input[name="payload"]');
        if (key && input) payloads[key] = input.value;
      });
      try {
        const resp = await fetch("/api/lab/run-all", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target: currentTarget, payloads: payloads }),
        });
        if (resp.ok) {
          const data = await resp.json();
          data.results.forEach(function (res) {
            applyModuleResult(res, currentTarget);
          });
          applyAssessment(data.assessment);
        }
      } finally {
        testAllBtn.disabled = false;
        testAllBtn.textContent = "Test All";
      }
    });
  }

  const resetBtn = document.getElementById("reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", async function () {
      const resp = await fetch("/api/lab/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: currentTarget }),
      });
      if (resp.ok) {
        const data = await resp.json();
        resetTableToUntested();
        applyAssessment(data.assessment);
      }
    });
  }

  ["target-secured", "target-vulnerable"].forEach(function (btnId) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.addEventListener("click", async function () {
      const newTarget = btn.getAttribute("data-target");
      const resp = await fetch("/api/lab/target", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: newTarget }),
      });
      if (resp.ok) {
        const data = await resp.json();
        applyAssessment(data.assessment);
        Object.values(data.results_by_key || {}).forEach(function (res) {
          applyModuleResult(res, data.assessment.target);
        });
      }
    });
  });
});
