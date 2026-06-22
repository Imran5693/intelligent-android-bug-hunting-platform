(() => {
  const form = document.getElementById("ai-analysis-form");
  if (!form) return;

  const button = document.getElementById("ai-analysis-button");
  const progress = document.getElementById("ai-progress");
  const progressBar = document.getElementById("ai-progress-bar");
  const progressMessage = document.getElementById("ai-progress-message");
  const result = document.getElementById("ai-result");
  const steps = [...progress.querySelectorAll("li")];

  const escapeHtml = (value) => String(value ?? "")
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#039;");

  const setStage = (index, message, width) => {
    steps.forEach((step, position) => {
      step.classList.toggle("complete", position < index);
      step.classList.toggle("active", position === index);
    });
    progressMessage.textContent = message;
    progressBar.style.width = `${width}%`;
  };

  const renderAnalysis = (analysis) => {
    const observations = (analysis.observations || []).map((item) => `
      <article>
        <div><span class="badge severity-${escapeHtml(item.severity).toLowerCase()}">${escapeHtml(item.severity)}</span>
        <span class="category-pill">${escapeHtml(item.category)}</span></div>
        <h4>${escapeHtml(item.title)}</h4>
        <p><strong>Evidence:</strong> ${escapeHtml(item.evidence)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(item.impact)}</p>
      </article>`).join("");
    const priorities = (analysis.priorities || []).map((item) => `
      <li><strong>${escapeHtml(item.action)}</strong><span>${escapeHtml(item.reason)}</span></li>`).join("");
    result.innerHTML = `
      <div class="ai-result-header"><span class="ai-ready">Analysis complete</span><span>${escapeHtml(analysis.model)}</span></div>
      <section class="ai-summary-card"><h3>Executive summary</h3><p>${escapeHtml(analysis.summary)}</p></section>
      <section><h3>Risk overview</h3><p>${escapeHtml(analysis.risk_overview)}</p></section>
      <div class="ai-observations">${observations}</div>
      ${priorities ? `<section><h3>Remediation priorities</h3><ol class="priority-list">${priorities}</ol></section>` : ""}
      <details class="raw-output"><summary>Raw Ollama output</summary><pre>${escapeHtml(analysis.raw_output)}</pre></details>`;
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    button.textContent = "Analyzing…";
    progress.hidden = false;
    result.innerHTML = "";
    setStage(0, "Gathering current scan evidence…", 15);
    const timers = [
      setTimeout(() => setStage(1, "Preparing categorized evidence…", 35), 700),
      setTimeout(() => setStage(2, "Ollama is analyzing findings locally…", 68), 1600),
    ];
    try {
      const response = await fetch(form.action, {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Requested-With": "fetch"},
        body: "{}",
      });
      const payload = await response.json();
      if (!response.ok || !payload.ok) throw new Error(payload.error || "Analysis failed.");
      timers.forEach(clearTimeout);
      setStage(3, "Formatting the Ollama result…", 90);
      renderAnalysis(payload.analysis);
      steps.forEach((step) => { step.classList.remove("active"); step.classList.add("complete"); });
      progressBar.style.width = "100%";
      progressMessage.textContent = "Analysis complete";
      setTimeout(() => { progress.hidden = true; }, 900);
    } catch (error) {
      timers.forEach(clearTimeout);
      progress.hidden = true;
      result.innerHTML = `<div class="alert alert-danger"><strong>AI analysis failed.</strong> ${escapeHtml(error.message)}</div>`;
    } finally {
      button.disabled = false;
      button.textContent = "Analyze findings";
    }
  });
})();
