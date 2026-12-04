const state = {
  token: sessionStorage.getItem("alfsec.sessionToken") || "",
  reports: new Map()
};

const $ = selector => document.querySelector(selector);
const tokenInput = $("#session-token");
const tokenMessage = $("#token-message");
const connectionState = $("#connection-state");
const toolList = $("#tool-list");
const engineList = $("#engine-list");
const results = $("#results");
tokenInput.value = state.token;

function setConnected(connected) {
  connectionState.textContent = connected ? "Oturum açık" : "Oturum kilitli";
  connectionState.classList.toggle("is-connected", connected);
  $("#refresh-doctor").disabled = !connected;
  document.querySelectorAll(".scan-form button").forEach(button => { button.disabled = !connected; });
  document.querySelectorAll(".scan-form input, .scan-form textarea, .scan-form select").forEach(input => { input.disabled = !connected; });
}

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = String(text);
  return element;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "X-AlfSec-Token": state.token,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers
    }
  });
  const contentType = response.headers.get("content-type") || "";
  if (!response.ok) {
    const body = contentType.includes("json") ? await response.json() : { error: await response.text() };
    throw new Error(body.error || `HTTP ${response.status}`);
  }
  return response;
}

async function loadDoctor() {
  try {
    const response = await api("/api/doctor");
    const environment = await response.json();
    const renderBadges = (container, entries, readyKey) => {
      container.replaceChildren();
      entries.forEach(entry => {
        const ready = readyKey ? entry[readyKey] : entry.available;
        const badge = makeElement("div", "tool-badge");
        badge.append(
          makeElement("strong", "", entry.name),
          makeElement("span", `badge ${ready ? "badge-good" : "badge-bad"}`, ready ? "HAZIR" : "EKSİK")
        );
        badge.title = ready ? `${entry.name} kullanılabilir` : entry.install;
        container.append(badge);
      });
    };
    renderBadges(engineList, environment.engines || [], "ready");
    renderBadges(toolList, environment.tools || []);
  } catch (error) {
    toolList.replaceChildren(makeElement("p", "form-message error", error.message));
    engineList.replaceChildren(makeElement("p", "form-message error", error.message));
  }
}

function addSummary(container, title, text) {
  const box = makeElement("div", "summary-box");
  box.append(makeElement("h4", "", title), makeElement("p", "", text || "Belirtilmedi."));
  container.append(box);
}

function renderReport(report) {
  state.reports.set(report.id, report);
  const card = makeElement("article", "result-card");
  const header = makeElement("div", "result-header");
  const heading = document.createElement("div");
  heading.append(
    makeElement("h3", "", report.title),
    makeElement("div", "result-target", report.target)
  );
  header.append(heading, makeElement("span", "badge badge-good", "TAMAMLANDI"));
  card.append(header);

  const checks = makeElement("div", "result-checks");
  (report.checks || []).forEach(check => {
    const item = makeElement("div", "check-card");
    item.append(makeElement("strong", "", check.name));
    if (check.value !== undefined && check.value !== null) item.append(makeElement("p", "", typeof check.value === "string" ? check.value : JSON.stringify(check.value)));
    if (check.explanation) item.append(makeElement("p", "", check.explanation));
    if (check.recommendation) item.append(makeElement("p", "", `Öneri: ${check.recommendation}`));
    const risk = check.risk || (check.present ? "Düşük" : "İncelenmeli");
    const riskClass = risk.toLowerCase().includes("yüksek") ? "risk-high" :
      risk.toLowerCase().includes("düşük") ? "risk-low" : "risk-review";
    item.append(makeElement("span", `risk ${riskClass}`, risk));
    checks.append(item);
  });
  if (checks.childElementCount) card.append(checks);

  addSummary(card, "Bu Sonuç Ne Anlama Geliyor?", report.summary?.meaning);
  addSummary(card, "Nasıl Kapatılır? / Önerilen Güvenlik Adımı", report.summary?.nextStep);
  const actions = makeElement("div", "report-actions");
  for (const format of ["json", "html"]) {
    const button = makeElement("button", "button button-quiet", `${format.toUpperCase()} rapor indir`);
    button.type = "button";
    button.addEventListener("click", () => downloadReport(report.id, format, button));
    actions.append(button);
  }
  card.append(actions);
  results.prepend(card);
}

async function downloadReport(id, format, button) {
  button.disabled = true;
  try {
    const response = await api("/api/report", {
      method: "POST",
      body: JSON.stringify({ id, format })
    });
    const blob = await response.blob();
    const disposition = response.headers.get("content-disposition") || "";
    const filename = disposition.match(/filename="([^"]+)"/)?.[1] || `alfsec-report.${format}`;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    URL.revokeObjectURL(link.href);
  } catch (error) {
    showError(error.message);
  } finally {
    button.disabled = false;
  }
}

function showError(message) {
  const card = makeElement("article", "result-card error-card");
  card.append(makeElement("strong", "", "İşlem tamamlanamadı"), makeElement("p", "muted", message));
  results.prepend(card);
}

$("#token-form").addEventListener("submit", async event => {
  event.preventDefault();
  state.token = tokenInput.value.trim();
  try {
    const response = await api("/api/doctor");
    await response.json();
    sessionStorage.setItem("alfsec.sessionToken", state.token);
    tokenMessage.textContent = "Güvenli oturum açıldı.";
    tokenMessage.classList.remove("error");
    setConnected(true);
    await loadDoctor();
  } catch (error) {
    state.token = "";
    tokenMessage.textContent = error.message;
    tokenMessage.classList.add("error");
    setConnected(false);
  }
});

$("#lock-button").addEventListener("click", () => {
  state.token = "";
  tokenInput.value = "";
  sessionStorage.removeItem("alfsec.sessionToken");
  tokenMessage.textContent = "Oturum kilitlendi.";
  tokenMessage.classList.remove("error");
  toolList.replaceChildren(makeElement("p", "muted", "Önce oturumu açın; AlfSec araçları denetlesin."));
  engineList.replaceChildren(makeElement("p", "muted", "Oturum kilitli."));
  setConnected(false);
});

$("#refresh-doctor").addEventListener("click", loadDoctor);

document.querySelectorAll(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(item => item.classList.toggle("is-active", item === tab));
    document.querySelectorAll(".analysis-panel").forEach(panel => {
      const selected = panel.dataset.panel === tab.dataset.tab;
      panel.hidden = !selected;
      panel.classList.toggle("is-active", selected);
    });
  });
});

document.querySelectorAll(".scan-form").forEach(form => {
  if (!form.dataset.kind) return;
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!state.token) return showError("Önce terminaldeki oturum tokenıyla bağlanın.");
    const kind = form.dataset.kind;
    const values = Object.fromEntries(new FormData(form).entries());
    if (form.elements.confirm) values.confirm = form.elements.confirm.checked;
    if (values.target) values.target = values.target.trim();
    if (values.path) values.path = values.path.trim();
    if (values.token) values.token = values.token.trim();
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    const loading = makeElement("article", "result-card loading", "Güvenlik kontrolü çalışıyor…");
    results.prepend(loading);
    try {
      const response = await api("/api/scan", {
        method: "POST",
        body: JSON.stringify({ kind, ...values })
      });
      const report = await response.json();
      loading.remove();
      renderReport(report);
    } catch (error) {
      loading.remove();
      showError(error.message);
    } finally {
      button.disabled = false;
    }
  });
});

document.querySelectorAll("[data-latest-report]").forEach(button => {
  button.addEventListener("click", () => {
    const report = [...state.reports.values()].at(-1);
    if (!report) return showError("İndirilecek rapor yok; önce bir modül çalıştırın.");
    downloadReport(report.id, button.dataset.latestReport, button);
  });
});

setConnected(Boolean(state.token));
if (state.token) loadDoctor();
