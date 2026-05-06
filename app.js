const COLUMN_ALIASES = {
  id: ["id", "policy id", "policyid", "policy_id", "번호", "정책 id", "정책id"],
  status: ["status", "enabled", "enable", "상태", "사용", "활성"],
  name: ["name", "policy name", "policyname", "이름", "정책명", "정책 이름"],
  incoming: ["incoming interface", "incoming", "srcintf", "from", "수신 인터페이스", "수신", "인바운드"],
  outgoing: ["outgoing interface", "outgoing", "dstintf", "to", "송신 인터페이스", "송신", "아웃바운드"],
  source: ["source", "src address", "srcaddr", "src_addr", "출발지", "소스", "source address"],
  destination: ["destination", "dst address", "dstaddr", "dst_addr", "목적지", "대상", "destination address"],
  service: ["service", "services", "서비스"],
  action: ["action", "동작", "액션"],
  nat: ["nat", "nat 사용", "nat enabled"],
  schedule: ["schedule", "스케줄"],
  profiles: ["security profiles", "profiles", "security profile", "utm", "보안 프로파일", "보안프로파일"],
  log: ["log allowed traffic", "log", "logging", "로그", "로그 설정"],
  hit: ["hit count", "hit", "hits", "hitcount", "hit_count", "히트 수", "히트수"],
  lastUsed: ["last used", "last hit", "last used time", "last_hit", "마지막 사용", "최종 사용"],
  comments: ["comments", "comment", "description", "주석", "설명", "비고"]
};

const RISK_TYPES = {
  ANY_ANY: "Any to Any",
  WAN_DANGER: "WAN Inbound Dangerous Service",
  UNUSED: "Unused Policy",
  NO_LOGGING: "No Logging",
  NO_PROFILE: "No Security Profile",
  DISABLED: "Disabled Policy",
  NAMING: "Naming Issue"
};

const DEFAULT_RULES = {
  wanKeywords: ["wan", "wan1", "wan2", "external", "internet", "outside", "외부", "인터넷"],
  dangerousServices: ["rdp", "ssh", "telnet", "ftp", "smb", "mssql", "mysql", "postgres", "vnc"],
  dangerousPorts: ["3389", "22", "23", "21", "445", "1433", "3306", "5432", "5900"]
};

const RECOMMENDATIONS = {
  [RISK_TYPES.ANY_ANY]: "출발지, 목적지, 서비스 범위를 최소화하고 업무 목적에 맞는 객체 기반 정책으로 분리해야 합니다.",
  [RISK_TYPES.WAN_DANGER]: "외부망에서 직접 원격관리 포트를 허용하지 말고 VPN, 접근통제, Source 제한, MFA 적용을 검토해야 합니다.",
  [RISK_TYPES.UNUSED]: "정책 필요성을 재검토하고 장기간 미사용 정책은 비활성화 또는 삭제 검토가 필요합니다.",
  [RISK_TYPES.NO_LOGGING]: "허용 정책은 보안 사고 추적과 감사 대응을 위해 로그 기록을 활성화해야 합니다.",
  [RISK_TYPES.NO_PROFILE]: "인터넷 또는 웹 트래픽 허용 정책에는 AntiVirus, Web Filter, IPS 등 적절한 보안 프로파일 적용을 검토해야 합니다.",
  [RISK_TYPES.DISABLED]: "장기간 비활성 상태인 정책은 운영 필요성을 확인하고 불필요하면 삭제 검토가 필요합니다.",
  [RISK_TYPES.NAMING]: "정책명은 출발지, 목적지, 서비스, 목적이 드러나도록 표준화하는 것이 좋습니다. 예: SSLVPN_to_Server_HTTPS_Admin"
};

const state = {
  rawRows: [],
  analyzedRows: [],
  currentFilter: "all",
  query: "",
  fileName: "",
  columnMapping: {},
  sortField: "riskLevel",
  sortDirection: "desc",
  rules: loadRules()
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => document.querySelectorAll(selector);

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  renderRuleInputs();
  renderRulePreview();
  const saved = localStorage.getItem("firewall-reviewer-data");
  if (saved) {
    try {
      const parsed = JSON.parse(saved);
      state.rawRows = parsed.rawRows || [];
      state.fileName = parsed.fileName || "LocalStorage";
      analyzeAndRender();
      toast("이전 분석 데이터를 복원했습니다.");
    } catch {
      localStorage.removeItem("firewall-reviewer-data");
      renderEmpty();
    }
  } else {
    renderEmpty();
  }
});

function bindEvents() {
  $("#csvFile").addEventListener("change", handleFileInput);
  $("#loadSampleBtn").addEventListener("click", loadSampleData);
  $("#resetBtn").addEventListener("click", resetAll);
  $("#searchInput").addEventListener("input", (event) => {
    state.query = event.target.value.trim().toLowerCase();
    renderPolicyTable();
  });

  $("#downloadResultCsvBtn").addEventListener("click", downloadResultCsv);
  $("#downloadReportBtn").addEventListener("click", downloadReportMarkdown);
  $("#downloadJsonBtn").addEventListener("click", downloadAuditJson);
  $("#copyReportBtn").addEventListener("click", copyReport);
  $("#copyRemediationBtn").addEventListener("click", copyRemediationPlan);
  $("#printReportBtn").addEventListener("click", () => window.print());
  $("#saveRulesBtn").addEventListener("click", saveRulesFromInputs);
  $("#resetRulesBtn").addEventListener("click", resetRulesToDefault);

  document.addEventListener("click", (event) => {
    if (event.target.matches("[data-close-modal]")) closePolicyModal();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closePolicyModal();
  });

  $$("th[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const field = th.dataset.sort;
      if (state.sortField === field) {
        state.sortDirection = state.sortDirection === "asc" ? "desc" : "asc";
      } else {
        state.sortField = field;
        state.sortDirection = "asc";
      }
      updateSortIndicators();
      renderPolicyTable();
    });
  });

  $$(".nav-link").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      switchSection(link.dataset.section);
    });
  });

  $$(".pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      $$(".pill").forEach((item) => item.classList.remove("active"));
      pill.classList.add("active");
      state.currentFilter = pill.dataset.filter;
      renderPolicyTable();
    });
  });

  const dropZone = $("#dropZone");
  ["dragenter", "dragover"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.remove("dragover");
    });
  });

  dropZone.addEventListener("drop", (event) => {
    const file = event.dataTransfer.files?.[0];
    if (file) readCsvFile(file);
  });
}

function switchSection(sectionId) {
  $$(".nav-link").forEach((link) => link.classList.toggle("active", link.dataset.section === sectionId));
  $$(".section").forEach((section) => section.classList.toggle("active-section", section.id === sectionId));
}

function handleFileInput(event) {
  const file = event.target.files?.[0];
  if (file) readCsvFile(file);
}

function readCsvFile(file) {
  if (!file.name.toLowerCase().endsWith(".csv")) {
    toast("CSV 파일만 업로드할 수 있습니다.");
    return;
  }

  showScanOverlay();
  const reader = new FileReader();
  reader.onload = () => {
    const text = String(reader.result || "");
    const parsed = parseCsv(text);
    if (!parsed.length) {
      toast("CSV 데이터를 읽지 못했습니다.");
      return;
    }

    state.rawRows = parsed;
    state.fileName = file.name;
    localStorage.setItem("firewall-reviewer-data", JSON.stringify({
      rawRows: state.rawRows,
      fileName: state.fileName
    }));
    analyzeAndRender();
    hideScanOverlay();
    toast(`${file.name} 분석이 완료되었습니다.`);
  };
  reader.readAsText(file, "UTF-8");
}

async function loadSampleData() {
  showScanOverlay();
  try {
    const response = await fetch("./sample_fortigate_policy.csv");
    if (!response.ok) throw new Error("sample fetch failed");
    const text = await response.text();
    state.rawRows = parseCsv(text);
    state.fileName = "sample_fortigate_policy.csv";
    localStorage.setItem("firewall-reviewer-data", JSON.stringify({
      rawRows: state.rawRows,
      fileName: state.fileName
    }));
    analyzeAndRender();
    hideScanOverlay();
    toast("샘플 데이터 분석이 완료되었습니다.");
  } catch {
    const fallback = getInlineSampleCsv();
    state.rawRows = parseCsv(fallback);
    state.fileName = "inline sample";
    analyzeAndRender();
    hideScanOverlay();
    toast("내장 샘플 데이터로 분석했습니다.");
  }
}

function resetAll() {
  state.rawRows = [];
  state.analyzedRows = [];
  state.fileName = "";
  state.currentFilter = "all";
  state.query = "";
  $("#searchInput").value = "";
  $$(".pill").forEach((pill) => pill.classList.toggle("active", pill.dataset.filter === "all"));
  localStorage.removeItem("firewall-reviewer-data");
  renderEmpty();
  toast("데이터를 초기화했습니다.");
}

function normalizeHeader(value) {
  return String(value || "")
    .replace(/^\uFEFF/, "")
    .trim()
    .toLowerCase()
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ");
}

function detectColumns(headers) {
  const normalized = headers.map((header) => ({ original: header, normalized: normalizeHeader(header) }));
  const mapping = {};

  Object.entries(COLUMN_ALIASES).forEach(([field, aliases]) => {
    const normalizedAliases = aliases.map(normalizeHeader);
    const exact = normalized.find((item) => normalizedAliases.includes(item.normalized));
    if (exact) {
      mapping[field] = exact.original;
      return;
    }

    const contains = normalized.find((item) =>
      normalizedAliases.some((alias) => item.normalized.includes(alias) || alias.includes(item.normalized))
    );
    if (contains) mapping[field] = contains.original;
  });

  return mapping;
}

function parseCsv(text) {
  const clean = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let current = "";
  let row = [];
  let insideQuotes = false;

  for (let i = 0; i < clean.length; i += 1) {
    const char = clean[i];
    const next = clean[i + 1];

    if (char === '"' && insideQuotes && next === '"') {
      current += '"';
      i += 1;
      continue;
    }

    if (char === '"') {
      insideQuotes = !insideQuotes;
      continue;
    }

    if (char === "," && !insideQuotes) {
      row.push(current);
      current = "";
      continue;
    }

    if ((char === "\n" || char === "\r") && !insideQuotes) {
      if (char === "\r" && next === "\n") i += 1;
      row.push(current);
      if (row.some((cell) => String(cell).trim() !== "")) rows.push(row);
      row = [];
      current = "";
      continue;
    }

    current += char;
  }

  row.push(current);
  if (row.some((cell) => String(cell).trim() !== "")) rows.push(row);

  if (rows.length < 2) return [];

  const headers = rows[0].map((header) => String(header || "").replace(/^\uFEFF/, "").trim());
  return rows.slice(1).map((cells) => {
    const obj = {};
    headers.forEach((header, index) => {
      obj[header] = String(cells[index] ?? "").trim();
    });
    return obj;
  });
}

function getField(row, mapping, field) {
  const key = mapping[field];
  return key ? String(row[key] ?? "").trim() : "";
}

function analyzeAndRender() {
  const headers = Object.keys(state.rawRows[0] || {});
  const mapping = detectColumns(headers);
  state.columnMapping = mapping;

  state.analyzedRows = state.rawRows.map((row, index) => {
    const normalized = {
      id: getField(row, mapping, "id") || String(index + 1),
      status: getField(row, mapping, "status") || "Enabled",
      name: getField(row, mapping, "name"),
      incoming: getField(row, mapping, "incoming"),
      outgoing: getField(row, mapping, "outgoing"),
      source: getField(row, mapping, "source"),
      destination: getField(row, mapping, "destination"),
      service: getField(row, mapping, "service"),
      action: getField(row, mapping, "action"),
      nat: getField(row, mapping, "nat"),
      schedule: getField(row, mapping, "schedule"),
      profiles: getField(row, mapping, "profiles"),
      log: getField(row, mapping, "log"),
      hit: getField(row, mapping, "hit"),
      lastUsed: getField(row, mapping, "lastUsed"),
      comments: getField(row, mapping, "comments")
    };

    const issues = detectRisks(normalized);
    const riskLevel = getRiskLevel(issues);
    const recommendations = [...new Set(issues.map((issue) => RECOMMENDATIONS[issue.type]))];

    const enriched = {
      ...normalized,
      key: `${index}-${normalized.id || "policy"}`,
      issues,
      riskLevel,
      findings: issues.map((issue) => issue.type),
      recommendation: recommendations.join(" / ") || "탐지된 이슈가 없습니다."
    };

    enriched.impactScore = calculatePolicyImpactScore(enriched);
    enriched.remediation = buildRemediation(enriched);
    return enriched;
  });

  renderAll();
}

function detectRisks(policy) {
  const issues = [];
  const source = norm(policy.source);
  const destination = norm(policy.destination);
  const service = norm(policy.service);
  const action = norm(policy.action);
  const incoming = norm(policy.incoming);
  const status = norm(policy.status);
  const log = norm(policy.log);
  const profiles = norm(policy.profiles);
  const name = norm(policy.name);
  const hitCount = parseInt(String(policy.hit || "").replace(/,/g, ""), 10);

  const isAccept = ["accept", "allow", "허용", "수락"].some((word) => action.includes(word));
  const isAnySource = ["all", "any"].includes(source) || source === "전체";
  const isAnyDestination = ["all", "any"].includes(destination) || destination === "전체";
  const isAnyService = ["all", "any"].includes(service) || service === "전체";

  if (isAnySource && isAnyDestination && isAnyService && isAccept) {
    issues.push({ type: RISK_TYPES.ANY_ANY, severity: "High" });
  }

  if (isWanInterface(incoming) && hasDangerousService(policy.service) && isAccept) {
    issues.push({ type: RISK_TYPES.WAN_DANGER, severity: "High" });
  }

  if ((!Number.isNaN(hitCount) && hitCount === 0) || isEmptyValue(policy.lastUsed)) {
    issues.push({ type: RISK_TYPES.UNUSED, severity: "Medium" });
  }

  if (isAccept && ["disabled", "disable", "off", "none", "no", "비활성", "꺼짐", "없음"].includes(log)) {
    issues.push({ type: RISK_TYPES.NO_LOGGING, severity: "Medium" });
  }

  if (isAccept && isNoProfile(profiles) && isWebOrAnyService(service)) {
    issues.push({ type: RISK_TYPES.NO_PROFILE, severity: "Medium" });
  }

  if (["disabled", "disable", "비활성", "꺼짐", "off"].includes(status)) {
    issues.push({ type: RISK_TYPES.DISABLED, severity: "Low" });
  }

  if (hasNamingIssue(name)) {
    issues.push({ type: RISK_TYPES.NAMING, severity: "Low" });
  }

  return issues;
}

function norm(value) {
  return String(value || "").trim().toLowerCase();
}

function isEmptyValue(value) {
  const v = norm(value);
  return !v || ["-", "none", "n/a", "na", "없음", "비어 있음"].includes(v);
}

function isWanInterface(incoming) {
  return state.rules.wanKeywords.some((word) => incoming.includes(norm(word)));
}

function hasDangerousService(serviceValue) {
  const service = norm(serviceValue);
  const names = state.rules.dangerousServices.map(norm);
  const ports = state.rules.dangerousPorts.map((port) => String(port).trim()).filter(Boolean);
  return names.some((name) => service.includes(name)) || ports.some((port) => new RegExp(`(^|[^0-9])${port}([^0-9]|$)`).test(service));
}

function isNoProfile(profiles) {
  return !profiles || ["none", "empty", "-", "없음", "비어 있음", "no", "disabled"].includes(profiles);
}

function isWebOrAnyService(service) {
  return ["http", "https", "all", "any", "전체"].some((word) => service.includes(word));
}

function hasNamingIssue(name) {
  if (!name || name.length <= 3) return true;
  const weakNames = ["test", "temp", "임시", "allow", "policy", "정책1", "policy1", "rule", "허용"];
  return weakNames.some((word) => name === word || name.includes(word));
}

function getRiskLevel(issues) {
  if (issues.some((issue) => issue.severity === "High")) return "High";
  if (issues.some((issue) => issue.severity === "Medium")) return "Medium";
  if (issues.some((issue) => issue.severity === "Low")) return "Low";
  return "Clean";
}

function renderAll() {
  renderKpis();
  renderRiskBars();
  renderTopFindings();
  renderAiConsole();
  renderColumnMapping();
  updateSortIndicators();
  renderPolicyTable();
  renderRiskCenter();
  renderExecutiveSnapshot();
  renderRemediationBoard();
  renderRulePreview();
  renderReport();
  $("#fileHint").textContent = `${state.fileName || "CSV"} · ${state.analyzedRows.length}개 정책 분석 완료`;
}

function renderEmpty() {
  $("#kpiGrid").innerHTML = getEmptyMessage("CSV를 업로드하거나 샘플 데이터를 불러오세요.");
  $("#riskBars").innerHTML = getEmptyMessage("분석 데이터가 없습니다.");
  $("#topFindings").innerHTML = getEmptyMessage("탐지된 Finding이 없습니다.");
  $("#aiConsole").innerHTML = getEmptyMessage("CSV 업로드 후 AI 분석 로그가 표시됩니다.");
  $("#columnMapping").innerHTML = getEmptyMessage("CSV 컬럼 자동 매핑 결과가 표시됩니다.");
  $("#mappingStatus").textContent = "Ready";
  $("#policyTableBody").innerHTML = `<tr><td colspan="16" class="empty">분석할 정책 데이터가 없습니다.</td></tr>`;
  $("#riskCenterGrid").innerHTML = getEmptyMessage("분석 데이터가 없습니다.");
  $("#executiveHeadline").textContent = "CSV를 업로드하면 경영진 보고용 요약이 생성됩니다.";
  $("#executiveMetrics").innerHTML = "";
  $("#remediationSummary").innerHTML = getEmptyMessage("분석 후 조치 우선순위가 생성됩니다.");
  $("#remediationBoard").innerHTML = getEmptyMessage("분석 데이터가 없습니다.");
  $("#reportPreview").innerHTML = getEmptyMessage("보고서 미리보기가 여기에 표시됩니다.");
  $("#reportMarkdown").value = "";
  $("#fileHint").textContent = "브라우저 로컬에서만 처리되며 서버로 전송되지 않습니다.";
}

function getEmptyMessage(message) {
  return `<div class="empty">${escapeHtml(message)}</div>`;
}

function getStats() {
  const rows = state.analyzedRows;
  const count = (predicate) => rows.filter(predicate).length;
  const stats = {
    total: rows.length,
    high: count((row) => row.riskLevel === "High"),
    medium: count((row) => row.riskLevel === "Medium"),
    low: count((row) => row.riskLevel === "Low"),
    clean: count((row) => row.riskLevel === "Clean"),
    anyAny: count((row) => hasFinding(row, RISK_TYPES.ANY_ANY)),
    wanDanger: count((row) => hasFinding(row, RISK_TYPES.WAN_DANGER)),
    noLogging: count((row) => hasFinding(row, RISK_TYPES.NO_LOGGING)),
    unused: count((row) => hasFinding(row, RISK_TYPES.UNUSED)),
    noProfile: count((row) => hasFinding(row, RISK_TYPES.NO_PROFILE)),
    naming: count((row) => hasFinding(row, RISK_TYPES.NAMING)),
    disabled: count((row) => hasFinding(row, RISK_TYPES.DISABLED))
  };
  const penalty = (stats.high * 18) + (stats.medium * 8) + (stats.low * 3);
  stats.healthScore = stats.total ? Math.max(0, Math.min(100, 100 - Math.round(penalty / Math.max(stats.total, 1)))) : 0;
  return stats;
}

function hasFinding(row, type) {
  return row.findings.includes(type);
}

function renderKpis() {
  const stats = getStats();
  const cards = [
    ["Policy Health Score", stats.healthScore, "score", "%"],
    ["전체 정책 수", stats.total, "", ""],
    ["High Risk 정책 수", stats.high, "high", ""],
    ["Medium Risk 정책 수", stats.medium, "medium", ""],
    ["Any 허용 정책 수", stats.anyAny, "high", ""],
    ["WAN 위험 포트 허용", stats.wanDanger, "high", ""],
    ["로그 미설정", stats.noLogging, "medium", ""],
    ["미사용 정책", stats.unused, "medium", ""],
    ["보안 프로파일 미적용", stats.noProfile, "medium", ""]
  ];

  $("#kpiGrid").innerHTML = cards.map(([label, value, type, suffix], index) => `
    <div class="kpi-card ${type}" style="animation-delay:${index * 45}ms">
      <span>${label}</span>
      <strong data-count="${value}" data-suffix="${suffix}">0${suffix}</strong>
    </div>
  `).join("");

  animateCounters();
}

function animateCounters() {
  $$("[data-count]").forEach((node) => {
    const target = Number(node.dataset.count || 0);
    const duration = 650;
    const start = performance.now();

    function tick(now) {
      const progress = Math.min((now - start) / duration, 1);
      node.textContent = `${Math.round(target * easeOutCubic(progress)).toLocaleString()}${node.dataset.suffix || ""}`;
      if (progress < 1) requestAnimationFrame(tick);
    }

    requestAnimationFrame(tick);
  });
}

function easeOutCubic(x) {
  return 1 - Math.pow(1 - x, 3);
}

function renderRiskBars() {
  const stats = getStats();
  const max = Math.max(stats.total, 1);
  const bars = [
    ["High", stats.high, "var(--red)"],
    ["Medium", stats.medium, "var(--yellow)"],
    ["Low", stats.low, "var(--low)"],
    ["Clean", stats.clean, "var(--green)"]
  ];

  $("#riskBars").innerHTML = bars.map(([label, value, color]) => `
    <div class="risk-bar-row">
      <span>${label}</span>
      <div class="risk-bar-track">
        <div class="risk-bar-fill" style="background:${color}; width:${(value / max) * 100}%"></div>
      </div>
      <strong>${value}</strong>
    </div>
  `).join("");
}

function renderTopFindings() {
  const stats = getStats();
  const items = [
    ["Any to Any", stats.anyAny],
    ["WAN Dangerous Service", stats.wanDanger],
    ["No Logging", stats.noLogging],
    ["No Security Profile", stats.noProfile],
    ["Unused Policy", stats.unused],
    ["Naming Issue", stats.naming],
    ["Disabled Policy", stats.disabled]
  ].sort((a, b) => b[1] - a[1]);

  $("#topFindings").innerHTML = items.map(([label, value]) => `
    <div class="finding-item">
      <span>${label}</span>
      <strong>${value}</strong>
    </div>
  `).join("");
}


function renderAiConsole() {
  const stats = getStats();
  const lines = [];
  lines.push({ text: `${state.analyzedRows.length}개 정책 로드 완료 · 컬럼 자동 매핑 수행`, type: "clean" });
  if (stats.high > 0) lines.push({ text: `High Risk ${stats.high}건 탐지 · Any/WAN 위험 포트 우선 검토 필요`, type: "critical" });
  if (stats.anyAny > 0) lines.push({ text: `Any to Any 정책 ${stats.anyAny}건 발견 · 최소 권한 원칙 위반 가능성`, type: "critical" });
  if (stats.wanDanger > 0) lines.push({ text: `WAN Inbound 위험 서비스 ${stats.wanDanger}건 발견 · VPN/MFA/Source 제한 권고`, type: "critical" });
  if (stats.noLogging > 0) lines.push({ text: `로그 미설정 허용 정책 ${stats.noLogging}건 · 사고 추적성 저하 가능`, type: "warning" });
  if (stats.unused > 0) lines.push({ text: `미사용 의심 정책 ${stats.unused}건 · 삭제/비활성화 후보`, type: "warning" });
  if (stats.high === 0 && stats.medium === 0) lines.push({ text: `주요 운영 리스크가 탐지되지 않았습니다. Clean 상태입니다.`, type: "clean" });
  lines.push({ text: `종합 정책 건강도 ${stats.healthScore}% · Markdown 보고서 생성 완료`, type: stats.healthScore >= 80 ? "clean" : stats.healthScore >= 60 ? "warning" : "critical" });

  $("#aiConsole").innerHTML = lines.map((line, index) => `
    <div class="console-line ${line.type}" style="animation-delay:${index * 80}ms">${escapeHtml(line.text)}</div>
  `).join("");
}

function renderColumnMapping() {
  const labels = {
    id: "정책 ID",
    status: "상태",
    name: "정책명",
    incoming: "수신 인터페이스",
    outgoing: "송신 인터페이스",
    source: "출발지",
    destination: "목적지",
    service: "서비스",
    action: "동작",
    nat: "NAT",
    schedule: "스케줄",
    profiles: "보안 프로파일",
    log: "로그",
    hit: "히트 수",
    lastUsed: "마지막 사용",
    comments: "주석"
  };
  const items = Object.entries(labels).map(([key, label], index) => {
    const mapped = state.columnMapping[key];
    return `<div class="mapping-item ${mapped ? "" : "missing"}" style="animation-delay:${index * 25}ms">
      <span>${label}</span>
      <strong>${escapeHtml(mapped || "미매핑")}</strong>
    </div>`;
  }).join("");
  const mappedCount = Object.values(state.columnMapping).filter(Boolean).length;
  $("#mappingStatus").textContent = `${mappedCount}/16 Mapped`;
  $("#columnMapping").innerHTML = items;
}

function updateSortIndicators() {
  $$("th[data-sort]").forEach((th) => {
    th.classList.remove("sorted-asc", "sorted-desc");
    if (th.dataset.sort === state.sortField) {
      th.classList.add(state.sortDirection === "asc" ? "sorted-asc" : "sorted-desc");
    }
  });
}

function showScanOverlay() {
  const overlay = $("#scanOverlay");
  if (overlay) overlay.classList.add("show");
}

function hideScanOverlay() {
  window.setTimeout(() => {
    const overlay = $("#scanOverlay");
    if (overlay) overlay.classList.remove("show");
  }, 360);
}

function renderPolicyTable() {
  const rows = getFilteredRows();
  if (!rows.length) {
    $("#policyTableBody").innerHTML = `<tr><td colspan="16" class="empty">조건에 맞는 정책이 없습니다.</td></tr>`;
    return;
  }

  $("#policyTableBody").innerHTML = rows.map((row, index) => `
    <tr data-policy-key="${escapeHtml(row.key)}" style="animation-delay:${Math.min(index * 18, 400)}ms">
      <td>${escapeHtml(row.id)}</td>
      <td>${escapeHtml(row.status)}</td>
      <td><strong>${escapeHtml(row.name || "-")}</strong></td>
      <td>${escapeHtml(row.incoming)}</td>
      <td>${escapeHtml(row.outgoing)}</td>
      <td>${escapeHtml(row.source)}</td>
      <td>${escapeHtml(row.destination)}</td>
      <td>${escapeHtml(row.service)}</td>
      <td>${escapeHtml(row.action)}</td>
      <td>${escapeHtml(row.nat)}</td>
      <td>${escapeHtml(row.log)}</td>
      <td>${escapeHtml(row.hit)}</td>
      <td>${escapeHtml(row.lastUsed)}</td>
      <td><span class="badge ${row.riskLevel}">${row.riskLevel}</span></td>
      <td><div class="finding-tags">${row.findings.length ? row.findings.map((finding) => `<span class="tag">${escapeHtml(finding)}</span>`).join("") : `<span class="tag">Clean</span>`}</div></td>
      <td>${escapeHtml(row.recommendation)}<br><span class="tag">상세 보기</span></td>
    </tr>
  `).join("");

  $$("#policyTableBody tr[data-policy-key]").forEach((tr) => {
    tr.addEventListener("click", () => openPolicyModal(tr.dataset.policyKey));
  });
}

function getFilteredRows() {
  let rows = [...state.analyzedRows];

  rows = rows.filter((row) => {
    switch (state.currentFilter) {
      case "High":
      case "Medium":
      case "Low":
      case "Clean":
        return row.riskLevel === state.currentFilter;
      case "any-any":
        return hasFinding(row, RISK_TYPES.ANY_ANY);
      case "wan-danger":
        return hasFinding(row, RISK_TYPES.WAN_DANGER);
      case "no-logging":
        return hasFinding(row, RISK_TYPES.NO_LOGGING);
      case "unused":
        return hasFinding(row, RISK_TYPES.UNUSED);
      default:
        return true;
    }
  });

  if (state.query) {
    rows = rows.filter((row) => JSON.stringify(row).toLowerCase().includes(state.query));
  }

  rows.sort((a, b) => compareRows(a, b, state.sortField, state.sortDirection));
  return rows;
}

function compareRows(a, b, field, direction) {
  const riskRank = { High: 4, Medium: 3, Low: 2, Clean: 1 };
  let av = a[field] ?? "";
  let bv = b[field] ?? "";
  if (field === "riskLevel") {
    av = riskRank[av] || 0;
    bv = riskRank[bv] || 0;
  } else if (["id", "hit"].includes(field)) {
    av = Number(String(av).replace(/,/g, "")) || 0;
    bv = Number(String(bv).replace(/,/g, "")) || 0;
  } else {
    av = String(av).toLowerCase();
    bv = String(bv).toLowerCase();
  }
  if (av < bv) return direction === "asc" ? -1 : 1;
  if (av > bv) return direction === "asc" ? 1 : -1;
  return 0;
}

function renderRiskCenter() {
  const riskGroups = [
    RISK_TYPES.ANY_ANY,
    RISK_TYPES.WAN_DANGER,
    RISK_TYPES.NO_LOGGING,
    RISK_TYPES.NO_PROFILE,
    RISK_TYPES.UNUSED,
    RISK_TYPES.NAMING,
    RISK_TYPES.DISABLED
  ];

  $("#riskCenterGrid").innerHTML = riskGroups.map((type) => {
    const rows = state.analyzedRows.filter((row) => hasFinding(row, type));
    const list = rows.slice(0, 8).map((row) => `
      <li><strong>#${escapeHtml(row.id)} ${escapeHtml(row.name || "-")}</strong><br>
      ${escapeHtml(row.source)} → ${escapeHtml(row.destination)} / ${escapeHtml(row.service)}</li>
    `).join("");

    return `
      <div class="risk-box glass">
        <div class="risk-box-head">
          <h3>${escapeHtml(type)}</h3>
          <span class="badge ${rows.some((row) => row.riskLevel === "High") ? "High" : rows.length ? "Medium" : "Clean"}">${rows.length}</span>
        </div>
        <ul>${list || `<li>탐지된 정책이 없습니다.</li>`}</ul>
      </div>
    `;
  }).join("");
}

function buildReportMarkdown() {
  const stats = getStats();
  const highRows = state.analyzedRows.filter((row) => row.riskLevel === "High");
  const mediumRows = state.analyzedRows.filter((row) => row.riskLevel === "Medium");
  const now = new Date().toLocaleString("ko-KR");

  const policyLine = (row) => `| ${row.id} | ${row.name || "-"} | ${row.incoming || "-"} | ${row.source || "-"} | ${row.destination || "-"} | ${row.service || "-"} | ${row.findings.join(", ") || "Clean"} |`;

  return `# AI Firewall Policy Risk Reviewer 보고서

## 1. 점검 개요
- 점검 일시: ${now}
- 분석 파일: ${state.fileName || "-"}
- 점검 방식: FortiGate 정책 CSV 기반 브라우저 로컬 정적 분석
- 점검 목적: 과도한 허용 정책, 외부망 위험 포트 노출, 로그 미설정, 보안 프로파일 미적용, 미사용 정책 등 운영 리스크 1차 식별

> 본 결과는 보안 담당자의 1차 리뷰를 돕기 위한 보조 진단 결과이며, 실제 운영 환경의 업무 목적과 예외 승인 내역을 함께 검토해야 합니다.

## 2. 전체 정책 현황
| 항목 | 수량 |
|---|---:|
| 전체 정책 수 | ${stats.total} |
| High Risk | ${stats.high} |
| Medium Risk | ${stats.medium} |
| Low Risk | ${stats.low} |
| Clean | ${stats.clean} |

## 3. 주요 리스크 요약
| 리스크 유형 | 탐지 수 |
|---|---:|
| Any to Any 허용 | ${stats.anyAny} |
| WAN 위험 포트 허용 | ${stats.wanDanger} |
| 로그 미설정 | ${stats.noLogging} |
| 보안 프로파일 미적용 | ${stats.noProfile} |
| 미사용 정책 | ${stats.unused} |
| 정책명 표준화 미흡 | ${stats.naming} |
| 비활성 정책 | ${stats.disabled} |

## 4. High Risk 정책 목록
${highRows.length ? `| ID | Name | Incoming | Source | Destination | Service | Findings |
|---|---|---|---|---|---|---|
${highRows.map(policyLine).join("\n")}` : "High Risk 정책이 탐지되지 않았습니다."}

## 5. Medium Risk 정책 목록
${mediumRows.length ? `| ID | Name | Incoming | Source | Destination | Service | Findings |
|---|---|---|---|---|---|---|
${mediumRows.map(policyLine).join("\n")}` : "Medium Risk 정책이 탐지되지 않았습니다."}

## 6. 조치 우선순위
${buildRemediationMarkdown()}

## 7. 정책 개선 권고
- 정책명은 출발지, 목적지, 서비스, 목적이 드러나도록 표준화합니다.
- 예시: SSLVPN_to_Server_HTTPS_Admin, LAN_to_WAN_HTTP_Business
- Source, Destination, Service는 가능한 객체 단위로 최소 권한 원칙을 적용합니다.
- 정책 변경 시 승인 이력, 변경 사유, 담당자를 주석 또는 별도 변경관리 문서에 기록합니다.

## 8. 경영진 보고용 요약
이번 점검에서는 총 ${stats.total}개 방화벽 정책을 분석했으며, High Risk ${stats.high}건, Medium Risk ${stats.medium}건이 탐지되었습니다. 특히 Any to Any 허용 정책과 외부망 위험 포트 허용 정책은 내부 시스템 침해 가능성을 높일 수 있으므로 우선적으로 검토가 필요합니다. 로그 미설정 및 미사용 정책은 감사 대응과 운영 안정성 관점에서 개선이 권장됩니다.
`;
}

function renderReport() {
  const markdown = buildReportMarkdown();
  $("#reportMarkdown").value = markdown;
  $("#reportPreview").innerHTML = markdownToHtml(markdown);
}

function markdownToHtml(markdown) {
  const lines = markdown.split("\n");
  let html = "";
  let inTable = false;

  lines.forEach((line) => {
    if (line.startsWith("|") && line.endsWith("|")) {
      const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
      if (cells.every((cell) => /^:?-{3,}:?$/.test(cell))) return;
      if (!inTable) {
        html += "<table><tbody>";
        inTable = true;
      }
      html += `<tr>${cells.map((cell) => `<td>${escapeHtml(cell)}</td>`).join("")}</tr>`;
      return;
    }

    if (inTable) {
      html += "</tbody></table>";
      inTable = false;
    }

    if (line.startsWith("# ")) html += `<h1>${escapeHtml(line.slice(2))}</h1>`;
    else if (line.startsWith("## ")) html += `<h2>${escapeHtml(line.slice(3))}</h2>`;
    else if (line.startsWith("### ")) html += `<h3>${escapeHtml(line.slice(4))}</h3>`;
    else if (line.startsWith("- ")) html += `<p>• ${escapeHtml(line.slice(2))}</p>`;
    else if (/^\d+\.\s/.test(line)) html += `<p>${escapeHtml(line)}</p>`;
    else if (line.startsWith("> ")) html += `<blockquote>${escapeHtml(line.slice(2))}</blockquote>`;
    else if (line.trim() === "") html += "";
    else html += `<p>${escapeHtml(line)}</p>`;
  });

  if (inTable) html += "</tbody></table>";
  return html;
}


function calculatePolicyImpactScore(row) {
  const weights = { High: 45, Medium: 22, Low: 8, Clean: 0 };
  const base = weights[row.riskLevel] || 0;
  const issuePenalty = row.issues.reduce((sum, issue) => sum + (issue.severity === "High" ? 12 : issue.severity === "Medium" ? 6 : 2), 0);
  const hit = parseInt(String(row.hit || "0").replace(/,/g, ""), 10);
  const exposureBonus = Number.isNaN(hit) ? 0 : Math.min(12, Math.floor(hit / 1000));
  return Math.min(100, base + issuePenalty + exposureBonus);
}

function buildRemediation(row) {
  if (!row.findings.length) {
    return {
      lane: "Monitor",
      priority: "정상 모니터링",
      action: "탐지된 이슈가 없으므로 정기 점검 주기에 맞춰 유지합니다.",
      before: `${row.source || "-"} → ${row.destination || "-"} / ${row.service || "-"}`,
      after: "현행 유지. 단, 업무 목적과 변경 이력은 주기적으로 확인합니다."
    };
  }

  if (row.riskLevel === "High") {
    return {
      lane: "Immediate",
      priority: "즉시 조치",
      action: "Source, Destination, Service 범위를 제한하고 외부 접근은 VPN·MFA·접근통제 기반으로 전환합니다.",
      before: `${row.incoming || "-"}에서 ${row.destination || "-"} 대상으로 ${row.service || "-"} 허용`,
      after: "업무 승인된 Source만 허용하고 위험 포트 직접 노출을 제거합니다."
    };
  }

  if (row.riskLevel === "Medium") {
    return {
      lane: "This Month",
      priority: "월내 개선",
      action: "로그 활성화, 보안 프로파일 적용, 미사용 정책 검토를 진행합니다.",
      before: `Log=${row.log || "-"}, Profiles=${row.profiles || "-"}, Hit=${row.hit || "-"}`,
      after: "로그 기록과 보안 프로파일을 적용하고 미사용 정책은 비활성화 후보로 전환합니다."
    };
  }

  return {
    lane: "Backlog",
    priority: "정리 대상",
    action: "정책명 표준화 또는 장기 비활성 정책 삭제 검토를 진행합니다.",
    before: `Name=${row.name || "-"}, Status=${row.status || "-"}`,
    after: "SRC_to_DST_SERVICE_PURPOSE 형식으로 이름을 정리하고 불필요 정책을 제거합니다."
  };
}

function renderExecutiveSnapshot() {
  const stats = getStats();
  if (!stats.total) return;

  const headline = stats.high > 0
    ? `총 ${stats.total}개 정책 중 High Risk ${stats.high}건이 탐지되었습니다. Any 허용 및 WAN 위험 포트 정책을 우선 차단·축소 검토해야 합니다.`
    : stats.medium > 0
      ? `총 ${stats.total}개 정책 중 High Risk는 없지만 Medium Risk ${stats.medium}건이 있어 로그, 보안 프로파일, 미사용 정책 정리가 필요합니다.`
      : `총 ${stats.total}개 정책 기준 주요 위험 정책은 탐지되지 않았으며 현재 정책 건강도는 ${stats.healthScore}%입니다.`;

  $("#executiveHeadline").textContent = headline;
  $("#executiveMetrics").innerHTML = [
    ["Health", `${stats.healthScore}%`],
    ["High", stats.high],
    ["WAN Risk", stats.wanDanger],
    ["No Log", stats.noLogging]
  ].map(([label, value]) => `
    <div class="metric-chip">
      <span>${label}</span>
      <strong>${value}</strong>
    </div>
  `).join("");
}

function renderRemediationBoard() {
  const lanes = ["Immediate", "This Month", "Backlog", "Monitor"];
  const labels = {
    Immediate: "즉시 조치",
    "This Month": "월내 개선",
    Backlog: "정리 대상",
    Monitor: "모니터링"
  };

  const rows = [...state.analyzedRows].sort((a, b) => b.impactScore - a.impactScore);
  const stats = getStats();

  $("#remediationSummary").innerHTML = `
    <div class="panel-title-row">
      <div>
        <p class="eyebrow">Priority Summary</p>
        <h3>High ${stats.high}건 · Medium ${stats.medium}건 · 개선 후보 ${rows.filter((row) => row.riskLevel !== "Clean").length}건</h3>
      </div>
      <span class="badge ${stats.high ? "High" : stats.medium ? "Medium" : "Clean"}">${stats.healthScore}% Health</span>
    </div>
  `;

  $("#remediationBoard").innerHTML = lanes.map((lane) => {
    const laneRows = rows.filter((row) => row.remediation.lane === lane).slice(0, 10);
    return `
      <div class="remediation-lane">
        <h3>${labels[lane]} <span class="badge ${lane === "Immediate" ? "High" : lane === "This Month" ? "Medium" : lane === "Backlog" ? "Low" : "Clean"}">${laneRows.length}</span></h3>
        ${laneRows.map((row, index) => `
          <article class="remediation-card" style="animation-delay:${index * 45}ms" onclick="openPolicyModal('${escapeHtml(row.key)}')">
            <div class="remediation-meta">
              <span class="badge ${row.riskLevel}">${row.riskLevel}</span>
              <span class="tag">Impact ${row.impactScore}</span>
            </div>
            <strong>#${escapeHtml(row.id)} ${escapeHtml(row.name || "-")}</strong>
            <p>${escapeHtml(row.remediation.action)}</p>
          </article>
        `).join("") || `<div class="empty">대상 정책 없음</div>`}
      </div>
    `;
  }).join("");
}

function buildRemediationMarkdown() {
  const rows = [...state.analyzedRows]
    .filter((row) => row.riskLevel !== "Clean")
    .sort((a, b) => b.impactScore - a.impactScore);

  if (!rows.length) {
    return "탐지된 조치 대상 정책이 없습니다. 정기 점검 주기에 따라 정책 현행성을 유지합니다.";
  }

  return rows.slice(0, 20).map((row, index) =>
    `${index + 1}. [${row.remediation.priority}] #${row.id} ${row.name || "-"} - ${row.remediation.action}`
  ).join("\n");
}

function copyRemediationPlan() {
  const text = buildRemediationMarkdown();
  navigator.clipboard?.writeText(text).then(() => toast("조치 계획을 복사했습니다.")).catch(() => {
    const temp = document.createElement("textarea");
    temp.value = text;
    document.body.appendChild(temp);
    temp.select();
    document.execCommand("copy");
    temp.remove();
    toast("조치 계획을 복사했습니다.");
  });
}

function openPolicyModal(key) {
  const row = state.analyzedRows.find((item) => item.key === key);
  if (!row) return;

  $$("#policyTableBody tr").forEach((tr) => tr.classList.toggle("selected-row", tr.dataset.policyKey === key));

  const modal = $("#policyModal");
  $("#modalContent").innerHTML = `
    <div class="panel-title-row">
      <div>
        <p class="eyebrow">Policy Detail</p>
        <h2 id="modalTitle">#${escapeHtml(row.id)} ${escapeHtml(row.name || "-")}</h2>
      </div>
      <div class="impact-score">${row.impactScore}</div>
    </div>

    <div class="modal-grid">
      <section class="modal-section">
        <h3>원본 정책 정보</h3>
        <div class="detail-list">
          ${[
            ["Status", row.status],
            ["Incoming", row.incoming],
            ["Outgoing", row.outgoing],
            ["Source", row.source],
            ["Destination", row.destination],
            ["Service", row.service],
            ["Action", row.action],
            ["NAT", row.nat],
            ["Log", row.log],
            ["Hit Count", row.hit],
            ["Last Used", row.lastUsed],
            ["Comment", row.comments]
          ].map(([k, v]) => `<div><strong>${escapeHtml(k)}</strong><span>${escapeHtml(v || "-")}</span></div>`).join("")}
        </div>
      </section>

      <section class="modal-section">
        <h3>탐지 결과 및 조치 제안</h3>
        <p><span class="badge ${row.riskLevel}">${row.riskLevel}</span></p>
        <div class="finding-tags">
          ${row.findings.length ? row.findings.map((finding) => `<span class="tag">${escapeHtml(finding)}</span>`).join("") : `<span class="tag">Clean</span>`}
        </div>
        <p style="color:var(--muted);line-height:1.7">${escapeHtml(row.recommendation)}</p>

        <div class="before-after">
          <div class="before-after-card">
            <span>Before</span>
            <p>${escapeHtml(row.remediation.before)}</p>
          </div>
          <div class="before-after-card">
            <span>After Recommendation</span>
            <p>${escapeHtml(row.remediation.after)}</p>
          </div>
          <div class="before-after-card">
            <span>Action Priority</span>
            <p>${escapeHtml(row.remediation.priority)} · ${escapeHtml(row.remediation.action)}</p>
          </div>
        </div>
      </section>
    </div>
  `;

  modal.classList.add("show");
  modal.setAttribute("aria-hidden", "false");
}

function closePolicyModal() {
  const modal = $("#policyModal");
  if (!modal) return;
  modal.classList.remove("show");
  modal.setAttribute("aria-hidden", "true");
}

function loadRules() {
  try {
    const saved = JSON.parse(localStorage.getItem("firewall-reviewer-rules") || "null");
    if (!saved) return structuredCloneSafe(DEFAULT_RULES);
    return {
      wanKeywords: normalizeRuleArray(saved.wanKeywords, DEFAULT_RULES.wanKeywords),
      dangerousServices: normalizeRuleArray(saved.dangerousServices, DEFAULT_RULES.dangerousServices),
      dangerousPorts: normalizeRuleArray(saved.dangerousPorts, DEFAULT_RULES.dangerousPorts)
    };
  } catch {
    return structuredCloneSafe(DEFAULT_RULES);
  }
}

function structuredCloneSafe(value) {
  return JSON.parse(JSON.stringify(value));
}

function normalizeRuleArray(value, fallback) {
  const arr = Array.isArray(value) ? value : String(value || "").split(",");
  const cleaned = arr.map((item) => String(item).trim()).filter(Boolean);
  return cleaned.length ? cleaned : [...fallback];
}

function renderRuleInputs() {
  $("#wanKeywordsInput").value = state.rules.wanKeywords.join(", ");
  $("#dangerServicesInput").value = state.rules.dangerousServices.join(", ");
  $("#dangerPortsInput").value = state.rules.dangerousPorts.join(", ");
}

function saveRulesFromInputs() {
  state.rules = {
    wanKeywords: normalizeRuleArray($("#wanKeywordsInput").value, DEFAULT_RULES.wanKeywords),
    dangerousServices: normalizeRuleArray($("#dangerServicesInput").value, DEFAULT_RULES.dangerousServices),
    dangerousPorts: normalizeRuleArray($("#dangerPortsInput").value, DEFAULT_RULES.dangerousPorts)
  };
  localStorage.setItem("firewall-reviewer-rules", JSON.stringify(state.rules));
  renderRuleInputs();
  renderRulePreview();

  if (state.rawRows.length) {
    showScanOverlay();
    window.setTimeout(() => {
      analyzeAndRender();
      hideScanOverlay();
      toast("커스텀 룰 기준으로 재분석했습니다.");
    }, 520);
  } else {
    toast("룰을 저장했습니다.");
  }
}

function resetRulesToDefault() {
  state.rules = structuredCloneSafe(DEFAULT_RULES);
  localStorage.setItem("firewall-reviewer-rules", JSON.stringify(state.rules));
  renderRuleInputs();
  renderRulePreview();

  if (state.rawRows.length) analyzeAndRender();
  toast("기본 탐지 룰로 복원했습니다.");
}

function renderRulePreview() {
  const preview = $("#rulePreview");
  if (!preview) return;
  preview.innerHTML = `
    <div class="rule-summary-list">
      <div><strong>WAN Keywords</strong><br><span class="hint">${escapeHtml(state.rules.wanKeywords.join(", "))}</span></div>
      <div><strong>Dangerous Services</strong><br><span class="hint">${escapeHtml(state.rules.dangerousServices.join(", "))}</span></div>
      <div><strong>Dangerous Ports</strong><br><span class="hint">${escapeHtml(state.rules.dangerousPorts.join(", "))}</span></div>
    </div>
  `;
}

function downloadAuditJson() {
  if (!state.analyzedRows.length) {
    toast("다운로드할 Audit JSON이 없습니다.");
    return;
  }

  const payload = {
    project: "AI Firewall Policy Risk Reviewer",
    generatedAt: new Date().toISOString(),
    fileName: state.fileName,
    rules: state.rules,
    stats: getStats(),
    columnMapping: state.columnMapping,
    policies: state.analyzedRows
  };

  downloadBlob(JSON.stringify(payload, null, 2), "firewall_policy_audit_artifact.json", "application/json;charset=utf-8");
}


function downloadResultCsv() {
  if (!state.analyzedRows.length) {
    toast("다운로드할 분석 결과가 없습니다.");
    return;
  }

  const headers = ["ID", "Status", "Name", "Incoming Interface", "Outgoing Interface", "Source", "Destination", "Service", "Action", "NAT", "Log", "Hit Count", "Last Used", "Risk Level", "Findings", "Recommendation"];
  const rows = state.analyzedRows.map((row) => [
    row.id,
    row.status,
    row.name,
    row.incoming,
    row.outgoing,
    row.source,
    row.destination,
    row.service,
    row.action,
    row.nat,
    row.log,
    row.hit,
    row.lastUsed,
    row.riskLevel,
    row.findings.join("; "),
    row.recommendation
  ]);

  const csv = toCsv([headers, ...rows]);
  downloadBlob(csv, "firewall_policy_risk_review_result.csv", "text/csv;charset=utf-8");
}

function downloadReportMarkdown() {
  if (!state.analyzedRows.length) {
    toast("다운로드할 보고서가 없습니다.");
    return;
  }

  downloadBlob(buildReportMarkdown(), "firewall_policy_risk_review_report.md", "text/markdown;charset=utf-8");
}

async function copyReport() {
  const text = $("#reportMarkdown").value;
  if (!text) {
    toast("복사할 보고서가 없습니다.");
    return;
  }

  try {
    await navigator.clipboard.writeText(text);
    toast("보고서 Markdown을 복사했습니다.");
  } catch {
    $("#reportMarkdown").select();
    document.execCommand("copy");
    toast("보고서 Markdown을 복사했습니다.");
  }
}

function toCsv(rows) {
  return "\uFEFF" + rows.map((row) => row.map((cell) => {
    const value = String(cell ?? "");
    return `"${value.replace(/"/g, '""')}"`;
  }).join(",")).join("\n");
}

function downloadBlob(content, fileName, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function toast(message) {
  const node = $("#toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => node.classList.remove("show"), 2800);
}

function getInlineSampleCsv() {
  return `Policy ID,Status,Policy Name,Incoming Interface,Outgoing Interface,Source,Destination,Service,Action,NAT,Schedule,Security Profiles,Log Allowed Traffic,Hit Count,Last Used,Comments
1,Enabled,LAN_to_WAN_HTTP_Business,lan,wan1,LAN_Subnet,all,HTTP HTTPS,ACCEPT,Enabled,always,AV WebFilter IPS,Enabled,15200,2026-05-01,정상 LAN to WAN 정책
2,Enabled,Allow_All,any,wan1,all,all,ALL,ACCEPT,Enabled,always,None,Disabled,982,2026-04-10,Any to Any 허용
3,Enabled,WAN_to_Server_RDP,wan1,dmz,all,Server_10.10.10.2,RDP 3389,ACCEPT,Enabled,always,None,Enabled,230,2026-04-22,WAN RDP
4,Enabled,WAN_to_Server_SSH,external,dmz,any,Server_10.10.10.3,SSH 22,ACCEPT,Enabled,always,None,Enabled,80,2026-04-18,WAN SSH
5,Enabled,Old_partner_policy,lan,wan1,Partner_Net,Partner_Server,HTTPS,ACCEPT,Enabled,always,AV WebFilter,Enabled,0,,미사용 정책
6,Enabled,No_Log_Web,lan,wan1,LAN_Subnet,Web_Service,HTTPS,ACCEPT,Enabled,always,AV WebFilter,Disabled,320,2026-04-28,로그 미설정
7,Enabled,Web_Without_Profile,lan,wan1,LAN_Subnet,all,HTTP HTTPS,ACCEPT,Enabled,always,None,Enabled,4100,2026-05-02,보안 프로파일 미적용
8,Disabled,Legacy_Disabled,lan,dmz,Old_Server,DB_Server,MSSQL,ACCEPT,Disabled,always,None,Disabled,0,,비활성 정책
9,Enabled,temp,lan,dmz,User_PC,Test_Server,ALL,ACCEPT,Disabled,always,-,Enabled,12,2026-03-20,정책명 미흡
10,Enabled,SSLVPN_to_Server_HTTPS_Admin,ssl.root,dmz,SSLVPN_Users,Admin_Server,HTTPS,ACCEPT,Disabled,always,AV IPS,Enabled,680,2026-05-04,VPN 정상 접근`;
}
