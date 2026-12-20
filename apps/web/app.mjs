const SESSION_TOKEN_KEY = "quant.admin.sessionToken";

const ROLES = [
  "super_admin",
  "l2_trust_safety",
  "l1_moderator",
  "verification_ops",
  "support_agent",
];

const ALL_ACTIONS = [
  "case.read",
  "case.assign",
  "case.enforce",
  "account.read",
  "account.inspect_pii",
  "account.suspend",
  "account.ban",
  "account.unban",
  "verification.approve",
  "verification.reject",
  "plugin.read",
  "plugin.manage",
  "api_key.revoke",
  "approval.read",
  "approval.approve",
  "audit.read",
  "operator.list",
  "operator.invite",
  "operator.offboard",
  "metrics.read",
  "ai.read",
  "ai.manage",
  "ai.write",
];

const EXECUTABLE_ACTIONS = [
  { id: "case.read", sensitive: false, hint: "Read case details (Direct 200)" },
  { id: "case.assign", sensitive: false, hint: "Assign case to operator (Direct 200)" },
  { id: "case.enforce", sensitive: true, hint: "Enforce takedown/strike (Four-Eyes 202)" },
  { id: "account.read", sensitive: false, hint: "Read masked account view (Direct 200)" },
  { id: "account.inspect_pii", sensitive: true, hint: "Inspect PII with ticket ref (Four-Eyes 202)" },
  { id: "account.suspend", sensitive: true, hint: "Suspend account (Four-Eyes 202)" },
  { id: "account.ban", sensitive: true, hint: "Ban account permanently (Four-Eyes 202)" },
  { id: "account.unban", sensitive: false, hint: "Unban account (Direct 200)" },
  { id: "verification.approve", sensitive: true, hint: "Approve verification (Four-Eyes 202)" },
  { id: "verification.reject", sensitive: true, hint: "Reject verification (Four-Eyes 202)" },
  { id: "api_key.revoke", sensitive: true, hint: "Revoke product API key (Four-Eyes 202)" },
];

const SAMPLE_PLUGIN_MANIFEST = {
  name: "quant-gram-admin",
  product: "gram",
  version: "1.0.0",
  capabilities: [
    { id: "gram.post.takedown", action: "case.enforce", coreAction: "case.enforce" },
    { id: "gram.moments.privacy", action: "case.assign" },
  ],
  connectors: [
    { id: "drive-oauth", vaultRef: "openbao://quant/apps/gram/connectors/drive", provider: "quantdrive" },
  ],
  aiTiers: { Crust: true, Mantle: true, Core: false, monthlySpendCapUsd: 250 },
};

const state = {
  token: sessionStorage.getItem(SESSION_TOKEN_KEY) || "",
  me: null,
  approvals: [],
  operators: [],
  operatorsDenied: false,
  plugins: [],
  pluginFilter: "all",
  aiTiers: [],
  aiProviders: [],
  aiPresets: [],
  aiUsers: null,
  aiAgent: null,
  aiKeyPanel: null,
  aiDenied: false,
  bifrostOverview: null,
  bifrostHealth: null,
  bifrostHealthLoading: false,
  bifrostModels: null,
  bifrostModelsLoading: false,
  bifrostLiveLoaded: false,
  bifrostTest: {},
  bifrostPlaygroundResult: null,
  bifrostPlaygroundLoading: false,
  bifrostCatalogFilter: "all",
  bifrostCatalogSearch: "",
  bifrostProviderEditingId: null,
  auditEntries: [],
  auditDenied: false,
  auditVerify: null,
  auditSearch: "",
  auditLimit: 50,
  expandedAuditSeq: null,
  activeNav: "all",
  cmdkSelectedIndex: 0,
  ttlTimerId: null,
  confirmHandler: null,
  lastFocusedElement: null,
};

// ---- DOM Helpers (XSS-safe: textContent only) ----
function $(id) {
  return document.getElementById(id);
}

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null) continue;
    if (key === "className") {
      node.className = value;
    } else if (key === "text") {
      node.textContent = String(value);
    } else if (key === "dataset") {
      for (const [dk, dv] of Object.entries(value)) node.dataset[dk] = String(dv);
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "disabled" || key === "hidden") {
      node[key] = Boolean(value);
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === undefined || child === null) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function svgIcon(paths, size = 14) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  for (const d of paths) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

const ICONS = {
  check: () => svgIcon(["M20 6L9 17l-5-5"], 13),
  x: () => svgIcon(["M18 6L6 18", "M6 6l12 12"], 13),
  lock: () => svgIcon(["M7 11V7a5 5 0 0 1 10 0v4", "M5 11h14v10H5z"], 13),
  shieldCheck: () => svgIcon(["M12 3l7 3v5c0 4.5-3 8.4-7 9.8C8 19.4 5 15.5 5 11V6l7-3z", "M9.5 12l1.8 1.8L15 10"], 13),
  alert: () => svgIcon(["M12 9v4", "M12 17h.01", "M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"], 13),
  power: () => svgIcon(["M12 2v10", "M18.4 6.6a9 9 0 1 1-12.77.04"], 13),
};

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function formatUtc(iso) {
  if (!iso) return "--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function formatCountdown(iso) {
  if (!iso) return "--:--:--";
  const remaining = Math.max(0, Math.floor((new Date(iso).getTime() - Date.now()) / 1000));
  const h = String(Math.floor(remaining / 3600)).padStart(2, "0");
  const m = String(Math.floor((remaining % 3600) / 60)).padStart(2, "0");
  const s = String(remaining % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function showToast(message, variant = "info") {
  const region = $("toast-region");
  const toast = el("div", { className: `toast toast-${variant}`, text: message });
  region.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4500);
}

// ---- API Client ----
async function apiFetch(path, { method = "GET", body, headers = {}, skipAuthRedirect = false } = {}) {
  const reqHeaders = { ...headers };
  if (state.token) reqHeaders.authorization = `Bearer ${state.token}`;
  if (body !== undefined) reqHeaders["content-type"] = "application/json";

  const t0 = performance.now();
  const res = await fetch(path, {
    method,
    headers: reqHeaders,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const latencyMs = Math.round(performance.now() - t0);

  let data = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }

  if (res.status === 401 && !skipAuthRedirect) {
    handleSessionInvalidated(data?.error || "session_expired");
  }
  return { ok: res.ok, status: res.status, data, latencyMs };
}

function setToken(token) {
  state.token = token || "";
  if (state.token) {
    sessionStorage.setItem(SESSION_TOKEN_KEY, state.token);
  } else {
    sessionStorage.removeItem(SESSION_TOKEN_KEY);
  }
}

function handleSessionInvalidated(reason) {
  setToken("");
  state.me = null;
  if (state.ttlTimerId) {
    clearInterval(state.ttlTimerId);
    state.ttlTimerId = null;
  }
  $("console-shell").hidden = true;
  $("auth-gate").hidden = false;
  showAuthError(`Session closed (${reason}). Re-authenticate via Zero Trust or bootstrap secret.`);
}

function showAuthError(msg) {
  const box = $("auth-error");
  if (!msg) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.textContent = msg;
  box.hidden = false;
}

function hasCap(action) {
  return Boolean(state.me?.capabilities?.includes(action));
}

function canWriteAi() {
  return hasCap("ai.manage") || hasCap("ai.write");
}

// ---- Auth Flow ----
async function tryEnterConsole() {
  const res = await apiFetch("/v1/ops/me", { skipAuthRedirect: true });
  if (!res.ok) {
    setToken("");
    $("auth-gate").hidden = false;
    $("console-shell").hidden = true;
    return false;
  }
  state.me = res.data;
  showAuthError("");
  $("auth-gate").hidden = true;
  $("console-shell").hidden = false;
  renderHeaderAndRbac();
  populateActionSelect();
  startSessionTtlTicker();
  await refreshAll();
  if (hasCap("ai.read") && !state.aiDenied) refreshBifrostLive();
  return true;
}

function startSessionTtlTicker() {
  if (state.ttlTimerId) clearInterval(state.ttlTimerId);
  const update = () => {
    const ttlEl = $("staff-ttl");
    if (ttlEl && state.me?.session?.expiresAt) {
      ttlEl.textContent = formatCountdown(state.me.session.expiresAt);
    }
  };
  update();
  state.ttlTimerId = setInterval(update, 1000);
}

// ---- Data Loading ----
async function refreshAll() {
  if (!state.me) return;

  const [
    healthRes,
    meRes,
    approvalsRes,
    operatorsRes,
    pluginsRes,
    aiTiersRes,
    aiProvidersRes,
    aiPresetsRes,
    aiUsersRes,
    aiAgentRes,
    bifrostRes,
    auditRes,
    verifyRes,
  ] = await Promise.all([
    apiFetch("/healthz", { skipAuthRedirect: true }),
    apiFetch("/v1/ops/me"),
    apiFetch("/v1/ops/approvals"),
    apiFetch("/v1/ops/operators"),
    apiFetch("/v1/ops/plugins"),
    apiFetch("/v1/ops/ai/tiers"),
    apiFetch("/v1/ops/ai/providers"),
    apiFetch("/v1/ops/ai/presets"),
    apiFetch("/v1/ops/ai/users"),
    apiFetch("/v1/ops/quanty/agent/status"),
    apiFetch("/v1/ops/ai/bifrost/overview"),
    apiFetch(`/v1/ops/audit?limit=${state.auditLimit}`),
    apiFetch("/v1/ops/audit/verify"),
  ]);

  if (healthRes.ok) {
    $("health-latency").textContent = `${healthRes.latencyMs} ms`;
  }
  if (!meRes.ok) return;
  state.me = meRes.data;

  state.approvals = approvalsRes.ok ? approvalsRes.data.approvals || [] : [];

  if (operatorsRes.status === 403) {
    state.operatorsDenied = true;
    state.operators = [];
  } else if (operatorsRes.ok) {
    state.operatorsDenied = false;
    state.operators = operatorsRes.data.operators || [];
  }

  state.plugins = pluginsRes.ok ? pluginsRes.data.plugins || [] : [];

  if (
    aiTiersRes.status === 403 ||
    aiProvidersRes.status === 403 ||
    aiUsersRes.status === 403 ||
    aiAgentRes.status === 403 ||
    bifrostRes.status === 403
  ) {
    state.aiDenied = true;
    state.aiTiers = [];
    state.aiProviders = [];
    state.aiUsers = null;
    state.aiAgent = null;
    state.bifrostOverview = null;
  } else {
    state.aiDenied = false;
    if (aiTiersRes.ok) state.aiTiers = aiTiersRes.data.tiers || [];
    if (aiProvidersRes.ok) state.aiProviders = aiProvidersRes.data.providers || [];
    if (aiPresetsRes.ok) state.aiPresets = aiPresetsRes.data.presets || [];
    if (aiUsersRes.ok) state.aiUsers = aiUsersRes.data;
    state.aiAgent = aiAgentRes.ok ? aiAgentRes.data : null;
    if (bifrostRes.ok) state.bifrostOverview = bifrostRes.data;
  }

  if (auditRes.status === 403 || verifyRes.status === 403) {
    state.auditDenied = true;
    state.auditEntries = [];
    state.auditVerify = null;
  } else {
    state.auditDenied = false;
    if (auditRes.ok) state.auditEntries = auditRes.data.entries || [];
    if (verifyRes.ok) state.auditVerify = verifyRes.data;
  }

  renderAll();
}

function renderAll() {
  renderHeaderAndRbac();
  renderKpis();
  renderApprovals();
  renderOperators();
  renderPlugins();
  renderAi();
  renderBifrost();
  renderAudit();
  applySectionVisibility();
}

function renderHeaderAndRbac() {
  const op = state.me?.operator;
  if (!op) return;
  const host = window.location.host || "admin.quantrinity.in";
  $("rail-host").textContent = host;
  $("staff-display-name").textContent = op.displayName;
  $("staff-id").textContent = op.id;
  $("staff-token-version").textContent = `v${op.tokenVersion}`;
  $("staff-avatar").textContent = op.displayName
    .split(/\s+/)
    .map((w) => w[0] || "")
    .join("")
    .slice(0, 2)
    .toUpperCase() || "OP";

  const caps = new Set(state.me.capabilities || []);
  $("rbac-cap-count").textContent = `${caps.size}/${ALL_ACTIONS.length}`;
  $("rbac-drawer-role").textContent = op.role;
  $("rbac-active-summary").textContent = `Active role: ${op.role} (${caps.size} granted capabilities)`;

  const rolePills = $("role-pills").querySelectorAll(".role-pill");
  for (const pill of rolePills) {
    pill.classList.toggle("is-active", pill.dataset.role === op.role);
  }

  const grid = $("rbac-capabilities-grid");
  clearNode(grid);
  for (const action of ALL_ACTIONS) {
    const allowed = caps.has(action);
    grid.appendChild(
      el("div", { className: `cap-chip ${allowed ? "is-allowed" : "is-denied"}` }, [
        el("span", { text: action }),
        allowed ? ICONS.check() : ICONS.lock(),
      ]),
    );
  }

  // Toggle super_admin management controls visibly
  $("btn-toggle-invite").disabled = !hasCap("operator.invite");
  $("btn-toggle-plugin-form").disabled = !hasCap("plugin.manage");
}

function renderKpis() {
  $("nav-count-approvals").textContent = String(state.approvals.length);
  $("kpi-approvals").textContent = String(state.approvals.length);
  $("kpi-approvals-meta").textContent = hasCap("approval.approve")
    ? "Awaiting your distinct second approval"
    : "Approval execution restricted by role";

  if (state.operatorsDenied) {
    $("nav-count-operators").textContent = "--";
    $("kpi-operators").textContent = "RBAC";
    $("kpi-operators-meta").textContent = "super_admin required for operator directory";
  } else {
    const activeCount = state.operators.filter((o) => o.status === "active").length;
    const offboardedCount = state.operators.length - activeCount;
    $("nav-count-operators").textContent = String(state.operators.length);
    $("kpi-operators").textContent = `${activeCount} / ${state.operators.length}`;
    $("kpi-operators-meta").textContent = `${offboardedCount} offboarded · 0ms kill-switch ready`;
  }

  const vaultCount = state.plugins.reduce((acc, p) => acc + (p.manifest?.connectors?.length || 0), 0);
  $("nav-count-plugins").textContent = String(state.plugins.length);
  $("kpi-plugins").textContent = String(state.plugins.length);
  $("kpi-plugins-meta").textContent = `${vaultCount} masked OpenBao vault ref(s)`;

  if (state.auditDenied) {
    $("nav-count-audit").textContent = "--";
    $("kpi-audit").textContent = "RBAC";
    $("kpi-audit-meta").textContent = "audit.read requires super_admin or l2_trust_safety";
  } else if (state.auditVerify) {
    $("nav-count-audit").textContent = String(state.auditVerify.count);
    $("kpi-audit").textContent = state.auditVerify.ok ? "VERIFIED" : "BROKEN";
    $("kpi-audit-meta").textContent = `${state.auditVerify.count} rows · head ${(state.auditVerify.headHash || "").slice(0, 12)}`;
  }
}

function populateActionSelect() {
  const select = $("dispatch-action");
  const current = select.value;
  clearNode(select);
  for (const item of EXECUTABLE_ACTIONS) {
    const permitted = hasCap(item.id);
    const label = `${item.id} · ${item.sensitive ? "Four-Eyes 202" : "Direct 200"} · ${permitted ? "Permitted" : "Denied (403)"}`;
    select.appendChild(el("option", { value: item.id, text: label }));
  }
  if (current && EXECUTABLE_ACTIONS.some((a) => a.id === current)) {
    select.value = current;
  }
  updateDispatchHint();
}

function updateDispatchHint() {
  const actionId = $("dispatch-action").value;
  const meta = EXECUTABLE_ACTIONS.find((a) => a.id === actionId);
  if (!meta) return;
  const permitted = hasCap(actionId);
  $("dispatch-action-hint").textContent = permitted
    ? meta.hint
    : `${meta.hint} — Active role (${state.me?.operator?.role}) lacks capability; server will deny with 403 and audit.`;
}

function renderApprovals() {
  const container = $("approvals-container");
  clearNode(container);
  $("approvals-badge").textContent = `${state.approvals.length} Pending`;

  if (!hasCap("approval.approve")) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Approvals queue hidden for current role" }),
        el("span", {
          text: `Role "${state.me?.operator?.role}" does not hold approval.approve. Pending Four-Eyes items remain invisible to non-approvers.`,
        }),
      ]),
    );
    return;
  }

  if (state.approvals.length === 0) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No pending Four-Eyes requests awaiting your second approval" }),
        el("span", {
          text: "Requests you submit are excluded from your own queue to enforce dual control.",
        }),
        el("ol", { className: "empty-steps" }, [
          el("li", { text: "Operator A dispatches a sensitive action (returns 202 pending_approval)." }),
          el("li", { text: "Operator B (distinct authorized identity) reviews and approves or rejects here." }),
        ]),
      ]),
    );
    return;
  }

  for (const item of state.approvals) {
    const card = el("article", { className: "approval-card" }, [
      el("div", { className: "approval-top" }, [
        el("div", { className: "brand-row" }, [
          el("span", { className: "badge badge-amber mono", text: item.action }),
          el("strong", { className: "mono", text: item.target }),
        ]),
        el("span", { className: "muted mono tabular", text: formatUtc(item.createdAt) }),
      ]),
      el("div", { className: "approval-meta-grid" }, [
        el("div", { className: "meta-kv" }, [
          el("span", { className: "meta-k", text: "Requester (1st Operator)" }),
          el("span", { className: "meta-v mono", text: `${item.requestedBy} (${item.requestedRole})` }),
        ]),
        el("div", { className: "meta-kv" }, [
          el("span", { className: "meta-k", text: "Second Approver (You)" }),
          el("span", { className: "meta-v mono", text: `${state.me.operator.id} (${state.me.operator.role})` }),
        ]),
        el("div", { className: "meta-kv" }, [
          el("span", { className: "meta-k", text: "Ticket Reference" }),
          el("span", { className: "meta-v mono", text: item.ticketRef || "none" }),
        ]),
        el("div", { className: "meta-kv" }, [
          el("span", { className: "meta-k", text: "Reason" }),
          el("span", { className: "meta-v", text: item.reason || "No reason supplied" }),
        ]),
      ]),
      el("pre", { className: "code-block", text: JSON.stringify(item.payload ?? {}, null, 2) }),
      el("div", { className: "approval-actions" }, [
        el(
          "button",
          {
            type: "button",
            className: "btn btn-danger-outline btn-sm",
            onClick: () => promptApprovalDecision(item, "reject"),
          },
          [ICONS.x(), el("span", { text: "Reject" })],
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-success-outline btn-sm",
            onClick: () => promptApprovalDecision(item, "approve"),
          },
          [ICONS.shieldCheck(), el("span", { text: "Approve & Execute" })],
        ),
      ]),
    ]);
    container.appendChild(card);
  }
}

function promptApprovalDecision(approval, decision) {
  const isApprove = decision === "approve";
  openConfirmModal({
    badge: isApprove ? "FOUR-EYES EXECUTE" : "FOUR-EYES REJECT",
    badgeClass: isApprove ? "badge-amber" : "badge-danger",
    title: isApprove ? `Execute ${approval.action}?` : `Reject ${approval.action}?`,
    desc: isApprove
      ? "Both requester and your second-approver identity will be permanently recorded in the hash-chained audit log."
      : "Rejecting closes this pending request and logs the decision to the audit trail.",
    details: [
      `Approval ID: ${approval.id}`,
      `Action:      ${approval.action}`,
      `Target:      ${approval.target}`,
      `Requester:   ${approval.requestedBy} (${approval.requestedRole})`,
      `Approver:    ${state.me.operator.id} (${state.me.operator.role})`,
      `Ticket Ref:  ${approval.ticketRef || "none"}`,
    ].join("\n"),
    confirmLabel: isApprove ? "Approve & Execute" : "Reject Request",
    confirmClass: isApprove ? "btn-primary" : "btn-danger",
    onConfirm: async () => {
      const res = await apiFetch(`/v1/ops/approvals/${encodeURIComponent(approval.id)}/${decision}`, {
        method: "POST",
      });
      if (!res.ok) {
        showToast(`Decision failed (${res.status}): ${res.data?.error || "error"}`, "danger");
        return;
      }
      showToast(
        isApprove
          ? `Executed ${res.data.action} (audit ${res.data.auditId.slice(0, 8)})`
          : `Rejected ${res.data.action} (audit ${res.data.auditId.slice(0, 8)})`,
        "success",
      );
      await refreshAll();
    },
  });
}

function renderOperators() {
  const container = $("operators-container");
  clearNode(container);

  if (state.operatorsDenied) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "403 Forbidden — operator.list capability required" }),
        el("span", {
          text: `Role "${state.me?.operator?.role}" cannot enumerate or offboard staff operators. Only super_admin may invoke the 0ms kill-switch.`,
        }),
      ]),
    );
    return;
  }

  if (state.operators.length === 0) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No operators registered" }),
        el("span", { text: "Use Invite Operator to onboard staff accounts." }),
      ]),
    );
    return;
  }

  const tbody = el("tbody");
  for (const op of state.operators) {
    const isActive = op.status === "active";
    const statusBadge = el("span", { className: `badge ${isActive ? "badge-success" : "badge-danger"}` }, [
      isActive ? ICONS.check() : ICONS.alert(),
      el("span", { text: op.status }),
    ]);

    const killBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-danger-outline btn-sm",
        disabled: !isActive || !hasCap("operator.offboard"),
        onClick: () => promptOffboard(op),
      },
      [ICONS.power(), el("span", { text: isActive ? "0ms Offboard" : "Offboarded" })],
    );

    tbody.appendChild(
      el("tr", {}, [
        el("td", { dataset: { label: "Operator ID" }, className: "mono", text: op.id }),
        el("td", { dataset: { label: "Display Name" }, text: op.displayName }),
        el("td", { dataset: { label: "Role" } }, [el("span", { className: "badge badge-muted mono", text: op.role })]),
        el("td", { dataset: { label: "Status" } }, [statusBadge]),
        el("td", { dataset: { label: "Token Ver" }, className: "mono tabular", text: `v${op.tokenVersion}` }),
        el("td", { dataset: { label: "Created" }, className: "mono tabular", text: formatUtc(op.createdAt) }),
        el("td", { dataset: { label: "Offboarded" }, className: "mono tabular", text: formatUtc(op.offboardedAt) }),
        el("td", { dataset: { label: "Kill-Switch" } }, [killBtn]),
      ]),
    );
  }

  container.appendChild(
    el("div", { className: "table-wrap" }, [
      el("table", { className: "ops-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Operator ID" }),
            el("th", { text: "Display Name" }),
            el("th", { text: "Role" }),
            el("th", { text: "Status" }),
            el("th", { text: "Token Ver" }),
            el("th", { text: "Created" }),
            el("th", { text: "Offboarded" }),
            el("th", { text: "Kill-Switch" }),
          ]),
        ]),
        tbody,
      ]),
    ]),
  );
}

function promptOffboard(op) {
  openConfirmModal({
    badge: "0MS KILL-SWITCH",
    badgeClass: "badge-danger",
    title: `Immediately offboard ${op.id}?`,
    desc: "Increments tokenVersion synchronously, marks operator offboarded, and purges all active sessions. Every previously valid token returns 401 on the next request.",
    details: [
      `Operator ID:     ${op.id}`,
      `Display Name:    ${op.displayName}`,
      `Role:            ${op.role}`,
      `Current Version: v${op.tokenVersion} -> v${op.tokenVersion + 1}`,
    ].join("\n"),
    confirmLabel: "Execute 0ms Offboard",
    confirmClass: "btn-danger",
    onConfirm: async () => {
      const res = await apiFetch(`/v1/ops/operators/${encodeURIComponent(op.id)}/offboard`, { method: "POST" });
      if (!res.ok) {
        showToast(`Offboard failed (${res.status}): ${res.data?.error || "error"}`, "danger");
        return;
      }
      const banner = $("operators-kill-banner");
      banner.textContent = `0ms kill-switch executed for ${res.data.operatorId} in ${res.latencyMs} ms · tokenVersion v${res.data.tokenVersion} · purged ${res.data.purgedSessions} session(s).`;
      banner.hidden = false;
      showToast(`Offboarded ${res.data.operatorId} (${res.latencyMs} ms)`, "success");
      await refreshAll();
    },
  });
}

function renderPlugins() {
  const container = $("plugins-container");
  clearNode(container);

  const filtered =
    state.pluginFilter === "all"
      ? state.plugins
      : state.plugins.filter((p) => p.product === state.pluginFilter);

  if (filtered.length === 0) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No product admin plugins registered for this filter" }),
        el("span", {
          text: "Product modules (gram, tube, max, ads, platform) declare capability manifests with masked OpenBao vault references and AI gateway tier limits.",
        }),
      ]),
    );
    return;
  }

  for (const plugin of filtered) {
    const manifest = plugin.manifest || {};
    const capabilities = manifest.capabilities || [];
    const connectors = manifest.connectors || [];
    const tiers = manifest.aiTiers || {};

    const capNodes = capabilities.map((cap) =>
      el("span", {
        className: "badge badge-muted mono",
        text: cap.coreAction ? `${cap.id} -> ${cap.coreAction}` : `${cap.id} (${cap.action})`,
      }),
    );

    const vaultNodes =
      connectors.length === 0
        ? [el("span", { className: "muted", text: "No connectors declared" })]
        : connectors.map((conn) =>
            el("div", { className: "vault-item" }, [
              el("div", { className: "vault-item-top" }, [
                el("strong", { className: "mono", text: conn.id }),
                el("span", { className: "badge badge-info", text: conn.provider || "connector" }),
              ]),
              el("code", { className: "vault-ref mono", text: conn.vaultRefMasked || "openbao://***/***" }),
            ]),
          );

    const tierChips = ["Crust", "Mantle", "Core"].map((tierName) => {
      const enabled = Boolean(tiers[tierName]);
      return el("span", { className: `badge ${enabled ? "badge-success" : "badge-muted"}` }, [
        enabled ? ICONS.check() : ICONS.x(),
        el("span", { text: tierName }),
      ]);
    });
    if (typeof tiers.monthlySpendCapUsd === "number") {
      tierChips.push(
        el("span", {
          className: "badge badge-amber mono tabular",
          text: `Cap $${tiers.monthlySpendCapUsd.toFixed(2)}/mo`,
        }),
      );
    }

    container.appendChild(
      el("article", { className: "plugin-card" }, [
        el("div", { className: "plugin-head" }, [
          el("div", {}, [
            el("div", { className: "plugin-name mono", text: plugin.name }),
            el("div", { className: "muted mono tabular", text: `v${plugin.version} · by ${plugin.registeredBy}` }),
          ]),
          el("span", { className: "badge badge-amber mono", text: plugin.product }),
        ]),
        el("div", {}, [
          el("div", { className: "plugin-sub-title", text: "Capabilities" }),
          el("div", { className: "tier-row" }, capNodes),
        ]),
        el("div", {}, [
          el("div", { className: "plugin-sub-title", text: "OpenBao Vault Refs (Masked Only)" }),
          el("div", { className: "vault-list" }, vaultNodes),
        ]),
        el("div", {}, [
          el("div", { className: "plugin-sub-title", text: "AI Gateway Tiers (ADR-026)" }),
          el("div", { className: "tier-row" }, tierChips),
        ]),
      ]),
    );
  }
}

function renderAi() {
  const tiersContainer = $("ai-tiers-container");
  const providersList = $("ai-providers-list");
  const usersContainer = $("ai-users-container");
  const tiersBadge = $("ai-tiers-badge");
  const providerCount = $("ai-provider-count");
  const usersBadge = $("ai-users-badge");
  const baseUrlInput = $("ai-bifrost-base-url");
  const saveBtn = $("btn-ai-provider-save");
  const checkBtn = $("btn-ai-provider-check");
  const agentContainer = $("ai-agent-container");
  const agentBadge = $("ai-agent-badge");

  clearNode(tiersContainer);
  clearNode(providersList);
  clearNode(usersContainer);
  clearNode(agentContainer);

  if (state.aiDenied) {
    $("nav-count-ai").textContent = "--";
    tiersBadge.textContent = "RBAC";
    providerCount.textContent = "RBAC";
    usersBadge.textContent = "RBAC";
    agentBadge.className = "badge badge-muted";
    agentBadge.textContent = "RBAC";
    baseUrlInput.disabled = true;
    saveBtn.disabled = true;
    checkBtn.disabled = true;
    tiersContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "403 Forbidden — ai.read capability required" }),
        el("span", {
          text: `Role "${state.me?.operator?.role}" cannot manage the Quanty AI control plane. Only super_admin may view or change tiers and providers.`,
        }),
      ]),
    );
    providersList.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Provider configuration is admin-only" }),
        el("span", { text: "Bifrost base URL and masked API key require the ai.manage capability." }),
      ]),
    );
    usersContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "User summary is admin-only" }),
        el("span", { text: "Quanty user and API key summaries require the ai.read capability." }),
      ]),
    );
    agentContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Quanty Agent status is admin-only" }),
        el("span", { text: "Quanty Agent status requires the ai.read capability." }),
      ]),
    );
    return;
  }

  const canManage = hasCap("ai.manage");
  baseUrlInput.disabled = !canManage;
  saveBtn.disabled = !canManage;
  checkBtn.disabled = !canManage;

  $("nav-count-ai").textContent = String(state.aiTiers.length);
  tiersBadge.textContent = `${state.aiTiers.length} Tiers`;
  providerCount.textContent = `${state.aiProviders.length} Providers`;

  // ---- Tier cards ----
  if (state.aiTiers.length === 0) {
    tiersContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No AI tiers available" }),
        el("span", { text: "The gateway seeds Crust, Mantle and Core on startup." }),
      ]),
    );
  } else {
    for (const tier of state.aiTiers) {
      const toggleBtn = el(
        "button",
        {
          type: "button",
          className: `btn btn-sm ${tier.enabled ? "btn-success-outline" : "btn-secondary"}`,
          disabled: !canManage,
          onClick: () => toggleAiTier(tier),
        },
        [
          tier.enabled ? ICONS.check() : ICONS.x(),
          el("span", { text: tier.enabled ? "Enabled — click to disable" : "Disabled — click to enable" }),
        ],
      );

      tiersContainer.appendChild(
        el("article", { className: "plugin-card ai-tier-card" }, [
          el("div", { className: "plugin-head" }, [
            el("div", {}, [
              el("div", { className: "plugin-name", text: tier.name }),
              el("div", { className: "muted mono", text: `${tier.id} · ${tier.capability}` }),
            ]),
            el("div", { className: "tier-row" }, [
              tier.premium
                ? el("span", { className: "badge badge-amber", text: "Premium" })
                : el("span", { className: "badge badge-muted", text: "Standard" }),
              el("span", {
                className: `badge ${tier.enabled ? "badge-success" : "badge-muted"}`,
                text: tier.enabled ? "Enabled" : "Disabled",
              }),
            ]),
          ]),
          el("p", { className: "ai-tier-summary", text: tier.summary }),
          el("div", {}, [
            el("div", { className: "plugin-sub-title", text: "Upstream model & fallback chain" }),
            el("code", { className: "ai-model-binding mono", text: `${tier.provider_id || "bifrost"} · ${tier.model_binding}` }),
            tier.fallback_models?.length
              ? el("div", { className: "muted mono bf-fallback-hint", text: `Fallbacks: ${tier.fallback_models.join(" -> ")}` })
              : null,
          ]),
          el("div", { className: "approval-actions" }, [toggleBtn]),
        ]),
      );
    }
  }

  // ---- Providers ----
  const bifrost = state.aiProviders.find((p) => p.id === "bifrost");
  if (state.aiProviders.length === 0) {
    providersList.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No AI providers reported" }),
        el("span", { text: "Refresh to query GET /v1/ops/ai/providers." }),
      ]),
    );
  } else {
    for (const provider of state.aiProviders) {
      if (provider.id === "builtin-workers-ai") {
        providersList.appendChild(
          el("div", { className: "vault-item" }, [
            el("div", { className: "vault-item-top" }, [
              el("strong", { className: "mono", text: provider.id }),
              el("span", { className: "badge badge-success" }, [
                ICONS.check(),
                el("span", { text: provider.status || "active" }),
              ]),
            ]),
            el("span", { className: "muted mono", text: `kind: ${provider.kind}` }),
          ]),
        );
      } else {
        const healthBadgeClass =
          provider.health === "reachable"
            ? "badge-success"
            : provider.health === "unreachable"
              ? "badge-danger"
              : provider.health === "unchecked"
                ? "badge-amber"
                : "badge-muted";
        providersList.appendChild(
          el("div", { className: "vault-item" }, [
            el("div", { className: "vault-item-top" }, [
              el("strong", { className: "mono", text: provider.id }),
              el("div", { className: "tier-row" }, [
                el("span", {
                  className: `badge ${provider.enabled ? "badge-success" : "badge-muted"}`,
                  text: provider.enabled ? "enabled" : "disabled",
                }),
                el("span", { className: `badge ${healthBadgeClass}`, text: provider.health || "unknown" }),
              ]),
            ]),
            el("span", { className: "muted mono", text: `kind: ${provider.kind}` }),
            el("span", { className: "muted mono", text: `base_url: ${provider.base_url || "not set"}` }),
            el("span", { className: "vault-ref mono", text: `api_key: ${provider.api_key || "not set"}` }),
          ]),
        );
      }
    }
  }

  if (bifrost) {
    if (document.activeElement !== baseUrlInput) {
      baseUrlInput.value = bifrost.base_url || "";
    }
    $("ai-bifrost-masked-hint").textContent = `Stored key: ${bifrost.api_key || "not set"}`;
  } else {
    $("ai-bifrost-masked-hint").textContent = "Stored key: not set";
  }

  // ---- Quanty Agent status card ----
  renderQuantyAgentCard(agentContainer, agentBadge);

  // ---- Users & API keys summary ----
  if (!state.aiUsers || !state.aiUsers.configured) {
    usersBadge.className = "badge badge-muted";
    usersBadge.textContent = "Not Configured";
    usersContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Quanty admin user directory is not configured" }),
        el("span", {
          text: "Set QUANTY_ADMIN_URL and QUANTY_ADMIN_TOKEN on the ops gateway to proxy GET /admin/users?limit=50. No synthetic data is displayed.",
        }),
      ]),
    );
    return;
  }

  const users = state.aiUsers.users || [];
  usersBadge.className = "badge badge-info";
  usersBadge.textContent = `${users.length} Users`;

  if (state.aiUsers.error) {
    usersContainer.appendChild(
      el("div", { className: "alert alert-danger" }, [
        el("div", {
          text: `Upstream request failed (${state.aiUsers.error}${state.aiUsers.status ? ` · HTTP ${state.aiUsers.status}` : ""}). No cached or synthetic users are shown.`,
        }),
      ]),
    );
  }

  if (users.length === 0) {
    usersContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No users returned by Quanty admin" }),
        el("span", { text: "The upstream endpoint responded without any user records." }),
      ]),
    );
    return;
  }

  const tbody = el("tbody");
  for (const user of users) {
    const uid = String(user.id || user.name || "");
    const apiKeys = Array.isArray(user.api_keys)
      ? user.api_keys.length
      : typeof user.api_key_count === "number"
        ? user.api_key_count
        : typeof user.api_keys === "number"
          ? user.api_keys
          : "--";
    const plan = user.plan || user.tier || user.subscription_tier || user.account_type || "--";
    const status = user.status || user.state || "--";
    const panelOpen = Boolean(uid) && state.aiKeyPanel?.userId === uid;
    tbody.appendChild(
      el("tr", {}, [
        el("td", { dataset: { label: "User" }, className: "mono", text: String(user.id || user.name || "--") }),
        el("td", { dataset: { label: "Email" }, className: "mono", text: String(user.email || "--") }),
        el("td", { dataset: { label: "Plan / Tier" }, text: String(plan) }),
        el("td", { dataset: { label: "Status" }, text: String(status) }),
        el("td", { dataset: { label: "API Keys" }, className: "mono tabular", text: String(apiKeys) }),
        el("td", { dataset: { label: "Actions" } }, [
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: !uid,
              "aria-expanded": panelOpen ? "true" : "false",
              onClick: () => toggleAiKeys(uid),
            },
            [el("span", { text: panelOpen ? "Hide API keys" : "API keys" })],
          ),
        ]),
      ]),
    );
    if (panelOpen) {
      tbody.appendChild(
        el("tr", { className: "ai-keys-detail-row" }, [
          el("td", { colspan: "6" }, [buildAiKeysPanel(uid, canManage)]),
        ]),
      );
    }
  }
  usersContainer.appendChild(
    el("div", { className: "table-wrap" }, [
      el("table", { className: "ops-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "User" }),
            el("th", { text: "Email" }),
            el("th", { text: "Plan / Tier" }),
            el("th", { text: "Status" }),
            el("th", { text: "API Keys" }),
            el("th", { text: "Actions" }),
          ]),
        ]),
        tbody,
      ]),
    ]),
  );
}

function renderQuantyAgentCard(container, badge) {
  const agent = state.aiAgent;
  const configured = Boolean(agent?.configured);
  const reachable = Boolean(agent?.reachable);
  const status = agent?.status || {};

  if (!configured) {
    badge.className = "badge badge-muted";
    badge.textContent = "Not configured";
  } else if (reachable) {
    badge.className = "badge badge-success";
    badge.textContent = "Reachable";
  } else {
    badge.className = "badge badge-danger";
    badge.textContent = "Unreachable";
  }

  const display = (value) => {
    if (value === undefined || value === null || value === "") return "--";
    if (typeof value === "boolean") return value ? "yes" : "no";
    if (Array.isArray(value)) return value.length === 0 ? "none" : value.map(String).join(", ");
    return String(value);
  };

  const children = [
    el("div", { className: "approval-meta-grid ai-agent-fields" }, [
      el("div", { className: "meta-kv" }, [
        el("span", { className: "meta-k", text: "Version" }),
        el("span", { className: "meta-v mono", text: display(status.version) }),
      ]),
      el("div", { className: "meta-kv" }, [
        el("span", { className: "meta-k", text: "Gateway State" }),
        el("span", { className: "meta-v mono", text: display(status.gateway_state ?? status.gateway_running) }),
      ]),
      el("div", { className: "meta-kv" }, [
        el("span", { className: "meta-k", text: "Active Sessions" }),
        el("span", { className: "meta-v mono tabular", text: display(status.active_sessions) }),
      ]),
      el("div", { className: "meta-kv" }, [
        el("span", { className: "meta-k", text: "Auth Required" }),
        el("span", { className: "meta-v mono", text: display(status.auth_required) }),
      ]),
      el("div", { className: "meta-kv" }, [
        el("span", { className: "meta-k", text: "Auth Providers" }),
        el("span", { className: "meta-v mono", text: display(status.auth_providers) }),
      ]),
    ]),
  ];

  if (agent?.error) {
    children.push(
      el("div", { className: "alert alert-danger" }, [
        el("div", {
          text: `Quanty Agent status failed (${agent.error}${agent.http ? ` · HTTP ${agent.http}` : ""}).`,
        }),
      ]),
    );
  }

  if (agent && !agent.configured) {
    children.push(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Quanty Agent URL is not configured" }),
        el("span", { text: "Set QUANTY_AGENT_URL on the ops gateway to proxy GET /api/status." }),
      ]),
    );
  }

  children.push(
    el("div", { className: "approval-actions ai-agent-actions" }, [
      el(
        "button",
        {
          type: "button",
          className: "btn btn-secondary btn-sm",
          onClick: () => refreshAiAgent(),
        },
        [el("span", { text: "Refresh" })],
      ),
      el("a", {
        className: "btn btn-primary btn-sm",
        href: "https://quanty-agent.quantrinity.in/",
        target: "_blank",
        rel: "noopener",
        text: "Open Quanty Agent",
      }),
    ]),
  );

  container.appendChild(el("article", { className: "plugin-card ai-agent-card" }, children));
}

function setFormControlsDisabled(formId, disabled) {
  const form = document.getElementById(formId);
  if (!form) return;
  for (const control of form.querySelectorAll("input, select, textarea, button")) control.disabled = disabled;
}

function bifrostKv(label, value, mono = true) {
  return el("div", { className: "bifrost-kv" }, [
    el("span", { className: "meta-k", text: label }),
    el("span", { className: `meta-v ${mono ? "mono" : ""}`, text: String(value ?? "--") }),
  ]);
}

function bifrostDefaultTiers() {
  if (state.aiTiers.length > 0) return state.aiTiers;
  return [
    { id: "crust", name: "Crust", model_binding: "quant-crust", enabled: true, premium: false },
    { id: "mantle", name: "Mantle", model_binding: "quant-mantle", enabled: true, premium: false },
    { id: "core", name: "Core", model_binding: "quant-core", enabled: true, premium: true },
  ];
}

function showBifrostResult(id, kind, text) {
  const box = document.getElementById(id);
  if (!box) return;
  box.hidden = false;
  box.className = `result-box alert alert-${kind}`;
  box.textContent = text;
}

function healthBadgeClass(health) {
  if (health === "reachable" || health === "active") return "badge-success";
  if (health === "unreachable") return "badge-danger";
  if (health === "unchecked") return "badge-amber";
  return "badge-muted";
}

function providerMonogram(provider) {
  const id = String(provider?.id || "").toLowerCase();
  const preset = state.aiPresets.find((p) => p.id === id);
  if (preset?.code) return preset.code;
  const label = String(provider?.name || id || "AI").replace(/[^a-zA-Z0-9 ]+/g, " ").trim();
  const parts = label.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  return label.slice(0, 2).toUpperCase() || "AI";
}

function collectAllKnownModels() {
  const entries = [];
  const seen = new Set();
  const push = (id, source, ownedBy = "") => {
    const clean = String(id || "").trim();
    if (!clean) return;
    const key = `${source}::${clean}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ id: clean, source, ownedBy });
  };
  for (const m of state.bifrostModels?.models || []) {
    push(m.id, m.provider || "bifrost", m.owned_by || "");
  }
  for (const p of state.aiProviders) {
    for (const m of p.models || []) push(m, p.id, p.name || p.id);
  }
  for (const preset of state.aiPresets) {
    for (const m of preset.models || []) {
      const exists = entries.some((e) => e.id === m && e.source === preset.id);
      if (!exists) push(m, `${preset.id} (preset)`, preset.name);
    }
  }
  return entries;
}

function applyProviderPreset(preset) {
  if (!preset || !canWriteAi()) return;
  state.bifrostProviderEditingId = null;
  $("bifrost-provider-name").value = preset.name || "";
  $("bifrost-provider-id").value = preset.id === "custom" ? "" : preset.id;
  $("bifrost-provider-id").disabled = false;
  $("bifrost-provider-kind").value = preset.kind || "openai-compatible";
  $("bifrost-provider-base-url").value = preset.base_url || "";
  $("bifrost-provider-api-key").value = "";
  $("bifrost-provider-models").value = (preset.models || []).join(", ");
  $("bifrost-provider-upstream-name").value = preset.upstream_provider || "";
  $("bifrost-provider-upstream-url").value = preset.upstream_base_url || "";
  $("bifrost-provider-upstream-path").value = preset.upstream_chat_path || "";
  $("bifrost-provider-enabled").checked = true;
  $("bifrost-provider-active").checked = false;
  $("btn-bifrost-provider-cancel").hidden = true;
  $("btn-bifrost-provider-save").textContent = "Add AI Provider";
  $("bifrost-provider-form-title").textContent = `Connect ${preset.name}`;
  $("bifrost-provider-api-key-label").textContent = `${preset.key_label || "API Key"} (encrypted at rest)`;
  $("bifrost-provider-key-hint").textContent = `Preset loaded for ${preset.name}. Paste your key and click Add AI Provider.`;

  const existing = state.aiProviders.find((p) => p.id === preset.id);
  if (existing && existing.id !== "builtin-workers-ai") {
    editBifrostProvider(existing.id);
    showBifrostResult(
      "bifrost-provider-result",
      "info",
      `${preset.name} is already added — opened in edit mode. Paste a new key to rotate or leave blank to keep ${existing.api_key || "none"}.`,
    );
  } else {
    showBifrostResult("bifrost-provider-result", "info", `Loaded ${preset.name} preset. Paste your API key and save.`);
  }
  const keyInput = $("bifrost-provider-api-key");
  if (keyInput) {
    keyInput.scrollIntoView({ behavior: "smooth", block: "center" });
    setTimeout(() => keyInput.focus(), 180);
  }
}

function renderPlaygroundResultBox() {
  const box = $("bf-play-result");
  if (!box) return;
  clearNode(box);
  if (state.bifrostPlaygroundLoading) {
    box.hidden = false;
    box.className = "bf-play-result is-loading";
    box.appendChild(el("div", { className: "muted", text: "Sending live prompt..." }));
    return;
  }
  const r = state.bifrostPlaygroundResult;
  if (!r) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.className = `bf-play-result ${r.ok ? "is-ok" : r.rate_limited ? "is-warn" : "is-fail"}`;
  const metaPills = [
    el("span", {
      className: `badge ${r.ok ? "badge-success" : r.rate_limited ? "badge-amber" : "badge-danger"} mono tabular`,
      text: `HTTP ${r.status ?? "ERR"}`,
    }),
    el("span", { className: "badge badge-muted mono tabular", text: `${r.latency_ms ?? 0} ms` }),
    el("span", { className: "badge badge-info mono", text: `${r.provider_id || "bifrost"} / ${r.resolved_model || r.model || "--"}` }),
  ];
  if (r.fallback_used) {
    metaPills.push(el("span", { className: "badge badge-amber", text: "Failover Used" }));
  }
  if (r.usage?.total_tokens) {
    metaPills.push(
      el("span", {
        className: "badge badge-muted mono tabular",
        text: `${r.usage.prompt_tokens} in / ${r.usage.completion_tokens} out / ${r.usage.total_tokens} tok`,
      }),
    );
  }
  box.appendChild(el("div", { className: "tier-row" }, metaPills));

  if (r.ok) {
    box.appendChild(el("pre", { className: "bf-play-reply", text: r.reply || "(empty response)" }));
  } else {
    box.appendChild(
      el("div", {
        className: "mono bf-play-err",
        text: `${r.rate_limited ? "RATE LIMITED (429)" : r.error_code || "error"}: ${r.error || "request failed"}`,
      }),
    );
  }

  if (Array.isArray(r.attempts) && r.attempts.length > 1) {
    const hopNodes = r.attempts.map((a, idx) =>
      el("span", {
        className: `badge ${a.ok ? "badge-success" : "badge-danger"} mono tabular`,
        text: `${idx + 1}. ${a.model} (${a.status ?? "ERR"}, ${a.latency_ms}ms)`,
      }),
    );
    box.appendChild(
      el("div", { className: "bf-attempts-row" }, [
        el("span", { className: "muted", text: "Trace:" }),
        ...hopNodes,
      ]),
    );
  }
}

async function runPlaygroundTest() {
  if (!canWriteAi()) {
    showToast("Admin capability required to send test prompts", "danger");
    return;
  }
  const target = $("bf-play-target").value || "tier:crust";
  const modelOverride = $("bf-play-model").value.trim();
  const prompt = $("bf-play-prompt").value.trim() || "Reply: ok";
  const tryFallbacks = $("bf-play-fallbacks").checked;

  const payload = { prompt, try_fallbacks: tryFallbacks };
  if (target.startsWith("tier:")) {
    payload.tier = target.slice(5);
  } else if (target.startsWith("provider:")) {
    payload.provider_id = target.slice(9);
  } else {
    payload.tier = "crust";
  }
  if (modelOverride) payload.model = modelOverride;

  state.bifrostPlaygroundLoading = true;
  state.bifrostPlaygroundResult = null;
  renderPlaygroundResultBox();

  const res = await apiFetch("/v1/ops/ai/bifrost/test-call", { method: "POST", body: payload });
  state.bifrostPlaygroundLoading = false;
  if (!res.ok) {
    state.bifrostPlaygroundResult = {
      ok: false,
      status: res.status,
      latency_ms: res.latencyMs,
      error: res.data?.error || `HTTP ${res.status}`,
      error_code: `http_${res.status}`,
      provider_id: payload.provider_id || "bifrost",
      model: modelOverride || payload.tier,
      attempts: [],
    };
  } else {
    state.bifrostPlaygroundResult = res.data;
    if (payload.tier) {
      state.bifrostTest = {
        ...state.bifrostTest,
        [payload.tier]: { loading: false, result: res.data, error: null },
      };
    }
  }
  renderPlaygroundResultBox();
  renderBifrost();
  const r = state.bifrostPlaygroundResult;
  if (r.ok) showToast(`Live reply received (${r.latency_ms} ms${r.fallback_used ? ", failover" : ""})`, "success");
  else showToast(`Test failed: ${r.error || `HTTP ${r.status}`}`, "danger");
}

async function quickAssignModelToTier(tierId, modelId, sourceProviderId) {
  if (!canWriteAi()) return;
  const body = { model_binding: modelId };
  if (
    sourceProviderId &&
    !sourceProviderId.includes("(preset)") &&
    state.aiProviders.some((p) => p.id === sourceProviderId && p.id !== "builtin-workers-ai")
  ) {
    body.provider_id = sourceProviderId;
  }
  const res = await apiFetch(`/v1/ops/ai/tiers/${encodeURIComponent(tierId)}`, {
    method: "PUT",
    body,
  });
  if (!res.ok) {
    showToast(`Assign failed (${res.status}): ${res.data?.error || "error"}`, "danger");
    return;
  }
  showToast(`Assigned ${modelId} to ${res.data.tier.name}`, "success");
  await refreshAll();
}

function renderBifrost() {
  const overviewCard = $("bifrost-overview-card");
  if (!overviewCard) return;
  const keyStatus = $("bifrost-key-status");
  const testGrid = $("bifrost-test-grid");
  const providersList = $("bifrost-providers-list");
  const presetStrip = $("bifrost-preset-strip");
  const tiersList = $("bifrost-tiers-list");
  const modelsContainer = $("bifrost-models-container");
  const catalogFilters = $("bifrost-catalog-filters");
  const keyStatusesEl = $("bifrost-key-statuses");
  const datalistEl = $("ai-all-models-datalist");
  const playTargetEl = $("bf-play-target");
  const overviewBadge = $("bifrost-overview-badge");
  const keyBadge = $("bifrost-key-badge");
  const testBadge = $("bifrost-test-badge");
  const providerCount = $("bifrost-provider-count");
  const modelsBadge = $("bifrost-models-badge");
  const tiersBadge = $("bifrost-tiers-badge");
  const navCount = $("nav-count-bifrost");
  const healthBox = $("bifrost-health-result");

  for (const node of [
    overviewCard,
    keyStatus,
    testGrid,
    providersList,
    presetStrip,
    tiersList,
    modelsContainer,
    catalogFilters,
    keyStatusesEl,
    datalistEl,
  ]) {
    if (node) clearNode(node);
  }

  const canRead = hasCap("ai.read");
  const canManage = canWriteAi();
  setFormControlsDisabled("form-bifrost-key", !canManage);
  setFormControlsDisabled("form-bifrost-provider", !canManage);
  setFormControlsDisabled("form-bifrost-playground", !canManage);
  $("btn-bifrost-health").disabled = !canRead;
  $("btn-bifrost-overview-refresh").disabled = !canRead;
  $("btn-bifrost-test-all").disabled = !canManage;
  $("btn-bifrost-models-refresh").disabled = !canRead;

  if (state.aiDenied || !canRead) {
    navCount.textContent = "--";
    overviewBadge.className = "badge badge-muted";
    overviewBadge.textContent = "RBAC";
    keyBadge.className = "badge badge-muted";
    keyBadge.textContent = "RBAC";
    testBadge.className = "badge badge-muted";
    testBadge.textContent = "RBAC";
    providerCount.textContent = "RBAC";
    modelsBadge.className = "badge badge-muted";
    modelsBadge.textContent = "RBAC";
    tiersBadge.textContent = "RBAC";
    if (healthBox) healthBox.hidden = true;
    const denied = (title, body) =>
      el("div", { className: "empty-state" }, [el("strong", { text: title }), el("span", { text: body })]);
    overviewCard.appendChild(
      denied("403 Forbidden — ai.read capability required", `Role "${state.me?.operator?.role}" cannot view the Bifrost AI gateway.`),
    );
    keyStatus.appendChild(denied("Virtual key management is admin-only", "Requires ai.read / ai.manage."));
    testGrid.appendChild(denied("Playground is admin-only", "Requires ai.manage to send test prompts."));
    providersList.appendChild(denied("AI providers are admin-only", "Requires ai.read / ai.manage."));
    modelsContainer.appendChild(denied("Model catalog is admin-only", "Requires ai.read."));
    tiersList.appendChild(denied("Tier mapping is admin-only", "Requires ai.read."));
    return;
  }

  const overview = state.bifrostOverview || {};
  const bifrostProvider = state.aiProviders.find((p) => p.id === "bifrost") || {};
  const activeProviders = state.aiProviders.filter((p) => p.id !== "builtin-workers-ai");
  navCount.textContent = String(state.aiProviders.length);

  // ---- Overview hero strip ----
  const storedHealth = overview.health || bifrostProvider.health || "not configured";
  overviewBadge.className = `badge ${healthBadgeClass(storedHealth)}`;
  overviewBadge.textContent = storedHealth;
  overviewCard.appendChild(bifrostKv("Gateway Endpoint", overview.base_url || "not configured"));
  overviewCard.appendChild(bifrostKv("Active Primary", activeProviders.find((p) => p.active)?.name || "Cloudflare built-in"));
  overviewCard.appendChild(bifrostKv("Configured Providers", `${activeProviders.filter((p) => p.api_key_configured).length} / ${activeProviders.length} with keys`, false));
  overviewCard.appendChild(
    bifrostKv(
      "Tier Routes",
      (overview.tiers || state.aiTiers)
        .map((tier) => `${tier.name}: ${tier.model_binding}`)
        .join(" · ") || "--",
    ),
  );

  if (healthBox) {
    if (state.bifrostHealthLoading) {
      healthBox.hidden = false;
      healthBox.className = "result-box alert alert-info";
      healthBox.textContent = "Checking live gateway /health ...";
    } else if (state.bifrostHealth) {
      const h = state.bifrostHealth;
      if (h.health === undefined && h.status === undefined && h.configured === undefined) {
        healthBox.hidden = false;
        healthBox.className = "result-box alert alert-danger";
        healthBox.textContent = `Health check failed: ${h.error || "error"}`;
      } else if (!h.configured) {
        healthBox.hidden = false;
        healthBox.className = "result-box alert alert-info";
        healthBox.textContent = "Bifrost base URL is not configured yet. Use the Bifrost preset below to connect.";
      } else if (h.reachable) {
        const detail = h.detail?.status ? ` · status: ${h.detail.status}` : "";
        healthBox.hidden = false;
        healthBox.className = "result-box alert alert-success";
        healthBox.textContent = `Gateway reachable · HTTP ${h.status} · ${h.latency_ms} ms${detail}`;
      } else {
        healthBox.hidden = false;
        healthBox.className = "result-box alert alert-danger";
        healthBox.textContent = `Gateway unreachable${h.status ? ` · HTTP ${h.status}` : ""} · ${h.latency_ms} ms${h.error ? ` · ${h.error}` : ""}`;
      }
    } else {
      healthBox.hidden = true;
    }
  }

  // ---- Inline Virtual Key strip ----
  keyBadge.className = `badge ${overview.virtual_key_configured ? "badge-success" : "badge-muted"}`;
  keyBadge.textContent = overview.virtual_key_configured ? `Active · ${overview.virtual_key}` : "Not set";
  keyStatus.appendChild(
    el("span", {
      className: "muted mono",
      text: overview.virtual_key_configured
        ? `Stored: ${overview.virtual_key} (last4 ${overview.virtual_key_last4}) · Upstream: ${overview.upstream_provider || "quanty"} (${overview.upstream_base_url || "--"})`
        : "No virtual key stored yet. Paste your Bifrost virtual key to enable live /v1/models and tier checks.",
    }),
  );
  $("bifrost-key-input").placeholder = overview.virtual_key_configured
    ? `Rotate virtual key (current: ${overview.virtual_key})`
    : "Paste Bifrost virtual key";

  // ---- Quick-Add Provider Presets (Braintrust-style) ----
  const presetsToShow =
    state.aiPresets.length > 0
      ? state.aiPresets
      : [
          { id: "bifrost", code: "BF", name: "Bifrost Gateway" },
          { id: "openai", code: "OA", name: "OpenAI" },
          { id: "gemini", code: "GM", name: "Google Gemini" },
          { id: "anthropic", code: "AN", name: "Anthropic" },
          { id: "deepseek", code: "DS", name: "DeepSeek" },
          { id: "openrouter", code: "OR", name: "OpenRouter" },
        ];
  for (const preset of presetsToShow) {
    const alreadyConfigured = state.aiProviders.some((p) => p.id === preset.id && p.api_key_configured);
    presetStrip.appendChild(
      el(
        "button",
        {
          type: "button",
          className: `bf-preset-pill ${alreadyConfigured ? "is-configured" : ""}`,
          disabled: !canManage,
          onClick: () => applyProviderPreset(preset),
        },
        [
          el("span", { className: "bf-monogram-xs mono", text: preset.code || preset.id.slice(0, 2).toUpperCase() }),
          el("span", { text: preset.name }),
          alreadyConfigured ? el("span", { className: "dot dot-green" }) : null,
        ],
      ),
    );
  }

  // ---- Provider Vault Grid (Braintrust-style rows) ----
  providerCount.textContent = `${state.aiProviders.length} Providers`;
  if (state.aiProviders.length === 0) {
    providersList.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No AI providers configured" }),
        el("span", { text: "Click any preset above to connect OpenAI, Gemini, Anthropic, DeepSeek, or Bifrost." }),
      ]),
    );
  } else {
    for (const provider of state.aiProviders) {
      if (provider.id === "builtin-workers-ai") {
        providersList.appendChild(
          el("article", { className: "bf-provider-card is-builtin" }, [
            el("div", { className: "bf-provider-head" }, [
              el("div", { className: "bf-provider-identity" }, [
                el("div", { className: "bf-monogram mono", text: "CF" }),
                el("div", { className: "bf-provider-titles" }, [
                  el("div", { className: "plugin-name", text: "Cloudflare Workers AI" }),
                  el("div", { className: "muted mono", text: "builtin-workers-ai · managed fallback" }),
                ]),
              ]),
              el("div", { className: "tier-row" }, [
                el("span", { className: "badge badge-success" }, [ICONS.check(), el("span", { text: "Built-in" })]),
              ]),
            ]),
          ]),
        );
        continue;
      }

      const card = el("article", { className: `bf-provider-card ${provider.active ? "is-active-provider" : ""}` }, [
        el("div", { className: "bf-provider-head" }, [
          el("div", { className: "bf-provider-identity" }, [
            el("div", { className: "bf-monogram mono", text: providerMonogram(provider) }),
            el("div", { className: "bf-provider-titles" }, [
              el("div", { className: "plugin-name", text: provider.name || provider.id }),
              el("div", { className: "muted mono", text: provider.base_url || "Base URL not set" }),
            ]),
          ]),
          el("div", { className: "tier-row" }, [
            el("span", {
              className: `badge ${provider.api_key_configured ? "badge-success" : "badge-amber"}`,
              text: provider.api_key_configured ? `Configured ${provider.api_key}` : "No key",
            }),
            provider.active ? el("span", { className: "badge badge-info", text: "Primary" }) : null,
            el("span", { className: `badge ${healthBadgeClass(provider.health)}`, text: provider.health || "unchecked" }),
          ]),
        ]),
        el("div", { className: "bf-provider-meta" }, [
          el("span", {
            className: "muted mono",
            text: provider.models?.length ? `${provider.models.length} models: ${provider.models.slice(0, 4).join(", ")}${provider.models.length > 4 ? "…" : ""}` : "No models saved yet — click Fetch Models",
          }),
          el("span", { className: "muted mono", text: provider.enabled ? "Enabled" : "Disabled" }),
        ]),
        el("div", { className: "bf-provider-actions" }, [
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: !canRead,
              onClick: () => fetchBifrostProviderModels(provider.id),
            },
            [el("span", { text: "Fetch Models" })],
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: !canManage,
              onClick: () => {
                if (playTargetEl) playTargetEl.value = `provider:${provider.id}`;
                $("bf-play-prompt")?.scrollIntoView({ behavior: "smooth", block: "center" });
              },
            },
            [el("span", { text: "Test" })],
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: !canManage,
              onClick: () => editBifrostProvider(provider.id),
            },
            [el("span", { text: "Edit" })],
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-success-outline btn-sm",
              disabled: !canManage || provider.active,
              onClick: () => activateBifrostProvider(provider.id),
            },
            [el("span", { text: provider.active ? "Primary" : "Set Primary" })],
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-danger-outline btn-sm",
              disabled: !canManage,
              onClick: () => deleteBifrostProvider(provider),
            },
            [el("span", { text: "Delete" })],
          ),
        ]),
      ]);
      providersList.appendChild(card);
    }
  }

  // Provider form state hints (do not clobber values while typing)
  const editingId = state.bifrostProviderEditingId;
  const editingProvider = editingId ? state.aiProviders.find((p) => p.id === editingId) : null;
  if (editingId) {
    $("bifrost-provider-form-title").textContent = `Edit Provider — ${editingProvider?.name || editingId}`;
    $("btn-bifrost-provider-save").textContent = "Save Changes";
  }
  $("btn-bifrost-provider-cancel").hidden = !editingId;
  $("bifrost-provider-key-hint").textContent = editingProvider
    ? `Stored key: ${editingProvider.api_key || "not set"} (leave blank to keep)`
    : "Keys are encrypted with AES-256-GCM before storage.";
  $("bifrost-provider-id").disabled = Boolean(editingId) || !canManage;

  // ---- Shared datalist of all known models ----
  const allCatalogEntries = collectAllKnownModels();
  const uniqueIds = new Set();
  for (const entry of allCatalogEntries) {
    if (uniqueIds.has(entry.id)) continue;
    uniqueIds.add(entry.id);
    datalistEl.appendChild(el("option", { value: entry.id }));
  }

  // ---- Tier Studio (3-column Crust / Mantle / Core with provider + fallback chain) ----
  const tiers = bifrostDefaultTiers();
  tiersBadge.textContent = `${tiers.length} Tiers`;
  for (const tier of tiers) {
    const providerSelect = el("select", { id: `bifrost-tier-provider-${tier.id}` }, [
      el("option", { value: "" }, ["Auto (Bifrost Gateway)"]),
      ...activeProviders.map((p) => el("option", { value: p.id }, [`${p.name || p.id}${p.api_key_configured ? "" : " (no key)"}`])),
    ]);
    providerSelect.value = tier.provider_id || "";
    providerSelect.disabled = !canManage;

    const modelInput = el("input", {
      id: `bifrost-tier-model-${tier.id}`,
      type: "text",
      list: "ai-all-models-datalist",
      value: tier.model_binding || "",
      maxlength: "256",
      placeholder: `quant-${tier.id}`,
    });
    modelInput.disabled = !canManage;

    const fallbackInput = el("input", {
      id: `bifrost-tier-fallbacks-${tier.id}`,
      type: "text",
      list: "ai-all-models-datalist",
      value: Array.isArray(tier.fallback_models) ? tier.fallback_models.join(", ") : "",
      maxlength: "1000",
      placeholder: "e.g. gpt-4.1-mini, gemini-2.5-flash",
    });
    fallbackInput.disabled = !canManage;

    const enabledInput = el("input", { id: `bifrost-tier-enabled-${tier.id}`, type: "checkbox" });
    enabledInput.checked = Boolean(tier.enabled);
    enabledInput.disabled = !canManage;

    const chainSteps = [tier.model_binding, ...(Array.isArray(tier.fallback_models) ? tier.fallback_models : [])].filter(Boolean);
    const chainNodes = chainSteps.map((m, idx) =>
      el("span", {
        className: `badge ${idx === 0 ? "badge-info" : "badge-muted"} mono`,
        text: `${idx + 1}. ${m}`,
      }),
    );

    tiersList.appendChild(
      el("article", { className: `bf-tier-card tier-accent-${tier.id}` }, [
        el("div", { className: "plugin-head" }, [
          el("div", {}, [
            el("div", { className: "plugin-name", text: tier.name }),
            el("div", { className: "muted mono", text: `${tier.id} · ${tier.capability || "tier"}` }),
          ]),
          el("div", { className: "tier-row" }, [
            tier.premium
              ? el("span", { className: "badge badge-amber", text: "Deep" })
              : el("span", { className: "badge badge-muted", text: tier.id === "crust" ? "Fast" : "Balanced" }),
            el("span", {
              className: `badge ${tier.enabled ? "badge-success" : "badge-muted"}`,
              text: tier.enabled ? "On" : "Off",
            }),
          ]),
        ]),
        el("p", { className: "ai-tier-summary", text: tier.summary || "" }),
        el("div", { className: "field" }, [
          el("label", { for: `bifrost-tier-provider-${tier.id}`, text: "Routing Provider" }),
          providerSelect,
        ]),
        el("div", { className: "field" }, [
          el("label", { for: `bifrost-tier-model-${tier.id}`, text: "Primary Model" }),
          modelInput,
        ]),
        el("div", { className: "field" }, [
          el("label", { for: `bifrost-tier-fallbacks-${tier.id}`, text: "Fallback Models (comma separated)" }),
          fallbackInput,
        ]),
        el("div", { className: "bf-chain-preview" }, chainNodes),
        el("div", { className: "bf-tier-footer" }, [
          el("label", { className: "checkbox-inline" }, [enabledInput, el("span", { text: "Enabled" })]),
          el("div", { className: "tier-row" }, [
            el(
              "button",
              {
                type: "button",
                className: "btn btn-secondary btn-sm",
                disabled: !canManage,
                onClick: () => testBifrostTier(tier.id),
              },
              [el("span", { text: "Test" })],
            ),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-primary btn-sm",
                disabled: !canManage,
                onClick: () => saveBifrostTier(tier.id),
              },
              [el("span", { text: "Save Tier" })],
            ),
          ]),
        ]),
      ]),
    );
  }

  // ---- Playground target dropdown ----
  if (playTargetEl) {
    const prevVal = playTargetEl.value;
    clearNode(playTargetEl);
    for (const t of tiers) {
      playTargetEl.appendChild(el("option", { value: `tier:${t.id}` }, [`Tier: ${t.name} (${t.model_binding})`]));
    }
    for (const p of activeProviders) {
      playTargetEl.appendChild(el("option", { value: `provider:${p.id}` }, [`Provider: ${p.name || p.id}`]));
    }
    if (prevVal && [...playTargetEl.options].some((o) => o.value === prevVal)) {
      playTargetEl.value = prevVal;
    }
  }
  renderPlaygroundResultBox();

  // ---- Quick tier health cards ----
  let testedCount = 0;
  let okCount = 0;
  let runningCount = 0;
  for (const tier of tiers) {
    const entry = state.bifrostTest[tier.id] || {};
    const result = entry.result || null;
    if (result) {
      testedCount += 1;
      if (result.ok) okCount += 1;
    }
    if (entry.loading) runningCount += 1;
    const resultChildren = [];
    if (entry.loading) {
      resultChildren.push(
        el("div", { className: "bifrost-test-result" }, [
          el("span", { text: `Testing ${tier.model_binding} ...` }),
        ]),
      );
    } else if (entry.error) {
      resultChildren.push(
        el("div", { className: "bifrost-test-result is-fail" }, [
          el("span", { className: "mono", text: `Request failed: ${entry.error.error || "error"}` }),
        ]),
      );
    } else if (result) {
      const cls = result.ok ? "is-ok" : result.rate_limited ? "is-warn" : "is-fail";
      const lines = [
        el("span", {
          className: "mono tabular",
          text: `HTTP ${result.status ?? "ERR"} · ${result.latency_ms} ms · ${result.model || tier.model_binding}${result.fallback_used ? " (fallback)" : ""}`,
        }),
      ];
      if (result.ok) {
        lines.push(el("span", { className: "mono", text: `reply: ${result.reply || "(empty)"}` }));
      } else {
        lines.push(
          el("span", {
            className: "mono",
            text: `${result.rate_limited ? "RATE LIMITED (429)" : result.error_code || "error"}: ${result.error || "failed"}`,
          }),
        );
      }
      resultChildren.push(el("div", { className: `bifrost-test-result ${cls}` }, lines));
    } else {
      resultChildren.push(
        el("div", { className: "bifrost-test-result" }, [
          el("span", { className: "muted", text: "Not tested yet." }),
        ]),
      );
    }

    testGrid.appendChild(
      el("article", { className: "bifrost-test-card" }, [
        el("div", { className: "plugin-head" }, [
          el("div", {}, [
            el("div", { className: "plugin-name", text: tier.name }),
            el("div", { className: "muted mono", text: `${tier.provider_id || "bifrost"} → ${tier.model_binding}` }),
          ]),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: !canManage || Boolean(entry.loading),
              onClick: () => testBifrostTier(tier.id),
            },
            [el("span", { text: entry.loading ? "..." : "Ping" })],
          ),
        ]),
        ...resultChildren,
      ]),
    );
  }
  testBadge.className = `badge ${runningCount > 0 ? "badge-amber" : testedCount > 0 ? (okCount === testedCount ? "badge-success" : "badge-danger") : "badge-muted"}`;
  testBadge.textContent =
    runningCount > 0 ? `Running ${runningCount}...` : testedCount > 0 ? `${okCount}/${testedCount} ok` : "Idle";

  // ---- Unified Model Catalog (Langdock-style) ----
  const modelsState = state.bifrostModels;
  const sources = ["all", ...new Set(allCatalogEntries.map((e) => e.source))];
  if (!sources.includes(state.bifrostCatalogFilter)) state.bifrostCatalogFilter = "all";
  for (const src of sources.slice(0, 10)) {
    catalogFilters.appendChild(
      el(
        "button",
        {
          type: "button",
          className: `chip ${state.bifrostCatalogFilter === src ? "is-active" : ""}`,
          onClick: () => {
            state.bifrostCatalogFilter = src;
            renderBifrost();
          },
        },
        [el("span", { text: src === "all" ? "All Models" : src })],
      ),
    );
  }

  const query = state.bifrostCatalogSearch.trim().toLowerCase();
  const filteredModels = allCatalogEntries.filter((entry) => {
    if (state.bifrostCatalogFilter !== "all" && entry.source !== state.bifrostCatalogFilter) return false;
    if (!query) return true;
    return entry.id.toLowerCase().includes(query) || entry.source.toLowerCase().includes(query);
  });

  if (state.bifrostModelsLoading) {
    modelsBadge.className = "badge badge-amber";
    modelsBadge.textContent = "Loading...";
  } else {
    modelsBadge.className = `badge ${filteredModels.length > 0 ? "badge-success" : "badge-muted"}`;
    modelsBadge.textContent = `${filteredModels.length} Models`;
  }

  if (modelsState?.key_statuses?.length) {
    for (const ks of modelsState.key_statuses) {
      const ok = ks.status === "success" || ks.status === "ok" || ks.status === "healthy";
      keyStatusesEl.appendChild(
        el("span", { className: `badge ${ok ? "badge-success" : "badge-danger"}` }, [
          el("span", { text: `key: ${ks.status || "unknown"}` }),
          ks.provider ? el("span", { className: "mono", text: `(${ks.provider})` }) : null,
        ]),
      );
    }
  }

  if (modelsState && !modelsState.ok && modelsState.configured) {
    modelsContainer.appendChild(
      el("div", { className: "alert alert-danger" }, [
        el("div", {
          text: `Live gateway /v1/models failed: ${modelsState.error || "error"}${modelsState.status ? ` · HTTP ${modelsState.status}` : ""}`,
        }),
      ]),
    );
  }

  if (filteredModels.length === 0) {
    modelsContainer.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No matching models" }),
        el("span", { text: "Click Refresh Live Catalog or add a provider above." }),
      ]),
    );
  } else {
    const tbody = el("tbody");
    for (const model of filteredModels.slice(0, 80)) {
      tbody.appendChild(
        el("tr", {}, [
          el("td", { dataset: { label: "Model ID" }, className: "mono", text: model.id }),
          el("td", { dataset: { label: "Source" } }, [
            el("span", { className: "badge badge-muted mono", text: model.source }),
          ]),
          el("td", { dataset: { label: "Assign Tier" } }, [
            el("div", { className: "tier-row" }, [
              ...["crust", "mantle", "core"].map((tid) =>
                el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-secondary btn-xs",
                    disabled: !canManage,
                    onClick: () => quickAssignModelToTier(tid, model.id, model.source),
                  },
                  [el("span", { text: `-> ${tid[0].toUpperCase()}${tid.slice(1)}` })],
                ),
              ),
            ]),
          ]),
        ]),
      );
    }
    modelsContainer.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", { className: "ops-table" }, [
          el("thead", {}, [
            el("tr", {}, [
              el("th", { text: "Model ID" }),
              el("th", { text: "Source Provider" }),
              el("th", { text: "Quick Assign" }),
            ]),
          ]),
          tbody,
        ]),
      ]),
    );
  }
}

async function refreshBifrostOverview(notify = false) {
  const res = await apiFetch("/v1/ops/ai/bifrost/overview");
  if (res.status === 403) {
    state.aiDenied = true;
    state.bifrostOverview = null;
  } else if (res.ok) {
    state.bifrostOverview = res.data;
  }
  renderBifrost();
  if (notify) {
    if (res.ok) showToast("Bifrost overview refreshed", "success");
    else showToast(`Overview refresh failed (${res.status})`, "danger");
  }
  return res;
}

async function loadBifrostHealth({ notify = true } = {}) {
  state.bifrostHealthLoading = true;
  renderBifrost();
  const res = await apiFetch("/v1/ops/ai/bifrost/health");
  state.bifrostHealthLoading = false;
  if (res.status === 403) {
    state.aiDenied = true;
    state.bifrostHealth = null;
  } else if (res.ok) {
    state.bifrostHealth = { ...res.data, fetchedAt: new Date().toISOString() };
  } else {
    state.bifrostHealth = { error: res.data?.error || `HTTP ${res.status}` };
  }
  renderBifrost();
  if (notify) {
    if (!res.ok) {
      showToast(`Bifrost health failed (${res.status})`, "danger");
    } else if (!res.data.configured) {
      showToast("Bifrost base URL is not configured", "info");
    } else if (res.data.reachable) {
      showToast(`Bifrost reachable · HTTP ${res.data.status} · ${res.data.latency_ms} ms`, "success");
    } else {
      showToast(`Bifrost unreachable${res.data.status ? ` (HTTP ${res.data.status})` : ""}: ${res.data.error || "error"}`, "danger");
    }
  }
  return res;
}

async function loadBifrostModels({ notify = true } = {}) {
  state.bifrostModelsLoading = true;
  renderBifrost();
  const res = await apiFetch("/v1/ops/ai/bifrost/models");
  state.bifrostModelsLoading = false;
  if (res.status === 403) {
    state.aiDenied = true;
    state.bifrostModels = null;
  } else if (res.ok) {
    state.bifrostModels = { ...res.data, fetchedAt: new Date().toISOString() };
  } else {
    state.bifrostModels = {
      ok: false,
      configured: true,
      status: res.status,
      latency_ms: 0,
      models: [],
      key_statuses: null,
      error: res.data?.error || `HTTP ${res.status}`,
    };
  }
  renderBifrost();
  if (notify) {
    if (!res.ok) showToast(`Model catalog failed (${res.status})`, "danger");
    else if (!res.data.configured) showToast("Bifrost base URL is not configured", "info");
    else if (res.data.ok) showToast(`Loaded ${res.data.models.length} models (${res.data.latency_ms} ms)`, "success");
    else showToast(`Model catalog failed: ${res.data.error}${res.data.status ? ` (HTTP ${res.data.status})` : ""}`, "danger");
  }
  return res;
}

async function refreshBifrostLive() {
  if (!hasCap("ai.read")) return;
  state.bifrostLiveLoaded = true;
  await Promise.all([loadBifrostHealth({ notify: false }), loadBifrostModels({ notify: false })]);
}

async function runBifrostTest(tierId) {
  const prev = state.bifrostTest[tierId] || {};
  state.bifrostTest = { ...state.bifrostTest, [tierId]: { ...prev, loading: true } };
  renderBifrost();
  const res = await apiFetch("/v1/ops/ai/bifrost/test-call", { method: "POST", body: { tier: tierId } });
  let entry;
  if (res.status === 403) {
    state.aiDenied = true;
    entry = { loading: false, result: null, error: { error: res.data?.error || "forbidden" } };
  } else if (res.ok) {
    entry = { loading: false, result: res.data, error: null };
  } else {
    entry = { loading: false, result: null, error: { error: res.data?.error || `HTTP ${res.status}` } };
  }
  state.bifrostTest = { ...state.bifrostTest, [tierId]: entry };
  renderBifrost();
  return entry;
}

async function testBifrostTier(tierId) {
  const entry = await runBifrostTest(tierId);
  if (entry.result) {
    const r = entry.result;
    if (r.ok) showToast(`${tierId}: HTTP ${r.status} · ${r.latency_ms} ms · reply "${r.reply || ""}"`, "success");
    else showToast(`${tierId}: ${r.rate_limited ? "429 rate limited" : `HTTP ${r.status ?? "error"}`} — ${r.error || "failed"}`, "danger");
  } else {
    showToast(`${tierId}: ${entry.error?.error || "request failed"}`, "danger");
  }
}

async function testAllBifrostTiers() {
  const tiers = bifrostDefaultTiers();
  for (const tier of tiers) await runBifrostTest(tier.id);
  const results = tiers.map((tier) => state.bifrostTest[tier.id]?.result).filter(Boolean);
  const ok = results.filter((r) => r.ok).length;
  showToast(`Bifrost test calls: ${ok}/${tiers.length} ok`, ok === tiers.length ? "success" : "info");
}

async function saveBifrostVirtualKey() {
  const input = $("bifrost-key-input");
  const value = input.value.trim();
  const box = $("bifrost-key-result");
  box.hidden = false;
  if (!value) {
    box.className = "result-box alert alert-danger";
    box.textContent = "Enter a virtual key to save or rotate.";
    return;
  }
  if (!canWriteAi()) {
    box.className = "result-box alert alert-danger";
    box.textContent = "403 Forbidden — ai.manage capability required.";
    return;
  }
  const res = await apiFetch("/v1/ops/ai/bifrost/virtual-key", { method: "POST", body: { api_key: value } });
  input.value = "";
  if (res.status === 403) {
    state.aiDenied = true;
    renderBifrost();
    return;
  }
  if (!res.ok) {
    box.className = "result-box alert alert-danger";
    box.textContent = `Key update failed (${res.status}): ${res.data?.error || "error"}`;
    showToast(`Virtual key update failed (${res.status})`, "danger");
    return;
  }
  box.className = "result-box alert alert-success";
  box.textContent = `Virtual key saved. Masked: ${res.data.virtual_key} (last4 ${res.data.virtual_key_last4}). Raw key is never returned or audited.`;
  showToast("Bifrost virtual key saved", "success");
  await refreshAll();
  await loadBifrostModels({ notify: false });
}

function resetBifrostProviderForm() {
  state.bifrostProviderEditingId = null;
  const form = $("form-bifrost-provider");
  if (form) form.reset();
  $("bifrost-provider-id").disabled = false;
  $("bifrost-provider-enabled").checked = true;
  $("bifrost-provider-active").checked = false;
  $("btn-bifrost-provider-cancel").hidden = true;
  $("btn-bifrost-provider-save").textContent = "Add AI API";
  $("bifrost-provider-form-title").textContent = "Add AI API";
  $("bifrost-provider-key-hint").textContent = "Stored key: not set";
}

function editBifrostProvider(providerId) {
  const provider = state.aiProviders.find((p) => p.id === providerId);
  if (!provider) return;
  state.bifrostProviderEditingId = providerId;
  $("bifrost-provider-name").value = provider.name || "";
  $("bifrost-provider-id").value = provider.id;
  $("bifrost-provider-id").disabled = true;
  $("bifrost-provider-kind").value = ["bifrost", "openai-compatible", "custom"].includes(provider.kind)
    ? provider.kind
    : "custom";
  $("bifrost-provider-base-url").value = provider.base_url || "";
  $("bifrost-provider-api-key").value = "";
  $("bifrost-provider-models").value = (provider.models || []).join(", ");
  $("bifrost-provider-upstream-name").value = provider.upstream_provider || "";
  $("bifrost-provider-upstream-url").value = provider.upstream_base_url || "";
  $("bifrost-provider-upstream-path").value = provider.upstream_chat_path || "";
  $("bifrost-provider-enabled").checked = Boolean(provider.enabled);
  $("bifrost-provider-active").checked = Boolean(provider.active);
  renderBifrost();
  showBifrostResult(
    "bifrost-provider-result",
    "info",
    `Editing ${provider.id}. Leave API key blank to keep the stored key (${provider.api_key || "not set"}).`,
  );
}

async function saveBifrostProvider() {
  if (!canWriteAi()) {
    showBifrostResult("bifrost-provider-result", "danger", "403 Forbidden — ai.manage capability required.");
    return;
  }
  const editingId = state.bifrostProviderEditingId;
  const apiKey = $("bifrost-provider-api-key").value.trim();
  const body = {
    name: $("bifrost-provider-name").value.trim(),
    kind: $("bifrost-provider-kind").value,
    base_url: $("bifrost-provider-base-url").value.trim(),
    models: $("bifrost-provider-models").value.trim(),
    enabled: $("bifrost-provider-enabled").checked,
    active: $("bifrost-provider-active").checked,
    upstream_provider: $("bifrost-provider-upstream-name").value.trim(),
    upstream_base_url: $("bifrost-provider-upstream-url").value.trim(),
    upstream_chat_path: $("bifrost-provider-upstream-path").value.trim(),
  };
  if (apiKey) body.api_key = apiKey;
  if (!editingId) {
    const idValue = $("bifrost-provider-id").value.trim();
    if (idValue) body.id = idValue;
  }
  const res = editingId
    ? await apiFetch(`/v1/ops/ai/providers/${encodeURIComponent(editingId)}`, { method: "PUT", body })
    : await apiFetch("/v1/ops/ai/providers", { method: "POST", body });
  if (res.status === 403) {
    state.aiDenied = true;
    renderBifrost();
    return;
  }
  if (!res.ok) {
    showBifrostResult(
      "bifrost-provider-result",
      "danger",
      `${editingId ? "Update" : "Create"} failed (${res.status}): ${res.data?.error || "error"}`,
    );
    showToast(`Provider save failed (${res.status})`, "danger");
    return;
  }
  const provider = res.data.provider;
  showBifrostResult(
    "bifrost-provider-result",
    "success",
    `${editingId ? "Updated" : "Created"} ${provider.id} · key: ${provider.api_key || "not set"} · models: ${(provider.models || []).length}`,
  );
  showToast(`${editingId ? "Updated" : "Created"} AI provider ${provider.id}`, "success");
  resetBifrostProviderForm();
  await refreshAll();
}

async function activateBifrostProvider(providerId) {
  if (!canWriteAi()) return;
  const res = await apiFetch(`/v1/ops/ai/providers/${encodeURIComponent(providerId)}/activate`, { method: "POST" });
  if (!res.ok) {
    showBifrostResult("bifrost-provider-result", "danger", `Activate failed (${res.status}): ${res.data?.error || "error"}`);
    showToast(`Activate failed (${res.status})`, "danger");
    return;
  }
  showBifrostResult("bifrost-provider-result", "success", `Active AI provider set to ${providerId}.`);
  showToast(`Active AI provider: ${providerId}`, "success");
  await refreshAll();
}

function deleteBifrostProvider(provider) {
  if (!canWriteAi()) return;
  openConfirmModal({
    badge: "DELETE AI API",
    badgeClass: "badge-danger",
    title: `Delete provider ${provider.id}?`,
    desc: `Removes "${provider.name || provider.id}" and its stored encrypted API key from the ops-gateway database. This cannot be undone.`,
    details: [
      `Provider ID: ${provider.id}`,
      `Kind:        ${provider.kind}`,
      `Base URL:    ${provider.base_url || "not set"}`,
      `Masked Key:  ${provider.api_key || "not set"}`,
    ].join("\n"),
    confirmLabel: "Delete Provider",
    confirmClass: "btn-danger",
    onConfirm: async () => {
      const res = await apiFetch(`/v1/ops/ai/providers/${encodeURIComponent(provider.id)}`, { method: "DELETE" });
      if (!res.ok) {
        showBifrostResult("bifrost-provider-result", "danger", `Delete failed (${res.status}): ${res.data?.error || "error"}`);
        showToast(`Delete failed (${res.status})`, "danger");
        return;
      }
      if (state.bifrostProviderEditingId === provider.id) resetBifrostProviderForm();
      showBifrostResult("bifrost-provider-result", "success", `Deleted AI provider ${provider.id}.`);
      showToast(`Deleted AI provider ${provider.id}`, "success");
      await refreshAll();
    },
  });
}

async function fetchBifrostProviderModels(providerId) {
  const res = await apiFetch(`/v1/ops/ai/providers/${encodeURIComponent(providerId)}/models`);
  if (res.status === 403) {
    state.aiDenied = true;
    renderBifrost();
    return;
  }
  if (!res.ok) {
    showBifrostResult("bifrost-provider-result", "danger", `Fetch models failed (${res.status}): ${res.data?.error || "error"}`);
    return;
  }
  const data = res.data || {};
  if (!data.ok) {
    showBifrostResult(
      "bifrost-provider-result",
      "danger",
      `Fetch models for ${providerId} failed: ${data.error || "error"}${data.status ? ` (HTTP ${data.status})` : ""}`,
    );
    showToast(`Fetch models failed for ${providerId}`, "danger");
    return;
  }
  const ids = (data.models || []).map((m) => m.id);
  if (state.bifrostProviderEditingId === providerId) {
    $("bifrost-provider-models").value = ids.join(", ");
  }
  if (providerId === "bifrost") {
    state.bifrostModels = { ...data, fetchedAt: new Date().toISOString() };
    renderBifrost();
  }
  showBifrostResult(
    "bifrost-provider-result",
    "success",
    `Fetched ${ids.length} model(s) from ${providerId}: ${ids.slice(0, 12).join(", ")}${ids.length > 12 ? "…" : ""}`,
  );
  showToast(`Fetched ${ids.length} models for ${providerId}`, "success");
}

async function saveBifrostTier(tierId) {
  if (!canWriteAi()) return;
  const providerSelect = $(`bifrost-tier-provider-${tierId}`);
  const modelInput = $(`bifrost-tier-model-${tierId}`);
  const fallbackInput = $(`bifrost-tier-fallbacks-${tierId}`);
  const enabledInput = $(`bifrost-tier-enabled-${tierId}`);
  const modelBinding = modelInput ? modelInput.value.trim() : "";
  if (!modelBinding) {
    showToast("Primary model cannot be empty", "danger");
    return;
  }
  const body = {
    model_binding: modelBinding,
    enabled: enabledInput ? enabledInput.checked : true,
  };
  if (providerSelect) body.provider_id = providerSelect.value;
  if (fallbackInput) body.fallback_models = fallbackInput.value.trim();

  const res = await apiFetch(`/v1/ops/ai/tiers/${encodeURIComponent(tierId)}`, {
    method: "PUT",
    body,
  });
  if (res.status === 403) {
    state.aiDenied = true;
    renderBifrost();
    return;
  }
  if (!res.ok) {
    showToast(`Tier update failed (${res.status}): ${res.data?.error || "error"}`, "danger");
    return;
  }
  showToast(
    `${res.data.tier.name} -> ${res.data.tier.model_binding} (${res.data.tier.fallback_models?.length || 0} fallback)`,
    "success",
  );
  await refreshAll();
}

async function refreshAiAgent() {
  const res = await apiFetch("/v1/ops/quanty/agent/status");
  if (res.status === 403) {
    state.aiDenied = true;
    state.aiAgent = null;
  } else {
    state.aiAgent = res.ok ? res.data : null;
  }
  renderAi();
  if (res.ok) {
    const data = res.data || {};
    if (!data.configured) showToast("Quanty Agent is not configured", "info");
    else if (data.reachable) showToast("Quanty Agent is reachable", "success");
    else showToast(`Quanty Agent unreachable (${data.error || "error"})`, "danger");
  } else {
    showToast(`Quanty Agent status failed (${res.status})`, "danger");
  }
}

async function toggleAiKeys(userId) {
  if (state.aiKeyPanel?.userId === userId) {
    state.aiKeyPanel = null;
    renderAi();
    return;
  }
  await loadAiKeys(userId);
}

async function loadAiKeys(userId, { keepRaw = false } = {}) {
  const prev = state.aiKeyPanel?.userId === userId ? state.aiKeyPanel : null;
  state.aiKeyPanel = {
    userId,
    loading: true,
    configured: prev ? prev.configured : null,
    keys: prev ? prev.keys : [],
    error: null,
    status: null,
    rawKey: keepRaw && prev ? prev.rawKey : null,
    rawKeyName: keepRaw && prev ? prev.rawKeyName : null,
  };
  renderAi();
  const res = await apiFetch(`/v1/ops/ai/users/${encodeURIComponent(userId)}/keys`);
  const data = res.data || {};
  const current = state.aiKeyPanel?.userId === userId ? state.aiKeyPanel : null;
  state.aiKeyPanel = {
    userId,
    loading: false,
    configured: data.configured !== false,
    keys: Array.isArray(data.keys) ? data.keys : [],
    error: data.error || (!res.ok ? `HTTP ${res.status}` : null),
    status: typeof data.status === "number" ? data.status : null,
    rawKey: keepRaw ? current?.rawKey || null : null,
    rawKeyName: keepRaw ? current?.rawKeyName || null : null,
  };
  renderAi();
}

async function createAiKey(userId) {
  const input = window.prompt("Name for the new Quanty API key (1-64 characters)", "admin-issued");
  if (input === null) return;
  const name = input.replace(/\s+/g, " ").trim();
  if (!name || name.length > 64) {
    showToast("Key name must be 1-64 characters", "danger");
    return;
  }
  const res = await apiFetch(`/v1/ops/ai/users/${encodeURIComponent(userId)}/keys`, {
    method: "POST",
    body: { name },
  });
  const data = res.data || {};
  if (!res.ok || data.configured === false || !data.key || typeof data.key.key !== "string") {
    const reason = data.error || (res.ok ? "upstream_error" : `HTTP ${res.status}`);
    showToast(`Key creation failed: ${reason}`, "danger");
    if (state.aiKeyPanel?.userId === userId) await loadAiKeys(userId, { keepRaw: true });
    return;
  }
  const prev = state.aiKeyPanel?.userId === userId ? state.aiKeyPanel : null;
  state.aiKeyPanel = {
    userId,
    loading: false,
    configured: true,
    keys: prev ? prev.keys : [],
    error: null,
    status: null,
    rawKey: data.key.key,
    rawKeyName: data.key.name,
  };
  showToast(`API key "${data.key.name}" created - copy it now`, "success");
  await loadAiKeys(userId, { keepRaw: true });
  await refreshAll();
}

function revokeAiKey(userId, key) {
  openConfirmModal({
    badge: "API KEY",
    badgeClass: "badge-danger",
    title: "Revoke API key",
    desc: `Revoke "${key.name || "API key"}" (${key.prefix}...) for user ${userId}?`,
    details: "Any client using this key will lose access immediately. This cannot be undone.",
    confirmLabel: "Revoke Key",
    confirmClass: "btn-danger",
    onConfirm: async () => {
      const res = await apiFetch(
        `/v1/ops/ai/users/${encodeURIComponent(userId)}/keys/${encodeURIComponent(key.id)}`,
        { method: "DELETE" },
      );
      if (!res.ok || !res.data?.ok) {
        showToast(`Revoke failed (${res.status}): ${res.data?.error || "error"}`, "danger");
        return;
      }
      showToast(`Revoked key ${key.prefix}`, "success");
      await loadAiKeys(userId);
      await refreshAll();
    },
  });
}

async function copyAiKeyRaw(rawKey) {
  try {
    await navigator.clipboard.writeText(rawKey);
    showToast("API key copied to clipboard", "success");
  } catch {
    showToast("Copy failed - select the key text manually", "danger");
  }
}

function buildAiKeysPanel(userId, canManage) {
  const panel = state.aiKeyPanel;
  const children = [
    el("div", { className: "ai-keys-head" }, [
      el("div", {}, [
        el("strong", { text: `API keys - ${userId}` }),
        el("div", { className: "muted", text: "Issue or revoke Quanty qk_live API keys. Raw keys are shown once at creation." }),
      ]),
      el("div", { className: "tier-row" }, [
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary btn-sm",
            disabled: !canManage || panel?.loading,
            onClick: () => createAiKey(userId),
          },
          [el("span", { text: "Create key" })],
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-sm",
            onClick: () => toggleAiKeys(userId),
          },
          [el("span", { text: "Close" })],
        ),
      ]),
    ]),
  ];

  if (panel?.rawKey) {
    children.push(
      el("div", { className: "ai-key-once", role: "status" }, [
        el("strong", { text: "Copy it now - it is not shown again." }),
        el("code", { className: "code-block", text: panel.rawKey }),
        el("div", { className: "inline-form-actions" }, [
          el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              onClick: () => copyAiKeyRaw(panel.rawKey),
            },
            [el("span", { text: "Copy key" })],
          ),
        ]),
      ]),
    );
  }

  if (panel?.error) {
    children.push(
      el("div", { className: "alert alert-danger" }, [
        el("div", {
          text: `Key request failed (${panel.error}${panel.status ? ` - HTTP ${panel.status}` : ""}).`,
        }),
      ]),
    );
  }

  if (panel?.loading && (!panel.keys || panel.keys.length === 0)) {
    children.push(el("div", { className: "empty-state" }, [el("span", { text: "Loading API keys..." })]));
  } else if (panel && panel.configured === false) {
    children.push(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "Quanty admin key proxy is not configured" }),
        el("span", { text: "Set QUANTY_ADMIN_URL and QUANTY_ADMIN_TOKEN on the ops gateway." }),
      ]),
    );
  } else if (panel && Array.isArray(panel.keys) && panel.keys.length === 0) {
    children.push(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No API keys for this user" }),
        el("span", { text: "Use Create key to issue a qk_live key." }),
      ]),
    );
  } else if (panel && Array.isArray(panel.keys)) {
    const list = el("div", { className: "ai-key-list" });
    for (const key of panel.keys) {
      list.appendChild(
        el("div", { className: "ai-key-row" }, [
          el("div", { className: "ai-key-main" }, [
            el("strong", { text: key.name || "(unnamed key)" }),
            el("code", { className: "mono", text: `${key.prefix}...` }),
            el("span", {
              className: "muted mono",
              text: `created ${formatUtc(key.created_at)} - last used ${key.last_used_at ? formatUtc(key.last_used_at) : "never"}`,
            }),
          ]),
          el("div", { className: "tier-row" }, [
            el("span", {
              className: `badge ${key.revoked ? "badge-danger" : "badge-success"}`,
              text: key.revoked ? "Revoked" : "Active",
            }),
            key.revoked
              ? null
              : el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-danger-outline btn-sm",
                    disabled: !canManage,
                    onClick: () => revokeAiKey(userId, key),
                  },
                  [el("span", { text: "Revoke" })],
                ),
          ]),
        ]),
      );
    }
    children.push(list);
  }

  return el("div", { className: "ai-keys-panel" }, children);
}

async function toggleAiTier(tier) {
  const res = await apiFetch(`/v1/ops/ai/tiers/${encodeURIComponent(tier.id)}`, {
    method: "PUT",
    body: { enabled: !tier.enabled },
  });
  if (!res.ok) {
    showToast(`Tier update failed (${res.status}): ${res.data?.error || "error"}`, "danger");
    return;
  }
  showToast(`${res.data.tier.name} ${res.data.tier.enabled ? "enabled" : "disabled"}`, "success");
  await refreshAll();
}

async function saveAiProviderConfig() {
  const baseUrl = $("ai-bifrost-base-url").value.trim();
  const apiKey = $("ai-bifrost-api-key").value.trim();
  const body = { id: "bifrost", base_url: baseUrl };
  if (apiKey) body.api_key = apiKey;

  const res = await apiFetch("/v1/ops/ai/providers", { method: "PUT", body });
  const box = $("ai-provider-status");
  box.hidden = false;
  if (!res.ok) {
    box.className = "result-box alert alert-danger";
    box.textContent = `Save failed (${res.status}): ${res.data?.error || "error"}`;
    showToast(`Provider save failed (${res.status})`, "danger");
    return;
  }
  $("ai-bifrost-api-key").value = "";
  box.className = "result-box alert alert-success";
  box.textContent = `Saved Bifrost config. Masked key: ${res.data.provider.api_key || "not set"} · health: ${res.data.provider.health}`;
  showToast("Bifrost provider configuration saved", "success");
  await refreshAll();
}

async function checkAiProviderHealth() {
  const res = await apiFetch("/v1/ops/ai/providers/bifrost/check", { method: "POST" });
  const box = $("ai-provider-status");
  box.hidden = false;
  if (!res.ok) {
    box.className = "result-box alert alert-danger";
    box.textContent = `Health check failed (${res.status}): ${res.data?.error || "error"}`;
    showToast(`Bifrost check failed (${res.status})`, "danger");
    return;
  }
  if (!res.data.configured) {
    box.className = "result-box alert alert-info";
    box.textContent = "Bifrost is not configured (base URL is empty). Save a base URL before checking health.";
    showToast("Bifrost not configured", "info");
  } else if (res.data.reachable) {
    box.className = "result-box alert alert-success";
    box.textContent = `Bifrost reachable at ${res.data.health} (HTTP ${res.data.status}).`;
    showToast("Bifrost health check reachable", "success");
  } else {
    box.className = "result-box alert alert-danger";
    box.textContent = `Bifrost unreachable${res.data.status ? ` (HTTP ${res.data.status})` : ""}. Health marked unreachable.`;
    showToast("Bifrost unreachable", "danger");
  }
  await refreshAll();
}

function renderAudit() {
  const container = $("audit-container");
  clearNode(container);

  const badge = $("audit-verify-badge");
  const countEl = $("audit-verify-count");
  const headEl = $("audit-head-hash");

  if (state.auditDenied) {
    badge.className = "badge badge-muted";
    badge.textContent = "RBAC RESTRICTED";
    countEl.textContent = "-- records";
    headEl.textContent = "Requires audit.read";
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "403 Forbidden — audit.read capability required" }),
        el("span", {
          text: `Role "${state.me?.operator?.role}" cannot read the immutable audit ledger. Available to super_admin and l2_trust_safety.`,
        }),
      ]),
    );
    return;
  }

  if (state.auditVerify) {
    badge.className = `badge ${state.auditVerify.ok ? "badge-success" : "badge-danger"}`;
    badge.textContent = state.auditVerify.ok ? "CHAIN VERIFIED" : `BROKEN AT SEQ ${state.auditVerify.brokenAt}`;
    countEl.textContent = `${state.auditVerify.count} immutable row(s)`;
    headEl.textContent = state.auditVerify.headHash || "--";
  }

  const query = state.auditSearch.trim().toLowerCase();
  const entries = !query
    ? state.auditEntries
    : state.auditEntries.filter((e) =>
        [e.actorId, e.actorRole, e.action, e.target, e.outcome, e.ticketRef, e.hash]
          .filter(Boolean)
          .some((val) => String(val).toLowerCase().includes(query)),
      );

  if (entries.length === 0) {
    container.appendChild(
      el("div", { className: "empty-state" }, [
        el("strong", { text: "No matching audit records" }),
        el("span", { text: "Adjust the filter query or perform an audited operation." }),
      ]),
    );
    return;
  }

  const tbody = el("tbody");
  for (const entry of entries) {
    const outcomeClass =
      entry.outcome === "executed" || entry.outcome === "success"
        ? "badge-success"
        : entry.outcome === "pending_approval"
          ? "badge-amber"
          : entry.outcome === "denied" || entry.outcome === "rejected"
            ? "badge-danger"
            : "badge-muted";

    const row = el(
      "tr",
      {
        className: "audit-row-clickable",
        tabindex: "0",
        onClick: () => {
          state.expandedAuditSeq = state.expandedAuditSeq === entry.seq ? null : entry.seq;
          renderAudit();
        },
        onKeydown: (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            state.expandedAuditSeq = state.expandedAuditSeq === entry.seq ? null : entry.seq;
            renderAudit();
          }
        },
      },
      [
        el("td", { dataset: { label: "Seq" }, className: "mono tabular", text: `#${entry.seq}` }),
        el("td", { dataset: { label: "Timestamp (UTC)" }, className: "mono tabular", text: formatUtc(entry.ts) }),
        el("td", { dataset: { label: "Actor" }, className: "mono", text: `${entry.actorId} (${entry.actorRole})` }),
        el("td", { dataset: { label: "Action" }, className: "mono", text: entry.action }),
        el("td", { dataset: { label: "Target" }, className: "mono", text: entry.target || "--" }),
        el("td", { dataset: { label: "Outcome" } }, [
          el("span", { className: `badge ${outcomeClass}` }, [
            entry.outcome === "denied" || entry.outcome === "rejected" ? ICONS.alert() : ICONS.check(),
            el("span", { text: entry.outcome }),
          ]),
        ]),
        el("td", { dataset: { label: "Ticket" }, className: "mono", text: entry.ticketRef || "--" }),
        el("td", { dataset: { label: "Hash" }, className: "mono tabular", text: `${entry.hash.slice(0, 12)}...` }),
      ],
    );
    tbody.appendChild(row);

    if (state.expandedAuditSeq === entry.seq) {
      const detailText = JSON.stringify(
        {
          id: entry.id,
          sessionId: entry.sessionId,
          ip: entry.ip,
          reason: entry.reason,
          prevHash: entry.prevHash,
          hash: entry.hash,
          metadata: entry.metadata,
        },
        null,
        2,
      );
      tbody.appendChild(
        el("tr", { className: "audit-detail-row" }, [
          el("td", { colspan: "8" }, [el("pre", { className: "code-block", text: detailText })]),
        ]),
      );
    }
  }

  container.appendChild(
    el("div", { className: "table-wrap" }, [
      el("table", { className: "ops-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Seq" }),
            el("th", { text: "Timestamp (UTC)" }),
            el("th", { text: "Actor" }),
            el("th", { text: "Action" }),
            el("th", { text: "Target" }),
            el("th", { text: "Outcome" }),
            el("th", { text: "Ticket" }),
            el("th", { text: "SHA-256 Hash" }),
          ]),
        ]),
        tbody,
      ]),
    ]),
  );
}

// ---- Navigation & Command Palette ----
function setActiveNav(nav) {
  state.activeNav = nav;
  for (const btn of document.querySelectorAll(".rail-nav .nav-item")) {
    btn.classList.toggle("is-active", btn.dataset.nav === nav);
  }
  applySectionVisibility();
  closeMobileRail();
  if (nav === "bifrost" && state.me && hasCap("ai.read") && !state.aiDenied && !state.bifrostLiveLoaded) {
    refreshBifrostLive();
  }
}

function applySectionVisibility() {
  const sections = document.querySelectorAll("main.workspace [data-section]");
  for (const sec of sections) {
    sec.hidden = state.activeNav !== "all" && sec.dataset.section !== state.activeNav;
  }
}

function openMobileRail() {
  $("left-rail").classList.add("is-open");
  $("mobile-backdrop").hidden = false;
}

function closeMobileRail() {
  $("left-rail").classList.remove("is-open");
  $("mobile-backdrop").hidden = true;
}

function getCommandItems() {
  return [
    { label: "View: Operations Overview", hint: "All modules", run: () => setActiveNav("all") },
    { label: "View: Four-Eyes Dual Approval Queue", hint: "Approvals & Dispatch", run: () => setActiveNav("approvals") },
    { label: "View: Staff Operators & 0ms Kill-Switch", hint: "Offboard control", run: () => setActiveNav("operators") },
    { label: "View: Per-Product Admin Plugins", hint: "Vault refs & AI tiers", run: () => setActiveNav("plugins") },
    { label: "View: Quanty AI Control Plane", hint: "Tiers, Bifrost & users", run: () => setActiveNav("ai") },
    { label: "View: Bifrost AI Gateway", hint: "Overview, APIs, models, tiers, tests", run: () => setActiveNav("bifrost") },
    { label: "View: Immutable Audit Log", hint: "SHA-256 chain", run: () => setActiveNav("audit") },
    { label: "Action: Verify Audit Hash Chain", hint: "GET /v1/ops/audit/verify", run: () => verifyAuditNow() },
    { label: "Action: Toggle RBAC Capability Matrix", hint: "5-role allowlist", run: () => toggleRbacDrawer() },
    { label: "Action: Sync Console Data", hint: "Refresh all endpoints", run: () => refreshAll() },
    { label: "Session: Revoke Staff Session", hint: "Sign out", run: () => logoutSession() },
  ];
}

function openCmdk() {
  state.lastFocusedElement = document.activeElement;
  state.cmdkSelectedIndex = 0;
  $("cmdk-input").value = "";
  renderCmdkList();
  $("cmdk-modal").hidden = false;
  $("cmdk-input").focus();
}

function closeCmdk() {
  $("cmdk-modal").hidden = true;
  if (state.lastFocusedElement && typeof state.lastFocusedElement.focus === "function") {
    state.lastFocusedElement.focus();
  }
}

function renderCmdkList() {
  const query = $("cmdk-input").value.trim().toLowerCase();
  const items = getCommandItems().filter(
    (item) => !query || item.label.toLowerCase().includes(query) || item.hint.toLowerCase().includes(query),
  );
  if (state.cmdkSelectedIndex >= items.length) state.cmdkSelectedIndex = 0;

  const list = $("cmdk-list");
  clearNode(list);
  items.forEach((item, idx) => {
    const btn = el(
      "button",
      {
        type: "button",
        className: `cmdk-item ${idx === state.cmdkSelectedIndex ? "is-selected" : ""}`,
        onClick: () => {
          closeCmdk();
          item.run();
        },
      },
      [el("span", { text: item.label }), el("span", { className: "muted mono", text: item.hint })],
    );
    list.appendChild(el("li", { role: "option" }, [btn]));
  });
}

function openConfirmModal({ badge, badgeClass, title, desc, details, confirmLabel, confirmClass, onConfirm }) {
  state.lastFocusedElement = document.activeElement;
  state.confirmHandler = onConfirm;
  const badgeEl = $("confirm-risk-badge");
  badgeEl.className = `badge ${badgeClass}`;
  badgeEl.textContent = badge;
  $("confirm-title").textContent = title;
  $("confirm-desc").textContent = desc;
  $("confirm-details").textContent = details;
  const proceed = $("btn-confirm-proceed");
  proceed.className = `btn ${confirmClass}`;
  proceed.textContent = confirmLabel;
  $("confirm-modal").hidden = false;
  $("btn-confirm-cancel").focus();
}

function closeConfirmModal() {
  $("confirm-modal").hidden = true;
  state.confirmHandler = null;
  if (state.lastFocusedElement && typeof state.lastFocusedElement.focus === "function") {
    state.lastFocusedElement.focus();
  }
}

function toggleRbacDrawer() {
  const drawer = $("rbac-matrix-drawer");
  const btn = $("btn-rbac-toggle");
  const nextHidden = !drawer.hidden;
  drawer.hidden = nextHidden;
  btn.setAttribute("aria-expanded", String(!nextHidden));
}

async function verifyAuditNow() {
  const res = await apiFetch("/v1/ops/audit/verify");
  if (!res.ok) {
    showToast(`Audit verify failed (${res.status}): ${res.data?.error || "forbidden"}`, "danger");
    return;
  }
  state.auditVerify = res.data;
  renderKpis();
  renderAudit();
  showToast(
    res.data.ok
      ? `Audit chain verified (${res.data.count} rows, ${res.latencyMs} ms)`
      : `Audit chain broken at seq ${res.data.brokenAt}`,
    res.data.ok ? "success" : "danger",
  );
}

async function logoutSession() {
  await apiFetch("/v1/ops/session/logout", { method: "POST", skipAuthRedirect: true });
  setToken("");
  state.me = null;
  if (state.ttlTimerId) {
    clearInterval(state.ttlTimerId);
    state.ttlTimerId = null;
  }
  $("console-shell").hidden = true;
  $("auth-gate").hidden = false;
  showAuthError("");
  showToast("Staff session revoked", "info");
}

// ---- Wire Events ----
function bindEvents() {
  $("auth-host-label").textContent = window.location.host || "admin.quantrinity.in";
  $("plugin-manifest-json").value = JSON.stringify(SAMPLE_PLUGIN_MANIFEST, null, 2);

  // Auth mode tabs
  for (const tab of document.querySelectorAll(".auth-tab")) {
    tab.addEventListener("click", () => {
      const mode = tab.dataset.authMode;
      for (const t of document.querySelectorAll(".auth-tab")) {
        const active = t.dataset.authMode === mode;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", String(active));
      }
      $("form-mint").hidden = mode !== "mint";
      $("form-bearer").hidden = mode !== "bearer";
      showAuthError("");
    });
  }

  $("form-mint").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showAuthError("");
    const operatorId = $("mint-operator-id").value.trim();
    const secret = $("mint-secret").value;
    const res = await apiFetch("/v1/ops/session", {
      method: "POST",
      headers: { "x-ops-session-secret": secret },
      body: { operatorId },
      skipAuthRedirect: true,
    });
    if (!res.ok) {
      showAuthError(`Authentication denied (${res.status}): ${res.data?.error || "failed"}`);
      return;
    }
    $("mint-secret").value = "";
    setToken(res.data.token);
    await tryEnterConsole();
  });

  $("form-bearer").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showAuthError("");
    const token = $("bearer-token").value.trim();
    if (!token) return;
    setToken(token);
    const entered = await tryEnterConsole();
    if (!entered) {
      showAuthError("Token rejected (401 invalid_session or expired).");
    } else {
      $("bearer-token").value = "";
    }
  });

  $("btn-logout").addEventListener("click", logoutSession);
  $("btn-refresh-all").addEventListener("click", () => refreshAll());
  $("btn-rbac-toggle").addEventListener("click", toggleRbacDrawer);
  $("btn-verify-audit").addEventListener("click", verifyAuditNow);

  $("btn-open-rail").addEventListener("click", openMobileRail);
  $("btn-close-rail").addEventListener("click", closeMobileRail);
  $("mobile-backdrop").addEventListener("click", closeMobileRail);

  for (const btn of document.querySelectorAll(".rail-nav .nav-item")) {
    btn.addEventListener("click", () => setActiveNav(btn.dataset.nav));
  }

  // Dispatch action
  $("dispatch-action").addEventListener("change", updateDispatchHint);
  $("form-dispatch").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const action = $("dispatch-action").value;
    const target = $("dispatch-target").value.trim();
    const ticketRef = $("dispatch-ticket").value.trim() || null;
    const reason = $("dispatch-reason").value.trim() || null;
    let payload = {};
    const rawPayload = $("dispatch-payload").value.trim();
    if (rawPayload) {
      try {
        payload = JSON.parse(rawPayload);
      } catch {
        showToast("Invalid JSON in payload field", "danger");
        return;
      }
    }

    const res = await apiFetch("/v1/ops/actions", {
      method: "POST",
      body: { action, target, ticketRef, reason, payload },
    });

    const box = $("dispatch-result");
    box.hidden = false;
    clearNode(box);

    if (res.status === 202) {
      box.className = "result-box alert alert-info";
      box.appendChild(
        el("div", {
          text: `202 Pending Four-Eyes Approval · approvalId=${res.data.approvalId} · requestedBy=${res.data.requestedBy}. A second authorized operator must approve.`,
        }),
      );
      showToast("Sensitive action queued for Four-Eyes approval", "info");
    } else if (res.ok) {
      box.className = "result-box alert alert-success";
      box.appendChild(el("div", { text: `200 Executed · auditId=${res.data.auditId}` }));
      showToast(`Executed ${action}`, "success");
    } else {
      box.className = "result-box alert alert-danger";
      box.appendChild(el("div", { text: `${res.status} Denied · ${res.data?.error || "error"}` }));
      showToast(`Action rejected (${res.status}): ${res.data?.error || "error"}`, "danger");
    }
    await refreshAll();
  });

  // Invite operator
  $("btn-toggle-invite").addEventListener("click", () => {
    $("form-invite-operator").hidden = !$("form-invite-operator").hidden;
  });
  $("btn-cancel-invite").addEventListener("click", () => {
    $("form-invite-operator").hidden = true;
  });
  $("form-invite-operator").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const id = $("invite-id").value.trim();
    const displayName = $("invite-name").value.trim();
    const role = $("invite-role").value;
    const res = await apiFetch("/v1/ops/operators", {
      method: "POST",
      body: { id, displayName, role },
    });
    if (!res.ok) {
      showToast(`Invite failed (${res.status}): ${res.data?.error || "error"}`, "danger");
      return;
    }
    $("form-invite-operator").reset();
    $("form-invite-operator").hidden = true;
    showToast(`Invited ${res.data.operator.id} (${res.data.operator.role})`, "success");
    await refreshAll();
  });

  // Plugins filter & register
  for (const chip of document.querySelectorAll("#plugin-filter-chips .chip")) {
    chip.addEventListener("click", () => {
      state.pluginFilter = chip.dataset.product;
      for (const c of document.querySelectorAll("#plugin-filter-chips .chip")) {
        c.classList.toggle("is-active", c.dataset.product === state.pluginFilter);
      }
      renderPlugins();
    });
  }

  $("btn-toggle-plugin-form").addEventListener("click", () => {
    $("form-register-plugin").hidden = !$("form-register-plugin").hidden;
  });
  $("btn-cancel-plugin").addEventListener("click", () => {
    $("form-register-plugin").hidden = true;
  });
  $("form-register-plugin").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    let plugin;
    try {
      plugin = JSON.parse($("plugin-manifest-json").value);
    } catch {
      showToast("Plugin manifest must be valid JSON", "danger");
      return;
    }
    const res = await apiFetch("/v1/ops/plugins", {
      method: "POST",
      body: { plugin },
    });
    if (!res.ok) {
      const details = Array.isArray(res.data?.details) ? `: ${res.data.details.join(", ")}` : "";
      showToast(`Plugin rejected (${res.status}) ${res.data?.error || ""}${details}`, "danger");
      return;
    }
    $("form-register-plugin").hidden = true;
    showToast(`Registered plugin ${res.data.plugin.name}`, "success");
    await refreshAll();
  });

  // Quanty AI control plane: provider config & health check
  $("form-ai-provider").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await saveAiProviderConfig();
  });
  $("btn-ai-provider-check").addEventListener("click", () => checkAiProviderHealth());

  // Secret reveal eye toggles
  for (const btn of document.querySelectorAll(".btn-reveal[data-reveal-target]")) {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.revealTarget);
      if (!target) return;
      const show = target.type === "password";
      target.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.setAttribute("aria-label", show ? "Hide secret" : "Show secret");
      btn.classList.toggle("is-revealed", show);
    });
  }

  // Bifrost AI gateway controls
  $("btn-bifrost-overview-refresh").addEventListener("click", () => refreshBifrostOverview(true));
  $("btn-bifrost-health").addEventListener("click", () => loadBifrostHealth());
  $("btn-bifrost-test-all").addEventListener("click", () => testAllBifrostTiers());
  $("btn-bifrost-models-refresh").addEventListener("click", () => loadBifrostModels());
  $("form-bifrost-playground")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await runPlaygroundTest();
  });
  $("bifrost-catalog-search")?.addEventListener("input", () => {
    state.bifrostCatalogSearch = $("bifrost-catalog-search").value;
    renderBifrost();
  });
  $("form-bifrost-key").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await saveBifrostVirtualKey();
  });
  $("form-bifrost-provider").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await saveBifrostProvider();
  });
  $("btn-bifrost-provider-cancel").addEventListener("click", () => {
    resetBifrostProviderForm();
    renderBifrost();
    showBifrostResult("bifrost-provider-result", "info", "Edit cancelled.");
  });
  $("btn-bifrost-provider-fetch-models").addEventListener("click", async () => {
    const editingId = state.bifrostProviderEditingId;
    if (!editingId) {
      const idValue = $("bifrost-provider-id").value.trim();
      if (!idValue) {
        showBifrostResult(
          "bifrost-provider-result",
          "info",
          "Save the AI API first (or enter an existing provider ID) before fetching models.",
        );
        return;
      }
      await fetchBifrostProviderModels(idValue);
      return;
    }
    await fetchBifrostProviderModels(editingId);
  });

  // Audit controls
  $("audit-limit").addEventListener("change", async () => {
    state.auditLimit = Number($("audit-limit").value) || 50;
    await refreshAll();
  });
  $("audit-search").addEventListener("input", () => {
    state.auditSearch = $("audit-search").value;
    renderAudit();
  });

  // Command palette & Modals
  $("btn-cmdk").addEventListener("click", openCmdk);
  $("cmdk-modal").addEventListener("click", (ev) => {
    if (ev.target === $("cmdk-modal")) closeCmdk();
  });
  $("cmdk-input").addEventListener("input", () => {
    state.cmdkSelectedIndex = 0;
    renderCmdkList();
  });
  $("cmdk-input").addEventListener("keydown", (ev) => {
    const items = $("cmdk-list").querySelectorAll(".cmdk-item");
    if (ev.key === "ArrowDown" && items.length > 0) {
      ev.preventDefault();
      state.cmdkSelectedIndex = (state.cmdkSelectedIndex + 1) % items.length;
      renderCmdkList();
    } else if (ev.key === "ArrowUp" && items.length > 0) {
      ev.preventDefault();
      state.cmdkSelectedIndex = (state.cmdkSelectedIndex - 1 + items.length) % items.length;
      renderCmdkList();
    } else if (ev.key === "Enter" && items[state.cmdkSelectedIndex]) {
      ev.preventDefault();
      items[state.cmdkSelectedIndex].click();
    }
  });

  $("btn-confirm-cancel").addEventListener("click", closeConfirmModal);
  $("confirm-modal").addEventListener("click", (ev) => {
    if (ev.target === $("confirm-modal")) closeConfirmModal();
  });
  $("btn-confirm-proceed").addEventListener("click", async () => {
    const fn = state.confirmHandler;
    closeConfirmModal();
    if (fn) await fn();
  });

  document.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k" && state.me) {
      ev.preventDefault();
      if ($("cmdk-modal").hidden) openCmdk();
      else closeCmdk();
    } else if (ev.key === "Escape") {
      if (!$("confirm-modal").hidden) closeConfirmModal();
      else if (!$("cmdk-modal").hidden) closeCmdk();
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  if (state.token) {
    tryEnterConsole();
  } else {
    $("auth-gate").hidden = false;
    $("console-shell").hidden = true;
  }
});
