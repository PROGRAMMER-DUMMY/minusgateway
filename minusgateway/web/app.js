const SESSION_KEY_STORAGE = "minusgateway_api_key";
const PAGE_SIZE = 12;
const MAX_EVENTS = 150;
const CATALOG_POLL_INTERVAL_MS = 60000;
const DEFAULT_PLAYGROUND_MODEL = "models/gemini-3.5-flash-lite";
const DEFAULT_PLAYGROUND_PROMPT = "Explain GCRA rate limiting in two concise sentences.";
const READY_PROMPT_TEXT = "Ready.";
const TOKENS_ADMIN_NOTICE_TEXT = "Admin key required to create or revoke tokens.";

const ROUTES = {
  "/": { title: "Overview | minusgateway", viewId: "view-overview", label: "Overview" },
  "/catalog": { title: "Catalog | minusgateway", viewId: "view-catalog", label: "Catalog" },
  "/playground": { title: "Playground | minusgateway", viewId: "view-playground", label: "Playground" },
  "/tokens": { title: "Tokens | minusgateway", viewId: "view-tokens", label: "Tokens" },
  "/events": { title: "Events | minusgateway", viewId: "view-events", label: "Events" },
};

const PROVIDER_META = {
  gemini: { label: "Google Gemini", desc: "Google AI Studio OpenAI endpoint" },
  nvidia: { label: "NVIDIA NIM", desc: "NVIDIA NIM hosted inference" },
  cloudflare: { label: "Cloudflare Workers AI", desc: "Workers AI catalog and serverless GPUs" },
  opencode: { label: "OpenCode Inference", desc: "OpenCode free and console models" },
  openrouter: { label: "OpenRouter", desc: "OpenRouter free and routed models" },
  groq: { label: "Groq", desc: "Groq LPU low-latency inference" },
  cerebras: { label: "Cerebras", desc: "Cerebras wafer-scale inference" },
  together: { label: "Together AI", desc: "Together inference API" },
  openai: { label: "OpenAI", desc: "OpenAI platform endpoint" },
};

const state = {
  apiKey: "",
  connected: false,
  role: null,
  probe: { reachable: false, ready: false, reason: "probing", version: "", activeRequests: 0 },
  currentRoute: "/",
  dirtyViews: { "/": false, "/catalog": false, "/playground": false, "/tokens": false, "/events": false },
  health: null,
  catalogModels: [],
  quotas: null,
  events: [],
  lastEventId: null,
  eventBootId: null,
  eventsPaused: false,
  eventsGrouped: true,
  eventsSearchQuery: "",
  eventFilter: "all",
  selectedEventKey: null,
  eventSeqCounter: 0,
  mobileEventDrawerOpen: false,
  lastEventTriggerEl: null,
  sseStatus: "standby",
  searchQuery: "",
  providerFilter: "all",
  modalityFilter: "all",
  sortCol: "",
  sortDir: "asc",
  activeOnly: false,
  selectedModel: "",
  selectedSlotId: "",
  snippetLang: "langchain",
  page: 1,
  mobileInspectorOpen: false,
  lastRowTriggerBtn: null,
  pollTimer: null,
  sseAbort: null,
  sseReconnectTimer: null,
  pgAbort: null,
  pgTurns: [{ role: "user", content: DEFAULT_PLAYGROUND_PROMPT }],
  pgActiveTab: "preview",
  pgCodeLang: "python",
  pgModelUserEdited: false,
  pgLastResponseText: "",
  pgLastWireResponse: "",
  isRefreshing: false,
  lastCatalogSyncMs: 0,
  lastDatalistSig: "",
  lastInspectorSig: "",
  tokens: [],
  tokenStatusFilter: "active",
  tokenSearchQuery: "",
  tokenConfirmRevokeId: "",
  tokenLifetime: "short",
  tokenTtlSeconds: 3600,
  tokenRole: "inference",
  lastCreatedSecret: null,
  tokensLoaded: false,
  cmdkActiveIndex: 0,
};

const dom = {
  versionBadge: document.getElementById("version-badge"),
  navStatusPill: document.getElementById("nav-status-pill"),
  navStatusLabel: document.getElementById("nav-status-label"),
  navAuthToggle: document.getElementById("nav-auth-toggle"),
  cmdkOpenBtn: document.getElementById("cmdk-open-btn"),
  authDrawer: document.getElementById("auth-drawer"),
  v1EndpointValue: document.getElementById("v1-endpoint-value"),
  copyEndpointBtn: document.getElementById("copy-endpoint-btn"),
  authForm: document.getElementById("auth-form"),
  gatewayKeyInput: document.getElementById("gateway-key-input"),
  toggleKeyVisibility: document.getElementById("toggle-key-visibility"),
  connectBtn: document.getElementById("connect-btn"),
  refreshNowBtn: document.getElementById("refresh-now-btn"),
  disconnectBtn: document.getElementById("disconnect-btn"),
  authFeedback: document.getElementById("auth-feedback"),
  overviewHeadline: document.getElementById("overview-headline"),
  overviewRecentEvents: document.getElementById("overview-recent-events"),
  overviewResetAllBtn: document.getElementById("overview-reset-all-btn"),
  kpiProviders: document.getElementById("kpi-providers"),
  kpiModels: document.getElementById("kpi-models"),
  kpiRequests: document.getElementById("kpi-requests"),
  kpiInflight: document.getElementById("kpi-inflight"),
  degradedBanner: document.getElementById("degraded-banner"),
  providerLedgerTbody: document.getElementById("provider-ledger-tbody"),
  catalogSearch: document.getElementById("catalog-search"),
  catalogSearchKbd: document.getElementById("catalog-search-kbd"),
  catalogSearchClear: document.getElementById("catalog-search-clear"),
  providerFilterPills: document.getElementById("provider-filter-pills"),
  modalityFilterPills: document.getElementById("modality-filter-pills"),
  catalogDataTable: document.getElementById("catalog-data-table"),
  toggleActiveOnly: document.getElementById("toggle-active-only"),
  adminRefreshBtn: document.getElementById("admin-refresh-btn"),
  catalogTbody: document.getElementById("catalog-tbody"),
  catalogCountLabel: document.getElementById("catalog-count-label"),
  prevPageBtn: document.getElementById("prev-page-btn"),
  nextPageBtn: document.getElementById("next-page-btn"),
  pageIndicator: document.getElementById("page-indicator"),
  inspectorBackdrop: document.getElementById("inspector-backdrop"),
  modelInspector: document.getElementById("model-inspector"),
  inspectorCloseBtn: document.getElementById("inspector-close-btn"),
  inspectorTitle: document.getElementById("inspector-title"),
  inspectorMeta: document.getElementById("inspector-meta"),
  inspectorQuickActions: document.getElementById("inspector-quick-actions"),
  copyModelIdBtn: document.getElementById("copy-model-id-btn"),
  copyQualifiedIdBtn: document.getElementById("copy-qualified-id-btn"),
  inspectorResetCircuitBtn: document.getElementById("inspector-reset-circuit-btn"),
  inspectorSlots: document.getElementById("inspector-slots"),
  inspectorLimitsForm: document.getElementById("inspector-limits-form"),
  inspectorLimitsStatus: document.getElementById("inspector-limits-status"),
  limitRpmInput: document.getElementById("limit-rpm-input"),
  limitTpmInput: document.getElementById("limit-tpm-input"),
  limitRpdInput: document.getElementById("limit-rpd-input"),
  limitSaveBtn: document.getElementById("limit-save-btn"),
  sdkSnippetCode: document.getElementById("sdk-snippet-code"),
  copySnippetBtn: document.getElementById("copy-snippet-btn"),
  sendToPlaygroundBtn: document.getElementById("send-to-playground-btn"),
  pgForm: document.getElementById("playground-form"),
  pgModelInput: document.getElementById("pg-model-input"),
  pgModelDatalist: document.getElementById("pg-model-datalist"),
  pgMaxTokens: document.getElementById("pg-max-tokens"),
  pgTemperature: document.getElementById("pg-temperature"),
  pgTopP: document.getElementById("pg-top-p"),
  pgStreamToggle: document.getElementById("pg-stream-toggle"),
  pgSystemInput: document.getElementById("pg-system-input"),
  pgCustomTokenInput: document.getElementById("pg-custom-token-input"),
  pgClearTokenBtn: document.getElementById("pg-clear-token-btn"),
  pgStarterPills: document.getElementById("pg-starter-pills"),
  pgAddTurnBtn: document.getElementById("pg-add-turn-btn"),
  pgTurnsList: document.getElementById("pg-turns-list"),
  pgPromptInput: document.getElementById("pg-prompt-input"),
  pgRunBtn: document.getElementById("pg-run-btn"),
  pgStopBtn: document.getElementById("pg-stop-btn"),
  pgClearBtn: document.getElementById("pg-clear-btn"),
  pgTimingLabel: document.getElementById("pg-timing-label"),
  pgResponseBox: document.getElementById("pg-response-box"),
  pgUseResponseBtn: document.getElementById("pg-use-response-btn"),
  pgPanelPreview: document.getElementById("pg-panel-preview"),
  pgPanelWire: document.getElementById("pg-panel-wire"),
  pgPanelRouting: document.getElementById("pg-panel-routing"),
  pgPanelCode: document.getElementById("pg-panel-code"),
  pgWireRequestCode: document.getElementById("pg-wire-request-code"),
  pgWireResponseCode: document.getElementById("pg-wire-response-code"),
  pgCopyWireBtn: document.getElementById("pg-copy-wire-btn"),
  pgRoutingHeaders: document.getElementById("pg-routing-headers"),
  pgRoutingKv: document.getElementById("pg-routing-kv"),
  pgViewCodeOutput: document.getElementById("pg-view-code-output"),
  pgCopyCodeBtn: document.getElementById("pg-copy-code-btn"),
  eventsSseBadge: document.getElementById("events-sse-badge"),
  eventsPauseBtn: document.getElementById("events-pause-btn"),
  eventsExportBtn: document.getElementById("events-export-btn"),
  eventsClearBtn: document.getElementById("events-clear-btn"),
  eventsFilterPills: document.getElementById("events-filter-pills"),
  eventsSearchInput: document.getElementById("events-search-input"),
  eventsGroupToggle: document.getElementById("events-group-toggle"),
  eventsSplit: document.getElementById("events-split"),
  eventsTbody: document.getElementById("events-tbody"),
  eventDetailBackdrop: document.getElementById("event-detail-backdrop"),
  eventDetailDrawer: document.getElementById("event-detail-drawer"),
  eventDetailCloseBtn: document.getElementById("event-detail-close-btn"),
  eventDetailPre: document.getElementById("event-detail-pre"),
  eventInspectModelBtn: document.getElementById("event-inspect-model-btn"),
  tokensRefreshBtn: document.getElementById("tokens-refresh-btn"),
  tokensAdminNotice: document.getElementById("tokens-admin-notice"),
  tokenCreateForm: document.getElementById("token-create-form"),
  tokenNameInput: document.getElementById("token-name-input"),
  tokenLifetimeGroup: document.getElementById("token-lifetime-group"),
  tokenShortPresets: document.getElementById("token-short-presets"),
  tokenLongPresets: document.getElementById("token-long-presets"),
  tokenRoleGroup: document.getElementById("token-role-group"),
  tokenRpmLimitInput: document.getElementById("token-rpm-limit-input"),
  tokenRpdLimitInput: document.getElementById("token-rpd-limit-input"),
  tokenBudgetInput: document.getElementById("token-budget-input"),
  tokenAllowedProvidersInput: document.getElementById("token-allowed-providers-input"),
  tokenAllowedModelsInput: document.getElementById("token-allowed-models-input"),
  tokenCreateBtn: document.getElementById("token-create-btn"),
  tokenFormFeedback: document.getElementById("token-form-feedback"),
  tokenSecretReveal: document.getElementById("token-secret-reveal"),
  tokenRevealMeta: document.getElementById("token-reveal-meta"),
  tokenSecretValue: document.getElementById("token-secret-value"),
  tokenCopySecretBtn: document.getElementById("token-copy-secret-btn"),
  tokenCopyCurlBtn: document.getElementById("token-copy-curl-btn"),
  tokenUseSessionBtn: document.getElementById("token-use-session-btn"),
  tokenDismissSecretBtn: document.getElementById("token-dismiss-secret-btn"),
  tokenStatusFilters: document.getElementById("token-status-filters"),
  tokenSearchInput: document.getElementById("token-search-input"),
  tokensCountLabel: document.getElementById("tokens-count-label"),
  tokensTbody: document.getElementById("tokens-tbody"),
  cmdkModal: document.getElementById("cmdk-modal"),
  cmdkInput: document.getElementById("cmdk-input"),
  cmdkCloseBtn: document.getElementById("cmdk-close-btn"),
  cmdkResults: document.getElementById("cmdk-results"),
};

if ("scrollRestoration" in history) {
  history.scrollRestoration = "manual";
}

function el(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

function clearNode(node) {
  if (!node) {
    return;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function compactNumber(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) {
    return "-";
  }
  const n = Math.round(Number(val));
  const abs = Math.abs(n);
  if (abs >= 1_000_000) {
    return `${(n / 1_000_000).toFixed(abs < 10_000_000 ? 1 : 0)}M`;
  }
  if (abs >= 1_000) {
    return `${(n / 1_000).toFixed(abs < 10_000 ? 1 : 0)}k`;
  }
  return String(n);
}

function formatCooldown(secs) {
  const s = Number(secs || 0);
  if (!Number.isFinite(s) || s <= 0) {
    return "-";
  }
  const total = Math.ceil(s);
  if (total >= 3600) {
    return `${Math.floor(total / 3600)}h${String(Math.floor((total % 3600) / 60)).padStart(2, "0")}m`;
  }
  if (total >= 60) {
    return `${Math.floor(total / 60)}m${String(total % 60).padStart(2, "0")}s`;
  }
  return `${total}s`;
}

function formatMs(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) {
    return "-";
  }
  const num = Number(val);
  return num >= 1000 ? `${Math.round(num)}ms` : `${num.toFixed(1)}ms`;
}

function formatTime(ts) {
  const n = Number(ts || 0);
  if (!Number.isFinite(n) || n <= 0) {
    return "--:--:--";
  }
  return new Date(n * 1000).toLocaleTimeString([], { hour12: false });
}

function getProviderInfo(slug) {
  const clean = String(slug || "unknown").toLowerCase();
  if (PROVIDER_META[clean]) {
    return PROVIDER_META[clean];
  }
  return {
    label: clean.charAt(0).toUpperCase() + clean.slice(1),
    desc: "Configured OpenAI-compatible provider",
  };
}

function inferModelModality(modelId, metadata = {}) {
  const explicit = String(metadata?.task || metadata?.modality || "").toLowerCase();
  const idLower = String(modelId || "").toLowerCase();
  if (explicit.includes("embed") || idLower.includes("embedding") || idLower.includes("bge-")) {
    return "embed";
  }
  if (
    explicit.includes("audio") ||
    explicit.includes("speech") ||
    explicit.includes("tts") ||
    idLower.includes("whisper") ||
    idLower.includes("melotts") ||
    idLower.includes("aura-") ||
    idLower.includes("-tts") ||
    idLower.includes("native-audio")
  ) {
    return "audio";
  }
  if (
    explicit.includes("vision") ||
    explicit.includes("image") ||
    idLower.includes("-vl-") ||
    idLower.includes("imagen") ||
    idLower.includes("flux") ||
    idLower.includes("stable-diffusion")
  ) {
    return "vision";
  }
  return "chat";
}

function modalityLabel(kind) {
  if (kind === "embed") return "Embed";
  if (kind === "audio") return "Audio";
  if (kind === "vision") return "Vision";
  return "Chat";
}

function defaultChatModelFromCatalog() {
  const ids = state.catalogModels.map((m) => String(m.id || ""));
  if (ids.includes(DEFAULT_PLAYGROUND_MODEL)) {
    return DEFAULT_PLAYGROUND_MODEL;
  }
  const preferred = state.catalogModels.find((m) => {
    const id = String(m.id || "");
    return (
      inferModelModality(id, m) === "chat" &&
      !id.includes("2.5-flash-lite") &&
      !id.includes("veo")
    );
  });
  return preferred?.id || ids[0] || DEFAULT_PLAYGROUND_MODEL;
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (state.apiKey) {
    headers.Authorization = `Bearer ${state.apiKey}`;
  }
  return headers;
}

function playgroundAuthHeaders(extra = {}) {
  const custom = (dom.pgCustomTokenInput?.value || "").trim();
  if (custom) {
    return { ...extra, Authorization: `Bearer ${custom}` };
  }
  return authHeaders(extra);
}

async function apiJson(path, options = {}) {
  const resp = await fetch(path, {
    ...options,
    headers: authHeaders(options.headers || {}),
  });
  let payload = null;
  const ctype = resp.headers.get("content-type") || "";
  if (ctype.includes("application/json")) {
    payload = await resp.json();
  }
  return { ok: resp.ok, status: resp.status, headers: resp.headers, data: payload };
}

function setAuthFeedback(message, kind = "") {
  if (!dom.authFeedback) {
    return;
  }
  dom.authFeedback.textContent = message;
  dom.authFeedback.className = "auth-feedback body-sm" + (kind ? ` ${kind}` : "");
}

function setAuthDrawerOpen(isOpen) {
  if (dom.authDrawer) {
    dom.authDrawer.hidden = !isOpen;
  }
  if (dom.navAuthToggle) {
    dom.navAuthToggle.setAttribute("aria-expanded", String(Boolean(isOpen)));
  }
}

function formatTokenDuration(seconds) {
  const total = Math.max(0, Math.ceil(Number(seconds || 0)));
  if (total >= 86400) {
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  }
  if (total >= 3600) {
    const hours = Math.floor(total / 3600);
    const mins = Math.floor((total % 3600) / 60);
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  }
  if (total >= 60) {
    const mins = Math.floor(total / 60);
    const secs = total % 60;
    return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  }
  return `${total}s`;
}

function formatTokenExpiry(evOrRow) {
  if (!evOrRow || evOrRow.expires_at === null || evOrRow.expires_at === undefined) {
    return "Never expires";
  }
  const expiresAt = Number(evOrRow.expires_at);
  if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
    return "Never expires";
  }
  const tsLabel = new Date(expiresAt * 1000).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  const remaining =
    evOrRow.remaining_seconds !== null && evOrRow.remaining_seconds !== undefined
      ? Number(evOrRow.remaining_seconds)
      : expiresAt - Date.now() / 1000;
  if (evOrRow.status === "revoked") {
    return `Revoked (exp ${tsLabel})`;
  }
  if (evOrRow.status === "expired" || remaining <= 0) {
    return `Expired (${tsLabel})`;
  }
  return `${formatTokenDuration(remaining)} left (${tsLabel})`;
}

function formatTokenLastUsed(ts) {
  if (ts === null || ts === undefined) {
    return "Never";
  }
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) {
    return "Never";
  }
  return new Date(n * 1000).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function setTokenFormFeedback(msg, kind = "") {
  if (!dom.tokenFormFeedback) {
    return;
  }
  dom.tokenFormFeedback.textContent = msg;
  dom.tokenFormFeedback.className = "auth-feedback body-sm" + (kind ? ` ${kind}` : "");
}

function clearTokenReveal() {
  state.lastCreatedSecret = null;
  if (dom.tokenSecretReveal) {
    dom.tokenSecretReveal.hidden = true;
  }
  if (dom.tokenSecretValue) {
    dom.tokenSecretValue.textContent = "";
  }
  if (dom.tokenRevealMeta) {
    dom.tokenRevealMeta.textContent = "";
  }
}

/* History API Multi-Page Router */
function parseLocation() {
  const path = ROUTES[window.location.pathname] ? window.location.pathname : "/";
  const params = new URLSearchParams(window.location.search);
  return { path, params };
}

function syncCatalogQueryUrl() {
  if (state.currentRoute !== "/catalog") {
    return;
  }
  const params = new URLSearchParams();
  if (state.providerFilter && state.providerFilter !== "all") {
    params.set("provider", state.providerFilter);
  }
  if (state.searchQuery.trim()) {
    params.set("q", state.searchQuery.trim());
  }
  if (state.selectedModel) {
    params.set("model", state.selectedModel);
  }
  if (state.page > 1) {
    params.set("page", String(state.page));
  }
  const qs = params.toString();
  const nextUrl = qs ? `/catalog?${qs}` : "/catalog";
  if (window.location.pathname + window.location.search !== nextUrl) {
    history.replaceState({ path: "/catalog" }, "", nextUrl);
  }
}

function applyDeepLinkingParams(path, params) {
  if (path === "/catalog") {
    const prov = params.get("provider");
    const q = params.get("q");
    const model = params.get("model");
    const pageRaw = Number(params.get("page") || "1");
    if (prov !== null) {
      state.providerFilter = prov || "all";
    }
    if (q !== null) {
      state.searchQuery = q;
      if (dom.catalogSearch) {
        dom.catalogSearch.value = q;
      }
    }
    if (model !== null && model.trim()) {
      state.selectedModel = model.trim();
    }
    if (Number.isFinite(pageRaw) && pageRaw >= 1) {
      state.page = Math.floor(pageRaw);
    }
    state.dirtyViews["/catalog"] = true;
  } else if (path === "/playground") {
    const model = params.get("model");
    if (model !== null && model.trim()) {
      if (dom.pgModelInput) {
        dom.pgModelInput.value = model.trim();
      }
      updateWireRequestPreview();
    }
  }
}

function renderActiveView(path) {
  state.dirtyViews[path] = false;
  if (path === "/") {
    renderKpis();
    renderDegradedBanner();
    renderProvidersAndFilterPills();
    renderOverviewRecentEvents();
  } else if (path === "/catalog") {
    renderProvidersAndFilterPills();
    renderCatalogTable();
  } else if (path === "/playground") {
    updateWireRequestPreview();
  } else if (path === "/tokens") {
    renderTokensTable();
  } else if (path === "/events") {
    renderEventsTable();
  }
}

function applyRoute(path, params, { focusHeading = false } = {}) {
  const canonicalPath = ROUTES[path] ? path : "/";
  state.currentRoute = canonicalPath;

  if (canonicalPath !== "/catalog" && state.mobileInspectorOpen) {
    closeMobileInspector(false);
  }
  if (canonicalPath !== "/events" && state.mobileEventDrawerOpen) {
    closeEventDetail(false);
  }

  document.querySelectorAll(".route-view").forEach((section) => {
    const active = section.dataset.route === canonicalPath;
    section.hidden = !active;
    section.classList.toggle("is-active", active);
  });

  document.querySelectorAll("[data-route].nav-link, [data-route].mobile-tab-item").forEach((link) => {
    const active = link.dataset.route === canonicalPath;
    link.classList.toggle("is-active", active);
    if (active) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  });

  document.title = ROUTES[canonicalPath].title;
  applyDeepLinkingParams(canonicalPath, params || new URLSearchParams());
  renderActiveView(canonicalPath);

  if (canonicalPath === "/tokens" && state.connected && state.role === "admin" && !state.tokensLoaded) {
    loadTokens({ silent: true });
  }

  if (focusHeading) {
    const heading = document.querySelector(`.route-view[data-route="${canonicalPath}"] h1, .route-view[data-route="${canonicalPath}"] h2`);
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  }
  window.scrollTo(0, 0);
}

function navigate(targetUrl, { replace = false, focusHeading = true } = {}) {
  const parsed = new URL(targetUrl, window.location.origin);
  if (parsed.origin !== window.location.origin) {
    return;
  }
  const canonicalPath = ROUTES[parsed.pathname] ? parsed.pathname : "/";
  const nextUrl = canonicalPath + parsed.search;
  if (replace) {
    history.replaceState({ path: canonicalPath }, "", nextUrl);
  } else if (window.location.pathname + window.location.search !== nextUrl) {
    history.pushState({ path: canonicalPath }, "", nextUrl);
  }
  applyRoute(canonicalPath, parsed.searchParams, { focusHeading });
}

/* Pre-Auth Boot Readiness Probe */
async function probeGatewayStatus() {
  if (dom.v1EndpointValue) {
    dom.v1EndpointValue.textContent = `${window.location.origin}/v1`;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const [readyResp, healthResp] = await Promise.all([
      fetch("/readyz", { signal: ctrl.signal }),
      fetch("/health", { signal: ctrl.signal }),
    ]);
    let readyData = null;
    let healthData = null;
    try {
      readyData = await readyResp.json();
    } catch (_err) {
      readyData = null;
    }
    try {
      healthData = await healthResp.json();
    } catch (_err) {
      healthData = null;
    }

    const version = healthData?.version || "";
    const readyOk = readyResp.ok && readyData?.status === "ready";
    const reason = readyData?.reason || readyData?.status || (readyOk ? "ready" : "not_ready");

    state.probe = {
      reachable: true,
      ready: readyOk,
      reason,
      version,
      activeRequests: Number(readyData?.active_requests || 0),
    };
  } catch (_err) {
    state.probe = {
      reachable: false,
      ready: false,
      reason: "offline",
      version: "",
      activeRequests: 0,
    };
  } finally {
    clearTimeout(timer);
  }

  if (state.probe.version && dom.versionBadge) {
    dom.versionBadge.textContent = `v${state.probe.version}`;
  }
  updateNavStatus();
  renderReadinessCopy();
  renderProvidersAndFilterPills();
  renderKpis();
}

function renderReadinessCopy() {
  if (state.connected || state.probe.reason === "probing") {
    return;
  }
  if (!state.probe.reachable) {
    setAuthFeedback("Gateway offline on this host.", "is-error");
  } else if (!state.probe.ready && state.probe.reason === "no_enabled_accounts") {
    setAuthFeedback("No upstream accounts enabled in .env.", "is-error");
  }
}

function updateTokensAuthState() {
  const isAdmin = state.connected && state.role === "admin";
  if (!isAdmin) {
    if (dom.tokensAdminNotice) {
      dom.tokensAdminNotice.hidden = false;
      dom.tokensAdminNotice.textContent = TOKENS_ADMIN_NOTICE_TEXT;
    }
    if (dom.tokenCreateBtn) {
      dom.tokenCreateBtn.disabled = true;
    }
    if (dom.tokensRefreshBtn) {
      dom.tokensRefreshBtn.disabled = true;
    }
    state.tokens = [];
    state.tokensLoaded = false;
    renderTokensTable();
    return;
  }

  if (dom.tokensAdminNotice) {
    dom.tokensAdminNotice.hidden = true;
  }
  if (dom.tokenCreateBtn) {
    dom.tokenCreateBtn.disabled = false;
  }
  if (dom.tokensRefreshBtn) {
    dom.tokensRefreshBtn.disabled = false;
  }
}

function updateEventsAuthControls() {
  const isAdmin = state.connected && state.role === "admin";
  if (dom.eventsPauseBtn) dom.eventsPauseBtn.disabled = !isAdmin;
  if (dom.eventsExportBtn) dom.eventsExportBtn.disabled = !isAdmin || !state.events.length;
  if (dom.eventsClearBtn) dom.eventsClearBtn.disabled = !isAdmin;
  if (dom.eventsGroupToggle) dom.eventsGroupToggle.disabled = !isAdmin;
}

function updateEventsSseBadge() {
  updateEventsAuthControls();
  if (!dom.eventsSseBadge) {
    return;
  }
  dom.eventsSseBadge.className = "badge-pill status-pill";
  if (!state.connected) {
    dom.eventsSseBadge.textContent = "[o] Standby";
    return;
  }
  if (state.role !== "admin") {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[!] Admin Only";
    return;
  }
  if (state.eventsPaused) {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[||] Paused";
    return;
  }
  if (state.sseStatus === "live") {
    dom.eventsSseBadge.classList.add("is-live");
    dom.eventsSseBadge.textContent = "[*] Live";
  } else if (state.sseStatus === "reconnecting") {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[~] Reconnecting";
  } else {
    dom.eventsSseBadge.textContent = "[o] Connecting";
  }
}

function updateNavStatus() {
  const glyphEl = dom.navStatusPill.querySelector(".status-glyph");
  dom.navStatusPill.classList.remove("is-live", "is-ready", "is-warn", "is-error");
  if (!state.connected) {
    if (!state.probe.reachable) {
      dom.navStatusPill.classList.add("is-error");
      if (glyphEl) glyphEl.textContent = "[X]";
      dom.navStatusLabel.textContent = state.probe.reason === "probing" ? "Probing..." : "Offline";
    } else if (state.probe.ready) {
      dom.navStatusPill.classList.add("is-ready");
      if (glyphEl) glyphEl.textContent = "[o]";
      dom.navStatusLabel.textContent = "READY";
    } else {
      dom.navStatusPill.classList.add("is-warn");
      if (glyphEl) glyphEl.textContent = "[!]";
      dom.navStatusLabel.textContent = "Not Ready";
    }
    dom.navAuthToggle.textContent = "Connect Key";
    dom.refreshNowBtn.hidden = true;
    dom.disconnectBtn.hidden = true;
    dom.adminRefreshBtn.disabled = true;
    updateEventsSseBadge();
    updateTokensAuthState();
    renderReadinessCopy();
    return;
  }

  dom.navAuthToggle.textContent = state.role === "admin" ? "Admin Key" : "Client Key";
  dom.refreshNowBtn.hidden = false;
  dom.disconnectBtn.hidden = false;

  const degradedCount = (state.health?.degraded_providers || []).length;
  if (degradedCount > 0) {
    dom.navStatusPill.classList.add("is-warn");
    if (glyphEl) glyphEl.textContent = "[!]";
    dom.navStatusLabel.textContent = `LIVE (${degradedCount} degraded)`;
  } else {
    dom.navStatusPill.classList.add("is-live");
    if (glyphEl) glyphEl.textContent = "[*]";
    dom.navStatusLabel.textContent = "LIVE";
  }
  updateEventsSseBadge();
  updateTokensAuthState();
  renderReadinessCopy();
}

function setConnectedState(connected, role = null) {
  state.connected = connected;
  state.role = role;
  updateNavStatus();
}

function stopBackgroundStreams() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  if (state.sseReconnectTimer) {
    clearTimeout(state.sseReconnectTimer);
    state.sseReconnectTimer = null;
  }
  if (state.sseAbort) {
    state.sseAbort.abort();
    state.sseAbort = null;
  }
  state.sseStatus = "standby";
}

function renderKpis() {
  if (!dom.kpiProviders) {
    return;
  }
  if (!state.connected || !state.health) {
    dom.kpiProviders.textContent = "-";
    dom.kpiModels.textContent = "-";
    dom.kpiRequests.textContent = "-";
    dom.kpiInflight.textContent = state.probe.reachable ? String(state.probe.activeRequests) : "-";
    return;
  }
  const provCount = Object.keys(state.health.providers || {}).length;
  const totalModels = state.catalogModels.length || state.health.catalog_model_count || 0;
  const reqTotal = state.health.requests_total ?? 0;
  const failTotal = state.health.failovers_total ?? 0;
  const activeReq = state.health.active_requests ?? 0;

  dom.kpiProviders.textContent = String(provCount);
  dom.kpiModels.textContent = String(totalModels);
  dom.kpiRequests.textContent = `${reqTotal} / ${failTotal}`;
  dom.kpiInflight.textContent = String(activeReq);
  if (state.health.version && dom.versionBadge) {
    dom.versionBadge.textContent = `v${state.health.version}`;
  }
}

function renderDegradedBanner() {
  if (!dom.degradedBanner) {
    return;
  }
  const degraded = state.health?.degraded_providers || state.quotas?.degraded_providers || [];
  const nextSig = degraded.map((d) => `${d.provider}:${d.reason}`).join("|");
  if (dom.degradedBanner.dataset.sig === nextSig) {
    return;
  }
  dom.degradedBanner.dataset.sig = nextSig;
  clearNode(dom.degradedBanner);
  if (!degraded.length) {
    dom.degradedBanner.hidden = true;
    return;
  }
  dom.degradedBanner.hidden = false;
  for (const item of degraded) {
    dom.degradedBanner.appendChild(el("span", "badge-pill status-pill is-warn", `[!] ${item.provider}: ${item.reason}`));
  }
}

function purgeAdminTelemetry() {
  state.quotas = null;
  state.events = [];
  state.lastEventId = null;
  state.eventBootId = null;
  state.selectedEventKey = null;
  state.tokens = [];
  state.tokensLoaded = false;
  state.tokenConfirmRevokeId = "";
  closeEventDetail(false);
}

function createProviderLedgerRow(slug) {
  const tr = el("tr", "ledger-row");
  tr.dataset.provider = slug;

  const provTd = el("td");
  const btn = el("button", "model-row-btn ledger-provider-btn");
  btn.type = "button";
  btn.dataset.provider = slug;
  provTd.appendChild(btn);

  tr.appendChild(provTd);
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", ""));
  return tr;
}

function getProviderSlotHealthSummary(slug) {
  const accounts = (state.quotas?.accounts || []).filter((acc) => acc.provider === slug);
  if (!accounts.length) {
    return [];
  }
  return accounts.map((acc) => {
    const modelEntries = Object.values(acc.models || {});
    const hasOpen = modelEntries.some((m) => m.circuit_state === "OPEN" || Number(m.cooldown_seconds || 0) > 0);
    const hasHalf = modelEntries.some((m) => m.circuit_state === "HALF_OPEN");
    let health = "closed";
    if (!acc.enabled || hasOpen) {
      health = "open";
    } else if (hasHalf) {
      health = "half";
    }
    return {
      id: acc.id,
      enabled: Boolean(acc.enabled),
      health,
      priority: acc.priority ?? 1,
    };
  });
}

async function resetCircuitsForScope({ provider = null, model = null } = {}) {
  if (!state.connected || state.role !== "admin") {
    return null;
  }
  const body = {};
  if (provider) body.provider = provider;
  if (model) body.model = model;
  const res = await apiJson("/v1/circuits/reset", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (res.ok) {
    await refreshDashboardData({ silent: true });
  }
  return res;
}

function updateProviderLedgerRow(tr, slug, keyCount, modelCount, degraded) {
  const meta = getProviderInfo(slug);
  tr.dataset.provider = slug;
  const btn = tr.querySelector("button.ledger-provider-btn");
  if (btn) {
    btn.dataset.provider = slug;
    const labelText = `${meta.label} (${slug})`;
    if (btn.textContent !== labelText) {
      btn.textContent = labelText;
    }
  }
  const tds = tr.children;
  const slotHealth = state.role === "admin" ? getProviderSlotHealthSummary(slug) : [];
  const openCount = slotHealth.filter((s) => s.enabled && s.health === "open").length;
  const slotsSig = JSON.stringify([state.connected, keyCount, slotHealth]);

  if (tds[1].dataset.sig !== slotsSig) {
    tds[1].dataset.sig = slotsSig;
    clearNode(tds[1]);
    if (!state.connected) {
      tds[1].textContent = "-";
    } else {
      const wrap = el("div", "overview-slot-cell");
      const countText = `${keyCount} ${keyCount === 1 ? "slot" : "slots"}`;
      wrap.appendChild(el("span", "mono-copy", countText));
      if (slotHealth.length) {
        const bar = el("div", "slot-micro-bar");
        for (const s of slotHealth) {
          const dot = el("span", `slot-micro-dot is-${s.health}`);
          dot.title = `${s.id} (P${s.priority}): ${s.enabled ? s.health.toUpperCase() : "DISABLED"}`;
          bar.appendChild(dot);
        }
        wrap.appendChild(bar);
      }
      tds[1].appendChild(wrap);
    }
  }

  const modelsText = state.connected ? String(modelCount) : "-";
  if (tds[2].textContent !== modelsText) tds[2].textContent = modelsText;

  const statusSig = `${state.connected}:${state.probe.ready}:${degraded?.reason || ""}:${keyCount}:${openCount}:${state.role}`;
  if (tds[3].dataset.sig !== statusSig) {
    tds[3].dataset.sig = statusSig;
    clearNode(tds[3]);
    const wrap = el("div", "overview-status-cell");
    let badgeClass = "badge-pill";
    let badgeText = state.probe.ready ? "Ready" : "Standby";
    if (state.connected) {
      if (degraded) {
        badgeClass = "badge-pill status-pill is-warn";
        badgeText = `[!] ${degraded.reason}`;
      } else if (keyCount > 0 && openCount > 0) {
        badgeClass = "badge-pill status-pill is-warn";
        badgeText = `[!] ${openCount} Open`;
      } else if (keyCount > 0) {
        badgeClass = "badge-pill badge-ok";
        badgeText = "[OK] Serving";
      } else {
        badgeClass = "badge-pill";
        badgeText = "0 active keys";
      }
    }
    wrap.appendChild(el("span", badgeClass, badgeText));
    if (state.connected && state.role === "admin" && openCount > 0) {
      const resetBtn = el("button", "btn btn-secondary btn-compact provider-reset-btn", "Reset");
      resetBtn.type = "button";
      resetBtn.dataset.resetProvider = slug;
      resetBtn.title = `Reset circuit breakers for ${slug}`;
      wrap.appendChild(resetBtn);
    }
    tds[3].appendChild(wrap);
  }
}

function renderProvidersAndFilterPills() {
  const providerCounts = state.health?.providers || {};
  const catalogByProvider = {};
  for (const m of state.catalogModels) {
    const provs = Array.isArray(m.providers) && m.providers.length ? m.providers : [m.owned_by || "unknown"];
    for (const p of provs) {
      catalogByProvider[p] = (catalogByProvider[p] || 0) + 1;
    }
  }

  const degradedMap = {};
  for (const item of state.health?.degraded_providers || []) {
    degradedMap[item.provider] = item;
  }

  const orderedSlugs = Array.from(
    new Set([
      ...Object.keys(providerCounts),
      ...Object.keys(catalogByProvider),
      ...Object.keys(degradedMap),
    ])
  ).sort();

  const slugsToRender = orderedSlugs.length ? orderedSlugs : ["gemini", "nvidia", "cloudflare", "opencode"];

  if (dom.providerLedgerTbody) {
    const existingRows = new Map();
    for (const tr of dom.providerLedgerTbody.children) {
      if (tr.dataset.provider) {
        existingRows.set(tr.dataset.provider, tr);
      }
    }
    const orderMatches =
      dom.providerLedgerTbody.children.length === slugsToRender.length &&
      slugsToRender.every((slug, idx) => dom.providerLedgerTbody.children[idx]?.dataset?.provider === slug);

    if (orderMatches) {
      slugsToRender.forEach((slug, idx) => {
        updateProviderLedgerRow(
          dom.providerLedgerTbody.children[idx],
          slug,
          providerCounts[slug] || 0,
          catalogByProvider[slug] || 0,
          degradedMap[slug]
        );
      });
    } else {
      clearNode(dom.providerLedgerTbody);
      for (const slug of slugsToRender) {
        const tr = existingRows.get(slug) || createProviderLedgerRow(slug);
        updateProviderLedgerRow(tr, slug, providerCounts[slug] || 0, catalogByProvider[slug] || 0, degradedMap[slug]);
        dom.providerLedgerTbody.appendChild(tr);
      }
    }
  }

  if (dom.overviewResetAllBtn) {
    const anyOpen =
      state.connected &&
      state.role === "admin" &&
      orderedSlugs.some((slug) =>
        getProviderSlotHealthSummary(slug).some((s) => s.enabled && s.health !== "closed")
      );
    dom.overviewResetAllBtn.hidden = !anyOpen;
  }

  if (dom.providerFilterPills) {
    const desiredPills = ["all", ...orderedSlugs];
    const existingPills = new Map();
    for (const child of dom.providerFilterPills.children) {
      if (child.tagName === "BUTTON" && child.dataset.filterProvider) {
        existingPills.set(child.dataset.filterProvider, child);
      }
    }

    const pillsMatch =
      dom.providerFilterPills.children.length === desiredPills.length &&
      desiredPills.every((slug, idx) => dom.providerFilterPills.children[idx]?.dataset?.filterProvider === slug);

    const applyPillState = (btn, slug) => {
      const isSel = state.providerFilter === slug;
      const label =
        slug === "all"
          ? `All Providers (${state.catalogModels.length})`
          : `${slug} (${catalogByProvider[slug] || 0})`;
      const targetCls = `filter-chip${isSel ? " is-selected" : ""}`;
      if (btn.className !== targetCls) btn.className = targetCls;
      if (btn.textContent !== label) btn.textContent = label;
      btn.setAttribute("aria-pressed", String(isSel));
    };

    if (pillsMatch) {
      desiredPills.forEach((slug, idx) => applyPillState(dom.providerFilterPills.children[idx], slug));
    } else {
      clearNode(dom.providerFilterPills);
      for (const slug of desiredPills) {
        let btn = existingPills.get(slug);
        if (!btn) {
          btn = el("button", "filter-chip", "");
          btn.type = "button";
          btn.dataset.filterProvider = slug;
        }
        applyPillState(btn, slug);
        dom.providerFilterPills.appendChild(btn);
      }
    }
  }
}

function renderOverviewRecentEvents() {
  if (!dom.overviewRecentEvents) {
    return;
  }
  clearNode(dom.overviewRecentEvents);
  if (!state.connected || state.role !== "admin") {
    dom.overviewRecentEvents.appendChild(
      el("li", "recent-event-empty body-sm muted-copy", "Admin key required.")
    );
    return;
  }
  if (!state.events.length) {
    dom.overviewRecentEvents.appendChild(
      el("li", "recent-event-empty body-sm muted-copy", "No recent events.")
    );
    return;
  }

  const highSignal = state.events.filter((ev) => {
    const t = String(ev.event_type || "").toLowerCase();
    return !t.startsWith("lease_");
  });
  const sourceList = highSignal.length ? highSignal : state.events;
  const latestSix = [...sourceList].slice(-6).reverse();
  for (const ev of latestSix) {
    const li = el("li", "recent-event-item");
    const btn = el("button", "recent-event-btn");
    btn.type = "button";
    const statusPart = ev.status_code ? `[${ev.status_code}] ` : "";
    const slotPart = ev.account_id ? `${ev.account_id} ` : "";
    const leftText = `${formatTime(ev.ts)} ${statusPart}${ev.event_type || "event"}`;
    const rightText = `${slotPart}${ev.resolved_model || ev.requested_model || ev.provider || "-"}`;
    btn.appendChild(el("span", "mono-copy", leftText));
    btn.appendChild(el("span", "mono-copy muted-copy model-id-truncate", rightText));
    btn.addEventListener("click", () => {
      const targetKey = eventDisplayKey(ev);
      state.selectedEventKey = targetKey;
      navigate("/events");
      const matched = getDisplayEventItems().find((item) => item._eventKey === targetKey) || ev;
      openEventDetail(matched, btn);
    });
    li.appendChild(btn);
    dom.overviewRecentEvents.appendChild(li);
  }
}

/* Model Catalog & Inspector */
function buildMergedModelRows() {
  const pooledMap = state.quotas?.pooled_models || {};
  const latenciesMap = state.quotas?.model_latencies || {};
  const accounts = state.quotas?.accounts || [];

  const hasCatalogEntries = state.catalogModels.length > 0;
  const aggByModel = new Map();
  for (const m of state.catalogModels) {
    const provs = Array.isArray(m.providers) && m.providers.length ? [...m.providers] : [m.owned_by || "unknown"];
    aggByModel.set(m.id, {
      id: m.id,
      providers: provs,
      owned_by: m.owned_by || provs[0],
      metadata: m,
      modality: inferModelModality(m.id, m),
      rpmUsed: null,
      rpmLimit: null,
      rpmRemaining: null,
      tpmLimit: null,
      rpdUsed: null,
      rpdLimit: null,
      rpdRemaining: null,
      inFlight: 0,
      circuit: "CLOSED",
      cooldown: 0,
      ttftP50: null,
      slots: [],
      isActive: false,
    });
  }

  const seenGroups = new Map();
  for (const acc of accounts) {
    const modelsObj = acc.models || {};
    for (const [modelId, mdata] of Object.entries(modelsObj)) {
      if (!aggByModel.has(modelId)) {
        const hasActivity =
          (mdata.rpm_used ?? 0) > 0 ||
          (mdata.rpd_used ?? 0) > 0 ||
          (mdata.in_flight ?? 0) > 0 ||
          (mdata.cooldown_seconds ?? 0) > 0 ||
          (mdata.circuit_state && mdata.circuit_state !== "CLOSED");
        if (hasCatalogEntries && !hasActivity) {
          continue;
        }
        aggByModel.set(modelId, {
          id: modelId,
          providers: [acc.provider],
          owned_by: acc.provider,
          metadata: {},
          modality: inferModelModality(modelId, {}),
          rpmUsed: null,
          rpmLimit: null,
          rpmRemaining: null,
          tpmLimit: null,
          rpdUsed: null,
          rpdLimit: null,
          rpdRemaining: null,
          inFlight: 0,
          circuit: "CLOSED",
          cooldown: 0,
          ttftP50: null,
          slots: [],
          isActive: false,
        });
      }
      const row = aggByModel.get(modelId);
      if (!row.providers.includes(acc.provider)) {
        row.providers.push(acc.provider);
      }

      row.slots.push({
        id: acc.id,
        provider: acc.provider,
        quotaGroup: acc.quota_group,
        maskedKey: acc.masked_key,
        enabled: acc.enabled !== false,
        priority: Number(acc.priority ?? 1),
        rpmUsed: mdata.rpm_used ?? 0,
        rpmLimit: mdata.rpm_limit ?? 0,
        rpmRemaining: mdata.rpm_remaining ?? 0,
        tpmLimit: mdata.tpm_limit ?? 0,
        rpdUsed: mdata.rpd_used ?? 0,
        rpdLimit: mdata.rpd_limit ?? 0,
        rpdRemaining: mdata.rpd_remaining ?? 0,
        dailyTokens: mdata.daily_tokens_used ?? 0,
        inFlight: mdata.in_flight ?? 0,
        circuit: mdata.circuit_state || "CLOSED",
        cooldown: Number(mdata.cooldown_seconds || 0),
        reason: mdata.cooldown_reason || mdata.last_failure_reason || "",
        lastStatusCode: Number(mdata.last_status_code || 0),
        lastFailureReason: mdata.last_failure_reason ? String(mdata.last_failure_reason) : "",
      });

      const gKey = `${acc.provider}::${acc.quota_group}`;
      if (!seenGroups.has(modelId)) {
        seenGroups.set(modelId, new Set());
      }
      if (acc.enabled && !seenGroups.get(modelId).has(gKey)) {
        seenGroups.get(modelId).add(gKey);
        row.rpmUsed = (row.rpmUsed || 0) + (mdata.rpm_used ?? 0);
        row.rpdUsed = (row.rpdUsed || 0) + (mdata.rpd_used ?? 0);
        row.inFlight += mdata.in_flight ?? 0;
      }

      if (
        (mdata.rpm_used ?? 0) > 0 ||
        (mdata.rpd_used ?? 0) > 0 ||
        (mdata.cooldown_seconds ?? 0) > 0 ||
        (mdata.circuit_state && mdata.circuit_state !== "CLOSED")
      ) {
        row.isActive = true;
      }
    }
  }

  for (const row of aggByModel.values()) {
    const pooled = pooledMap[row.id];
    if (pooled) {
      row.rpmLimit = pooled.rpm_limit;
      row.rpmRemaining = pooled.rpm_remaining;
      row.tpmLimit = pooled.tpm_limit;
      if (row.rpmUsed === null) {
        row.rpmUsed = Math.max(0, pooled.rpm_limit - pooled.rpm_remaining);
      }
      row.rpdLimit = pooled.rpd_limit;
      row.rpdRemaining = pooled.rpd_remaining;
      if (row.rpdUsed === null) {
        row.rpdUsed = Math.max(0, pooled.rpd_limit - pooled.rpd_remaining);
      }
    }

    if (row.slots.length) {
      const states = row.slots.map((s) => s.circuit);
      const cds = row.slots.map((s) => s.cooldown).filter((c) => c > 0);
      if (states.every((s) => s === "OPEN")) {
        row.circuit = "OPEN";
        row.cooldown = cds.length ? Math.min(...cds) : 0;
      } else if (states.some((s) => s === "OPEN")) {
        row.circuit = "DEGRADED";
      } else if (states.some((s) => s === "HALF_OPEN")) {
        row.circuit = "HALF_OPEN";
      } else {
        row.circuit = "CLOSED";
      }
    }

    const lat = latenciesMap[row.id];
    if (lat) {
      row.ttftP50 = lat.ttft_p50_ms;
      if (lat.latency_samples?.length) {
        row.isActive = true;
      }
    }
  }

  const allRows = Array.from(aggByModel.values());
  allRows.sort((a, b) => {
    if (a.isActive !== b.isActive) {
      return a.isActive ? -1 : 1;
    }
    return a.id.localeCompare(b.id);
  });
  return allRows;
}

function circuitBadgeInfo(circuit, cooldown) {
  const upper = String(circuit || "CLOSED").toUpperCase();
  if (upper === "OPEN") {
    const cdText = cooldown > 0 ? ` (${formatCooldown(cooldown)})` : "";
    return { cls: "badge-pill badge-open", text: `[X] OPEN${cdText}` };
  }
  if (upper === "DEGRADED") {
    return { cls: "badge-pill badge-half", text: "[!] DEGRADED" };
  }
  if (upper === "HALF_OPEN") {
    return { cls: "badge-pill badge-half", text: "[~] HALF" };
  }
  return { cls: "badge-pill badge-ok", text: "[OK] CLOSED" };
}

function renderQuotaTdContent(td, row) {
  clearNode(td);
  if (row.rpmLimit !== null) {
    const meter = el("div", "quota-meter");
    meter.appendChild(el("span", "mono-copy", `${row.rpmUsed ?? 0}/${row.rpmLimit} (${row.rpmRemaining ?? 0})`));
    const track = el("div", "quota-track");
    const fill = el("div", "quota-fill");
    const pct = row.rpmLimit > 0 ? Math.min(100, Math.round(((row.rpmUsed || 0) / row.rpmLimit) * 100)) : 0;
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    meter.appendChild(track);
    if (row.rpdLimit !== null) {
      meter.appendChild(
        el(
          "span",
          "mono-copy muted-copy rpd-subline",
          `RPD ${compactNumber(row.rpdUsed)}/${compactNumber(row.rpdLimit)}`
        )
      );
    }
    td.appendChild(meter);
  } else {
    td.appendChild(el("span", "muted-copy", state.role === "admin" ? "-" : "Admin only"));
  }
}

function openMobileInspectorIfSmall(triggerEl = null) {
  if (window.matchMedia("(max-width: 1020px)").matches) {
    state.lastRowTriggerBtn = triggerEl || document.activeElement;
    state.mobileInspectorOpen = true;
    if (dom.inspectorBackdrop) {
      dom.inspectorBackdrop.hidden = false;
    }
    if (dom.modelInspector) {
      dom.modelInspector.classList.add("is-mobile-open");
      dom.inspectorCloseBtn?.focus({ preventScroll: true });
    }
  }
}

function closeMobileInspector(restoreFocus = true) {
  state.mobileInspectorOpen = false;
  if (dom.inspectorBackdrop) {
    dom.inspectorBackdrop.hidden = true;
  }
  if (dom.modelInspector) {
    dom.modelInspector.classList.remove("is-mobile-open");
  }
  if (restoreFocus && state.lastRowTriggerBtn && document.contains(state.lastRowTriggerBtn)) {
    state.lastRowTriggerBtn.focus();
  }
  state.lastRowTriggerBtn = null;
}

function createCatalogRowNode(row) {
  const tr = el("tr");
  tr.dataset.modelId = row.id;

  const idCell = el("td", "model-id-cell");
  const cellWrap = el("div", "model-cell-wrap");
  const topLine = el("div", "model-cell-top");
  const trigger = el("button", "model-row-btn", row.id);
  trigger.type = "button";
  trigger.title = row.id;

  const copyBtn = el("button", "row-copy-btn", "Copy");
  copyBtn.type = "button";
  copyBtn.title = `Copy ${row.id}`;
  copyBtn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    try {
      await navigator.clipboard.writeText(row.id);
      copyBtn.textContent = "Copied";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, 1200);
    } catch (_err) {
      copyBtn.textContent = "Err";
    }
  });

  topLine.appendChild(trigger);
  topLine.appendChild(copyBtn);
  cellWrap.appendChild(topLine);

  const subParts = [modalityLabel(row.modality)];
  if (row.metadata?.context_window) {
    subParts.push(`${compactNumber(row.metadata.context_window)} ctx`);
  }
  cellWrap.appendChild(el("div", "model-cell-sub mono-copy", subParts.join(" · ")));
  idCell.appendChild(cellWrap);

  tr.appendChild(idCell);
  tr.appendChild(el("td", "nowrap-cell"));
  tr.appendChild(el("td", "nowrap-cell"));
  tr.appendChild(el("td", "mono-copy nowrap-cell"));

  const cbTd = el("td", "nowrap-cell");
  cbTd.appendChild(el("span", "badge-pill"));
  tr.appendChild(cbTd);

  const selectThisRow = () => {
    state.selectedModel = row.id;
    state.selectedSlotId = "";
    renderCatalogTable();
    syncCatalogQueryUrl();
    openMobileInspectorIfSmall(trigger);
  };

  trigger.addEventListener("click", (ev) => {
    ev.stopPropagation();
    selectThisRow();
  });

  tr.addEventListener("click", () => {
    selectThisRow();
  });

  tr.addEventListener("dblclick", () => {
    selectModelForPlayground(row.id);
  });

  return tr;
}

function updateCatalogRowNode(tr, row) {
  const isSelected = state.selectedModel === row.id;
  const targetCls = isSelected ? "is-row-selected" : "";
  if (tr.className !== targetCls) {
    tr.className = targetCls;
  }
  tr.setAttribute("aria-selected", String(isSelected));

  const trigger = tr.querySelector(".model-row-btn");
  if (trigger) {
    trigger.setAttribute("aria-pressed", String(isSelected));
  }

  const tds = tr.children;
  const provText = row.providers.join(", ");
  if (tds[1].textContent !== provText) {
    tds[1].textContent = provText;
  }

  const quotaSig = `${row.rpmUsed}:${row.rpmLimit}:${row.rpmRemaining}:${row.rpdUsed}:${row.rpdLimit}:${state.role}`;
  if (tds[2].dataset.sig !== quotaSig) {
    tds[2].dataset.sig = quotaSig;
    renderQuotaTdContent(tds[2], row);
  }

  const ttftText = formatMs(row.ttftP50);
  if (tds[3].textContent !== ttftText) {
    tds[3].textContent = ttftText;
  }

  const cbInfo = circuitBadgeInfo(row.circuit, row.cooldown);
  const badgeSpan = tds[4].firstElementChild;
  if (badgeSpan) {
    if (badgeSpan.className !== cbInfo.cls) badgeSpan.className = cbInfo.cls;
    if (badgeSpan.textContent !== cbInfo.text) badgeSpan.textContent = cbInfo.text;
  }
}

function getFilteredCatalogRows() {
  const rows = buildMergedModelRows();
  const needle = state.searchQuery.trim().toLowerCase();
  const filtered = rows.filter((row) => {
    if (state.providerFilter !== "all" && !row.providers.includes(state.providerFilter)) {
      return false;
    }
    if (state.modalityFilter !== "all" && row.modality !== state.modalityFilter) {
      return false;
    }
    if (state.activeOnly && !needle && !row.isActive) {
      return false;
    }
    if (!needle) {
      return true;
    }
    const hay = `${row.id} ${row.providers.join(" ")} ${row.owned_by} ${row.circuit} ${row.modality}`.toLowerCase();
    return hay.includes(needle);
  });

  if (state.sortCol) {
    const dir = state.sortDir === "desc" ? -1 : 1;
    const circuitRank = { OPEN: 3, DEGRADED: 2, HALF_OPEN: 1, CLOSED: 0 };
    filtered.sort((a, b) => {
      if (state.sortCol === "id") {
        return a.id.localeCompare(b.id) * dir;
      }
      if (state.sortCol === "rpm") {
        const av = a.rpmRemaining ?? -1;
        const bv = b.rpmRemaining ?? -1;
        return (av - bv) * dir;
      }
      if (state.sortCol === "ttft") {
        const av = a.ttftP50 ?? Number.MAX_SAFE_INTEGER;
        const bv = b.ttftP50 ?? Number.MAX_SAFE_INTEGER;
        return (av - bv) * dir;
      }
      if (state.sortCol === "circuit") {
        const av = circuitRank[a.circuit] ?? 0;
        const bv = circuitRank[b.circuit] ?? 0;
        return (av - bv) * dir;
      }
      return 0;
    });
  }
  return { rows, filtered, needle };
}

function renderCatalogTable() {
  const { rows, filtered, needle } = getFilteredCatalogRows();

  if (dom.catalogSearchClear) dom.catalogSearchClear.hidden = !needle;
  if (dom.catalogSearchKbd) dom.catalogSearchKbd.hidden = Boolean(needle);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (state.page > totalPages) {
    state.page = totalPages;
  }
  const startIdx = (state.page - 1) * PAGE_SIZE;
  const pageItems = filtered.slice(startIdx, startIdx + PAGE_SIZE);

  if (dom.catalogTbody) {
    if (!state.connected) {
      clearNode(dom.catalogTbody);
      const tr = el("tr");
      tr.appendChild(
        Object.assign(
          el("td", "empty-cell", "Connect a key to view models."),
          { colSpan: 5 }
        )
      );
      dom.catalogTbody.appendChild(tr);
      renderInspector(null);
    } else if (!pageItems.length) {
      clearNode(dom.catalogTbody);
      const tr = el("tr");
      tr.appendChild(
        Object.assign(el("td", "empty-cell", "No matching models."), {
          colSpan: 5,
        })
      );
      dom.catalogTbody.appendChild(tr);
      renderInspector(null);
    } else {
      if (!state.selectedModel || !filtered.some((r) => r.id === state.selectedModel)) {
        state.selectedModel = pageItems[0].id;
      }

      const existingRows = new Map();
      for (const tr of dom.catalogTbody.children) {
        if (tr.dataset.modelId) {
          existingRows.set(tr.dataset.modelId, tr);
        }
      }

      const sameVisibleOrder =
        dom.catalogTbody.children.length === pageItems.length &&
        pageItems.every((row, idx) => dom.catalogTbody.children[idx]?.dataset?.modelId === row.id);

      if (sameVisibleOrder) {
        pageItems.forEach((row, idx) => updateCatalogRowNode(dom.catalogTbody.children[idx], row));
      } else {
        clearNode(dom.catalogTbody);
        for (const row of pageItems) {
          const tr = existingRows.get(row.id) || createCatalogRowNode(row);
          updateCatalogRowNode(tr, row);
          dom.catalogTbody.appendChild(tr);
        }
      }

      const activeRow = filtered.find((r) => r.id === state.selectedModel) || pageItems[0];
      renderInspector(activeRow);
    }
  }

  if (dom.catalogCountLabel) {
    dom.catalogCountLabel.textContent = `${filtered.length} matching models (of ${rows.length})`;
  }
  if (dom.pageIndicator) {
    dom.pageIndicator.textContent = `Page ${state.page} / ${totalPages}`;
  }
  if (dom.prevPageBtn) dom.prevPageBtn.disabled = state.page <= 1;
  if (dom.nextPageBtn) dom.nextPageBtn.disabled = state.page >= totalPages;

  if (dom.pgModelDatalist) {
    const datalistSig = rows.slice(0, 300).map((r) => r.id).join("|");
    if (state.lastDatalistSig !== datalistSig) {
      state.lastDatalistSig = datalistSig;
      clearNode(dom.pgModelDatalist);
      for (const row of rows.slice(0, 300)) {
        const opt = document.createElement("option");
        opt.value = row.id;
        dom.pgModelDatalist.appendChild(opt);
      }
    }
  }
}

function buildSnippet(modelId, lang) {
  const model = modelId || DEFAULT_PLAYGROUND_MODEL;
  const baseUrl = `${window.location.origin}/v1`;
  const keyPlaceholder = "YOUR_GATEWAY_API_KEY";
  if (lang === "openai") {
    return [
      "from openai import OpenAI",
      "",
      "client = OpenAI(",
      `    base_url="${baseUrl}",`,
      `    api_key="${keyPlaceholder}",`,
      ")",
      "resp = client.chat.completions.create(",
      `    model="${model}",`,
      '    messages=[{"role": "user", "content": "Hello!"}],',
      ")",
      "print(resp.choices[0].message.content)",
    ].join("\n");
  }
  if (lang === "curl") {
    return [
      `curl -X POST ${baseUrl}/chat/completions \\`,
      `  -H "Authorization: Bearer ${keyPlaceholder}" \\`,
      '  -H "Content-Type: application/json" \\',
      `  -d '{"model":"${model}","messages":[{"role":"user","content":"Hello!"}]}'`,
    ].join("\n");
  }
  return [
    "from langchain_openai import ChatOpenAI",
    "",
    "llm = ChatOpenAI(",
    `    model="${model}",`,
    `    base_url="${baseUrl}",`,
    `    api_key="${keyPlaceholder}",`,
    "    max_tokens=256,",
    ")",
    'print(llm.invoke("Hello!").content)',
  ].join("\n");
}

function renderInspector(row) {
  if (!dom.sendToPlaygroundBtn || !dom.inspectorTitle || !dom.inspectorSlots || !dom.sdkSnippetCode) {
    return;
  }
  dom.sendToPlaygroundBtn.disabled = !row;

  if (!row) {
    state.lastInspectorSig = "empty";
    dom.inspectorTitle.textContent = "Model Inspector";
    dom.inspectorMeta.textContent = "No model selected.";
    if (dom.inspectorQuickActions) dom.inspectorQuickActions.hidden = true;
    if (dom.inspectorLimitsForm) dom.inspectorLimitsForm.hidden = true;
    clearNode(dom.inspectorSlots);
    dom.sdkSnippetCode.textContent = buildSnippet(DEFAULT_PLAYGROUND_MODEL, state.snippetLang);
    return;
  }

  dom.inspectorTitle.textContent = row.id;
  const ctxWin = row.metadata?.context_window ? ` | Context ${compactNumber(row.metadata.context_window)}` : "";
  const taskNote = row.metadata?.task ? ` | ${row.metadata.task}` : "";
  dom.inspectorMeta.textContent = `Providers: ${row.providers.join(", ")}${ctxWin}${taskNote}`;

  const primaryProvider = row.providers[0] || "";
  if (dom.inspectorQuickActions) {
    dom.inspectorQuickActions.hidden = false;
  }
  if (dom.copyQualifiedIdBtn) {
    dom.copyQualifiedIdBtn.textContent = primaryProvider ? `Copy ${primaryProvider}:model` : "Copy qualified";
    dom.copyQualifiedIdBtn.dataset.qualifiedId = primaryProvider ? `${primaryProvider}:${row.id}` : row.id;
  }
  if (dom.inspectorResetCircuitBtn) {
    const hasNonClosed = row.slots.some((s) => s.circuit !== "CLOSED" || s.cooldown > 0);
    dom.inspectorResetCircuitBtn.hidden = !(state.role === "admin" && hasNonClosed);
  }

  if (dom.inspectorLimitsForm) {
    const isAdmin = state.connected && state.role === "admin";
    dom.inspectorLimitsForm.hidden = !isAdmin;
    if (isAdmin) {
      const refSlot = row.slots[0];
      const limitOwnerModel = dom.inspectorLimitsForm.dataset.modelId;
      if (limitOwnerModel !== row.id) {
        dom.inspectorLimitsForm.dataset.modelId = row.id;
        dom.inspectorLimitsForm.dataset.provider = primaryProvider;
        if (dom.limitRpmInput) dom.limitRpmInput.value = refSlot?.rpmLimit ? String(refSlot.rpmLimit) : "";
        if (dom.limitTpmInput) dom.limitTpmInput.value = refSlot?.tpmLimit ? String(refSlot.tpmLimit) : "";
        if (dom.limitRpdInput) dom.limitRpdInput.value = refSlot?.rpdLimit ? String(refSlot.rpdLimit) : "";
        if (dom.inspectorLimitsStatus) dom.inspectorLimitsStatus.textContent = "";
      }
    }
  }

  if (row.slots.length) {
    if (!state.selectedSlotId || !row.slots.some((s) => s.id === state.selectedSlotId)) {
      state.selectedSlotId = row.slots[0].id;
    }
  } else {
    state.selectedSlotId = "";
  }

  const slotsSig = JSON.stringify([
    row.id,
    state.role,
    state.selectedSlotId,
    row.slots.map((s) => [
      s.id,
      s.enabled,
      s.priority,
      s.circuit,
      Math.ceil(s.cooldown),
      s.rpmUsed,
      s.rpmLimit,
      s.rpdUsed,
      s.rpdLimit,
      s.dailyTokens,
      s.inFlight,
      s.reason,
      s.lastStatusCode,
    ]),
  ]);

  if (state.lastInspectorSig !== slotsSig) {
    state.lastInspectorSig = slotsSig;
    clearNode(dom.inspectorSlots);
    if (!row.slots.length) {
      dom.inspectorSlots.appendChild(
        el(
          "p",
          "body-sm muted-copy slot-row",
          state.role === "admin"
            ? "No individual key telemetry recorded for this model yet."
            : "Slot breakdown requires an admin gateway key."
        )
      );
    } else {
      const pillBar = el("div", "inspector-slot-pills");
      for (const slot of row.slots) {
        const pillBtn = el(
          "button",
          `slot-pill-btn${slot.id === state.selectedSlotId ? " is-selected" : ""}${slot.enabled ? "" : " is-disabled"}`,
          `${slot.id} P${slot.priority}${slot.enabled ? "" : " OFF"}`
        );
        pillBtn.type = "button";
        pillBtn.dataset.slotId = slot.id;
        pillBtn.addEventListener("click", () => {
          state.selectedSlotId = slot.id;
          renderInspector(row);
        });
        pillBar.appendChild(pillBtn);
      }
      dom.inspectorSlots.appendChild(pillBar);

      const activeSlot = row.slots.find((s) => s.id === state.selectedSlotId) || row.slots[0];
      const detail = el("div", "inspector-slot-detail");
      const top = el("div", "slot-mini-top");
      top.appendChild(el("strong", "mono-copy", `${activeSlot.id} (${activeSlot.maskedKey})`));
      const cb = activeSlot.enabled
        ? circuitBadgeInfo(activeSlot.circuit, activeSlot.cooldown)
        : { cls: "badge-pill badge-open", text: "DISABLED" };
      top.appendChild(el("span", cb.cls, cb.text));
      detail.appendChild(top);

      const metrics = el("div", "slot-mini-metrics");
      metrics.appendChild(el("span", "", `RPM: ${activeSlot.rpmUsed}/${activeSlot.rpmLimit}`));
      metrics.appendChild(el("span", "", `RPD: ${activeSlot.rpdUsed}/${activeSlot.rpdLimit}`));
      metrics.appendChild(el("span", "", `Tokens: ${compactNumber(activeSlot.dailyTokens)}`));
      if (activeSlot.inFlight > 0) {
        metrics.appendChild(el("span", "", `InFlight: ${activeSlot.inFlight}`));
      }
      if (activeSlot.reason) {
        const statusSuffix =
          activeSlot.lastStatusCode && !String(activeSlot.reason).includes(String(activeSlot.lastStatusCode))
            ? ` (${activeSlot.lastStatusCode})`
            : "";
        metrics.appendChild(el("span", "", `Reason: ${activeSlot.reason}${statusSuffix}`));
      }
      detail.appendChild(metrics);

      if (state.role === "admin") {
        const ctrlRow = el("div", "inspector-slot-actions");
        const toggleBtn = el(
          "button",
          "btn btn-secondary btn-compact",
          activeSlot.enabled ? "Disable Slot" : "Enable Slot"
        );
        toggleBtn.type = "button";
        toggleBtn.addEventListener("click", async () => {
          toggleBtn.disabled = true;
          const res = await apiJson(`/v1/slots/${encodeURIComponent(activeSlot.id)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: !activeSlot.enabled }),
          });
          if (res.ok) {
            await refreshDashboardData({ silent: true });
          } else {
            toggleBtn.disabled = false;
          }
        });

        const priSelect = el("select", "priority-select");
        priSelect.title = "Slot priority (lower runs first)";
        for (let p = 1; p <= 5; p += 1) {
          const opt = el("option", "", `P${p}`);
          opt.value = String(p);
          if (activeSlot.priority === p) {
            opt.selected = true;
          }
          priSelect.appendChild(opt);
        }
        priSelect.addEventListener("change", async () => {
          const nextPri = Number(priSelect.value);
          const res = await apiJson(`/v1/slots/${encodeURIComponent(activeSlot.id)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ priority: nextPri }),
          });
          if (res.ok) {
            await refreshDashboardData({ silent: true });
          }
        });

        ctrlRow.appendChild(toggleBtn);
        ctrlRow.appendChild(priSelect);
        if (activeSlot.circuit !== "CLOSED" || activeSlot.cooldown > 0) {
          const slotResetBtn = el("button", "btn btn-secondary btn-compact", "Reset Circuit");
          slotResetBtn.type = "button";
          slotResetBtn.addEventListener("click", async () => {
            slotResetBtn.disabled = true;
            await apiJson("/v1/circuits/reset", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                provider: activeSlot.provider,
                quota_group: activeSlot.quotaGroup,
                model: row.id,
              }),
            });
            await refreshDashboardData({ silent: true });
          });
          ctrlRow.appendChild(slotResetBtn);
        }
        detail.appendChild(ctrlRow);
      }

      dom.inspectorSlots.appendChild(detail);
    }
  }

  dom.sdkSnippetCode.textContent = buildSnippet(row.id, state.snippetLang);
}

function selectModelForPlayground(modelId) {
  closeMobileInspector(false);
  navigate(`/playground?model=${encodeURIComponent(modelId)}`, { focusHeading: false });
  if (dom.pgModelInput) {
    dom.pgModelInput.value = modelId;
  }
  const firstTurnInput = dom.pgTurnsList?.querySelector(".pg-turn-input");
  if (firstTurnInput) {
    firstTurnInput.focus();
  }
}

/* Events Incremental Stream, Filter, Grouping, NDJSON Export & Detail Drawer */
function eventMatchesCategory(ev) {
  if (state.eventFilter === "all") {
    return true;
  }
  const evType = String(ev.event_type || "").toLowerCase();
  if (state.eventFilter === "token") {
    return evType.startsWith("token.");
  }
  if (state.eventFilter === "failover") {
    return (
      evType.includes("failover") ||
      evType.includes("cooldown") ||
      evType.includes("circuit") ||
      Number(ev.status_code || 0) === 429 ||
      Number(ev.status_code || 0) >= 500
    );
  }
  if (state.eventFilter === "completion") {
    return evType.includes("lease") || evType.includes("request") || evType.includes("completion");
  }
  return true;
}

function eventMatchesSearch(ev, needle) {
  if (!needle) {
    return true;
  }
  const hay = [
    ev.event_type,
    ev.provider,
    ev.account_id,
    ev.resolved_model,
    ev.requested_model,
    ev.request_id,
    ev.reason,
    ev.status_code,
  ]
    .filter((v) => v !== null && v !== undefined)
    .join(" ")
    .toLowerCase();
  return hay.includes(needle);
}

function getDisplayEventItems() {
  const needle = state.eventsSearchQuery.trim().toLowerCase();
  if (!state.eventsGrouped) {
    return state.events.filter((ev) => eventMatchesCategory(ev) && eventMatchesSearch(ev, needle));
  }

  const byReqId = new Map();
  const orderedItems = [];
  for (const ev of state.events) {
    const reqId = ev.request_id ? String(ev.request_id) : "";
    if (!reqId) {
      orderedItems.push(ev);
      continue;
    }
    let group = byReqId.get(reqId);
    if (!group) {
      group = {
        _isTraceGroup: true,
        _eventKey: `trace:${reqId}`,
        _steps: [],
        request_id: reqId,
        ts: ev.ts,
        event_type: ev.event_type,
        provider: ev.provider,
        account_id: ev.account_id,
        resolved_model: ev.resolved_model,
        requested_model: ev.requested_model,
        status_code: ev.status_code,
        ttft_ms: ev.ttft_ms,
        latency_ms: ev.latency_ms,
        attempts: ev.attempts,
        reason: ev.reason,
      };
      byReqId.set(reqId, group);
      orderedItems.push(group);
    }
    group._steps.push(ev);
    group.ts = ev.ts ?? group.ts;
    group.event_type = ev.event_type || group.event_type;
    group.provider = ev.provider || group.provider;
    group.account_id = ev.account_id || group.account_id;
    group.resolved_model = ev.resolved_model || ev.requested_model || group.resolved_model;
    if (ev.status_code) group.status_code = ev.status_code;
    if (ev.ttft_ms !== null && ev.ttft_ms !== undefined) group.ttft_ms = ev.ttft_ms;
    if (ev.latency_ms !== null && ev.latency_ms !== undefined) group.latency_ms = ev.latency_ms;
    if (ev.attempts) group.attempts = ev.attempts;
    if (ev.reason) group.reason = ev.reason;
  }

  return orderedItems.filter((item) => {
    const steps = item._isTraceGroup ? item._steps : [item];
    const catOk = steps.some((s) => eventMatchesCategory(s));
    const searchOk = !needle || steps.some((s) => eventMatchesSearch(s, needle));
    return catOk && searchOk;
  });
}

function eventStatusBadgeInfo(statusCode) {
  const code = Number(statusCode || 0);
  if (!code) {
    return null;
  }
  if (code >= 200 && code < 300) {
    return { cls: "badge-pill badge-ok", text: String(code) };
  }
  if (code >= 400 && code < 500) {
    return { cls: "badge-pill badge-half", text: String(code) };
  }
  return { cls: "badge-pill badge-open", text: String(code) };
}

function openEventDetail(ev, triggerEl = null) {
  if (!dom.eventDetailDrawer || !dom.eventDetailPre || !dom.eventsSplit) {
    return;
  }
  state.selectedEventKey = ev._eventKey || null;
  dom.eventsSplit.classList.add("has-detail");
  dom.eventDetailDrawer.hidden = false;

  if (window.matchMedia("(max-width: 1020px)").matches) {
    state.lastEventTriggerEl = triggerEl || document.activeElement;
    state.mobileEventDrawerOpen = true;
    if (dom.eventDetailBackdrop) dom.eventDetailBackdrop.hidden = false;
    dom.eventDetailDrawer.classList.add("is-mobile-open");
    dom.eventDetailCloseBtn?.focus({ preventScroll: true });
  }

  if (ev._isTraceGroup && Array.isArray(ev._steps)) {
    const cleanSteps = ev._steps.map((step) => {
      const copy = { ...step };
      delete copy._eventKey;
      return copy;
    });
    dom.eventDetailPre.textContent = JSON.stringify(
      {
        request_id: ev.request_id,
        event_type: ev.event_type,
        step_count: cleanSteps.length,
        steps: cleanSteps,
      },
      null,
      2
    );
  } else {
    const cleanPayload = { ...ev };
    delete cleanPayload._eventKey;
    dom.eventDetailPre.textContent = JSON.stringify(cleanPayload, null, 2);
  }

  const model = ev.resolved_model || ev.requested_model || "";
  if (dom.eventInspectModelBtn) {
    dom.eventInspectModelBtn.hidden = !model;
    dom.eventInspectModelBtn.dataset.modelId = model;
  }
  dom.eventsTbody?.querySelectorAll("tr[data-event-key]").forEach((tr) => {
    tr.classList.toggle("is-row-selected", tr.dataset.eventKey === state.selectedEventKey);
  });
}

function closeEventDetail(restoreFocus = true) {
  state.selectedEventKey = null;
  state.mobileEventDrawerOpen = false;
  if (dom.eventDetailBackdrop) {
    dom.eventDetailBackdrop.hidden = true;
  }
  if (dom.eventsSplit) {
    dom.eventsSplit.classList.remove("has-detail");
  }
  if (dom.eventDetailDrawer) {
    dom.eventDetailDrawer.classList.remove("is-mobile-open");
    dom.eventDetailDrawer.hidden = true;
  }
  dom.eventsTbody?.querySelectorAll("tr.is-row-selected").forEach((tr) => {
    tr.classList.remove("is-row-selected");
  });
  if (restoreFocus && state.lastEventTriggerEl && document.contains(state.lastEventTriggerEl)) {
    state.lastEventTriggerEl.focus();
  }
  state.lastEventTriggerEl = null;
}

function eventDisplayKey(ev) {
  if (state.eventsGrouped && ev?.request_id) {
    return `trace:${String(ev.request_id)}`;
  }
  return ev?._eventKey || null;
}

function createSSELineParser(onLine) {
  let buffer = "";
  let pendingCR = false;
  return {
    push(text) {
      let chunk = String(text || "");
      if (pendingCR) {
        pendingCR = false;
        if (chunk.startsWith("\n")) {
          chunk = chunk.slice(1);
        }
      }
      if (!chunk) {
        return;
      }
      buffer += chunk;
      let start = 0;
      for (let i = 0; i < buffer.length; i += 1) {
        const ch = buffer[i];
        if (ch === "\r") {
          onLine(buffer.slice(start, i));
          if (i + 1 < buffer.length) {
            if (buffer[i + 1] === "\n") {
              i += 1;
            }
            start = i + 1;
          } else {
            pendingCR = true;
            start = buffer.length;
          }
        } else if (ch === "\n") {
          onLine(buffer.slice(start, i));
          start = i + 1;
        }
      }
      buffer = buffer.slice(start);
    },
    finish() {
      if (buffer.length > 0) {
        onLine(buffer);
        buffer = "";
      }
      pendingCR = false;
    },
  };
}

function toPythonLiteral(value, indent = 0) {
  if (value === null || value === undefined) {
    return "None";
  }
  if (typeof value === "boolean") {
    return value ? "True" : "False";
  }
  if (typeof value === "number" || typeof value === "string") {
    return JSON.stringify(value);
  }
  const pad = "  ".repeat(indent);
  const childPad = "  ".repeat(indent + 1);
  if (Array.isArray(value)) {
    if (!value.length) {
      return "[]";
    }
    const items = value.map((item) => `${childPad}${toPythonLiteral(item, indent + 1)}`);
    return `[\n${items.join(",\n")}\n${pad}]`;
  }
  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  if (!entries.length) {
    return "{}";
  }
  const pairs = entries.map(
    ([k, v]) => `${childPad}${JSON.stringify(k)}: ${toPythonLiteral(v, indent + 1)}`
  );
  return `{\n${pairs.join(",\n")}\n${pad}}`;
}

function eventRowDetailText(ev) {
  let detail = ev.reason || ev.circuit_state || "-";
  if (ev.cooldown_seconds) {
    detail = `cd ${formatCooldown(ev.cooldown_seconds)}`;
  } else if (ev.latency_ms !== null && ev.latency_ms !== undefined) {
    detail = ev.attempts > 1 ? `${formatMs(ev.latency_ms)} (${ev.attempts} tries)` : formatMs(ev.latency_ms);
  } else if (ev.ttft_ms !== null && ev.ttft_ms !== undefined) {
    detail = `ttft ${formatMs(ev.ttft_ms)}`;
  }
  return detail;
}

function updateEventRowNode(tr, ev) {
  tr._eventRef = ev;
  tr.dataset.eventKey = ev._eventKey;
  tr.classList.toggle("is-row-selected", Boolean(state.selectedEventKey && state.selectedEventKey === ev._eventKey));

  const cells = tr.children;
  const timeText = formatTime(ev.ts);
  if (cells[0].textContent !== timeText) cells[0].textContent = timeText;

  const evTypeText = ev._isTraceGroup && ev._steps.length > 1
    ? `${ev.event_type || "trace"} (${ev._steps.length})`
    : ev.event_type || "event";
  if (cells[1].textContent !== evTypeText) cells[1].textContent = evTypeText;

  const provText = ev.provider || "-";
  if (cells[2].textContent !== provText) cells[2].textContent = provText;

  const accText = ev.account_id || "-";
  if (cells[3].textContent !== accText) cells[3].textContent = accText;

  const modelLabel = ev.resolved_model || ev.requested_model || "-";
  if (cells[4].textContent !== modelLabel) {
    cells[4].textContent = modelLabel;
    cells[4].title = modelLabel;
  }

  const statusBadge = eventStatusBadgeInfo(ev.status_code);
  const statusKey = statusBadge ? `${statusBadge.cls}:${statusBadge.text}` : "-";
  if (cells[5].dataset.statusKey !== statusKey) {
    cells[5].dataset.statusKey = statusKey;
    clearNode(cells[5]);
    if (statusBadge) {
      cells[5].appendChild(el("span", statusBadge.cls, statusBadge.text));
    } else {
      cells[5].textContent = "-";
    }
  }

  const detail = eventRowDetailText(ev);
  if (cells[6].textContent !== detail) cells[6].textContent = detail;
}

function createEventRowNode(ev) {
  const tr = el("tr");
  tr.appendChild(el("td", "mono-copy nowrap-cell", ""));
  tr.appendChild(el("td", "mono-copy nowrap-cell", ""));
  tr.appendChild(el("td", "nowrap-cell", ""));
  tr.appendChild(el("td", "mono-copy nowrap-cell", ""));
  tr.appendChild(el("td", "model-id-cell", ""));
  tr.appendChild(el("td", "mono-copy nowrap-cell", ""));
  tr.appendChild(el("td", "mono-copy", ""));
  updateEventRowNode(tr, ev);
  tr.addEventListener("click", () => {
    openEventDetail(tr._eventRef || ev, tr);
  });
  return tr;
}

function renderEventsTable() {
  if (!dom.eventsTbody) {
    return;
  }
  updateEventsAuthControls();
  if (!state.connected || state.role !== "admin") {
    clearNode(dom.eventsTbody);
    dom.eventsTbody.dataset.renderedFilter = "unauth";
    const tr = el("tr");
    tr.dataset.placeholder = "true";
    tr.appendChild(
      Object.assign(el("td", "empty-cell", TOKENS_ADMIN_NOTICE_TEXT.replace("create or revoke tokens.", "view telemetry stream.")), {
        colSpan: 7,
      })
    );
    dom.eventsTbody.appendChild(tr);
    return;
  }

  const visibleEvents = getDisplayEventItems();
  if (!visibleEvents.length) {
    clearNode(dom.eventsTbody);
    dom.eventsTbody.dataset.renderedFilter = `${state.eventFilter}:${state.eventsGrouped}:${state.eventsSearchQuery}`;
    const tr = el("tr");
    tr.dataset.placeholder = "true";
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No events yet."), { colSpan: 7 })
    );
    dom.eventsTbody.appendChild(tr);
    return;
  }

  const recentFirst = [...visibleEvents].reverse();
  const placeholder = dom.eventsTbody.querySelector('tr[data-placeholder="true"]');
  if (placeholder) {
    placeholder.remove();
  }

  const existingRows = new Map();
  for (const child of Array.from(dom.eventsTbody.querySelectorAll("tr[data-event-key]"))) {
    existingRows.set(child.dataset.eventKey, child);
  }
  const desiredKeys = new Set();
  const orderedNodes = [];
  for (const ev of recentFirst) {
    const key = ev._eventKey;
    desiredKeys.add(key);
    const existing = existingRows.get(key);
    if (existing) {
      updateEventRowNode(existing, ev);
      orderedNodes.push(existing);
    } else {
      orderedNodes.push(createEventRowNode(ev));
    }
  }
  for (const [key, node] of existingRows.entries()) {
    if (!desiredKeys.has(key)) {
      node.remove();
    }
  }
  orderedNodes.forEach((node, idx) => {
    const current = dom.eventsTbody.children[idx];
    if (current !== node) {
      dom.eventsTbody.insertBefore(node, current || null);
    }
  });
  dom.eventsTbody.dataset.renderedFilter = `${state.eventFilter}:${state.eventsGrouped}:${state.eventsSearchQuery}`;
}

function exportFilteredEventsNdjson() {
  const needle = state.eventsSearchQuery.trim().toLowerCase();
  const visibleEvents = state.events.filter((ev) => eventMatchesCategory(ev) && eventMatchesSearch(ev, needle));
  if (!visibleEvents.length) {
    return;
  }
  const ndjson = visibleEvents
    .map((ev) => {
      const clean = { ...ev };
      delete clean._eventKey;
      return JSON.stringify(clean);
    })
    .join("\n");
  const blob = new Blob([`${ndjson}\n`], { type: "application/x-ndjson" });
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = "minusgateway-events.ndjson";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

/* Keyed Token Row Reconciliation */
function formatTokenLimitsAndUsage(row) {
  const capParts = [];
  if (row.rpm_limit) capParts.push(`${row.rpm_limit} rpm`);
  if (row.rpd_limit) capParts.push(`${compactNumber(row.rpd_limit)} rpd`);
  if (row.max_tokens_budget) capParts.push(`${compactNumber(row.max_tokens_budget)} tok`);
  const usageText = `${compactNumber(row.requests_used_total || 0)} req · ${compactNumber(row.tokens_used_total || 0)} tok`;
  if (!capParts.length) {
    return usageText;
  }
  return `${capParts.join(" / ")} | ${usageText}`;
}

function formatTokenScopeSubline(row) {
  const parts = [];
  if (Array.isArray(row.allowed_providers) && row.allowed_providers.length) {
    parts.push(`providers: ${row.allowed_providers.join(", ")}`);
  }
  if (Array.isArray(row.allowed_models) && row.allowed_models.length) {
    parts.push(`models: ${row.allowed_models.join(", ")}`);
  }
  return parts.join(" · ");
}

function createTokenRowNode(tokenId) {
  const tr = el("tr");
  tr.dataset.tokenId = tokenId;
  tr.appendChild(el("td", "", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));

  const statusTd = el("td", "nowrap-cell");
  statusTd.appendChild(el("span", "badge-pill badge-ok", "[OK] ACTIVE"));
  tr.appendChild(statusTd);

  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "mono-copy", "-"));
  tr.appendChild(el("td", "nowrap-cell", "-"));
  return tr;
}

function updateTokenRowNode(tr, row) {
  const status = String(row.status || "active").toLowerCase();
  const tokenId = String(row.token_id || row.id || "");
  tr.dataset.tokenId = tokenId;

  const cells = tr.children;
  const setText = (cell, text) => {
    if (cell && cell.textContent !== text) {
      cell.textContent = text;
    }
  };

  const scopeSub = formatTokenScopeSubline(row);
  const nameSig = `${row.name || "-"}::${scopeSub}`;
  if (cells[0].dataset.sig !== nameSig) {
    cells[0].dataset.sig = nameSig;
    clearNode(cells[0]);
    cells[0].appendChild(el("div", "", row.name || "-"));
    if (scopeSub) {
      cells[0].appendChild(el("span", "token-scope-meta mono-copy", scopeSub));
    }
  }

  setText(cells[1], row.token_prefix || "-");
  setText(cells[2], row.lifetime || row.lifetime_kind || "-");
  setText(cells[3], row.role || "-");

  const badge = cells[4]?.querySelector(".badge-pill");
  if (badge) {
    let badgeClass = "badge-pill badge-open";
    let badgeText = `[X] ${status.toUpperCase()}`;
    if (status === "active") {
      badgeClass = "badge-pill badge-ok";
      badgeText = "[OK] ACTIVE";
    } else if (status === "expired") {
      badgeText = "[X] EXPIRED";
    }
    if (badge.className !== badgeClass) badge.className = badgeClass;
    if (badge.textContent !== badgeText) badge.textContent = badgeText;
  }

  setText(cells[5], formatTokenLimitsAndUsage(row));
  setText(cells[6], formatTokenExpiry(row));
  setText(cells[7], formatTokenLastUsed(row.last_used_at));

  const actionSig = `${status}:${tokenId}:${state.tokenConfirmRevokeId === tokenId ? "confirm" : "idle"}`;
  if (cells[8].dataset.sig !== actionSig) {
    cells[8].dataset.sig = actionSig;
    clearNode(cells[8]);
    if (status !== "active" || !tokenId) {
      cells[8].appendChild(el("span", "muted-copy", "-"));
    } else if (state.tokenConfirmRevokeId === tokenId) {
      const grp = el("div", "token-confirm-row");
      const confirmBtn = el("button", "btn btn-primary btn-compact token-confirm-revoke-btn", "Confirm");
      confirmBtn.type = "button";
      confirmBtn.dataset.tokenId = tokenId;
      const cancelBtn = el("button", "btn btn-secondary btn-compact token-cancel-revoke-btn", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.dataset.tokenId = tokenId;
      grp.appendChild(confirmBtn);
      grp.appendChild(cancelBtn);
      cells[8].appendChild(grp);
    } else {
      const revokeBtn = el("button", "btn btn-secondary btn-compact token-revoke-btn", "Revoke");
      revokeBtn.type = "button";
      revokeBtn.dataset.tokenId = tokenId;
      cells[8].appendChild(revokeBtn);
    }
  }
}

function updateTokenFilterCounts() {
  if (!dom.tokenStatusFilters) {
    return;
  }
  const activeCount = state.tokens.filter((r) => String(r.status || "active").toLowerCase() === "active").length;
  const revokedCount = state.tokens.filter((r) => String(r.status || "").toLowerCase() !== "active").length;
  const allCount = state.tokens.length;

  dom.tokenStatusFilters.querySelectorAll("button[data-token-status]").forEach((btn) => {
    const mode = btn.dataset.tokenStatus;
    const isSel = state.tokenStatusFilter === mode;
    btn.classList.toggle("is-selected", isSel);
    btn.setAttribute("aria-pressed", String(isSel));
    if (mode === "active") btn.textContent = `Active (${activeCount})`;
    else if (mode === "revoked") btn.textContent = `Revoked (${revokedCount})`;
    else btn.textContent = `All (${allCount})`;
  });
}

function renderTokensTable() {
  if (!dom.tokensTbody) {
    return;
  }
  updateTokenFilterCounts();

  if (!state.connected || state.role !== "admin") {
    if (dom.tokensCountLabel) {
      dom.tokensCountLabel.textContent = "0 issued tokens";
    }
    clearNode(dom.tokensTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No tokens to display."), {
        colSpan: 9,
      })
    );
    dom.tokensTbody.appendChild(tr);
    return;
  }

  const needle = state.tokenSearchQuery.trim().toLowerCase();
  const visibleTokens = state.tokens.filter((row) => {
    const st = String(row.status || "active").toLowerCase();
    if (state.tokenStatusFilter === "active" && st !== "active") {
      return false;
    }
    if (state.tokenStatusFilter === "revoked" && st === "active") {
      return false;
    }
    if (!needle) {
      return true;
    }
    const hay = [
      row.name,
      row.token_id,
      row.token_prefix,
      row.role,
      ...(row.allowed_models || []),
      ...(row.allowed_providers || []),
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(needle);
  });

  if (dom.tokensCountLabel) {
    dom.tokensCountLabel.textContent = `${visibleTokens.length} matching tokens (of ${state.tokens.length})`;
  }

  if (!visibleTokens.length) {
    clearNode(dom.tokensTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(
        el("td", "empty-cell", state.tokens.length ? "No matching tokens in this filter." : "No tokens issued yet."),
        { colSpan: 9 }
      )
    );
    dom.tokensTbody.appendChild(tr);
    return;
  }

  clearNode(dom.tokensTbody);
  for (const row of visibleTokens) {
    const tokenId = String(row.token_id || row.id || "");
    const tr = createTokenRowNode(tokenId);
    updateTokenRowNode(tr, row);
    dom.tokensTbody.appendChild(tr);
  }
}

async function loadTokens({ silent = false } = {}) {
  if (!state.connected || state.role !== "admin") {
    state.tokens = [];
    state.tokensLoaded = false;
    renderTokensTable();
    return false;
  }
  try {
    const res = await apiJson("/v1/tokens");
    if (!res.ok) {
      if (!silent) {
        setTokenFormFeedback(res.data?.error?.message || `Failed to load tokens (HTTP ${res.status}).`, "is-error");
      }
      return false;
    }
    state.tokens = Array.isArray(res.data?.data) ? res.data.data : [];
    state.tokensLoaded = true;
    if (state.currentRoute === "/tokens") {
      renderTokensTable();
    } else {
      state.dirtyViews["/tokens"] = true;
    }
    return true;
  } catch (err) {
    if (!silent) {
      setTokenFormFeedback(`Failed to load tokens: ${err?.message || String(err)}`, "is-error");
    }
    return false;
  }
}

/* SSE Event Bus */
function scheduleSseReconnect() {
  if (!state.connected || state.role !== "admin" || state.sseReconnectTimer) {
    return;
  }
  state.sseStatus = "reconnecting";
  updateEventsSseBadge();
  state.sseReconnectTimer = setTimeout(() => {
    state.sseReconnectTimer = null;
    if (state.connected && state.role === "admin") {
      consumeEventStream();
    }
  }, 2500);
}

async function consumeEventStream() {
  if (!state.connected || state.role !== "admin" || !state.apiKey) {
    return;
  }
  if (state.sseAbort) {
    state.sseAbort.abort();
  }
  const controller = new AbortController();
  state.sseAbort = controller;
  state.sseStatus = "connecting";
  updateEventsSseBadge();

  const headers = authHeaders({ Accept: "text/event-stream" });
  if (state.lastEventId !== null) {
    headers["Last-Event-ID"] = String(state.lastEventId);
  }

  let abortedLocally = false;
  try {
    const resp = await fetch("/v1/events?tail=30&follow=true", {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    if (!resp.ok || !resp.body) {
      scheduleSseReconnect();
      return;
    }

    const respBootId = resp.headers.get("X-MinusGateway-Boot-Id");
    if (respBootId) {
      if (state.eventBootId && respBootId !== state.eventBootId) {
        state.lastEventId = null;
        state.events = [];
        state.selectedEventKey = null;
        closeEventDetail(false);
        if (state.currentRoute === "/") {
          renderOverviewRecentEvents();
        } else {
          state.dirtyViews["/"] = true;
        }
        if (state.currentRoute === "/events") {
          renderEventsTable();
        } else {
          state.dirtyViews["/events"] = true;
        }
      }
      state.eventBootId = respBootId;
    }

    state.sseStatus = "live";
    updateEventsSseBadge();

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let dataLines = [];

    const flushEvent = () => {
      if (!dataLines.length) {
        return;
      }
      const raw = dataLines.join("\n");
      dataLines = [];
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          if (parsed.seq_id !== undefined && parsed.seq_id !== null) {
            const seq = Number(parsed.seq_id);
            if (!Number.isNaN(seq)) {
              if (state.lastEventId !== null && seq <= state.lastEventId) {
                return;
              }
              state.lastEventId = seq;
            }
          }
          if (!state.eventsPaused) {
            state.eventSeqCounter += 1;
            parsed._eventKey =
              parsed.seq_id !== undefined && parsed.seq_id !== null
                ? `seq:${parsed.seq_id}`
                : `ev:${parsed.ts || 0}:${state.eventSeqCounter}`;
            state.events.push(parsed);
            if (state.events.length > MAX_EVENTS) {
              state.events = state.events.slice(-MAX_EVENTS);
            }
            if (state.currentRoute === "/") {
              renderOverviewRecentEvents();
            } else {
              state.dirtyViews["/"] = true;
            }
            if (state.currentRoute === "/events") {
              renderEventsTable();
            } else {
              state.dirtyViews["/events"] = true;
            }
          }
        }
      } catch (_err) {
        // Ignore malformed SSE comment/keepalive fragments
      }
    };

    const lineParser = createSSELineParser((line) => {
      if (line === "") {
        flushEvent();
        return;
      }
      if (line.startsWith(":")) {
        return;
      }
      if (line.startsWith("data:")) {
        let val = line.slice(5);
        if (val.startsWith(" ")) {
          val = val.slice(1);
        }
        dataLines.push(val);
      }
    });

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      lineParser.push(decoder.decode(value, { stream: true }));
    }
    lineParser.push(decoder.decode());
    lineParser.finish();
    flushEvent();
  } catch (err) {
    if (err && err.name === "AbortError") {
      abortedLocally = true;
    }
  } finally {
    if (!abortedLocally && state.connected && state.role === "admin") {
      scheduleSseReconnect();
    }
  }
}

/* Dashboard Polling & Auth Session Control */
async function refreshDashboardData({ forceCatalog = false, silent = false } = {}) {
  if (!state.apiKey || state.isRefreshing) {
    return false;
  }
  state.isRefreshing = true;
  const wasConnected = state.connected;

  try {
    let healthRes;
    try {
      healthRes = await apiJson("/health");
    } catch (_netErr) {
      if (!wasConnected) {
        setConnectedState(false, null);
      }
      setAuthFeedback("Gateway unreachable.", "is-error");
      return false;
    }

    if (!healthRes.ok || !healthRes.data || !healthRes.data.providers) {
      if (wasConnected) {
        disconnectKey("Session expired or revoked. Enter an active key.");
      } else {
        setConnectedState(false, null);
        setAuthFeedback("Invalid or expired API key.", "is-error");
      }
      return false;
    }

    const shouldSyncCatalog =
      forceCatalog ||
      !state.catalogModels.length ||
      Date.now() - state.lastCatalogSyncMs >= CATALOG_POLL_INTERVAL_MS;

    if (shouldSyncCatalog) {
      let modelsRes;
      try {
        modelsRes = await apiJson(`/v1/models${forceCatalog ? "?refresh=true" : ""}`);
      } catch (_netErr) {
        setAuthFeedback("Gateway unreachable while loading models.", "is-error");
        return false;
      }
      if (!modelsRes.ok) {
        if (wasConnected && modelsRes.status === 401) {
          disconnectKey("Session expired or revoked. Enter an active key.");
        } else {
          setConnectedState(false, null);
          setAuthFeedback("Invalid or expired API key.", "is-error");
        }
        return false;
      }
      state.catalogModels = Array.isArray(modelsRes.data?.data) ? modelsRes.data.data : [];
      state.lastCatalogSyncMs = Date.now();
    }

    const healthRole = healthRes.data.role;
    let quotasRes = { ok: false, data: null };
    if (healthRole === "admin" || !healthRole) {
      try {
        quotasRes = await apiJson("/v1/quotas");
      } catch (_netErr) {
        quotasRes = { ok: false, data: null };
      }
    }
    const isAdmin =
      healthRole === "admin"
        ? Boolean(quotasRes.ok && quotasRes.data && Array.isArray(quotasRes.data.accounts))
        : Boolean(!healthRole && quotasRes.ok && quotasRes.data && Array.isArray(quotasRes.data.accounts));
    const nextRole = isAdmin ? "admin" : "client";
    const roleChanged = state.role !== nextRole || !state.connected;

    state.health = healthRes.data;
    if (isAdmin) {
      state.quotas = quotasRes.data;
    } else {
      purgeAdminTelemetry();
    }

    if (
      !state.pgModelUserEdited &&
      dom.pgModelInput &&
      state.catalogModels.length &&
      (!dom.pgModelInput.value || dom.pgModelInput.value === DEFAULT_PLAYGROUND_MODEL)
    ) {
      dom.pgModelInput.value = defaultChatModelFromCatalog();
    }

    setConnectedState(true, nextRole);
    if (roleChanged && !isAdmin) {
      setTokenFormFeedback("");
    }
    if (!silent || roleChanged || forceCatalog) {
      setAuthFeedback(
        isAdmin
          ? `Connected (admin role). Loaded ${state.catalogModels.length} live catalog models.`
          : `Connected (client role). Loaded ${state.catalogModels.length} models (quota telemetry requires admin key).`,
        "is-ok"
      );
    }

    if (dom.adminRefreshBtn) {
      dom.adminRefreshBtn.disabled = !isAdmin;
    }

    Object.keys(state.dirtyViews).forEach((r) => {
      state.dirtyViews[r] = true;
    });
    renderActiveView(state.currentRoute);

    if (isAdmin && (forceCatalog || !state.tokensLoaded || state.currentRoute === "/tokens")) {
      await loadTokens({ silent });
    }
    return true;
  } finally {
    state.isRefreshing = false;
  }
}

async function connectWithKey(key, { autoCollapse = true } = {}) {
  const cleaned = String(key || "").trim();
  if (!cleaned) {
    setAuthFeedback("Please enter a GATEWAY_API_KEY value.", "is-error");
    return false;
  }

  stopBackgroundStreams();
  purgeAdminTelemetry();
  state.catalogModels = [];
  state.lastCatalogSyncMs = 0;
  state.apiKey = cleaned;
  setAuthFeedback("Connecting to gateway...");

  const ok = await refreshDashboardData({ forceCatalog: false });
  if (!ok) {
    sessionStorage.removeItem(SESSION_KEY_STORAGE);
    state.apiKey = "";
    renderActiveView(state.currentRoute);
    return false;
  }

  sessionStorage.setItem(SESSION_KEY_STORAGE, cleaned);
  if (autoCollapse) {
    setAuthDrawerOpen(false);
  }
  if (state.role === "admin") {
    consumeEventStream();
  }
  state.pollTimer = setInterval(() => {
    refreshDashboardData({ silent: true });
  }, 5000);
  return true;
}

function disconnectKey(feedbackMessage = "Disconnected.") {
  stopBackgroundStreams();
  sessionStorage.removeItem(SESSION_KEY_STORAGE);
  state.apiKey = "";
  state.health = null;
  state.catalogModels = [];
  state.lastCatalogSyncMs = 0;
  state.providerFilter = "all";
  state.modalityFilter = "all";
  state.searchQuery = "";
  state.selectedModel = "";
  state.selectedSlotId = "";
  purgeAdminTelemetry();
  clearTokenReveal();
  setTokenFormFeedback("");
  if (dom.catalogSearch) dom.catalogSearch.value = "";
  if (dom.gatewayKeyInput) dom.gatewayKeyInput.value = "";
  setConnectedState(false, null);
  setAuthDrawerOpen(true);
  setAuthFeedback(feedbackMessage, feedbackMessage === "Disconnected." ? "" : "is-error");
  if (feedbackMessage !== "Disconnected.") {
    dom.gatewayKeyInput?.focus();
  }
  Object.keys(state.dirtyViews).forEach((r) => {
    state.dirtyViews[r] = true;
  });
  renderActiveView(state.currentRoute);
}

/* Multi-Turn Playground Workbench */
function buildPlaygroundPayload() {
  const model = (dom.pgModelInput?.value || DEFAULT_PLAYGROUND_MODEL).trim();
  const maxTokens = Math.max(1, Math.min(16384, Number(dom.pgMaxTokens?.value || 256)));
  const tempStr = dom.pgTemperature ? String(dom.pgTemperature.value).trim() : "";
  const topPStr = dom.pgTopP ? String(dom.pgTopP.value).trim() : "";
  const tempRaw = tempStr !== "" ? Number(tempStr) : NaN;
  const topPRaw = topPStr !== "" ? Number(topPStr) : NaN;
  const useStream = Boolean(dom.pgStreamToggle?.checked);
  const systemPrompt = (dom.pgSystemInput?.value || "").trim();

  const messages = [];
  if (systemPrompt) {
    messages.push({ role: "system", content: systemPrompt });
  }
  for (const turn of state.pgTurns) {
    const content = String(turn.content || "").trim();
    if (content) {
      messages.push({ role: turn.role === "assistant" ? "assistant" : "user", content });
    }
  }
  const payload = { model, messages, max_tokens: maxTokens, stream: useStream };
  if (Number.isFinite(tempRaw)) {
    payload.temperature = Math.max(0, Math.min(2, tempRaw));
  }
  if (Number.isFinite(topPRaw)) {
    payload.top_p = Math.max(0, Math.min(1, topPRaw));
  }
  return payload;
}

function updatePlaygroundCodePreview(payload = buildPlaygroundPayload()) {
  if (!dom.pgViewCodeOutput) {
    return;
  }
  const baseUrl = `${window.location.origin}/v1`;
  const keyHint = (dom.pgCustomTokenInput?.value || "").trim() ? "YOUR_CUSTOM_TOKEN" : "YOUR_GATEWAY_API_KEY";
  if (state.pgCodeLang === "curl") {
    dom.pgViewCodeOutput.textContent = [
      `curl -X POST ${baseUrl}/chat/completions \\`,
      `  -H "Authorization: Bearer ${keyHint}" \\`,
      '  -H "Content-Type: application/json" \\',
      `  -d '${JSON.stringify(payload)}'`,
    ].join("\n");
    return;
  }
  dom.pgViewCodeOutput.textContent = [
    "from openai import OpenAI",
    "",
    "client = OpenAI(",
    `    base_url="${baseUrl}",`,
    `    api_key="${keyHint}",`,
    ")",
    `resp = client.chat.completions.create(**${toPythonLiteral(payload)})`,
    'print(resp.choices[0].message.content if hasattr(resp, "choices") else resp)',
  ].join("\n");
}

function updateWireRequestPreview() {
  const payload = buildPlaygroundPayload();
  if (dom.pgWireRequestCode) {
    dom.pgWireRequestCode.textContent = JSON.stringify(payload, null, 2);
  }
  updatePlaygroundCodePreview(payload);
}

function appendInlineFormattedText(parent, text) {
  const parts = String(text || "").split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  for (const part of parts) {
    if (!part) continue;
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      parent.appendChild(el("code", "pg-md-inline", part.slice(1, -1)));
    } else if (part.startsWith("**") && part.endsWith("**") && part.length >= 4) {
      parent.appendChild(el("strong", "", part.slice(2, -2)));
    } else {
      parent.appendChild(document.createTextNode(part));
    }
  }
}

function renderSafeMarkdown(container, markdownText) {
  clearNode(container);
  const raw = String(markdownText || "");
  if (!raw.trim()) {
    container.textContent = raw;
    return;
  }
  const lines = raw.split(/\r?\n/);
  let inFence = false;
  let fenceLines = [];
  let listNode = null;

  const flushList = () => {
    if (listNode) {
      container.appendChild(listNode);
      listNode = null;
    }
  };

  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      flushList();
      if (!inFence) {
        inFence = true;
        fenceLines = [];
      } else {
        const pre = el("pre", "pg-md-code");
        pre.appendChild(el("code", "", fenceLines.join("\n")));
        container.appendChild(pre);
        inFence = false;
        fenceLines = [];
      }
      continue;
    }
    if (inFence) {
      fenceLines.push(line);
      continue;
    }
    if (!line.trim()) {
      flushList();
      continue;
    }
    const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
    if (headingMatch) {
      flushList();
      const h = el("h4", "pg-md-h");
      appendInlineFormattedText(h, headingMatch[1]);
      container.appendChild(h);
      continue;
    }
    const listMatch = line.match(/^\s*(?:[-*]|\d+\.)\s+(.+)$/);
    if (listMatch) {
      if (!listNode) {
        listNode = el("ul", "pg-md-list");
      }
      const li = el("li", "");
      appendInlineFormattedText(li, listMatch[1]);
      listNode.appendChild(li);
      continue;
    }
    flushList();
    const p = el("p", "pg-md-p");
    appendInlineFormattedText(p, line);
    container.appendChild(p);
  }
  if (inFence && fenceLines.length) {
    const pre = el("pre", "pg-md-code");
    pre.appendChild(el("code", "", fenceLines.join("\n")));
    container.appendChild(pre);
  }
  flushList();
}

function setPlaygroundTab(tabName) {
  state.pgActiveTab = tabName;
  document.querySelectorAll(".pg-inspector-tab[data-pg-tab]").forEach((btn) => {
    const active = btn.dataset.pgTab === tabName;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  if (dom.pgPanelPreview) dom.pgPanelPreview.hidden = tabName !== "preview";
  if (dom.pgPanelWire) dom.pgPanelWire.hidden = tabName !== "wire";
  if (dom.pgPanelRouting) dom.pgPanelRouting.hidden = tabName !== "routing";
  if (dom.pgPanelCode) dom.pgPanelCode.hidden = tabName !== "code";
}

function renderPlaygroundTurns() {
  if (!dom.pgTurnsList) {
    return;
  }
  clearNode(dom.pgTurnsList);
  state.pgTurns.forEach((turn, idx) => {
    const card = el("div", "pg-turn-card");
    card.dataset.turnIndex = String(idx);

    const head = el("div", "pg-turn-card-head");
    const roleBtn = el("button", "segmented-btn pg-role-toggle", turn.role);
    roleBtn.type = "button";
    roleBtn.dataset.turnIndex = String(idx);
    roleBtn.dataset.turnRole = turn.role;

    const removeBtn = el("button", "btn btn-tertiary btn-compact pg-turn-remove", "Remove");
    removeBtn.type = "button";
    removeBtn.dataset.turnIndex = String(idx);
    removeBtn.disabled = state.pgTurns.length <= 1;

    head.appendChild(roleBtn);
    head.appendChild(removeBtn);

    const textarea = el("textarea", "text-input text-area pg-turn-input");
    if (idx === 0) {
      textarea.id = "pg-prompt-input";
      dom.pgPromptInput = textarea;
    }
    textarea.rows = idx === 0 ? 4 : 3;
    textarea.dataset.turnIndex = String(idx);
    textarea.placeholder = turn.role === "assistant" ? "Assistant prefill prefix..." : "User message content...";
    textarea.required = idx === 0;
    textarea.value = turn.content;

    textarea.addEventListener("input", () => {
      state.pgTurns[idx].content = textarea.value;
      updateWireRequestPreview();
    });

    card.appendChild(head);
    card.appendChild(textarea);
    dom.pgTurnsList.appendChild(card);
  });
  updateWireRequestPreview();
}

function renderRoutingTelemetry(headers, modelUsed, { ttftMs = null, totalMs = null, status = null } = {}, isOk = true) {
  const gProv = headers?.get("x-gateway-provider") || "-";
  const gAcc = headers?.get("x-gateway-account") || "-";
  const gModel = headers?.get("x-gateway-model") || modelUsed || "-";
  const gAtt = headers?.get("x-gateway-attempts") || "-";
  const reqId = headers?.get("x-request-id") || "-";

  if (dom.pgRoutingHeaders) {
    clearNode(dom.pgRoutingHeaders);
    const items = [];
    if (gProv !== "-") items.push(`provider: ${gProv}`);
    if (gAcc !== "-") items.push(`slot: ${gAcc}`);
    if (gModel !== "-") items.push(`model: ${gModel}`);
    if (gAtt !== "-") items.push(`attempts: ${gAtt}`);
    if (reqId !== "-") items.push(`id: ${reqId}`);
    if (!status && !items.length) {
      dom.pgRoutingHeaders.hidden = true;
    } else if (!items.length) {
      dom.pgRoutingHeaders.hidden = false;
      dom.pgRoutingHeaders.appendChild(el("span", isOk ? "badge-pill badge-ok" : "badge-pill badge-open", isOk ? "Completed" : "Failed"));
    } else {
      dom.pgRoutingHeaders.hidden = false;
      const cls = isOk ? "badge-pill badge-ok" : "badge-pill badge-open";
      items.forEach((label) => dom.pgRoutingHeaders.appendChild(el("span", cls, label)));
    }
  }

  if (dom.pgRoutingKv) {
    clearNode(dom.pgRoutingKv);
    const rows = [
      ["HTTP Status", status ? String(status) : "-"],
      ["Gateway Provider", gProv],
      ["Account Slot", gAcc],
      ["Resolved Model", gModel],
      ["Failover Attempts", gAtt],
      ["Request ID", reqId],
      ["TTFT Latency", formatMs(ttftMs)],
      ["Total Latency", formatMs(totalMs)],
    ];
    for (const [k, v] of rows) {
      const rowEl = el("div", "routing-kv-row");
      rowEl.appendChild(el("dt", "", k));
      rowEl.appendChild(el("dd", "mono-copy", v));
      dom.pgRoutingKv.appendChild(rowEl);
    }
  }
}

async function runPlaygroundRequest(ev) {
  ev.preventDefault();
  const customToken = (dom.pgCustomTokenInput?.value || "").trim();
  if ((!state.connected || !state.apiKey) && !customToken) {
    dom.pgResponseBox.className = "pg-response-surface is-error";
    dom.pgResponseBox.textContent = "Connect your GATEWAY_API_KEY first before sending a Playground request.";
    setAuthDrawerOpen(true);
    dom.gatewayKeyInput?.focus();
    return;
  }

  const payload = buildPlaygroundPayload();
  if (!payload.model || !payload.messages.length) {
    return;
  }

  if (state.pgAbort) {
    state.pgAbort.abort();
  }
  const controller = new AbortController();
  state.pgAbort = controller;

  dom.pgRunBtn.disabled = true;
  dom.pgStopBtn.disabled = false;
  if (dom.pgUseResponseBtn) dom.pgUseResponseBtn.disabled = true;
  state.pgLastResponseText = "";
  state.pgLastWireResponse = "";
  if (dom.pgWireResponseCode) dom.pgWireResponseCode.textContent = "Awaiting response frames...";
  dom.pgResponseBox.className = "pg-response-surface";
  dom.pgResponseBox.textContent = payload.stream ? "Waiting for first token chunk..." : "Running request...";
  dom.pgTimingLabel.textContent = "TTFT: ... | Total: ...";

  const t0 = performance.now();
  let ttftMs = null;
  let assembled = "";
  const wireChunks = [];

  try {
    const resp = await fetch("/v1/chat/completions", {
      method: "POST",
      headers: playgroundAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!resp.ok) {
      const errText = await resp.text();
      let msg = `HTTP ${resp.status}`;
      try {
        const parsedErr = JSON.parse(errText);
        msg = parsedErr?.error?.message || msg;
      } catch (_ignore) {
        if (errText) msg = errText;
      }
      const totalMs = performance.now() - t0;
      dom.pgResponseBox.className = "pg-response-surface is-error";
      dom.pgResponseBox.textContent = msg;
      dom.pgTimingLabel.textContent = `TTFT: - | Total: ${formatMs(totalMs)}`;
      if (dom.pgWireResponseCode) dom.pgWireResponseCode.textContent = errText || msg;
      renderRoutingTelemetry(resp.headers, payload.model, { totalMs, status: resp.status }, false);
      return;
    }

    if (!payload.stream) {
      const data = await resp.json();
      const totalMs = performance.now() - t0;
      const content = data?.choices?.[0]?.message?.content;
      const formattedJson = JSON.stringify(data, null, 2);
      state.pgLastResponseText = content || "";
      if (content) {
        renderSafeMarkdown(dom.pgResponseBox, content);
      } else {
        dom.pgResponseBox.textContent = formattedJson;
      }
      if (dom.pgWireResponseCode) dom.pgWireResponseCode.textContent = formattedJson;
      dom.pgTimingLabel.textContent = `TTFT: ${formatMs(totalMs)} | Total: ${formatMs(totalMs)}`;
      if (dom.pgUseResponseBtn) dom.pgUseResponseBtn.disabled = !state.pgLastResponseText;
      renderRoutingTelemetry(resp.headers, payload.model, { ttftMs: totalMs, totalMs, status: resp.status }, true);
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let dataLines = [];

    const flushFrame = () => {
      if (!dataLines.length) {
        return;
      }
      const raw = dataLines.join("\n").trim();
      dataLines = [];
      if (!raw) {
        return;
      }
      wireChunks.push(`data: ${raw}`);
      if (dom.pgWireResponseCode) {
        dom.pgWireResponseCode.textContent = wireChunks.slice(-40).join("\n");
      }
      if (raw === "[DONE]") {
        return;
      }
      try {
        const chunk = JSON.parse(raw);
        if (chunk?.error?.message) {
          dom.pgResponseBox.className = "pg-response-surface is-error";
          assembled += `\n[Stream error]: ${chunk.error.message}`;
          dom.pgResponseBox.textContent = assembled;
          return;
        }
        const delta = chunk?.choices?.[0]?.delta?.content;
        if (typeof delta === "string" && delta.length > 0) {
          if (ttftMs === null) {
            ttftMs = performance.now() - t0;
          }
          assembled += delta;
          dom.pgResponseBox.textContent = assembled;
        }
      } catch (_ignore) {
        // Ignore partial frames
      }
    };

    const pgLineParser = createSSELineParser((line) => {
      if (line === "") {
        flushFrame();
      } else if (line.startsWith("data:")) {
        let framePayload = line.slice(5);
        if (framePayload.startsWith(" ")) {
          framePayload = framePayload.slice(1);
        }
        dataLines.push(framePayload);
      }
    });

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      pgLineParser.push(decoder.decode(value, { stream: true }));
    }
    pgLineParser.push(decoder.decode());
    pgLineParser.finish();
    flushFrame();
    const totalMs = performance.now() - t0;
    state.pgLastResponseText = assembled;
    if (!assembled) {
      dom.pgResponseBox.textContent = "(Upstream completed with empty visible text chunk; try increasing Max Tokens.)";
    } else {
      renderSafeMarkdown(dom.pgResponseBox, assembled);
    }
    dom.pgTimingLabel.textContent = `TTFT: ${formatMs(ttftMs)} | Total: ${formatMs(totalMs)}`;
    if (dom.pgUseResponseBtn) dom.pgUseResponseBtn.disabled = !state.pgLastResponseText;
    renderRoutingTelemetry(resp.headers, payload.model, { ttftMs, totalMs, status: resp.status }, true);
  } catch (err) {
    const totalMs = performance.now() - t0;
    if (err && err.name === "AbortError") {
      state.pgLastResponseText = assembled;
      dom.pgResponseBox.className = "pg-response-surface";
      dom.pgResponseBox.textContent = assembled ? `${assembled}\n\n[Aborted by user]` : "[Aborted by user]";
      dom.pgTimingLabel.textContent = `TTFT: ${formatMs(ttftMs)} | Total: ${formatMs(totalMs)} (aborted)`;
      if (dom.pgUseResponseBtn) dom.pgUseResponseBtn.disabled = !state.pgLastResponseText;
    } else {
      dom.pgResponseBox.className = "pg-response-surface is-error";
      dom.pgResponseBox.textContent = `Request failed: ${err?.message || String(err)}`;
      dom.pgTimingLabel.textContent = `TTFT: - | Total: ${formatMs(totalMs)}`;
    }
  } finally {
    dom.pgRunBtn.disabled = false;
    dom.pgStopBtn.disabled = true;
    state.pgAbort = null;
    refreshDashboardData({ silent: true });
  }
}

function resetPlaygroundOutput(resetInputs = false) {
  state.pgLastResponseText = "";
  if (resetInputs) {
    state.pgTurns = [{ role: "user", content: DEFAULT_PLAYGROUND_PROMPT }];
    if (dom.pgSystemInput) dom.pgSystemInput.value = "";
    if (dom.pgTemperature) dom.pgTemperature.value = "0.7";
    if (dom.pgTopP) dom.pgTopP.value = "1";
    renderPlaygroundTurns();
  }
  dom.pgResponseBox.className = "pg-response-surface";
  dom.pgResponseBox.textContent = READY_PROMPT_TEXT;
  dom.pgTimingLabel.textContent = "TTFT: - | Total: -";
  if (dom.pgWireResponseCode) dom.pgWireResponseCode.textContent = "No frames yet.";
  if (dom.pgUseResponseBtn) dom.pgUseResponseBtn.disabled = true;
  renderRoutingTelemetry(null, dom.pgModelInput?.value || "", {}, true);
}

/* Global Ctrl+K / Cmd+K Quick Switcher */
function getCmdkMatches(queryText) {
  const needle = String(queryText || "").trim().toLowerCase();
  const routeItems = Object.entries(ROUTES).map(([path, meta]) => ({
    kind: "route",
    label: meta.label,
    detail: path,
    target: path,
  }));

  const actionItems = [
    { kind: "action", actionId: "open-playground", label: "Action: Open Playground", detail: "Test prompt completion" },
    { kind: "action", actionId: "create-token", label: "Action: Create API Token", detail: "Open token builder" },
    { kind: "action", actionId: "toggle-auth", label: "Action: Toggle API Key Drawer", detail: "Connect or swap key" },
  ];
  if (state.connected && state.role === "admin") {
    actionItems.push({
      kind: "action",
      actionId: "reset-circuits",
      label: "Action: Reset Open Circuits",
      detail: "Clear cooldowns across pools",
    });
  }
  if (state.connected) {
    actionItems.push({
      kind: "action",
      actionId: "disconnect",
      label: "Action: Disconnect Session",
      detail: "Clear active session key",
    });
  }

  const matchedRoutes = needle
    ? routeItems.filter((r) => `${r.label} ${r.detail}`.toLowerCase().includes(needle))
    : routeItems;
  const matchedActions = needle
    ? actionItems.filter((a) => `${a.label} ${a.detail}`.toLowerCase().includes(needle))
    : actionItems.slice(0, 3);

  const modelMatches = [];
  if (state.connected && state.catalogModels.length) {
    const cap = needle ? 12 : 6;
    for (const m of state.catalogModels) {
      const prov = Array.isArray(m.providers) && m.providers.length ? m.providers.join(", ") : m.owned_by || "";
      if (!needle || `${m.id} ${prov}`.toLowerCase().includes(needle)) {
        modelMatches.push({
          kind: "model",
          label: m.id,
          detail: `${prov} -> Inspect in Catalog`,
          target: `/catalog?model=${encodeURIComponent(m.id)}`,
          modelId: m.id,
        });
        if (modelMatches.length >= cap) {
          break;
        }
      }
    }
  }
  return [...matchedRoutes, ...matchedActions, ...modelMatches];
}

function renderCmdkResults() {
  if (!dom.cmdkResults) {
    return;
  }
  const items = getCmdkMatches(dom.cmdkInput?.value || "");
  if (state.cmdkActiveIndex >= items.length) {
    state.cmdkActiveIndex = Math.max(0, items.length - 1);
  }
  clearNode(dom.cmdkResults);
  if (!items.length) {
    dom.cmdkResults.appendChild(el("li", "empty-cell", "No matching routes or models."));
    return;
  }
  items.forEach((item, idx) => {
    const li = el("li");
    li.setAttribute("role", "option");
    const btn = el("button", `cmdk-item-btn${idx === state.cmdkActiveIndex ? " is-active" : ""}`);
    btn.type = "button";
    btn.appendChild(el("span", item.kind === "model" ? "mono-copy" : "", item.label));
    btn.appendChild(el("span", "body-sm muted-copy mono-copy", item.detail));
    btn.addEventListener("click", () => {
      executeCmdkItem(item);
    });
    li.appendChild(btn);
    dom.cmdkResults.appendChild(li);
  });
}

function executeCmdkItem(item) {
  closeCmdkModal();
  if (item.kind === "action") {
    if (item.actionId === "open-playground") {
      navigate("/playground");
    } else if (item.actionId === "create-token") {
      navigate("/tokens", { focusHeading: false });
      dom.tokenNameInput?.focus();
    } else if (item.actionId === "toggle-auth") {
      setAuthDrawerOpen(true);
      dom.gatewayKeyInput?.focus();
    } else if (item.actionId === "reset-circuits") {
      resetCircuitsForScope();
    } else if (item.actionId === "disconnect") {
      disconnectKey();
    }
    return;
  }
  if (item.kind === "model") {
    state.selectedModel = item.modelId;
  }
  navigate(item.target);
}

function openCmdkModal() {
  if (!dom.cmdkModal) {
    return;
  }
  state.cmdkActiveIndex = 0;
  dom.cmdkModal.hidden = false;
  if (dom.cmdkInput) {
    dom.cmdkInput.value = "";
    renderCmdkResults();
    dom.cmdkInput.focus();
  }
}

function closeCmdkModal() {
  if (dom.cmdkModal) {
    dom.cmdkModal.hidden = true;
  }
}

function bindEvents() {
  /* History API link interception */
  document.addEventListener("click", (ev) => {
    const link = ev.target.closest("a[data-link][data-route]");
    if (!link) {
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0 || link.target === "_blank") {
      return;
    }
    ev.preventDefault();
    navigate(link.getAttribute("href") || link.dataset.route || "/");
  });

  window.addEventListener("popstate", () => {
    const { path, params } = parseLocation();
    applyRoute(path, params, { focusHeading: false });
  });

  dom.navAuthToggle?.addEventListener("click", () => {
    const nextOpen = dom.authDrawer.hidden;
    setAuthDrawerOpen(nextOpen);
    if (nextOpen) {
      dom.gatewayKeyInput?.focus();
    }
  });

  dom.copyEndpointBtn?.addEventListener("click", async () => {
    const uri = dom.v1EndpointValue?.textContent || `${window.location.origin}/v1`;
    try {
      await navigator.clipboard.writeText(uri);
      dom.copyEndpointBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.copyEndpointBtn.textContent = "Copy /v1";
      }, 1400);
    } catch (_err) {
      dom.copyEndpointBtn.textContent = "Copy failed";
    }
  });

  dom.toggleKeyVisibility?.addEventListener("click", () => {
    const showing = dom.gatewayKeyInput.type === "text";
    dom.gatewayKeyInput.type = showing ? "password" : "text";
    dom.toggleKeyVisibility.textContent = showing ? "Show" : "Hide";
    dom.toggleKeyVisibility.setAttribute("aria-pressed", String(!showing));
    dom.toggleKeyVisibility.setAttribute("aria-label", showing ? "Show gateway API key" : "Hide gateway API key");
  });

  dom.authForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    connectWithKey(dom.gatewayKeyInput.value);
  });

  dom.refreshNowBtn?.addEventListener("click", () => {
    refreshDashboardData({ forceCatalog: state.role === "admin" });
  });

  dom.disconnectBtn?.addEventListener("click", () => {
    disconnectKey();
  });

  /* Overview provider ledger row -> Reset circuit inline OR deep-link to /catalog?provider=... */
  dom.overviewResetAllBtn?.addEventListener("click", async () => {
    dom.overviewResetAllBtn.disabled = true;
    await resetCircuitsForScope();
    dom.overviewResetAllBtn.disabled = false;
  });

  dom.providerLedgerTbody?.addEventListener("click", async (ev) => {
    const resetBtn = ev.target.closest("button.provider-reset-btn[data-reset-provider]");
    if (resetBtn) {
      ev.stopPropagation();
      resetBtn.disabled = true;
      await resetCircuitsForScope({ provider: resetBtn.dataset.resetProvider });
      return;
    }
    const trigger = ev.target.closest("[data-provider]");
    const slug = trigger?.dataset?.provider;
    if (slug) {
      state.providerFilter = slug;
      state.page = 1;
      navigate(`/catalog?provider=${encodeURIComponent(slug)}`);
    }
  });

  /* Catalog filtering, search, pagination, mobile sheet */
  dom.providerFilterPills?.addEventListener("click", (ev) => {
    const pill = ev.target.closest("button.filter-chip[data-filter-provider]");
    if (pill && dom.providerFilterPills.contains(pill)) {
      state.providerFilter = pill.dataset.filterProvider || "all";
      state.page = 1;
      renderProvidersAndFilterPills();
      renderCatalogTable();
      syncCatalogQueryUrl();
    }
  });

  dom.modalityFilterPills?.addEventListener("click", (ev) => {
    const pill = ev.target.closest("button.filter-chip[data-filter-modality]");
    if (!pill || !dom.modalityFilterPills.contains(pill)) {
      return;
    }
    state.modalityFilter = pill.dataset.filterModality || "all";
    dom.modalityFilterPills.querySelectorAll("button.filter-chip[data-filter-modality]").forEach((other) => {
      const active = other === pill;
      other.classList.toggle("is-selected", active);
      other.setAttribute("aria-pressed", String(active));
    });
    state.page = 1;
    renderCatalogTable();
  });

  dom.catalogDataTable?.querySelector("thead")?.addEventListener("click", (ev) => {
    const sortBtn = ev.target.closest("button.th-sort-btn[data-sort-col]");
    if (!sortBtn) {
      return;
    }
    const col = sortBtn.dataset.sortCol;
    if (state.sortCol === col) {
      if (state.sortDir === "asc") {
        state.sortDir = "desc";
      } else {
        state.sortCol = "";
        state.sortDir = "asc";
      }
    } else {
      state.sortCol = col;
      state.sortDir = col === "rpm" ? "desc" : "asc";
    }
    dom.catalogDataTable.querySelectorAll("button.th-sort-btn[data-sort-col]").forEach((b) => {
      b.classList.toggle("is-sorted", b.dataset.sortCol === state.sortCol);
    });
    state.page = 1;
    renderCatalogTable();
  });

  dom.catalogSearch?.addEventListener("input", () => {
    state.searchQuery = dom.catalogSearch.value;
    state.page = 1;
    renderCatalogTable();
    syncCatalogQueryUrl();
  });

  dom.catalogSearch?.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && dom.catalogSearch.value) {
      ev.preventDefault();
      dom.catalogSearch.value = "";
      state.searchQuery = "";
      state.page = 1;
      renderCatalogTable();
      syncCatalogQueryUrl();
    }
  });

  dom.catalogSearchClear?.addEventListener("click", () => {
    dom.catalogSearch.value = "";
    state.searchQuery = "";
    state.page = 1;
    renderCatalogTable();
    syncCatalogQueryUrl();
    dom.catalogSearch.focus();
  });

  dom.toggleActiveOnly?.addEventListener("click", () => {
    state.activeOnly = !state.activeOnly;
    dom.toggleActiveOnly.setAttribute("aria-pressed", String(state.activeOnly));
    state.page = 1;
    renderCatalogTable();
  });

  dom.adminRefreshBtn?.addEventListener("click", () => {
    refreshDashboardData({ forceCatalog: true });
  });

  dom.prevPageBtn?.addEventListener("click", () => {
    if (state.page > 1) {
      state.page -= 1;
      renderCatalogTable();
      syncCatalogQueryUrl();
    }
  });

  dom.nextPageBtn?.addEventListener("click", () => {
    state.page += 1;
    renderCatalogTable();
    syncCatalogQueryUrl();
  });

  dom.inspectorBackdrop?.addEventListener("click", () => closeMobileInspector(true));
  dom.inspectorCloseBtn?.addEventListener("click", () => closeMobileInspector(true));

  document.querySelectorAll(".code-tab[data-snippet-lang]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".code-tab[data-snippet-lang]").forEach((other) => {
        other.classList.remove("is-active");
        other.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      state.snippetLang = tab.dataset.snippetLang || "langchain";
      dom.sdkSnippetCode.textContent = buildSnippet(state.selectedModel, state.snippetLang);
    });
  });

  dom.copySnippetBtn?.addEventListener("click", async () => {
    const text = dom.sdkSnippetCode.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      dom.copySnippetBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.copySnippetBtn.textContent = "Copy Snippet";
      }, 1400);
    } catch (_err) {
      dom.copySnippetBtn.textContent = "Copy manually";
    }
  });

  dom.sendToPlaygroundBtn?.addEventListener("click", () => {
    if (state.selectedModel) {
      selectModelForPlayground(state.selectedModel);
    }
  });

  dom.copyModelIdBtn?.addEventListener("click", async () => {
    if (!state.selectedModel) return;
    try {
      await navigator.clipboard.writeText(state.selectedModel);
      dom.copyModelIdBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.copyModelIdBtn.textContent = "Copy ID";
      }, 1200);
    } catch (_err) {
      dom.copyModelIdBtn.textContent = "Err";
    }
  });

  dom.copyQualifiedIdBtn?.addEventListener("click", async () => {
    const qid = dom.copyQualifiedIdBtn?.dataset?.qualifiedId || state.selectedModel;
    if (!qid) return;
    const prevText = dom.copyQualifiedIdBtn.textContent;
    try {
      await navigator.clipboard.writeText(qid);
      dom.copyQualifiedIdBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.copyQualifiedIdBtn.textContent = prevText;
      }, 1200);
    } catch (_err) {
      dom.copyQualifiedIdBtn.textContent = "Err";
    }
  });

  dom.inspectorResetCircuitBtn?.addEventListener("click", async () => {
    if (!state.selectedModel) return;
    dom.inspectorResetCircuitBtn.disabled = true;
    await resetCircuitsForScope({ model: state.selectedModel });
    dom.inspectorResetCircuitBtn.disabled = false;
  });

  dom.inspectorLimitsForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!state.connected || state.role !== "admin") return;
    const model = dom.inspectorLimitsForm.dataset.modelId || state.selectedModel;
    const provider = dom.inspectorLimitsForm.dataset.provider || "";
    if (!provider || !model) return;

    const payload = { provider, model };
    const rpmVal = Number(dom.limitRpmInput?.value);
    const tpmVal = Number(dom.limitTpmInput?.value);
    const rpdVal = Number(dom.limitRpdInput?.value);
    if (Number.isInteger(rpmVal) && rpmVal >= 1) payload.rpm = rpmVal;
    if (Number.isInteger(tpmVal) && tpmVal >= 1) payload.tpm = tpmVal;
    if (Number.isInteger(rpdVal) && rpdVal >= 1) payload.rpd = rpdVal;
    if (!payload.rpm && !payload.tpm && !payload.rpd) {
      if (dom.inspectorLimitsStatus) dom.inspectorLimitsStatus.textContent = "Enter >= 1 limit.";
      return;
    }

    if (dom.limitSaveBtn) dom.limitSaveBtn.disabled = true;
    if (dom.inspectorLimitsStatus) dom.inspectorLimitsStatus.textContent = "Saving...";
    try {
      const res = await apiJson("/v1/limits", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        if (dom.inspectorLimitsStatus) {
          dom.inspectorLimitsStatus.textContent = res.data?.error?.message || `HTTP ${res.status}`;
        }
        return;
      }
      if (dom.inspectorLimitsStatus) dom.inspectorLimitsStatus.textContent = "Saved";
      await refreshDashboardData({ silent: true });
    } finally {
      if (dom.limitSaveBtn) dom.limitSaveBtn.disabled = false;
    }
  });

  /* Playground workbench bindings */
  document.querySelectorAll(".pg-inspector-tab[data-pg-tab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      setPlaygroundTab(tab.dataset.pgTab || "preview");
    });
  });

  document.querySelectorAll(".pg-code-tab[data-pg-code-lang]").forEach((tab) => {
    tab.addEventListener("click", () => {
      state.pgCodeLang = tab.dataset.pgCodeLang || "python";
      document.querySelectorAll(".pg-code-tab[data-pg-code-lang]").forEach((other) => {
        const active = other === tab;
        other.classList.toggle("is-active", active);
        other.setAttribute("aria-pressed", String(active));
      });
      updatePlaygroundCodePreview();
    });
  });

  dom.pgCopyCodeBtn?.addEventListener("click", async () => {
    const text = dom.pgViewCodeOutput?.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      dom.pgCopyCodeBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.pgCopyCodeBtn.textContent = "Copy Code";
      }, 1400);
    } catch (_err) {
      dom.pgCopyCodeBtn.textContent = "Copy manually";
    }
  });

  dom.pgModelInput?.addEventListener("input", () => {
    state.pgModelUserEdited = true;
    updateWireRequestPreview();
  });
  dom.pgMaxTokens?.addEventListener("input", updateWireRequestPreview);
  dom.pgTemperature?.addEventListener("input", updateWireRequestPreview);
  dom.pgTopP?.addEventListener("input", updateWireRequestPreview);
  dom.pgStreamToggle?.addEventListener("change", updateWireRequestPreview);
  dom.pgSystemInput?.addEventListener("input", updateWireRequestPreview);
  dom.pgCustomTokenInput?.addEventListener("input", () => {
    if (dom.pgClearTokenBtn) {
      dom.pgClearTokenBtn.hidden = !(dom.pgCustomTokenInput.value || "").trim();
    }
    updatePlaygroundCodePreview();
  });
  dom.pgClearTokenBtn?.addEventListener("click", () => {
    if (dom.pgCustomTokenInput) dom.pgCustomTokenInput.value = "";
    dom.pgClearTokenBtn.hidden = true;
    updatePlaygroundCodePreview();
  });

  dom.pgStarterPills?.addEventListener("click", (ev) => {
    const chip = ev.target.closest("button.pg-starter-chip[data-starter-prompt]");
    if (!chip) return;
    const promptText = chip.dataset.starterPrompt || DEFAULT_PLAYGROUND_PROMPT;
    state.pgTurns = [{ role: "user", content: promptText }];
    renderPlaygroundTurns();
  });

  dom.pgAddTurnBtn?.addEventListener("click", () => {
    const lastRole = state.pgTurns[state.pgTurns.length - 1]?.role || "user";
    state.pgTurns.push({ role: lastRole === "user" ? "assistant" : "user", content: "" });
    renderPlaygroundTurns();
    const textareas = dom.pgTurnsList?.querySelectorAll(".pg-turn-input");
    textareas?.[textareas.length - 1]?.focus();
  });

  dom.pgTurnsList?.addEventListener("click", (ev) => {
    const roleBtn = ev.target.closest("button.pg-role-toggle[data-turn-index]");
    if (roleBtn) {
      const idx = Number(roleBtn.dataset.turnIndex);
      if (state.pgTurns[idx]) {
        state.pgTurns[idx].role = state.pgTurns[idx].role === "user" ? "assistant" : "user";
        renderPlaygroundTurns();
      }
      return;
    }
    const remBtn = ev.target.closest("button.pg-turn-remove[data-turn-index]");
    if (remBtn && state.pgTurns.length > 1) {
      const idx = Number(remBtn.dataset.turnIndex);
      state.pgTurns.splice(idx, 1);
      renderPlaygroundTurns();
    }
  });

  dom.pgUseResponseBtn?.addEventListener("click", () => {
    if (!state.pgLastResponseText) {
      return;
    }
    state.pgTurns.push({ role: "assistant", content: state.pgLastResponseText });
    state.pgTurns.push({ role: "user", content: "" });
    renderPlaygroundTurns();
    const textareas = dom.pgTurnsList?.querySelectorAll(".pg-turn-input");
    textareas?.[textareas.length - 1]?.focus();
  });

  dom.pgCopyWireBtn?.addEventListener("click", async () => {
    const text = dom.pgWireRequestCode?.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      dom.pgCopyWireBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.pgCopyWireBtn.textContent = "Copy Wire JSON";
      }, 1400);
    } catch (_err) {
      dom.pgCopyWireBtn.textContent = "Copy manually";
    }
  });

  dom.pgForm?.addEventListener("submit", runPlaygroundRequest);
  dom.pgStopBtn?.addEventListener("click", () => {
    state.pgAbort?.abort();
  });
  dom.pgClearBtn?.addEventListener("click", () => resetPlaygroundOutput(true));

  /* Events controls */
  dom.eventsFilterPills?.addEventListener("click", (ev) => {
    const pill = ev.target.closest("button.filter-chip[data-event-filter]");
    if (!pill || !dom.eventsFilterPills.contains(pill)) {
      return;
    }
    state.eventFilter = pill.dataset.eventFilter || "all";
    dom.eventsFilterPills.querySelectorAll("button.filter-chip[data-event-filter]").forEach((other) => {
      const active = other === pill;
      other.classList.toggle("is-selected", active);
      other.setAttribute("aria-pressed", String(active));
    });
    renderEventsTable();
  });

  dom.eventsPauseBtn?.addEventListener("click", () => {
    state.eventsPaused = !state.eventsPaused;
    dom.eventsPauseBtn.setAttribute("aria-pressed", String(state.eventsPaused));
    dom.eventsPauseBtn.textContent = state.eventsPaused ? "Resume Feed" : "Pause Feed";
    updateEventsSseBadge();
  });

  dom.eventsExportBtn?.addEventListener("click", exportFilteredEventsNdjson);

  dom.eventsClearBtn?.addEventListener("click", () => {
    state.events = [];
    closeEventDetail();
    renderEventsTable();
    renderOverviewRecentEvents();
  });

  dom.eventDetailBackdrop?.addEventListener("click", () => closeEventDetail(true));
  dom.eventDetailCloseBtn?.addEventListener("click", () => closeEventDetail(true));

  dom.eventsSearchInput?.addEventListener("input", () => {
    state.eventsSearchQuery = dom.eventsSearchInput.value;
    renderEventsTable();
  });

  dom.eventsGroupToggle?.addEventListener("click", () => {
    state.eventsGrouped = !state.eventsGrouped;
    dom.eventsGroupToggle.setAttribute("aria-pressed", String(state.eventsGrouped));
    dom.eventsGroupToggle.textContent = state.eventsGrouped ? "Grouped Traces" : "Raw Stream";
    renderEventsTable();
  });

  dom.eventInspectModelBtn?.addEventListener("click", () => {
    const model = dom.eventInspectModelBtn?.dataset?.modelId;
    if (model) {
      state.selectedModel = model;
      navigate(`/catalog?model=${encodeURIComponent(model)}`);
    }
  });

  /* Tokens management */
  if (dom.tokenLifetimeGroup) {
    dom.tokenLifetimeGroup.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-token-lifetime]");
      if (!btn || !dom.tokenLifetimeGroup.contains(btn)) {
        return;
      }
      const lifetime = btn.dataset.tokenLifetime === "long" ? "long" : "short";
      state.tokenLifetime = lifetime;
      dom.tokenLifetimeGroup.querySelectorAll("button[data-token-lifetime]").forEach((other) => {
        const selected = other === btn;
        other.classList.toggle("is-selected", selected);
        other.setAttribute("aria-pressed", String(selected));
      });
      if (dom.tokenShortPresets) dom.tokenShortPresets.hidden = lifetime !== "short";
      if (dom.tokenLongPresets) dom.tokenLongPresets.hidden = lifetime !== "long";
      const activePresetGroup = lifetime === "short" ? dom.tokenShortPresets : dom.tokenLongPresets;
      const selectedPreset = activePresetGroup?.querySelector("button.is-selected[data-ttl-seconds]");
      if (selectedPreset) {
        const raw = selectedPreset.dataset.ttlSeconds;
        state.tokenTtlSeconds = raw === "" || raw === undefined ? null : Number(raw);
      } else {
        state.tokenTtlSeconds = lifetime === "short" ? 3600 : null;
      }
    });
  }

  const bindPresetGroup = (groupEl) => {
    if (!groupEl) return;
    groupEl.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-ttl-seconds]");
      if (!btn || !groupEl.contains(btn)) return;
      groupEl.querySelectorAll("button[data-ttl-seconds]").forEach((other) => {
        const selected = other === btn;
        other.classList.toggle("is-selected", selected);
        other.setAttribute("aria-pressed", String(selected));
      });
      const raw = btn.dataset.ttlSeconds;
      state.tokenTtlSeconds = raw === "" || raw === undefined ? null : Number(raw);
    });
  };
  bindPresetGroup(dom.tokenShortPresets);
  bindPresetGroup(dom.tokenLongPresets);

  dom.tokenRoleGroup?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-token-role]");
    if (!btn || !dom.tokenRoleGroup.contains(btn)) return;
    const role = btn.dataset.tokenRole === "admin" ? "admin" : "inference";
    state.tokenRole = role;
    dom.tokenRoleGroup.querySelectorAll("button[data-token-role]").forEach((other) => {
      const selected = other === btn;
      other.classList.toggle("is-selected", selected);
      other.setAttribute("aria-pressed", String(selected));
    });
  });

  dom.tokenCreateForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!state.connected || state.role !== "admin") {
      setTokenFormFeedback(TOKENS_ADMIN_NOTICE_TEXT, "is-error");
      return;
    }
    const name = (dom.tokenNameInput?.value || "").trim();
    if (!name) {
      setTokenFormFeedback("Enter a token name before creating a token.", "is-error");
      dom.tokenNameInput?.focus();
      return;
    }
    const parseCsvInput = (inputEl) => {
      const raw = (inputEl?.value || "").trim();
      if (!raw) return undefined;
      const items = raw
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      return items.length ? items : undefined;
    };
    const parseIntInput = (inputEl, label) => {
      const raw = (inputEl?.value || "").trim();
      if (!raw) return undefined;
      const num = Number(raw);
      if (!Number.isInteger(num) || num < 1) {
        throw new Error(`${label} must be a positive integer.`);
      }
      return num;
    };

    let requestBody;
    try {
      requestBody = {
        name,
        lifetime: state.tokenLifetime,
        ttl_seconds: state.tokenTtlSeconds,
        role: state.tokenRole,
      };
      const rpmCap = parseIntInput(dom.tokenRpmLimitInput, "RPM Cap");
      const rpdCap = parseIntInput(dom.tokenRpdLimitInput, "RPD Cap");
      const budgetCap = parseIntInput(dom.tokenBudgetInput, "Token Budget");
      const allowedProviders = parseCsvInput(dom.tokenAllowedProvidersInput);
      const allowedModels = parseCsvInput(dom.tokenAllowedModelsInput);
      if (rpmCap !== undefined) requestBody.rpm_limit = rpmCap;
      if (rpdCap !== undefined) requestBody.rpd_limit = rpdCap;
      if (budgetCap !== undefined) requestBody.max_tokens_budget = budgetCap;
      if (allowedProviders !== undefined) requestBody.allowed_providers = allowedProviders;
      if (allowedModels !== undefined) requestBody.allowed_models = allowedModels;
    } catch (validationErr) {
      setTokenFormFeedback(validationErr?.message || "Invalid token limits or scope.", "is-error");
      return;
    }

    if (dom.tokenCreateBtn) dom.tokenCreateBtn.disabled = true;
    setTokenFormFeedback("Minting API token...");
    try {
      const res = await apiJson("/v1/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      if (!res.ok || !res.data || !res.data.token) {
        setTokenFormFeedback(res.data?.error?.message || `Failed to create token (HTTP ${res.status}).`, "is-error");
        return;
      }
      state.lastCreatedSecret = res.data.token;
      if (dom.tokenSecretReveal) dom.tokenSecretReveal.hidden = false;
      if (dom.tokenSecretValue) dom.tokenSecretValue.textContent = res.data.token;
      if (dom.tokenRevealMeta) {
        const expLabel = formatTokenExpiry(res.data);
        const scopeLabel = formatTokenScopeSubline(res.data);
        dom.tokenRevealMeta.textContent = `${res.data.name || name} (${res.data.role || state.tokenRole} | ${res.data.lifetime || state.tokenLifetime} | ${expLabel}${scopeLabel ? ` | ${scopeLabel}` : ""}). Copy before dismissing; only SHA-256 digest is stored.`;
      }
      if (dom.tokenNameInput) dom.tokenNameInput.value = "";
      if (dom.tokenRpmLimitInput) dom.tokenRpmLimitInput.value = "";
      if (dom.tokenRpdLimitInput) dom.tokenRpdLimitInput.value = "";
      if (dom.tokenBudgetInput) dom.tokenBudgetInput.value = "";
      if (dom.tokenAllowedProvidersInput) dom.tokenAllowedProvidersInput.value = "";
      if (dom.tokenAllowedModelsInput) dom.tokenAllowedModelsInput.value = "";
      setTokenFormFeedback(`Issued token ${res.data.token_prefix || res.data.token_id || name}.`, "is-ok");
      await loadTokens();
    } catch (err) {
      setTokenFormFeedback(`Failed to create token: ${err?.message || String(err)}`, "is-error");
    } finally {
      if (dom.tokenCreateBtn) {
        dom.tokenCreateBtn.disabled = !(state.connected && state.role === "admin");
      }
    }
  });

  dom.tokenStatusFilters?.addEventListener("click", (ev) => {
    const pill = ev.target.closest("button.filter-chip[data-token-status]");
    if (!pill || !dom.tokenStatusFilters.contains(pill)) return;
    state.tokenStatusFilter = pill.dataset.tokenStatus || "active";
    renderTokensTable();
  });

  dom.tokenSearchInput?.addEventListener("input", () => {
    state.tokenSearchQuery = dom.tokenSearchInput.value;
    renderTokensTable();
  });

  dom.tokensTbody?.addEventListener("click", async (ev) => {
    const startBtn = ev.target.closest("button.token-revoke-btn[data-token-id]");
    if (startBtn && dom.tokensTbody.contains(startBtn)) {
      if (!state.connected || state.role !== "admin") {
        setTokenFormFeedback(TOKENS_ADMIN_NOTICE_TEXT, "is-error");
        return;
      }
      state.tokenConfirmRevokeId = startBtn.dataset.tokenId || "";
      renderTokensTable();
      return;
    }

    const cancelBtn = ev.target.closest("button.token-cancel-revoke-btn[data-token-id]");
    if (cancelBtn && dom.tokensTbody.contains(cancelBtn)) {
      state.tokenConfirmRevokeId = "";
      renderTokensTable();
      return;
    }

    const confirmBtn = ev.target.closest("button.token-confirm-revoke-btn[data-token-id]");
    if (!confirmBtn || !dom.tokensTbody.contains(confirmBtn) || confirmBtn.disabled) return;
    if (!state.connected || state.role !== "admin") {
      setTokenFormFeedback(TOKENS_ADMIN_NOTICE_TEXT, "is-error");
      return;
    }
    const tokenId = confirmBtn.dataset.tokenId;
    if (!tokenId) return;
    confirmBtn.disabled = true;
    try {
      const res = await apiJson(`/v1/tokens/${encodeURIComponent(tokenId)}`, { method: "DELETE" });
      if (!res.ok) {
        setTokenFormFeedback(res.data?.error?.message || `Failed to revoke token (HTTP ${res.status}).`, "is-error");
        confirmBtn.disabled = false;
        return;
      }
      state.tokenConfirmRevokeId = "";
      setTokenFormFeedback(`Revoked token ${tokenId}.`, "is-ok");
      await loadTokens();
    } catch (err) {
      setTokenFormFeedback(`Failed to revoke token: ${err?.message || String(err)}`, "is-error");
      confirmBtn.disabled = false;
    }
  });

  dom.tokenCopyCurlBtn?.addEventListener("click", async () => {
    const secret = state.lastCreatedSecret || dom.tokenSecretValue?.textContent || "";
    if (!secret) return;
    const testModel = state.selectedModel || defaultChatModelFromCatalog();
    const curlText = [
      `curl -X POST ${window.location.origin}/v1/chat/completions \\`,
      `  -H "Authorization: Bearer ${secret}" \\`,
      '  -H "Content-Type: application/json" \\',
      `  -d '{"model":"${testModel}","messages":[{"role":"user","content":"Hello!"}]}'`,
    ].join("\n");
    try {
      await navigator.clipboard.writeText(curlText);
      dom.tokenCopyCurlBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.tokenCopyCurlBtn.textContent = "Copy cURL";
      }, 1400);
    } catch (_err) {
      dom.tokenCopyCurlBtn.textContent = "Copy manually";
    }
  });

  dom.tokenCopySecretBtn?.addEventListener("click", async () => {
    const secret = state.lastCreatedSecret || dom.tokenSecretValue?.textContent || "";
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret);
      dom.tokenCopySecretBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.tokenCopySecretBtn.textContent = "Copy Secret";
      }, 1400);
    } catch (_err) {
      dom.tokenCopySecretBtn.textContent = "Copy manually";
    }
  });

  dom.tokenUseSessionBtn?.addEventListener("click", async () => {
    if (!state.lastCreatedSecret) return;
    const secret = state.lastCreatedSecret;
    if (dom.gatewayKeyInput) dom.gatewayKeyInput.value = secret;
    clearTokenReveal();
    await connectWithKey(secret);
  });

  dom.tokenDismissSecretBtn?.addEventListener("click", clearTokenReveal);
  dom.tokensRefreshBtn?.addEventListener("click", () => loadTokens());

  /* Quick switcher modal & keyboard shortcuts */
  dom.cmdkOpenBtn?.addEventListener("click", openCmdkModal);
  dom.cmdkCloseBtn?.addEventListener("click", closeCmdkModal);
  dom.cmdkModal?.addEventListener("click", (ev) => {
    if (ev.target === dom.cmdkModal) closeCmdkModal();
  });
  dom.cmdkInput?.addEventListener("input", () => {
    state.cmdkActiveIndex = 0;
    renderCmdkResults();
  });
  dom.cmdkInput?.addEventListener("keydown", (ev) => {
    const items = getCmdkMatches(dom.cmdkInput.value);
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (items.length) {
        state.cmdkActiveIndex = (state.cmdkActiveIndex + 1) % items.length;
        renderCmdkResults();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (items.length) {
        state.cmdkActiveIndex = (state.cmdkActiveIndex - 1 + items.length) % items.length;
        renderCmdkResults();
      }
    } else if (ev.key === "Enter" && items[state.cmdkActiveIndex]) {
      ev.preventDefault();
      executeCmdkItem(items[state.cmdkActiveIndex]);
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      closeCmdkModal();
    }
  });

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (dom.cmdkModal?.hidden) openCmdkModal();
      else closeCmdkModal();
      return;
    }

    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && state.currentRoute === "/playground") {
      ev.preventDefault();
      dom.pgForm?.requestSubmit();
      return;
    }

    if (ev.key === "Escape") {
      if (dom.cmdkModal && !dom.cmdkModal.hidden) {
        closeCmdkModal();
        return;
      }
      if (state.mobileInspectorOpen) {
        closeMobileInspector(true);
        return;
      }
      if (state.mobileEventDrawerOpen) {
        closeEventDetail(true);
        return;
      }
    }

    const target = ev.target;
    const tag = target && target.tagName ? target.tagName.toLowerCase() : "";
    const inEditable = tag === "input" || tag === "textarea" || tag === "select" || Boolean(target?.isContentEditable);

    if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !inEditable) {
      ev.preventDefault();
      if (state.currentRoute !== "/catalog") {
        navigate("/catalog", { focusHeading: false });
      }
      dom.catalogSearch?.focus();
      dom.catalogSearch?.select();
      return;
    }

    if ((ev.key === "ArrowDown" || ev.key === "ArrowUp") && state.currentRoute === "/catalog" && !inEditable && dom.cmdkModal?.hidden) {
      const { filtered } = getFilteredCatalogRows();
      if (!filtered.length) return;
      ev.preventDefault();
      const idx = filtered.findIndex((r) => r.id === state.selectedModel);
      const nextIdx =
        ev.key === "ArrowDown"
          ? idx < 0
            ? 0
            : Math.min(filtered.length - 1, idx + 1)
          : idx <= 0
          ? 0
          : idx - 1;
      state.selectedModel = filtered[nextIdx].id;
      state.page = Math.floor(nextIdx / PAGE_SIZE) + 1;
      renderCatalogTable();
      syncCatalogQueryUrl();
    }
  });
}

function init() {
  bindEvents();
  renderPlaygroundTurns();
  resetPlaygroundOutput();
  const { path, params } = parseLocation();
  applyRoute(path, params, { focusHeading: false });
  probeGatewayStatus();

  const savedKey = sessionStorage.getItem(SESSION_KEY_STORAGE);
  if (savedKey) {
    if (dom.gatewayKeyInput) {
      dom.gatewayKeyInput.value = savedKey;
    }
    connectWithKey(savedKey);
  }
}

init();
