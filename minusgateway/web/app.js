const SESSION_KEY_STORAGE = "minusgateway_api_key";
const PAGE_SIZE = 10;
const MAX_EVENTS = 150;
const READY_PROMPT_TEXT = "Ready. Choose any model and click Send Request to test live routing.";
const TOKENS_ADMIN_NOTICE_TEXT = "Admin GATEWAY_API_KEY required to mint or revoke API tokens.";

const PROVIDER_META = {
  gemini: { label: "Google Gemini", chip: "GM", chipClass: "chip-blue", desc: "Google AI Studio OpenAI endpoint" },
  nvidia: { label: "NVIDIA NIM", chip: "NV", chipClass: "chip-green", desc: "NVIDIA NIM hosted inference" },
  cloudflare: { label: "Cloudflare Workers AI", chip: "CF", chipClass: "chip-orange", desc: "Workers AI catalog & serverless GPUs" },
  opencode: { label: "OpenCode Inference", chip: "OC", chipClass: "chip-purple", desc: "OpenCode free & console models" },
  openrouter: { label: "OpenRouter", chip: "OR", chipClass: "chip-purple", desc: "OpenRouter free & routed models" },
  groq: { label: "Groq", chip: "GQ", chipClass: "chip-orange", desc: "Groq LPU low-latency inference" },
  cerebras: { label: "Cerebras", chip: "CB", chipClass: "chip-blue", desc: "Cerebras wafer-scale inference" },
  together: { label: "Together AI", chip: "TG", chipClass: "chip-purple", desc: "Together inference API" },
  openai: { label: "OpenAI", chip: "OA", chipClass: "chip-neutral", desc: "OpenAI platform endpoint" },
};

const state = {
  apiKey: "",
  connected: false,
  role: null,
  health: null,
  catalogModels: [],
  quotas: null,
  events: [],
  lastEventId: null,
  eventsPaused: false,
  sseStatus: "standby",
  searchQuery: "",
  providerFilter: "all",
  activeOnly: false,
  selectedModel: "",
  snippetLang: "langchain",
  page: 1,
  pollTimer: null,
  sseAbort: null,
  sseReconnectTimer: null,
  pgAbort: null,
  isRefreshing: false,
  lastDatalistSig: "",
  lastInspectorSig: "",
  lastCatalogSig: "",
  tokens: [],
  tokenLifetime: "short",
  tokenTtlSeconds: 3600,
  tokenRole: "inference",
  lastCreatedSecret: null,
  tokensLoaded: false,
};

const dom = {
  versionBadge: document.getElementById("version-badge"),
  navStatusPill: document.getElementById("nav-status-pill"),
  navStatusLabel: document.getElementById("nav-status-label"),
  navAuthToggle: document.getElementById("nav-auth-toggle"),
  authDrawer: document.getElementById("auth-drawer"),
  authForm: document.getElementById("auth-form"),
  gatewayKeyInput: document.getElementById("gateway-key-input"),
  toggleKeyVisibility: document.getElementById("toggle-key-visibility"),
  connectBtn: document.getElementById("connect-btn"),
  refreshNowBtn: document.getElementById("refresh-now-btn"),
  disconnectBtn: document.getElementById("disconnect-btn"),
  authFeedback: document.getElementById("auth-feedback"),
  kpiProviders: document.getElementById("kpi-providers"),
  kpiModels: document.getElementById("kpi-models"),
  kpiRequests: document.getElementById("kpi-requests"),
  kpiInflight: document.getElementById("kpi-inflight"),
  degradedBanner: document.getElementById("degraded-banner"),
  providerGrid: document.getElementById("provider-grid"),
  catalogSummaryLine: document.getElementById("catalog-summary-line"),
  catalogSearch: document.getElementById("catalog-search"),
  catalogSearchKbd: document.getElementById("catalog-search-kbd"),
  catalogSearchClear: document.getElementById("catalog-search-clear"),
  providerFilterPills: document.getElementById("provider-filter-pills"),
  toggleActiveOnly: document.getElementById("toggle-active-only"),
  adminRefreshBtn: document.getElementById("admin-refresh-btn"),
  catalogTbody: document.getElementById("catalog-tbody"),
  catalogCountLabel: document.getElementById("catalog-count-label"),
  prevPageBtn: document.getElementById("prev-page-btn"),
  nextPageBtn: document.getElementById("next-page-btn"),
  pageIndicator: document.getElementById("page-indicator"),
  inspectorTitle: document.getElementById("inspector-title"),
  inspectorMeta: document.getElementById("inspector-meta"),
  inspectorSlots: document.getElementById("inspector-slots"),
  sdkSnippetCode: document.getElementById("sdk-snippet-code"),
  copySnippetBtn: document.getElementById("copy-snippet-btn"),
  sendToPlaygroundBtn: document.getElementById("send-to-playground-btn"),
  pgRoutingHeaders: document.getElementById("pg-routing-headers"),
  pgForm: document.getElementById("playground-form"),
  pgModelInput: document.getElementById("pg-model-input"),
  pgModelDatalist: document.getElementById("pg-model-datalist"),
  pgMaxTokens: document.getElementById("pg-max-tokens"),
  pgStreamToggle: document.getElementById("pg-stream-toggle"),
  pgSystemInput: document.getElementById("pg-system-input"),
  pgPromptInput: document.getElementById("pg-prompt-input"),
  pgRunBtn: document.getElementById("pg-run-btn"),
  pgStopBtn: document.getElementById("pg-stop-btn"),
  pgClearBtn: document.getElementById("pg-clear-btn"),
  pgTimingLabel: document.getElementById("pg-timing-label"),
  pgResponseBox: document.getElementById("pg-response-box"),
  eventsSseBadge: document.getElementById("events-sse-badge"),
  eventsPauseBtn: document.getElementById("events-pause-btn"),
  eventsClearBtn: document.getElementById("events-clear-btn"),
  eventsTbody: document.getElementById("events-tbody"),
  tokensRefreshBtn: document.getElementById("tokens-refresh-btn"),
  tokensAdminNotice: document.getElementById("tokens-admin-notice"),
  tokenCreateForm: document.getElementById("token-create-form"),
  tokenNameInput: document.getElementById("token-name-input"),
  tokenLifetimeGroup: document.getElementById("token-lifetime-group"),
  tokenShortPresets: document.getElementById("token-short-presets"),
  tokenLongPresets: document.getElementById("token-long-presets"),
  tokenRoleGroup: document.getElementById("token-role-group"),
  tokenCreateBtn: document.getElementById("token-create-btn"),
  tokenFormFeedback: document.getElementById("token-form-feedback"),
  tokenSecretReveal: document.getElementById("token-secret-reveal"),
  tokenRevealMeta: document.getElementById("token-reveal-meta"),
  tokenSecretValue: document.getElementById("token-secret-value"),
  tokenCopySecretBtn: document.getElementById("token-copy-secret-btn"),
  tokenUseSessionBtn: document.getElementById("token-use-session-btn"),
  tokenDismissSecretBtn: document.getElementById("token-dismiss-secret-btn"),
  tokensCountLabel: document.getElementById("tokens-count-label"),
  tokensTbody: document.getElementById("tokens-tbody"),
};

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
    chip: clean.slice(0, 2).toUpperCase() || "PV",
    chipClass: "chip-neutral",
    desc: "Configured OpenAI-compatible provider",
  };
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (state.apiKey) {
    headers.Authorization = `Bearer ${state.apiKey}`;
  }
  return headers;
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
  dom.authFeedback.textContent = message;
  dom.authFeedback.className = "auth-feedback body-sm" + (kind ? ` ${kind}` : "");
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

function updateEventsSseBadge() {
  if (!dom.eventsSseBadge) {
    return;
  }
  dom.eventsSseBadge.className = "badge-pill status-pill";
  if (!state.connected) {
    dom.eventsSseBadge.textContent = "[o] SSE Standby";
    return;
  }
  if (state.role !== "admin") {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[!] Admin Key Required";
    return;
  }
  if (state.eventsPaused) {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[||] Feed Paused";
    return;
  }
  if (state.sseStatus === "live") {
    dom.eventsSseBadge.classList.add("is-live");
    dom.eventsSseBadge.textContent = "[*] Live Tail";
  } else if (state.sseStatus === "reconnecting") {
    dom.eventsSseBadge.classList.add("is-warn");
    dom.eventsSseBadge.textContent = "[~] Reconnecting";
  } else {
    dom.eventsSseBadge.textContent = "[o] Connecting SSE";
  }
}

function updateNavStatus() {
  const glyphEl = dom.navStatusPill.querySelector(".status-glyph");
  dom.navStatusPill.classList.remove("is-live", "is-warn", "is-error");
  if (!state.connected) {
    if (glyphEl) {
      glyphEl.textContent = "[o]";
    }
    dom.navStatusLabel.textContent = "Not Connected";
    dom.navAuthToggle.textContent = "Workspace Key";
    dom.refreshNowBtn.hidden = true;
    dom.disconnectBtn.hidden = true;
    dom.adminRefreshBtn.disabled = true;
    updateEventsSseBadge();
    updateTokensAuthState();
    return;
  }

  dom.navAuthToggle.textContent = state.role === "admin" ? "Admin Key Ready" : "Client Key Ready";
  dom.refreshNowBtn.hidden = false;
  dom.disconnectBtn.hidden = false;

  const degradedCount = (state.health?.degraded_providers || []).length;
  if (degradedCount > 0) {
    dom.navStatusPill.classList.add("is-warn");
    if (glyphEl) {
      glyphEl.textContent = "[!]";
    }
    dom.navStatusLabel.textContent = `LIVE (${degradedCount} degraded)`;
  } else {
    dom.navStatusPill.classList.add("is-live");
    if (glyphEl) {
      glyphEl.textContent = "[*]";
    }
    dom.navStatusLabel.textContent = "LIVE Connected";
  }
  updateEventsSseBadge();
  updateTokensAuthState();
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
  if (!state.connected || !state.health) {
    dom.kpiProviders.textContent = "-";
    dom.kpiModels.textContent = "-";
    dom.kpiRequests.textContent = "-";
    dom.kpiInflight.textContent = "-";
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
  if (state.health.version) {
    dom.versionBadge.textContent = `v${state.health.version}`;
  }
}

function renderDegradedBanner() {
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
    const pill = el("span", "badge-pill status-pill is-warn", `[!] ${item.provider}: ${item.reason}`);
    dom.degradedBanner.appendChild(pill);
  }
}

function onSelectProviderFilter(slug) {
  state.providerFilter = state.providerFilter === slug ? "all" : slug;
  state.page = 1;
  renderProvidersAndFilterPills();
  renderCatalogTable();
}

function createProviderTileNode(slug) {
  const card = el("button", "card-tile provider-tile");
  card.type = "button";
  card.dataset.provider = slug;

  const top = el("div", "provider-tile-top");
  const iconChip = el("span", "app-icon-chip");
  iconChip.setAttribute("aria-hidden", "true");
  const statusBadge = el("span", "badge-pill");
  top.appendChild(iconChip);
  top.appendChild(statusBadge);

  const heading = el("h3", "heading-sm");
  const desc = el("p", "body-sm muted-copy");
  const stats = el("div", "provider-tile-stats");
  const countSpan = el("span", "", "0 models");
  const slugSpan = el("span", "mono-copy", slug);
  stats.appendChild(countSpan);
  stats.appendChild(slugSpan);

  card.appendChild(top);
  card.appendChild(heading);
  card.appendChild(desc);
  card.appendChild(stats);
  return card;
}

function updateProviderTileNode(card, slug, keyCount, modelCount, degraded) {
  const meta = getProviderInfo(slug);
  const isSelected = state.providerFilter === slug;
  const targetCls = `card-tile provider-tile${isSelected ? " is-selected" : ""}`;
  if (card.className !== targetCls) {
    card.className = targetCls;
  }
  card.setAttribute("aria-pressed", String(isSelected));

  const iconChip = card.querySelector(".app-icon-chip");
  if (iconChip) {
    const chipTargetCls = `app-icon-chip ${meta.chipClass}`;
    if (iconChip.className !== chipTargetCls) iconChip.className = chipTargetCls;
    if (iconChip.textContent !== meta.chip) iconChip.textContent = meta.chip;
  }

  let badgeClass = "badge-pill";
  let badgeText = "Awaiting key";
  if (state.connected) {
    if (degraded) {
      badgeClass = "badge-pill status-pill is-warn";
      badgeText = "[!] Degraded";
    } else if (keyCount > 0) {
      badgeClass = "badge-pill badge-ok";
      badgeText = `[OK] ${keyCount} ${keyCount === 1 ? "key" : "keys"}`;
    } else {
      badgeClass = "badge-pill";
      badgeText = "0 keys";
    }
  }
  const badgeEl = card.querySelector(".provider-tile-top > .badge-pill");
  if (badgeEl) {
    if (badgeEl.className !== badgeClass) badgeEl.className = badgeClass;
    if (badgeEl.textContent !== badgeText) badgeEl.textContent = badgeText;
  }

  const h3 = card.querySelector("h3");
  if (h3 && h3.textContent !== meta.label) h3.textContent = meta.label;

  const descEl = card.querySelector("p");
  const targetDesc = degraded ? degraded.reason : meta.desc;
  if (descEl && descEl.textContent !== targetDesc) descEl.textContent = targetDesc;

  const countSpan = card.querySelector(".provider-tile-stats > span:first-child");
  const targetCount = `${modelCount} models`;
  if (countSpan && countSpan.textContent !== targetCount) countSpan.textContent = targetCount;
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

  // Reconcile existing provider tile nodes in-place so pointer hover, clicks, and focus survive 5s polling.
  const existingTiles = new Map();
  for (const child of dom.providerGrid.children) {
    if (child.tagName === "BUTTON" && child.dataset.provider) {
      existingTiles.set(child.dataset.provider, child);
    }
  }

  const gridOrderMatches =
    dom.providerGrid.children.length === slugsToRender.length &&
    slugsToRender.every((slug, idx) => {
      const node = dom.providerGrid.children[idx];
      return node && node.tagName === "BUTTON" && node.dataset.provider === slug;
    });

  if (gridOrderMatches) {
    for (let i = 0; i < slugsToRender.length; i += 1) {
      const slug = slugsToRender[i];
      updateProviderTileNode(
        dom.providerGrid.children[i],
        slug,
        providerCounts[slug] || 0,
        catalogByProvider[slug] || 0,
        degradedMap[slug]
      );
    }
  } else {
    clearNode(dom.providerGrid);
    for (const slug of slugsToRender) {
      const card = existingTiles.get(slug) || createProviderTileNode(slug);
      updateProviderTileNode(
        card,
        slug,
        providerCounts[slug] || 0,
        catalogByProvider[slug] || 0,
        degradedMap[slug]
      );
      dom.providerGrid.appendChild(card);
    }
  }

  // Reconcile filter pills in-place with keyed data-filter-provider buttons.
  const desiredPills = ["all", ...orderedSlugs];
  const existingPills = new Map();
  for (const child of dom.providerFilterPills.children) {
    if (child.tagName === "BUTTON" && child.dataset.filterProvider) {
      existingPills.set(child.dataset.filterProvider, child);
    }
  }

  const pillsMatch =
    dom.providerFilterPills.children.length === desiredPills.length &&
    desiredPills.every((slug, idx) => {
      const node = dom.providerFilterPills.children[idx];
      return node && node.dataset.filterProvider === slug;
    });

  const applyPillState = (btn, slug) => {
    const isSel = state.providerFilter === slug;
    const label = slug === "all"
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

function buildMergedModelRows() {
  const pooledMap = state.quotas?.pooled_models || {};
  const latenciesMap = state.quotas?.model_latencies || {};
  const accounts = state.quotas?.accounts || [];

  const aggByModel = new Map();
  for (const m of state.catalogModels) {
    const provs = Array.isArray(m.providers) && m.providers.length ? [...m.providers] : [m.owned_by || "unknown"];
    aggByModel.set(m.id, {
      id: m.id,
      providers: provs,
      owned_by: m.owned_by || provs[0],
      metadata: m,
      rpmUsed: null,
      rpmLimit: null,
      rpmRemaining: null,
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
        aggByModel.set(modelId, {
          id: modelId,
          providers: [acc.provider],
          owned_by: acc.provider,
          metadata: {},
          rpmUsed: null,
          rpmLimit: null,
          rpmRemaining: null,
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
        rpmUsed: mdata.rpm_used ?? 0,
        rpmLimit: mdata.rpm_limit ?? 0,
        rpmRemaining: mdata.rpm_remaining ?? 0,
        rpdUsed: mdata.rpd_used ?? 0,
        rpdLimit: mdata.rpd_limit ?? 0,
        rpdRemaining: mdata.rpd_remaining ?? 0,
        dailyTokens: mdata.daily_tokens_used ?? 0,
        inFlight: mdata.in_flight ?? 0,
        circuit: mdata.circuit_state || "CLOSED",
        cooldown: Number(mdata.cooldown_seconds || 0),
        reason: mdata.cooldown_reason || "",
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

      if ((mdata.rpm_used ?? 0) > 0 || (mdata.rpd_used ?? 0) > 0 || (mdata.cooldown_seconds ?? 0) > 0 || (mdata.circuit_state && mdata.circuit_state !== "CLOSED")) {
        row.isActive = true;
      }
    }
  }

  for (const row of aggByModel.values()) {
    const pooled = pooledMap[row.id];
    if (pooled) {
      row.rpmLimit = pooled.rpm_limit;
      row.rpmRemaining = pooled.rpm_remaining;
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
      } else if (states.some((s) => s === "OPEN" || s === "HALF_OPEN")) {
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

function createCatalogRowNode(row) {
  const tr = el("tr");
  tr.dataset.modelId = row.id;

  const idCell = el("td", "model-id-cell model-id-truncate");
  const trigger = el("button", "model-row-btn", row.id);
  trigger.type = "button";
  trigger.title = row.id;
  idCell.appendChild(trigger);

  tr.appendChild(idCell);
  tr.appendChild(el("td", "nowrap-cell"));
  tr.appendChild(el("td", "nowrap-cell"));
  tr.appendChild(el("td", "mono-copy nowrap-cell"));

  const cbTd = el("td", "nowrap-cell");
  cbTd.appendChild(el("span", "badge-pill"));
  tr.appendChild(cbTd);

  const selectThisRow = () => {
    state.selectedModel = row.id;
    renderCatalogTable();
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

function renderCatalogTable() {
  const rows = buildMergedModelRows();
  const needle = state.searchQuery.trim().toLowerCase();

  dom.catalogSearchClear.hidden = !needle;
  dom.catalogSearchKbd.hidden = Boolean(needle);

  const filtered = rows.filter((row) => {
    if (state.providerFilter !== "all" && !row.providers.includes(state.providerFilter)) {
      return false;
    }
    if (state.activeOnly && !needle && !row.isActive) {
      return false;
    }
    if (!needle) {
      return true;
    }
    const hay = `${row.id} ${row.providers.join(" ")} ${row.owned_by} ${row.circuit}`.toLowerCase();
    return hay.includes(needle);
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (state.page > totalPages) {
    state.page = totalPages;
  }
  const startIdx = (state.page - 1) * PAGE_SIZE;
  const pageItems = filtered.slice(startIdx, startIdx + PAGE_SIZE);

  if (!state.connected) {
    clearNode(dom.catalogTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "Connect your gateway API key above to inspect live models and quota capacity."), {
        colSpan: 5,
      })
    );
    dom.catalogTbody.appendChild(tr);
    state.selectedModel = "";
    renderInspector(null);
  } else if (!pageItems.length) {
    clearNode(dom.catalogTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No models matched the current search or provider filter."), {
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

  dom.catalogCountLabel.textContent = `${filtered.length} matching models (of ${rows.length})`;
  dom.pageIndicator.textContent = `Page ${state.page} / ${totalPages}`;
  dom.prevPageBtn.disabled = state.page <= 1;
  dom.nextPageBtn.disabled = state.page >= totalPages;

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

function buildSnippet(modelId, lang) {
  const model = modelId || "models/gemini-2.5-flash-lite";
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
  dom.sendToPlaygroundBtn.disabled = !row;

  if (!row) {
    state.lastInspectorSig = "empty";
    dom.inspectorTitle.textContent = "Select a Model";
    dom.inspectorMeta.textContent = "Select any row to inspect pooled keys, cooldown timers, and copy-ready SDK snippets.";
    clearNode(dom.inspectorSlots);
    dom.sdkSnippetCode.textContent = buildSnippet("models/gemini-2.5-flash-lite", state.snippetLang);
    return;
  }

  dom.inspectorTitle.textContent = row.id;
  const ctxWin = row.metadata?.context_window ? ` | Context ${compactNumber(row.metadata.context_window)}` : "";
  const taskNote = row.metadata?.task ? ` | ${row.metadata.task}` : "";
  dom.inspectorMeta.textContent = `Providers: ${row.providers.join(", ")}${ctxWin}${taskNote}`;

  const slotsSig = JSON.stringify([
    row.id,
    state.role,
    row.slots.map((s) => [s.id, s.circuit, Math.ceil(s.cooldown), s.rpmUsed, s.rpmLimit, s.rpdUsed, s.rpdLimit, s.dailyTokens, s.inFlight]),
  ]);

  if (state.lastInspectorSig !== slotsSig) {
    state.lastInspectorSig = slotsSig;
    clearNode(dom.inspectorSlots);
    if (!row.slots.length) {
      const emptyMsg = el(
        "p",
        "body-sm muted-copy slot-row",
        state.role === "admin"
          ? "No individual key telemetry recorded for this model yet."
          : "Slot breakdown requires an admin gateway key."
      );
      dom.inspectorSlots.appendChild(emptyMsg);
    } else {
      for (const slot of row.slots) {
        const slotRow = el("div", "slot-row");
        const top = el("div", "slot-mini-top");
        top.appendChild(el("strong", "mono-copy", `${slot.id} (${slot.maskedKey})`));
        const cb = circuitBadgeInfo(slot.circuit, slot.cooldown);
        top.appendChild(el("span", cb.cls, cb.text));
        slotRow.appendChild(top);

        const metrics = el("div", "slot-mini-metrics");
        metrics.appendChild(el("span", "", `RPM: ${slot.rpmUsed}/${slot.rpmLimit}`));
        metrics.appendChild(el("span", "", `RPD: ${slot.rpdUsed}/${slot.rpdLimit}`));
        metrics.appendChild(el("span", "", `Tokens: ${compactNumber(slot.dailyTokens)}`));
        if (slot.inFlight > 0) {
          metrics.appendChild(el("span", "", `InFlight: ${slot.inFlight}`));
        }
        slotRow.appendChild(metrics);
        dom.inspectorSlots.appendChild(slotRow);
      }
    }
  }

  dom.sdkSnippetCode.textContent = buildSnippet(row.id, state.snippetLang);
}

function selectModelForPlayground(modelId) {
  dom.pgModelInput.value = modelId;
  const section = document.getElementById("playground");
  if (section) {
    section.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  dom.pgPromptInput.focus();
}

function renderEventsTable() {
  clearNode(dom.eventsTbody);
  if (!state.events.length) {
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No events captured yet. Send a Playground request or wait for traffic."), {
        colSpan: 7,
      })
    );
    dom.eventsTbody.appendChild(tr);
    return;
  }

  const recentFirst = [...state.events].reverse();
  for (const ev of recentFirst) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono-copy", formatTime(ev.ts)));
    tr.appendChild(el("td", "mono-copy", ev.event_type || "event"));
    tr.appendChild(el("td", "", ev.provider || "-"));
    tr.appendChild(el("td", "mono-copy", ev.account_id || "-"));
    tr.appendChild(el("td", "model-id-cell", ev.resolved_model || ev.requested_model || "-"));
    tr.appendChild(el("td", "mono-copy", ev.status_code ? String(ev.status_code) : "-"));

    let detail = ev.reason || ev.circuit_state || "-";
    if (ev.cooldown_seconds) {
      detail = `cd ${formatCooldown(ev.cooldown_seconds)}`;
    } else if (ev.latency_ms !== null && ev.latency_ms !== undefined) {
      detail = formatMs(ev.latency_ms);
    } else if (ev.ttft_ms !== null && ev.ttft_ms !== undefined) {
      detail = `ttft ${formatMs(ev.ttft_ms)}`;
    }
    tr.appendChild(el("td", "mono-copy", detail));
    dom.eventsTbody.appendChild(tr);
  }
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

  const actionTd = el("td", "nowrap-cell");
  const revokeBtn = el("button", "btn btn-secondary btn-compact token-revoke-btn", "Revoke");
  revokeBtn.type = "button";
  revokeBtn.dataset.tokenId = tokenId;
  actionTd.appendChild(revokeBtn);
  tr.appendChild(actionTd);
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

  setText(cells[0], row.name || "-");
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

  setText(cells[5], formatTokenExpiry(row));
  setText(cells[6], formatTokenLastUsed(row.last_used_at));

  const revokeBtn = cells[7]?.querySelector("button.token-revoke-btn");
  if (revokeBtn) {
    revokeBtn.dataset.tokenId = tokenId;
    revokeBtn.disabled = status === "revoked" || !tokenId;
  }
}

function renderTokensTable() {
  if (!dom.tokensTbody) {
    return;
  }
  if (dom.tokensCountLabel) {
    dom.tokensCountLabel.textContent = `${state.tokens.length} issued tokens`;
  }

  if (!state.connected || state.role !== "admin") {
    clearNode(dom.tokensTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "Connect an admin key above to view issued short-lived and long-lived tokens."), {
        colSpan: 8,
      })
    );
    dom.tokensTbody.appendChild(tr);
    return;
  }

  if (!state.tokens.length) {
    clearNode(dom.tokensTbody);
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No API tokens issued yet. Create a short-lived or long-lived token above."), {
        colSpan: 8,
      })
    );
    dom.tokensTbody.appendChild(tr);
    return;
  }

  const desiredIds = state.tokens.map((row) => String(row.token_id || row.id || ""));
  const existingRows = new Map();
  for (const child of dom.tokensTbody.children) {
    if (child.tagName === "TR" && child.dataset.tokenId) {
      existingRows.set(child.dataset.tokenId, child);
    }
  }

  const orderMatches =
    dom.tokensTbody.children.length === desiredIds.length &&
    desiredIds.every((id, idx) => {
      const node = dom.tokensTbody.children[idx];
      return node && node.tagName === "TR" && node.dataset.tokenId === id;
    });

  if (orderMatches) {
    for (let i = 0; i < state.tokens.length; i += 1) {
      updateTokenRowNode(dom.tokensTbody.children[i], state.tokens[i]);
    }
    return;
  }

  clearNode(dom.tokensTbody);
  for (let i = 0; i < state.tokens.length; i += 1) {
    const row = state.tokens[i];
    const tokenId = desiredIds[i];
    const tr = existingRows.get(tokenId) || createTokenRowNode(tokenId);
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
    renderTokensTable();
    return true;
  } catch (err) {
    if (!silent) {
      setTokenFormFeedback(`Failed to load tokens: ${err?.message || String(err)}`, "is-error");
    }
    return false;
  }
}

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

    state.sseStatus = "live";
    updateEventsSseBadge();

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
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
            state.events.push(parsed);
            if (state.events.length > MAX_EVENTS) {
              state.events = state.events.slice(-MAX_EVENTS);
            }
            renderEventsTable();
          }
        }
      } catch (_err) {
        // Ignore malformed SSE comment/keepalive fragments
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r\n|\n|\r/);
      buffer = lines.pop() || "";
      for (const line of lines) {
        if (line === "") {
          flushEvent();
          continue;
        }
        if (line.startsWith(":")) {
          continue;
        }
        if (line.startsWith("data:")) {
          let val = line.slice(5);
          if (val.startsWith(" ")) {
            val = val.slice(1);
          }
          dataLines.push(val);
        }
      }
    }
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

async function refreshDashboardData({ forceCatalog = false, silent = false } = {}) {
  if (!state.apiKey || state.isRefreshing) {
    return false;
  }
  state.isRefreshing = true;

  try {
    const healthRes = await apiJson("/health");
    if (!healthRes.ok || !healthRes.data || !healthRes.data.providers) {
      setConnectedState(false, null);
      setAuthFeedback("Invalid gateway API key or gateway unavailable.", "is-error");
      return false;
    }

    const modelsRes = await apiJson(`/v1/models${forceCatalog ? "?refresh=true" : ""}`);
    if (!modelsRes.ok) {
      setConnectedState(false, null);
      setAuthFeedback("Authentication failed while loading /v1/models.", "is-error");
      return false;
    }

    const healthRole = healthRes.data.role;
    let quotasRes = { ok: false, data: null };
    if (healthRole === "admin" || !healthRole) {
      quotasRes = await apiJson("/v1/quotas");
    }
    const isAdmin =
      healthRole === "admin"
        ? Boolean(quotasRes.ok && quotasRes.data && Array.isArray(quotasRes.data.accounts))
        : Boolean(!healthRole && quotasRes.ok && quotasRes.data && Array.isArray(quotasRes.data.accounts));
    const nextRole = isAdmin ? "admin" : "client";
    const roleChanged = state.role !== nextRole || !state.connected;

    state.health = healthRes.data;
    state.catalogModels = Array.isArray(modelsRes.data?.data) ? modelsRes.data.data : [];
    state.quotas = isAdmin ? quotasRes.data : null;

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

    dom.adminRefreshBtn.disabled = !isAdmin;
    renderKpis();
    renderDegradedBanner();
    renderProvidersAndFilterPills();
    renderCatalogTable();
    if (isAdmin) {
      await loadTokens({ silent });
    }
    return true;
  } finally {
    state.isRefreshing = false;
  }
}

async function connectWithKey(key) {
  const cleaned = String(key || "").trim();
  if (!cleaned) {
    setAuthFeedback("Please enter a GATEWAY_API_KEY value.", "is-error");
    return;
  }

  stopBackgroundStreams();
  state.apiKey = cleaned;
  setAuthFeedback("Connecting to gateway...");

  const ok = await refreshDashboardData();
  if (!ok) {
    sessionStorage.removeItem(SESSION_KEY_STORAGE);
    state.apiKey = "";
    renderKpis();
    renderProvidersAndFilterPills();
    renderCatalogTable();
    return;
  }

  sessionStorage.setItem(SESSION_KEY_STORAGE, cleaned);
  if (state.role === "admin") {
    consumeEventStream();
  }
  state.pollTimer = setInterval(() => {
    refreshDashboardData({ silent: true });
  }, 5000);
}

function disconnectKey() {
  stopBackgroundStreams();
  sessionStorage.removeItem(SESSION_KEY_STORAGE);
  state.apiKey = "";
  state.health = null;
  state.catalogModels = [];
  state.quotas = null;
  state.events = [];
  state.lastEventId = null;
  state.providerFilter = "all";
  state.searchQuery = "";
  state.tokens = [];
  state.tokensLoaded = false;
  clearTokenReveal();
  setTokenFormFeedback("");
  dom.catalogSearch.value = "";
  dom.gatewayKeyInput.value = "";
  setConnectedState(false, null);
  setAuthFeedback("Disconnected. Enter a key to reconnect.");
  renderKpis();
  renderDegradedBanner();
  renderProvidersAndFilterPills();
  renderCatalogTable();
  renderEventsTable();
  renderTokensTable();
}

function renderRoutingHeaders(headers, modelUsed, isOk = true) {
  clearNode(dom.pgRoutingHeaders);
  const gProv = headers.get("x-gateway-provider");
  const gAcc = headers.get("x-gateway-account");
  const gModel = headers.get("x-gateway-model") || modelUsed;
  const gAtt = headers.get("x-gateway-attempts");
  const reqId = headers.get("x-request-id");

  const items = [];
  if (gProv) items.push(`provider: ${gProv}`);
  if (gAcc) items.push(`slot: ${gAcc}`);
  if (gModel) items.push(`model: ${gModel}`);
  if (gAtt) items.push(`attempts: ${gAtt}`);
  if (reqId) items.push(`id: ${reqId}`);

  if (!items.length) {
    dom.pgRoutingHeaders.appendChild(el("span", isOk ? "badge-pill" : "badge-pill badge-open", isOk ? "Completed" : "Failed"));
    return;
  }
  const badgeClass = isOk ? "badge-pill badge-ok" : "badge-pill badge-open";
  for (const label of items) {
    dom.pgRoutingHeaders.appendChild(el("span", badgeClass, label));
  }
}

async function runPlaygroundRequest(ev) {
  ev.preventDefault();
  if (!state.connected || !state.apiKey) {
    dom.pgResponseBox.className = "pg-response-surface is-error";
    dom.pgResponseBox.textContent = "Connect your GATEWAY_API_KEY first before sending a Playground request.";
    dom.authDrawer.hidden = false;
    dom.navAuthToggle.setAttribute("aria-expanded", "true");
    dom.gatewayKeyInput.focus();
    return;
  }

  const model = dom.pgModelInput.value.trim();
  const prompt = dom.pgPromptInput.value.trim();
  const systemPrompt = dom.pgSystemInput.value.trim();
  const maxTokens = Math.max(1, Math.min(16384, Number(dom.pgMaxTokens.value || 256)));
  const useStream = Boolean(dom.pgStreamToggle.checked);

  if (!model || !prompt) {
    return;
  }

  if (state.pgAbort) {
    state.pgAbort.abort();
  }
  const controller = new AbortController();
  state.pgAbort = controller;

  const messages = [];
  if (systemPrompt) {
    messages.push({ role: "system", content: systemPrompt });
  }
  messages.push({ role: "user", content: prompt });

  dom.pgRunBtn.disabled = true;
  dom.pgStopBtn.disabled = false;
  dom.pgResponseBox.className = "pg-response-surface";
  dom.pgResponseBox.textContent = useStream ? "Waiting for first token chunk..." : "Running request...";
  dom.pgTimingLabel.textContent = "TTFT: ... | Total: ...";

  const t0 = performance.now();
  let ttftMs = null;
  let assembled = "";

  try {
    const resp = await fetch("/v1/chat/completions", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        model,
        messages,
        max_tokens: maxTokens,
        stream: useStream,
      }),
      signal: controller.signal,
    });

    renderRoutingHeaders(resp.headers, model, resp.ok);

    if (!resp.ok) {
      const errText = await resp.text();
      let msg = `HTTP ${resp.status}`;
      try {
        const parsedErr = JSON.parse(errText);
        msg = parsedErr?.error?.message || msg;
      } catch (_ignore) {
        if (errText) msg = errText;
      }
      dom.pgResponseBox.className = "pg-response-surface is-error";
      dom.pgResponseBox.textContent = msg;
      dom.pgTimingLabel.textContent = `TTFT: - | Total: ${formatMs(performance.now() - t0)}`;
      return;
    }

    if (!useStream) {
      const data = await resp.json();
      const totalMs = performance.now() - t0;
      const content = data?.choices?.[0]?.message?.content;
      dom.pgResponseBox.textContent = content || JSON.stringify(data, null, 2);
      dom.pgTimingLabel.textContent = `TTFT: ${formatMs(totalMs)} | Total: ${formatMs(totalMs)}`;
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buf = "";
    let dataLines = [];

    const flushFrame = () => {
      if (!dataLines.length) {
        return;
      }
      const raw = dataLines.join("\n").trim();
      dataLines = [];
      if (!raw || raw === "[DONE]") {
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

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split(/\r\n|\n|\r/);
      buf = lines.pop() || "";
      for (const line of lines) {
        if (line === "") {
          flushFrame();
        } else if (line.startsWith("data:")) {
          let payload = line.slice(5);
          if (payload.startsWith(" ")) {
            payload = payload.slice(1);
          }
          dataLines.push(payload);
        }
      }
    }
    flushFrame();
    const totalMs = performance.now() - t0;
    if (!assembled) {
      dom.pgResponseBox.textContent = "(Upstream completed with empty visible text chunk; try increasing Max Tokens.)";
    }
    dom.pgTimingLabel.textContent = `TTFT: ${formatMs(ttftMs)} | Total: ${formatMs(totalMs)}`;
  } catch (err) {
    if (err && err.name === "AbortError") {
      dom.pgResponseBox.textContent = `${assembled}\n\n[Aborted by user]`.trim();
    } else {
      dom.pgResponseBox.className = "pg-response-surface is-error";
      dom.pgResponseBox.textContent = `Request failed: ${err?.message || String(err)}`;
    }
  } finally {
    dom.pgRunBtn.disabled = false;
    dom.pgStopBtn.disabled = true;
    state.pgAbort = null;
    refreshDashboardData({ silent: true });
  }
}

function resetPlaygroundOutput() {
  dom.pgResponseBox.className = "pg-response-surface";
  dom.pgResponseBox.textContent = READY_PROMPT_TEXT;
  dom.pgTimingLabel.textContent = "TTFT: - | Total: -";
  clearNode(dom.pgRoutingHeaders);
  dom.pgRoutingHeaders.appendChild(el("span", "badge-pill", "No request sent yet"));
}

function bindEvents() {
  dom.navAuthToggle.addEventListener("click", () => {
    const isHidden = dom.authDrawer.hidden;
    dom.authDrawer.hidden = !isHidden;
    dom.navAuthToggle.setAttribute("aria-expanded", String(isHidden));
    if (!dom.authDrawer.hidden) {
      dom.gatewayKeyInput.focus();
    }
  });

  if (dom.toggleKeyVisibility) {
    dom.toggleKeyVisibility.addEventListener("click", () => {
      const showing = dom.gatewayKeyInput.type === "text";
      dom.gatewayKeyInput.type = showing ? "password" : "text";
      dom.toggleKeyVisibility.textContent = showing ? "Show" : "Hide";
      dom.toggleKeyVisibility.setAttribute("aria-pressed", String(!showing));
      dom.toggleKeyVisibility.setAttribute("aria-label", showing ? "Show gateway API key" : "Hide gateway API key");
    });
  }

  dom.authForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    connectWithKey(dom.gatewayKeyInput.value);
  });

  dom.refreshNowBtn.addEventListener("click", () => {
    refreshDashboardData({ forceCatalog: state.role === "admin" });
  });

  dom.disconnectBtn.addEventListener("click", () => {
    disconnectKey();
  });

  dom.providerGrid.addEventListener("click", (ev) => {
    const tile = ev.target.closest("button.provider-tile[data-provider]");
    if (tile && dom.providerGrid.contains(tile)) {
      onSelectProviderFilter(tile.dataset.provider);
    }
  });

  dom.providerFilterPills.addEventListener("click", (ev) => {
    const pill = ev.target.closest("button.filter-chip[data-filter-provider]");
    if (pill && dom.providerFilterPills.contains(pill)) {
      state.providerFilter = pill.dataset.filterProvider || "all";
      state.page = 1;
      renderProvidersAndFilterPills();
      renderCatalogTable();
    }
  });

  dom.catalogSearch.addEventListener("input", () => {
    state.searchQuery = dom.catalogSearch.value;
    state.page = 1;
    renderCatalogTable();
  });

  dom.catalogSearch.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && dom.catalogSearch.value) {
      ev.preventDefault();
      dom.catalogSearch.value = "";
      state.searchQuery = "";
      state.page = 1;
      renderCatalogTable();
    }
  });

  if (dom.catalogSearchClear) {
    dom.catalogSearchClear.addEventListener("click", () => {
      dom.catalogSearch.value = "";
      state.searchQuery = "";
      state.page = 1;
      renderCatalogTable();
      dom.catalogSearch.focus();
    });
  }

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) {
      return;
    }
    const target = ev.target;
    const tag = target && target.tagName ? target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select" || (target && target.isContentEditable)) {
      return;
    }
    ev.preventDefault();
    dom.catalogSearch.focus();
    dom.catalogSearch.select();
  });

  dom.toggleActiveOnly.addEventListener("click", () => {
    state.activeOnly = !state.activeOnly;
    dom.toggleActiveOnly.setAttribute("aria-pressed", String(state.activeOnly));
    state.page = 1;
    renderCatalogTable();
  });

  dom.adminRefreshBtn.addEventListener("click", () => {
    refreshDashboardData({ forceCatalog: true });
  });

  dom.prevPageBtn.addEventListener("click", () => {
    if (state.page > 1) {
      state.page -= 1;
      renderCatalogTable();
    }
  });

  dom.nextPageBtn.addEventListener("click", () => {
    state.page += 1;
    renderCatalogTable();
  });

  document.querySelectorAll(".code-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".code-tab").forEach((other) => {
        other.classList.remove("is-active");
        other.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      state.snippetLang = tab.dataset.snippetLang || "langchain";
      dom.sdkSnippetCode.textContent = buildSnippet(state.selectedModel, state.snippetLang);
    });
  });

  dom.copySnippetBtn.addEventListener("click", async () => {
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

  dom.sendToPlaygroundBtn.addEventListener("click", () => {
    if (state.selectedModel) {
      selectModelForPlayground(state.selectedModel);
    }
  });

  dom.pgForm.addEventListener("submit", runPlaygroundRequest);
  dom.pgStopBtn.addEventListener("click", () => {
    if (state.pgAbort) {
      state.pgAbort.abort();
    }
  });

  if (dom.pgClearBtn) {
    dom.pgClearBtn.addEventListener("click", resetPlaygroundOutput);
  }

  dom.eventsPauseBtn.addEventListener("click", () => {
    state.eventsPaused = !state.eventsPaused;
    dom.eventsPauseBtn.setAttribute("aria-pressed", String(state.eventsPaused));
    dom.eventsPauseBtn.textContent = state.eventsPaused ? "Resume Feed" : "Pause Feed";
    updateEventsSseBadge();
  });

  dom.eventsClearBtn.addEventListener("click", () => {
    state.events = [];
    renderEventsTable();
  });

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
      if (dom.tokenShortPresets) {
        dom.tokenShortPresets.hidden = lifetime !== "short";
      }
      if (dom.tokenLongPresets) {
        dom.tokenLongPresets.hidden = lifetime !== "long";
      }
      const activePresetGroup = lifetime === "short" ? dom.tokenShortPresets : dom.tokenLongPresets;
      const selectedPreset = activePresetGroup ? activePresetGroup.querySelector("button.is-selected[data-ttl-seconds]") : null;
      if (selectedPreset) {
        const raw = selectedPreset.dataset.ttlSeconds;
        state.tokenTtlSeconds = raw === "" || raw === undefined ? null : Number(raw);
      } else {
        state.tokenTtlSeconds = lifetime === "short" ? 3600 : null;
      }
    });
  }

  const bindPresetGroup = (groupEl) => {
    if (!groupEl) {
      return;
    }
    groupEl.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-ttl-seconds]");
      if (!btn || !groupEl.contains(btn)) {
        return;
      }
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

  if (dom.tokenRoleGroup) {
    dom.tokenRoleGroup.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-token-role]");
      if (!btn || !dom.tokenRoleGroup.contains(btn)) {
        return;
      }
      const role = btn.dataset.tokenRole === "admin" ? "admin" : "inference";
      state.tokenRole = role;
      dom.tokenRoleGroup.querySelectorAll("button[data-token-role]").forEach((other) => {
        const selected = other === btn;
        other.classList.toggle("is-selected", selected);
        other.setAttribute("aria-pressed", String(selected));
      });
    });
  }

  if (dom.tokenCreateForm) {
    dom.tokenCreateForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!state.connected || state.role !== "admin") {
        setTokenFormFeedback(TOKENS_ADMIN_NOTICE_TEXT, "is-error");
        return;
      }
      const name = (dom.tokenNameInput?.value || "").trim();
      if (!name) {
        setTokenFormFeedback("Enter a token name before creating a token.", "is-error");
        if (dom.tokenNameInput) {
          dom.tokenNameInput.focus();
        }
        return;
      }
      if (dom.tokenCreateBtn) {
        dom.tokenCreateBtn.disabled = true;
      }
      setTokenFormFeedback("Minting API token...");
      try {
        const res = await apiJson("/v1/tokens", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            lifetime: state.tokenLifetime,
            ttl_seconds: state.tokenTtlSeconds,
            role: state.tokenRole,
          }),
        });
        if (!res.ok || !res.data || !res.data.token) {
          setTokenFormFeedback(res.data?.error?.message || `Failed to create token (HTTP ${res.status}).`, "is-error");
          return;
        }
        state.lastCreatedSecret = res.data.token;
        if (dom.tokenSecretReveal) {
          dom.tokenSecretReveal.hidden = false;
        }
        if (dom.tokenSecretValue) {
          dom.tokenSecretValue.textContent = res.data.token;
        }
        if (dom.tokenRevealMeta) {
          const expLabel = formatTokenExpiry(res.data);
          dom.tokenRevealMeta.textContent = `${res.data.name || name} (${res.data.role || state.tokenRole} | ${res.data.lifetime || state.tokenLifetime} | ${expLabel}). Copy this secret before dismissing; only its SHA-256 digest is stored in SQLite.`;
        }
        if (dom.tokenNameInput) {
          dom.tokenNameInput.value = "";
        }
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
  }

  if (dom.tokensTbody) {
    dom.tokensTbody.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button.token-revoke-btn[data-token-id]");
      if (!btn || !dom.tokensTbody.contains(btn) || btn.disabled) {
        return;
      }
      if (!state.connected || state.role !== "admin") {
        setTokenFormFeedback(TOKENS_ADMIN_NOTICE_TEXT, "is-error");
        return;
      }
      const tokenId = btn.dataset.tokenId;
      if (!tokenId) {
        return;
      }
      btn.disabled = true;
      try {
        const res = await apiJson(`/v1/tokens/${encodeURIComponent(tokenId)}`, {
          method: "DELETE",
        });
        if (!res.ok) {
          setTokenFormFeedback(res.data?.error?.message || `Failed to revoke token (HTTP ${res.status}).`, "is-error");
          btn.disabled = false;
          return;
        }
        setTokenFormFeedback(`Revoked token ${tokenId}.`, "is-ok");
        await loadTokens();
      } catch (err) {
        setTokenFormFeedback(`Failed to revoke token: ${err?.message || String(err)}`, "is-error");
        btn.disabled = false;
      }
    });
  }

  if (dom.tokenCopySecretBtn) {
    dom.tokenCopySecretBtn.addEventListener("click", async () => {
      const secret = state.lastCreatedSecret || dom.tokenSecretValue?.textContent || "";
      if (!secret) {
        return;
      }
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
  }

  if (dom.tokenUseSessionBtn) {
    dom.tokenUseSessionBtn.addEventListener("click", async () => {
      if (!state.lastCreatedSecret) {
        return;
      }
      const secret = state.lastCreatedSecret;
      if (dom.gatewayKeyInput) {
        dom.gatewayKeyInput.value = secret;
      }
      clearTokenReveal();
      await connectWithKey(secret);
    });
  }

  if (dom.tokenDismissSecretBtn) {
    dom.tokenDismissSecretBtn.addEventListener("click", () => {
      clearTokenReveal();
    });
  }

  if (dom.tokensRefreshBtn) {
    dom.tokensRefreshBtn.addEventListener("click", () => {
      loadTokens();
    });
  }
}

function init() {
  bindEvents();
  updateNavStatus();
  renderProvidersAndFilterPills();
  renderInspector(null);

  const savedKey = sessionStorage.getItem(SESSION_KEY_STORAGE);
  if (savedKey) {
    dom.gatewayKeyInput.value = savedKey;
    connectWithKey(savedKey);
  }
}

init();
