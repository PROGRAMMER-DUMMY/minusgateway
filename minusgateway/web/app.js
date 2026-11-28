const SESSION_KEY_STORAGE = "minusgateway_api_key";
const PAGE_SIZE = 10;
const MAX_EVENTS = 150;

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
  searchQuery: "",
  providerFilter: "all",
  activeOnly: false,
  selectedModel: "",
  snippetLang: "langchain",
  page: 1,
  pollTimer: null,
  sseAbort: null,
  pgAbort: null,
};

const dom = {
  versionBadge: document.getElementById("version-badge"),
  navStatusPill: document.getElementById("nav-status-pill"),
  navStatusLabel: document.getElementById("nav-status-label"),
  navAuthToggle: document.getElementById("nav-auth-toggle"),
  authDrawer: document.getElementById("auth-drawer"),
  authForm: document.getElementById("auth-form"),
  gatewayKeyInput: document.getElementById("gateway-key-input"),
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
  pgTimingLabel: document.getElementById("pg-timing-label"),
  pgResponseBox: document.getElementById("pg-response-box"),
  eventsPauseBtn: document.getElementById("events-pause-btn"),
  eventsClearBtn: document.getElementById("events-clear-btn"),
  eventsTbody: document.getElementById("events-tbody"),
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

function updateNavStatus() {
  const glyphEl = dom.navStatusPill.querySelector(".status-glyph");
  dom.navStatusPill.classList.remove("is-live", "is-warn", "is-error");
  if (!state.connected) {
    if (glyphEl) {
      glyphEl.textContent = "[o]";
    }
    dom.navStatusLabel.textContent = "Not Connected";
    dom.navAuthToggle.textContent = "Connect Key";
    dom.refreshNowBtn.hidden = true;
    dom.disconnectBtn.hidden = true;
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
  if (state.sseAbort) {
    state.sseAbort.abort();
    state.sseAbort = null;
  }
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
  clearNode(dom.degradedBanner);
  const degraded = state.health?.degraded_providers || state.quotas?.degraded_providers || [];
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

  clearNode(dom.providerGrid);
  for (const slug of slugsToRender) {
    const meta = getProviderInfo(slug);
    const keyCount = providerCounts[slug] || 0;
    const modelCount = catalogByProvider[slug] || 0;
    const degraded = degradedMap[slug];
    const isSelected = state.providerFilter === slug;

    const card = el("button", `card-tile provider-tile${isSelected ? " is-selected" : ""}`);
    card.type = "button";
    card.setAttribute("aria-pressed", String(isSelected));
    card.dataset.provider = slug;

    const top = el("div", "provider-tile-top");
    top.appendChild(el("span", `app-icon-chip ${meta.chipClass}`, meta.chip));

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
    top.appendChild(el("span", badgeClass, badgeText));
    card.appendChild(top);
    card.appendChild(el("h3", "heading-sm", meta.label));
    card.appendChild(el("p", "body-sm muted-copy", degraded ? degraded.reason : meta.desc));

    const stats = el("div", "provider-tile-stats");
    stats.appendChild(el("span", "", `${modelCount} models`));
    stats.appendChild(el("span", "mono-copy", slug));
    card.appendChild(stats);

    card.addEventListener("click", () => {
      state.providerFilter = state.providerFilter === slug ? "all" : slug;
      state.page = 1;
      renderProvidersAndFilterPills();
      renderCatalogTable();
      const target = document.getElementById("catalog");
      if (target && state.providerFilter !== "all") {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });

    dom.providerGrid.appendChild(card);
  }

  clearNode(dom.providerFilterPills);
  const allBtn = el(
    "button",
    `filter-chip${state.providerFilter === "all" ? " is-selected" : ""}`,
    `All Providers (${state.catalogModels.length})`
  );
  allBtn.type = "button";
  allBtn.setAttribute("aria-pressed", String(state.providerFilter === "all"));
  allBtn.addEventListener("click", () => {
    state.providerFilter = "all";
    state.page = 1;
    renderProvidersAndFilterPills();
    renderCatalogTable();
  });
  dom.providerFilterPills.appendChild(allBtn);

  for (const slug of orderedSlugs) {
    const count = catalogByProvider[slug] || 0;
    const isSel = state.providerFilter === slug;
    const btn = el("button", `filter-chip${isSel ? " is-selected" : ""}`, `${slug} (${count})`);
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(isSel));
    btn.addEventListener("click", () => {
      state.providerFilter = slug;
      state.page = 1;
      renderProvidersAndFilterPills();
      renderCatalogTable();
    });
    dom.providerFilterPills.appendChild(btn);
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

function renderCatalogTable() {
  const rows = buildMergedModelRows();
  const needle = state.searchQuery.trim().toLowerCase();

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

  clearNode(dom.catalogTbody);
  if (!state.connected) {
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "Connect your gateway API key above to inspect live models and quota capacity."), {
        colSpan: 5,
      })
    );
    dom.catalogTbody.appendChild(tr);
  } else if (!pageItems.length) {
    const tr = el("tr");
    tr.appendChild(
      Object.assign(el("td", "empty-cell", "No models matched the current search or provider filter."), {
        colSpan: 5,
      })
    );
    dom.catalogTbody.appendChild(tr);
  } else {
    if (!state.selectedModel || !filtered.some((r) => r.id === state.selectedModel)) {
      state.selectedModel = pageItems[0].id;
    }

    for (const row of pageItems) {
      const isSelected = state.selectedModel === row.id;
      const tr = el("tr", isSelected ? "is-row-selected" : "");
      const idCell = el("td", "model-id-cell model-id-truncate", row.id);
      idCell.title = row.id;
      tr.appendChild(idCell);
      tr.appendChild(el("td", "nowrap-cell", row.providers.join(", ")));

      const quotaTd = el("td", "nowrap-cell");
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
        quotaTd.appendChild(meter);
      } else {
        quotaTd.appendChild(el("span", "muted-copy", state.role === "admin" ? "-" : "Admin only"));
      }
      tr.appendChild(quotaTd);

      tr.appendChild(el("td", "mono-copy nowrap-cell", formatMs(row.ttftP50)));

      const cbInfo = circuitBadgeInfo(row.circuit, row.cooldown);
      const cbTd = el("td", "nowrap-cell");
      cbTd.appendChild(el("span", cbInfo.cls, cbInfo.text));
      tr.appendChild(cbTd);

      tr.addEventListener("dblclick", () => {
        selectModelForPlayground(row.id);
      });

      tr.addEventListener("click", () => {
        state.selectedModel = row.id;
        renderCatalogTable();
        renderInspector(row);
      });

      dom.catalogTbody.appendChild(tr);
    }

    const activeRow = filtered.find((r) => r.id === state.selectedModel) || pageItems[0];
    renderInspector(activeRow);
  }

  dom.catalogCountLabel.textContent = `${filtered.length} matching models (of ${rows.length})`;
  dom.pageIndicator.textContent = `Page ${state.page} / ${totalPages}`;
  dom.prevPageBtn.disabled = state.page <= 1;
  dom.nextPageBtn.disabled = state.page >= totalPages;

  clearNode(dom.pgModelDatalist);
  for (const row of rows.slice(0, 300)) {
    const opt = document.createElement("option");
    opt.value = row.id;
    dom.pgModelDatalist.appendChild(opt);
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
  if (!row) {
    dom.inspectorTitle.textContent = "Select a Model";
    dom.inspectorMeta.textContent = "Click any row to inspect pooled keys and SDK snippets.";
    clearNode(dom.inspectorSlots);
    dom.sdkSnippetCode.textContent = buildSnippet("models/gemini-2.5-flash-lite", state.snippetLang);
    return;
  }

  dom.inspectorTitle.textContent = row.id;
  const ctxWin = row.metadata?.context_window ? ` | Context ${compactNumber(row.metadata.context_window)}` : "";
  const taskNote = row.metadata?.task ? ` | ${row.metadata.task}` : "";
  dom.inspectorMeta.textContent = `Providers: ${row.providers.join(", ")}${ctxWin}${taskNote}`;

  clearNode(dom.inspectorSlots);
  if (!row.slots.length) {
    const emptyMsg = el(
      "p",
      "body-sm muted-copy",
      state.role === "admin"
        ? "No individual key telemetry recorded for this model yet."
        : "Slot breakdown requires an admin gateway key."
    );
    dom.inspectorSlots.appendChild(emptyMsg);
  } else {
    for (const slot of row.slots) {
      const card = el("div", "slot-mini-card");
      const top = el("div", "slot-mini-top");
      top.appendChild(el("strong", "mono-copy", `${slot.id} (${slot.maskedKey})`));
      const cb = circuitBadgeInfo(slot.circuit, slot.cooldown);
      top.appendChild(el("span", cb.cls, cb.text));
      card.appendChild(top);

      const metrics = el("div", "slot-mini-metrics");
      metrics.appendChild(el("span", "", `RPM: ${slot.rpmUsed}/${slot.rpmLimit}`));
      metrics.appendChild(el("span", "", `RPD: ${slot.rpdUsed}/${slot.rpdLimit}`));
      metrics.appendChild(el("span", "", `Tokens: ${compactNumber(slot.dailyTokens)}`));
      if (slot.inFlight > 0) {
        metrics.appendChild(el("span", "", `InFlight: ${slot.inFlight}`));
      }
      card.appendChild(metrics);
      dom.inspectorSlots.appendChild(card);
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

async function consumeEventStream() {
  if (!state.connected || state.role !== "admin" || !state.apiKey) {
    return;
  }
  if (state.sseAbort) {
    state.sseAbort.abort();
  }
  const controller = new AbortController();
  state.sseAbort = controller;

  const headers = authHeaders({ Accept: "text/event-stream" });
  if (state.lastEventId !== null) {
    headers["Last-Event-ID"] = String(state.lastEventId);
  }

  try {
    const resp = await fetch("/v1/events?tail=30&follow=true", {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    if (!resp.ok || !resp.body) {
      return;
    }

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
      return;
    }
  }
}

async function refreshDashboardData({ forceCatalog = false } = {}) {
  if (!state.apiKey) {
    return false;
  }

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

  const quotasRes = await apiJson("/v1/quotas");
  const isAdmin = quotasRes.ok && quotasRes.data && Array.isArray(quotasRes.data.accounts);

  state.health = healthRes.data;
  state.catalogModels = Array.isArray(modelsRes.data?.data) ? modelsRes.data.data : [];
  state.quotas = isAdmin ? quotasRes.data : null;

  setConnectedState(true, isAdmin ? "admin" : "client");
  setAuthFeedback(
    isAdmin
      ? `Connected (admin role). Loaded ${state.catalogModels.length} live catalog models.`
      : `Connected (client role). Loaded ${state.catalogModels.length} models (quota telemetry requires admin key).`,
    "is-ok"
  );

  dom.adminRefreshBtn.disabled = !isAdmin;
  renderKpis();
  renderDegradedBanner();
  renderProvidersAndFilterPills();
  renderCatalogTable();
  return true;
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
    refreshDashboardData();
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
  dom.gatewayKeyInput.value = "";
  setConnectedState(false, null);
  setAuthFeedback("Disconnected. Enter a key to reconnect.");
  renderKpis();
  renderDegradedBanner();
  renderProvidersAndFilterPills();
  renderCatalogTable();
  renderEventsTable();
}

function renderRoutingHeaders(headers, modelUsed) {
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
    dom.pgRoutingHeaders.appendChild(el("span", "badge-pill", "Completed"));
    return;
  }
  for (const label of items) {
    dom.pgRoutingHeaders.appendChild(el("span", "badge-pill badge-ok", label));
  }
}

async function runPlaygroundRequest(ev) {
  ev.preventDefault();
  if (!state.connected || !state.apiKey) {
    dom.pgResponseBox.className = "pg-response-surface is-error";
    dom.pgResponseBox.textContent = "Connect your GATEWAY_API_KEY first before sending a Playground request.";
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

    renderRoutingHeaders(resp.headers, model);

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
    refreshDashboardData();
  }
}

function bindEvents() {
  dom.navAuthToggle.addEventListener("click", () => {
    const isHidden = dom.authDrawer.hidden;
    dom.authDrawer.hidden = !isHidden;
    dom.navAuthToggle.setAttribute("aria-expanded", String(!isHidden ? "false" : "true"));
    if (!dom.authDrawer.hidden) {
      dom.gatewayKeyInput.focus();
    }
  });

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

  dom.catalogSearch.addEventListener("input", () => {
    state.searchQuery = dom.catalogSearch.value;
    state.page = 1;
    renderCatalogTable();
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
      const orig = dom.copySnippetBtn.textContent;
      dom.copySnippetBtn.textContent = "Copied!";
      setTimeout(() => {
        dom.copySnippetBtn.textContent = orig;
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

  dom.eventsPauseBtn.addEventListener("click", () => {
    state.eventsPaused = !state.eventsPaused;
    dom.eventsPauseBtn.setAttribute("aria-pressed", String(state.eventsPaused));
    dom.eventsPauseBtn.textContent = state.eventsPaused ? "Resume Feed" : "Pause Feed";
  });

  dom.eventsClearBtn.addEventListener("click", () => {
    state.events = [];
    renderEventsTable();
  });
}

function init() {
  bindEvents();
  renderProvidersAndFilterPills();
  renderInspector(null);

  const savedKey = sessionStorage.getItem(SESSION_KEY_STORAGE);
  if (savedKey) {
    dom.gatewayKeyInput.value = savedKey;
    connectWithKey(savedKey);
  }
}

init();
