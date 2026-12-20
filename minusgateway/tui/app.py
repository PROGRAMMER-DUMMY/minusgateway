"""Textual 8.2.7 observability dashboard for minusgateway."""

from __future__ import annotations

import asyncio
import os
from collections import deque
from pathlib import Path
from typing import Any

from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.filter import Monochrome, NoColor
from textual.geometry import Size
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.widgets import DataTable, Footer, Input, Label, Sparkline, Static

from minusgateway.tui.client import GatewayTuiClient
from minusgateway.tui.state import (
    AccountSlotRow,
    EventRow,
    LatencyStats,
    ModelPoolRow,
    TuiSnapshot,
    event_row_from_dict,
    filter_account_slots,
    filter_events,
    filter_model_pools,
    format_circuit_badge,
    format_compact_number,
    format_connection_badge,
    format_cooldown,
    format_ms,
    format_quota_triplet,
    format_uptime,
    tick_cooldowns,
    truncate_cell_width,
)

MIN_WIDTH = 72
MIN_HEIGHT = 18
WIDE_WIDTH = 110
MAX_EVENTS = 200
RESIZE_DEBOUNCE_SECONDS = 0.05

POOL_COLUMNS: tuple[tuple[str, str, int], ...] = (
    ("Model", "model", 28),
    ("Prov", "providers", 10),
    ("RPM (u/l/r)", "rpm", 13),
    ("TPM (u/l/r)", "tpm", 18),
    ("RPD (u/l/r)", "rpd", 15),
    ("Tok", "tokens", 7),
    ("InFl", "inflight", 5),
    ("Circuit", "circuit", 12),
    ("CD", "cooldown", 10),
)

SLOT_COLUMNS: tuple[tuple[str, str, int], ...] = (
    ("Slot", "slot", 12),
    ("Model", "model", 24),
    ("RPM (u/l/r)", "rpm", 13),
    ("TPM (u/l/r)", "tpm", 16),
    ("RPD (u/l/r)", "rpd", 14),
    ("Tok", "tokens", 7),
    ("InFl", "inflight", 5),
    ("Circuit", "circuit", 12),
    ("CD", "cooldown", 15),
)

EVENT_COLUMNS: tuple[tuple[str, str, int], ...] = (
    ("Time", "time", 9),
    ("Event", "event", 17),
    ("Prov", "provider", 9),
    ("Slot", "slot", 12),
    ("Model", "model", 24),
    ("St", "status", 4),
    ("Detail", "detail", 18),
)


class HelpModal(ModalScreen[None]):
    """Modal overlay listing keyboard shortcuts and non-color status badges."""

    BINDINGS = [
        Binding("escape", "dismiss_help", "Close"),
        Binding("question_mark", "dismiss_help", "Close", key_display="?"),
        Binding("q", "dismiss_help", "Close"),
        Binding("enter", "dismiss_help", "Close"),
    ]

    def compose(self) -> ComposeResult:
        help_lines = "\n".join(
            [
                "Keybindings:",
                "  1 / 2 / 3   Switch or focus Pools / Slots / Events",
                "  j / k       Move cursor down / up in active table",
                "  a           Toggle smart active view vs all rows",
                "  p           Pause / resume live event stream updates",
                "  /           Filter models, slots, providers, or events",
                "  r           Manual refresh / retry live connection",
                "  ?           Toggle this help modal",
                "  q           Quit dashboard",
                "",
                "Status Badges (non-color safe):",
                "  [*] LIVE        Connected to /health, /v1/quotas, /v1/events",
                "  [o] OFFLINE     SQLite read-only fallback (RAM metrics = n/a)",
                "  [!] RETRYING    Gateway unreachable, awaiting reconnect",
                "  [OK] CLOSED     Circuit healthy",
                "  [~] HALF        Circuit half-open probe active",
                "  [X] OPEN        Circuit open / cooling down",
            ]
        )
        with Vertical(id="help-dialog"):
            yield Label("minusgateway Dashboard Help", id="help-title", markup=False)
            yield Static(help_lines, id="help-body", markup=False)

    def action_dismiss_help(self) -> None:
        self.dismiss(None)


class MinusGatewayTuiApp(App[None]):
    """Responsive Textual dashboard with live polling, SSE feed, and SQLite RO fallback."""

    CSS_PATH = str(Path(__file__).resolve().parent / "styles" / "dashboard.tcss")
    TITLE = "minusgateway"

    BINDINGS = [
        Binding("1", "view_pools", "Pools"),
        Binding("2", "view_slots", "Slots"),
        Binding("3", "view_events", "Events"),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("a", "toggle_show_all", "All/Active"),
        Binding("p", "toggle_pause_events", "Pause"),
        Binding("slash", "open_filter", "Filter", key_display="/"),
        Binding("r", "manual_refresh", "Refresh"),
        Binding("question_mark", "toggle_help", "Help", key_display="?"),
        Binding("q", "quit", "Quit"),
    ]

    active_view: reactive[str] = reactive("pools")
    show_all: reactive[bool] = reactive(False)
    events_paused: reactive[bool] = reactive(False)
    filter_query: reactive[str] = reactive("")
    selected_model: reactive[str | None] = reactive(None)
    is_too_small: reactive[bool] = reactive(False)
    is_compact: reactive[bool] = reactive(False)

    def __init__(
        self,
        client: GatewayTuiClient,
        *,
        refresh_interval: float = 1.0,
        initial_offline: bool = False,
        no_color: bool = False,
        enable_sse: bool = True,
        initial_filter: str = "",
        driver_class: Any = None,
    ) -> None:
        super().__init__(driver_class=driver_class)
        self.client = client
        self.refresh_interval = max(0.2, float(refresh_interval))
        self.initial_offline = initial_offline
        self.enable_sse = enable_sse
        self.no_color = bool(no_color or os.environ.get("NO_COLOR"))
        if initial_filter.strip():
            self.filter_query = initial_filter.strip()

        if self.no_color:
            has_no_color = any(isinstance(flt, (NoColor, Monochrome)) for flt in self._filters)
            if not has_no_color:
                self._filters.append(NoColor() if self.native_ansi_color else Monochrome())

        initial_mode = "OFFLINE (SQLite RO)" if initial_offline else "RETRYING"
        self._snapshot = TuiSnapshot(mode=initial_mode, base_url=client.base_url)
        self._event_buffer: deque[EventRow] = deque(maxlen=MAX_EVENTS)
        self._pending_paused_events: deque[EventRow] = deque(maxlen=MAX_EVENTS)
        self._seen_event_seq_ids: set[int] = set()
        self._table_row_cache: dict[str, dict[str, list[str]]] = {
            "pools-table": {},
            "slots-table": {},
            "events-table": {},
        }
        self._resize_timer: Timer | None = None
        self._poll_timer: Timer | None = None
        self._cooldown_timer: Timer | None = None
        self._sse_started: bool = False

    @property
    def current_snapshot(self) -> TuiSnapshot:
        """Expose latest snapshot for programmatic inspection."""
        return self._snapshot

    def compose(self) -> ComposeResult:
        with Container(id="min-size-overlay", classes="hidden"):
            yield Static(
                "Terminal too small. Minimum required: 72x18.\nResize window or press q to quit.",
                id="min-size-box",
                markup=False,
            )

        with Vertical(id="main-workspace"):
            yield Static("[!] RETRYING | connecting...", id="status-bar", markup=False)
            yield Static("", id="degraded-banner", classes="hidden", markup=False)
            with Container(id="filter-bar", classes="hidden"):
                yield Input(
                    placeholder="Filter models, providers, slots, or events (Enter keep / Esc clear)...",
                    id="filter-input",
                )
            yield Static(
                "[1] Pools  [2] Slots  [3] Events",
                id="tab-bar",
                classes="hidden",
                markup=False,
            )
            with Container(id="body-grid"):
                with Vertical(id="left-pane"):
                    with Vertical(id="pools-section", classes="section-card"):
                        yield Static("Model Pools", id="pools-title", classes="section-title", markup=False)
                        yield DataTable(id="pools-table", cursor_type="row")
                    with Vertical(id="latency-panel"):
                        yield Static("Latency & TTFT", id="latency-title", classes="section-title", markup=False)
                        with Horizontal(classes="sparkline-row"):
                            yield Label("TTFT ms:", classes="spark-label", markup=False)
                            yield Sparkline([], id="ttft-sparkline", classes="spark-widget")
                        with Horizontal(classes="sparkline-row"):
                            yield Label("Lat ms:", classes="spark-label", markup=False)
                            yield Sparkline([], id="latency-sparkline", classes="spark-widget")
                        yield Static("TTFT: n/a  |  Latency: n/a", id="latency-caption", markup=False)
                with Vertical(id="right-pane"):
                    with Vertical(id="slots-section", classes="section-card"):
                        yield Static("Account Slots", id="slots-title", classes="section-title", markup=False)
                        yield DataTable(id="slots-table", cursor_type="row")
                    with Vertical(id="events-section", classes="section-card"):
                        yield Static("Live Event Feed", id="events-title", classes="section-title", markup=False)
                        yield DataTable(id="events-table", cursor_type="row")
            yield Footer()

    def on_mount(self) -> None:
        self._init_tables()
        self._apply_layout_for_size(self.size)

        if self.filter_query:
            filter_bar = self.query_one("#filter-bar", Container)
            filter_input = self.query_one("#filter-input", Input)
            filter_input.value = self.filter_query
            filter_bar.remove_class("hidden")

        if self.initial_offline and self.client.sqlite_path is not None:
            self._snapshot = self.client._offline_fallback()
            self._sync_ui_from_snapshot()

        self._poll_once()
        self._poll_timer = self.set_interval(self.refresh_interval, self._poll_once)
        self._cooldown_timer = self.set_interval(1.0, self._on_cooldown_tick)

        if self.enable_sse and not self.client.force_offline:
            self._sse_started = True
            self._consume_sse_events()

        self.query_one("#pools-table", DataTable).focus()

    async def on_unmount(self) -> None:
        if self._resize_timer is not None:
            self._resize_timer.stop()
        if self._poll_timer is not None:
            self._poll_timer.stop()
        if self._cooldown_timer is not None:
            self._cooldown_timer.stop()
        await self.client.aclose()

    def _init_tables(self) -> None:
        specs = (
            ("pools-table", POOL_COLUMNS),
            ("slots-table", SLOT_COLUMNS),
            ("events-table", EVENT_COLUMNS),
        )
        for table_id, columns in specs:
            table = self.query_one(f"#{table_id}", DataTable)
            table.zebra_stripes = True
            for label, key, width in columns:
                table.add_column(label, width=width, key=key)

    def on_resize(self, event: events.Resize) -> None:
        if self._resize_timer is not None:
            self._resize_timer.stop()
        self._resize_timer = self.set_timer(RESIZE_DEBOUNCE_SECONDS, self._handle_debounced_resize)

    def _handle_debounced_resize(self) -> None:
        self._resize_timer = None
        self._apply_layout_for_size(self.size)

    def _apply_layout_for_size(self, size: Size) -> None:
        too_small = size.width < MIN_WIDTH or size.height < MIN_HEIGHT
        compact = (not too_small) and (size.width < WIDE_WIDTH)

        self.is_too_small = too_small
        self.is_compact = compact

        min_overlay = self.query_one("#min-size-overlay", Container)
        min_box = self.query_one("#min-size-box", Static)
        workspace = self.query_one("#main-workspace", Vertical)
        tab_bar = self.query_one("#tab-bar", Static)

        if too_small:
            min_box.update(
                f"Terminal too small ({size.width}x{size.height}).\n"
                f"Minimum required: {MIN_WIDTH}x{MIN_HEIGHT}.\n"
                "Resize terminal or press q to quit."
            )
            min_overlay.remove_class("hidden")
            workspace.add_class("hidden")
            return

        min_overlay.add_class("hidden")
        workspace.remove_class("hidden")

        if compact:
            workspace.remove_class("layout-wide")
            workspace.add_class("layout-compact")
            tab_bar.remove_class("hidden")
        else:
            workspace.remove_class("layout-compact")
            workspace.add_class("layout-wide")
            tab_bar.add_class("hidden")

        self._apply_view_visibility()

    def _apply_view_visibility(self) -> None:
        left_pane = self.query_one("#left-pane", Vertical)
        right_pane = self.query_one("#right-pane", Vertical)
        slots_section = self.query_one("#slots-section", Vertical)
        events_section = self.query_one("#events-section", Vertical)
        tab_bar = self.query_one("#tab-bar", Static)

        if not self.is_compact:
            left_pane.remove_class("hidden")
            right_pane.remove_class("hidden")
            slots_section.remove_class("hidden")
            events_section.remove_class("hidden")
            return

        view = self.active_view
        p_label = "> [1] Pools <" if view == "pools" else "  [1] Pools  "
        s_label = "> [2] Slots <" if view == "slots" else "  [2] Slots  "
        e_label = "> [3] Events <" if view == "events" else "  [3] Events  "
        tab_bar.update(f"{p_label} | {s_label} | {e_label}")

        if view == "pools":
            left_pane.remove_class("hidden")
            right_pane.add_class("hidden")
        elif view == "slots":
            left_pane.add_class("hidden")
            right_pane.remove_class("hidden")
            slots_section.remove_class("hidden")
            events_section.add_class("hidden")
        else:
            left_pane.add_class("hidden")
            right_pane.remove_class("hidden")
            slots_section.add_class("hidden")
            events_section.remove_class("hidden")

    @work(exclusive=True, exit_on_error=False)
    async def _poll_once(self) -> None:
        snapshot = await self.client.fetch_snapshot()
        self._snapshot = snapshot
        if snapshot.events and not self._event_buffer:
            for ev in snapshot.events[-MAX_EVENTS:]:
                self._append_event(self._event_buffer, ev)
        if snapshot.mode == "LIVE" and self.enable_sse and not self.client.force_offline and not self._sse_started:
            self._sse_started = True
            self._consume_sse_events()
        self._sync_ui_from_snapshot()

    def _append_event(self, target: deque[EventRow], ev: EventRow) -> bool:
        if ev.seq_id > 0:
            if ev.seq_id in self._seen_event_seq_ids:
                return False
            self._seen_event_seq_ids.add(ev.seq_id)
        target.append(ev)
        return True

    @work(exclusive=True, exit_on_error=False)
    async def _consume_sse_events(self) -> None:
        backoff = 1.0
        while True:
            try:
                async for raw_ev in self.client.stream_events(
                    last_event_id=self.client.last_event_id,
                    follow=True,
                ):
                    backoff = 1.0
                    ev_row = event_row_from_dict(raw_ev)
                    if self.events_paused:
                        self._append_event(self._pending_paused_events, ev_row)
                    else:
                        if self._append_event(self._event_buffer, ev_row):
                            self._sync_events_table()
                            self._update_section_titles()
            except asyncio.CancelledError:
                return
            except Exception:
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2.0)

    def _on_cooldown_tick(self) -> None:
        self._snapshot = tick_cooldowns(self._snapshot, 1.0)
        self._sync_pools_table()
        self._sync_slots_table()

    def _sync_ui_from_snapshot(self) -> None:
        self._update_status_bar()
        self._update_degraded_banner()
        self._sync_pools_table()
        self._sync_slots_table()
        self._update_latency_panel()
        self._sync_events_table()
        self._update_section_titles()

    def _update_status_bar(self) -> None:
        snap = self._snapshot
        badge = format_connection_badge(snap.mode)
        models_count = snap.catalog_model_count if snap.catalog_model_count is not None else len(snap.model_pools)
        req_str = str(snap.requests_total) if snap.requests_total is not None else "n/a"
        fail_str = str(snap.failovers_total) if snap.failovers_total is not None else "n/a"
        inflight_str = str(snap.active_requests) if snap.active_requests is not None else "n/a"
        flags: list[str] = ["[ALL]" if self.show_all else "[ACTIVE]"]
        if self.events_paused:
            flags.append("[PAUSED]")
        if self.filter_query.strip():
            flags.append(f"[/{truncate_cell_width(self.filter_query.strip(), 14)}]")

        line = (
            f"{badge} | {truncate_cell_width(snap.base_url or 'local', 28)} | "
            f"up {format_uptime(snap.uptime_seconds)} | models {models_count} | "
            f"req {req_str} | fail {fail_str} | inflight {inflight_str} | "
            f"{' '.join(flags)}"
        )
        self.query_one("#status-bar", Static).update(line)

    def _update_degraded_banner(self) -> None:
        banner = self.query_one("#degraded-banner", Static)
        if not self._snapshot.degraded_providers:
            banner.add_class("hidden")
            banner.update("")
            return
        parts = [f"{item.provider} ({item.reason})" for item in self._snapshot.degraded_providers]
        banner.update(f"[!] Degraded: {'; '.join(parts)}")
        banner.remove_class("hidden")

    def _update_section_titles(self) -> None:
        has_search = bool(self.filter_query.strip())
        mode_tag = "SEARCH" if has_search else ("ALL" if self.show_all else "ACTIVE")
        pools_table = self.query_one("#pools-table", DataTable)
        slots_table = self.query_one("#slots-table", DataTable)
        events_table = self.query_one("#events-table", DataTable)

        self.query_one("#pools-title", Static).update(
            f"Model Pools [{mode_tag}] ({pools_table.row_count})"
        )
        sel_note = f" | {truncate_cell_width(self.selected_model, 24)}" if (self.selected_model and not self.show_all and not has_search) else ""
        self.query_one("#slots-title", Static).update(
            f"Account Slots [{mode_tag}{sel_note}] ({slots_table.row_count})"
        )
        paused_note = f" [PAUSED +{len(self._pending_paused_events)}]" if self.events_paused else ""
        self.query_one("#events-title", Static).update(
            f"Live Event Feed{paused_note} ({events_table.row_count}/{MAX_EVENTS})"
        )

    def _pool_cells(self, row: ModelPoolRow) -> list[str]:
        return [
            truncate_cell_width(row.model, 28),
            truncate_cell_width(",".join(row.providers) or "-", 10),
            format_quota_triplet(row.rpm_used, row.rpm_limit, row.rpm_remaining),
            format_quota_triplet(row.tpm_used, row.tpm_limit, row.tpm_remaining, compact=True),
            format_quota_triplet(row.rpd_used, row.rpd_limit, row.rpd_remaining),
            format_compact_number(row.daily_tokens_used),
            "n/a" if row.in_flight is None else str(row.in_flight),
            format_circuit_badge(row.circuit_state),
            format_cooldown(row.cooldown_seconds),
        ]

    def _slot_cells(self, row: AccountSlotRow) -> list[str]:
        return [
            truncate_cell_width(row.slot_id, 12),
            truncate_cell_width(row.model, 24),
            format_quota_triplet(row.rpm_used, row.rpm_limit, row.rpm_remaining),
            format_quota_triplet(row.tpm_used, row.tpm_limit, row.tpm_remaining, compact=True),
            format_quota_triplet(row.rpd_used, row.rpd_limit, row.rpd_remaining),
            format_compact_number(row.daily_tokens_used),
            "n/a" if row.in_flight is None else str(row.in_flight),
            format_circuit_badge(row.circuit_state),
            format_cooldown(row.cooldown_seconds, row.cooldown_reason),
        ]

    def _event_cells(self, ev: EventRow) -> list[str]:
        if ev.cooldown_seconds is not None and ev.cooldown_seconds > 0:
            detail = f"cd {format_cooldown(ev.cooldown_seconds)}"
        elif ev.latency_ms is not None:
            detail = f"lat {format_ms(ev.latency_ms)}"
        elif ev.ttft_ms is not None:
            detail = f"ttft {format_ms(ev.ttft_ms)}"
        elif ev.reason:
            detail = ev.reason
        else:
            detail = ev.circuit_state or "-"

        return [
            ev.timestamp_str,
            truncate_cell_width(ev.event_type, 17),
            truncate_cell_width(ev.provider or "-", 9),
            truncate_cell_width(ev.account_id or "-", 12),
            truncate_cell_width(ev.model or "-", 24),
            str(ev.status_code) if ev.status_code else "-",
            truncate_cell_width(detail, 18),
        ]

    def _diff_sync_table(
        self,
        table_id: str,
        column_keys: list[str],
        desired_rows: list[tuple[str, list[str]]],
    ) -> None:
        """Update DataTable rows in place via update_cell(..., update_width=False) without clearing."""
        table = self.query_one(f"#{table_id}", DataTable)
        cache = self._table_row_cache[table_id]

        selected_row_key: str | None = None
        if table.row_count > 0 and 0 <= table.cursor_row < table.row_count:
            ordered = list(table.rows.keys())
            if table.cursor_row < len(ordered):
                selected_row_key = ordered[table.cursor_row].value

        desired_keys = [key for key, _ in desired_rows]
        desired_set = set(desired_keys)
        existing_keys = [rk.value for rk in table.rows.keys() if rk.value is not None]

        for rk_val in existing_keys:
            if rk_val not in desired_set:
                table.remove_row(rk_val)
                cache.pop(rk_val, None)

        remaining_keys = [rk.value for rk in table.rows.keys() if rk.value is not None]
        if remaining_keys != [k for k in desired_keys if k in set(remaining_keys)]:
            for rk_val in remaining_keys:
                table.remove_row(rk_val)
                cache.pop(rk_val, None)

        for row_key, cells in desired_rows:
            if row_key not in table.rows:
                table.add_row(*cells, key=row_key)
                cache[row_key] = list(cells)
                continue

            previous = cache.get(row_key)
            if previous is None or len(previous) != len(cells):
                for col_key, cell_val in zip(column_keys, cells):
                    table.update_cell(row_key, col_key, cell_val, update_width=False)
                cache[row_key] = list(cells)
                continue

            for col_key, new_val, old_val in zip(column_keys, cells, previous):
                if new_val != old_val:
                    table.update_cell(row_key, col_key, new_val, update_width=False)
            cache[row_key] = list(cells)

        if selected_row_key is not None and selected_row_key in table.rows:
            restored_idx = table.get_row_index(selected_row_key)
            if restored_idx != table.cursor_row:
                table.move_cursor(row=restored_idx, animate=False, scroll=False)

    def _sync_pools_table(self) -> None:
        pools = filter_model_pools(
            self._snapshot,
            show_all=self.show_all,
            query=self.filter_query,
        )
        desired = [(row.model, self._pool_cells(row)) for row in pools]
        col_keys = [col[1] for col in POOL_COLUMNS]
        self._diff_sync_table("pools-table", col_keys, desired)

        if self.selected_model is None and pools:
            self.selected_model = pools[0].model
        elif self.selected_model is not None and pools and self.selected_model not in {p.model for p in pools}:
            self.selected_model = pools[0].model

    def _sync_slots_table(self) -> None:
        slots = filter_account_slots(
            self._snapshot,
            show_all=self.show_all,
            selected_model=self.selected_model,
            query=self.filter_query,
        )
        desired = [(f"{row.slot_id}::{row.model}", self._slot_cells(row)) for row in slots]
        col_keys = [col[1] for col in SLOT_COLUMNS]
        self._diff_sync_table("slots-table", col_keys, desired)

    def _sync_events_table(self) -> None:
        events_list = list(self._event_buffer)
        if not events_list and self._snapshot.events:
            events_list = list(self._snapshot.events[-MAX_EVENTS:])
        filtered = filter_events(events_list, query=self.filter_query)
        latest_first = list(reversed(filtered[-MAX_EVENTS:]))
        desired = [
            (
                f"ev::{ev.seq_id}" if ev.seq_id > 0 else f"ev::{ev.seq_id}::{ev.ts}::{idx}",
                self._event_cells(ev),
            )
            for idx, ev in enumerate(latest_first)
        ]
        col_keys = [col[1] for col in EVENT_COLUMNS]
        self._diff_sync_table("events-table", col_keys, desired)

    def _resolve_latency_stats(self) -> LatencyStats | None:
        latencies = self._snapshot.latencies
        if not latencies:
            return None
        if self.selected_model and self.selected_model in latencies:
            selected_stats = latencies[self.selected_model]
            if selected_stats.latency_samples or selected_stats.ttft_samples:
                return selected_stats
        for stats in latencies.values():
            if stats.latency_samples or stats.ttft_samples:
                return stats
        if self.selected_model and self.selected_model in latencies:
            return latencies[self.selected_model]
        return next(iter(latencies.values()))

    def _update_latency_panel(self) -> None:
        ttft_spark = self.query_one("#ttft-sparkline", Sparkline)
        lat_spark = self.query_one("#latency-sparkline", Sparkline)
        caption = self.query_one("#latency-caption", Static)
        title = self.query_one("#latency-title", Static)

        stats = self._resolve_latency_stats()
        if stats is None or (not stats.ttft_samples and not stats.latency_samples):
            ttft_spark.data = []
            lat_spark.data = []
            title.update("Latency & TTFT")
            caption.update("TTFT p50/p95/last: n/a  |  Latency p50/p95/last: n/a (no samples)")
            return

        ttft_spark.data = list(stats.ttft_samples)
        lat_spark.data = list(stats.latency_samples)
        title.update(f"Latency & TTFT ({truncate_cell_width(stats.model, 30)})")
        caption.update(
            f"TTFT p50 {format_ms(stats.ttft_p50_ms)} / p95 {format_ms(stats.ttft_p95_ms)} / "
            f"last {format_ms(stats.ttft_last_ms)}  |  "
            f"Lat p50 {format_ms(stats.latency_p50_ms)} / p95 {format_ms(stats.latency_p95_ms)} / "
            f"last {format_ms(stats.latency_last_ms)}"
        )

    def _active_table(self) -> DataTable:
        if isinstance(self.focused, DataTable):
            return self.focused
        if self.active_view == "slots":
            return self.query_one("#slots-table", DataTable)
        if self.active_view == "events":
            return self.query_one("#events-table", DataTable)
        return self.query_one("#pools-table", DataTable)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "pools-table" or event.row_key.value is None:
            return
        if event.row_key.value != self.selected_model:
            self.selected_model = str(event.row_key.value)
            self._sync_slots_table()
            self._update_latency_panel()
            self._update_section_titles()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "filter-input":
            return
        self.filter_query = event.value
        self._sync_ui_from_snapshot()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "filter-input":
            return
        if not self.filter_query.strip():
            self.query_one("#filter-bar", Container).add_class("hidden")
        self._active_table().focus()

    def on_key(self, event: events.Key) -> None:
        if isinstance(self.screen, ModalScreen):
            return
        if event.key == "escape":
            filter_bar = self.query_one("#filter-bar", Container)
            filter_input = self.query_one("#filter-input", Input)
            if not filter_bar.has_class("hidden") or self.filter_query:
                filter_input.value = ""
                self.filter_query = ""
                filter_bar.add_class("hidden")
                self._sync_ui_from_snapshot()
                self._active_table().focus()
                event.stop()

    def _input_is_focused(self) -> bool:
        return isinstance(self.focused, Input)

    def action_view_pools(self) -> None:
        if self._input_is_focused():
            return
        self.active_view = "pools"
        self._apply_view_visibility()
        self.query_one("#pools-table", DataTable).focus()

    def action_view_slots(self) -> None:
        if self._input_is_focused():
            return
        self.active_view = "slots"
        self._apply_view_visibility()
        self.query_one("#slots-table", DataTable).focus()

    def action_view_events(self) -> None:
        if self._input_is_focused():
            return
        self.active_view = "events"
        self._apply_view_visibility()
        self.query_one("#events-table", DataTable).focus()

    def action_cursor_down(self) -> None:
        if self._input_is_focused():
            return
        self._active_table().action_cursor_down()

    def action_cursor_up(self) -> None:
        if self._input_is_focused():
            return
        self._active_table().action_cursor_up()

    def action_toggle_show_all(self) -> None:
        if self._input_is_focused():
            return
        self.show_all = not self.show_all
        self._sync_ui_from_snapshot()

    def action_toggle_pause_events(self) -> None:
        if self._input_is_focused():
            return
        self.events_paused = not self.events_paused
        if not self.events_paused and self._pending_paused_events:
            while self._pending_paused_events:
                self._event_buffer.append(self._pending_paused_events.popleft())
            self._sync_events_table()
        self._update_status_bar()
        self._update_section_titles()

    def action_open_filter(self) -> None:
        if self._input_is_focused():
            return
        filter_bar = self.query_one("#filter-bar", Container)
        filter_input = self.query_one("#filter-input", Input)
        filter_bar.remove_class("hidden")
        filter_input.focus()

    def action_manual_refresh(self) -> None:
        if self._input_is_focused():
            return
        self._poll_once()

    def action_toggle_help(self) -> None:
        if self._input_is_focused():
            return
        if isinstance(self.screen, HelpModal):
            self.screen.dismiss(None)
            return
        self.push_screen(HelpModal())
