from __future__ import annotations

import json
import platform
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd
import plotly.express as px
import streamlit as st

from wifi_core.analytics import quality_status, summarize_dataframe
from wifi_core.auth import check_login, is_auth_enabled, set_local_password
from wifi_core.collector import collect_sample
from wifi_core.database import clear_data, fetch_alerts, fetch_measurements, init_db
from wifi_core.expert import (
    calculate_quality_score,
    compare_scenarios,
    find_problem_periods,
    generate_recommendations,
    location_quality_table,
    predict_degradation,
)
from wifi_core.reports import make_full_report, summary_to_text
from wifi_core.safe_device_admin import (
    READ_ONLY_NOTICE,
    discover_devices,
    export_inventory_csv,
    fetch_audit_log,
    fetch_inventory,
    init_safe_admin_db,
    inventory_summary,
    recommendations_for_inventory,
    update_device_metadata,
    upsert_devices,
)
from wifi_core.parental_control import (
    SAFETY_NOTICE as PARENTAL_CONTROL_NOTICE,
    RouterControlConfig,
    apply_parental_action,
    fetch_control_actions,
    fetch_parental_devices,
    init_parental_control_db,
    parental_recommendations,
    upsert_parental_profile,
)
from wifi_core.website_filter import (
    SAFETY_NOTICE as SITE_FILTER_NOTICE,
    RouterSiteFilterConfig,
    apply_site_filter_action,
    delete_site_rule,
    export_dnsmasq_rules,
    export_hosts_rules,
    export_router_policy_json,
    fetch_site_filter_audit,
    fetch_site_rules,
    init_site_filter_db,
    site_filter_recommendations,
    upsert_site_rule,
)


st.set_page_config(
    page_title="Wi-Fi Monitor",
    page_icon="📶",
    layout="wide",
    initial_sidebar_state="expanded",
)

APP_TITLE = "📶 Wi-Fi Monitor"
DEFAULT_DB = "data/wifi_monitor.db"
DEFAULT_REPORT_DIR = "report"


def is_probably_cloud_environment() -> bool:
    """Detect environments like Streamlit Cloud where there is no local Wi-Fi adapter."""
    return platform.system().lower() == "linux" and not shutil.which("iw") and not shutil.which("nmcli")


class MonitorController:
    def __init__(self) -> None:
        self.thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.running = False
        self.started_at: Optional[float] = None
        self.last_message = "Мониторинг не запущен"
        self.last_error = ""
        self.samples_done = 0

    def start(self, params: Dict[str, Any]) -> bool:
        with self.lock:
            if self.running:
                return False
            self.stop_event.clear()
            self.running = True
            self.started_at = time.time()
            self.last_message = "Мониторинг запущен"
            self.last_error = ""
            self.samples_done = 0
            self.thread = threading.Thread(target=self._loop, args=(params,), daemon=True)
            self.thread.start()
            return True

    def stop(self) -> None:
        self.stop_event.set()
        with self.lock:
            self.running = False
            self.last_message = "Остановка мониторинга запрошена"

    def _set_message(self, message: str, error: str = "") -> None:
        with self.lock:
            self.last_message = message
            self.last_error = error

    def status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "running": self.running,
                "started_at": self.started_at,
                "last_message": self.last_message,
                "last_error": self.last_error,
                "samples_done": self.samples_done,
            }

    def _loop(self, params: Dict[str, Any]) -> None:
        interval_seconds = max(10, int(float(params.get("interval_minutes", 10)) * 60))
        duration_seconds = max(0, int(float(params.get("duration_hours", 24)) * 3600))
        started = time.time()
        db_path = params["db_path"]

        try:
            while not self.stop_event.is_set():
                if duration_seconds and time.time() - started >= duration_seconds:
                    self._set_message("Мониторинг завершен по длительности")
                    break

                try:
                    measurement = collect_sample(
                        db_path=db_path,
                        skip_speed_check=params.get("skip_speed_check", False),
                        skip_upload=params.get("skip_upload", False),
                        yandex_timeout=int(params.get("yandex_timeout", 240)),
                        yandex_headless=params.get("yandex_headless", True),
                        yandex_url=params.get("yandex_url", ""),
                        thresholds=params.get("thresholds", {}),
                        router_mode=params.get("router_mode", "disabled"),
                        router_url=params.get("router_url", ""),
                        router_token=params.get("router_token", ""),
                        router_username=params.get("router_username", ""),
                        router_password=params.get("router_password", ""),
                        notify_desktop=params.get("notify_desktop", False),
                        demo_mode=params.get("demo_mode", False),
                        location=params.get("location", ""),
                        scenario=params.get("scenario", ""),
                    )
                    with self.lock:
                        self.samples_done += 1
                    self._set_message(
                        f"Измерение сохранено: {measurement.timestamp}, download={measurement.download_mbps}, upload={measurement.upload_mbps}, ping={measurement.ping_ms}"
                    )
                except Exception as exc:
                    self._set_message("Ошибка при измерении", str(exc))

                for _ in range(interval_seconds):
                    if self.stop_event.is_set():
                        break
                    time.sleep(1)
        finally:
            with self.lock:
                self.running = False
                if self.stop_event.is_set():
                    self.last_message = "Мониторинг остановлен"


@st.cache_resource
def get_controller() -> MonitorController:
    return MonitorController()


def auth_gate() -> bool:
    if not is_auth_enabled():
        return True
    if st.session_state.get("authenticated"):
        return True
    st.title("Вход в Wi-Fi Monitor")
    with st.form("login_form"):
        password = st.text_input("Пароль", type="password")
        submitted = st.form_submit_button("Войти")
    if submitted:
        if check_login(password):
            st.session_state["authenticated"] = True
            st.rerun()
        else:
            st.error("Неверный пароль")
    return False


def sidebar_config() -> Dict[str, Any]:
    st.sidebar.header("Настройки мониторинга")
    db_path = st.sidebar.text_input("SQLite база", DEFAULT_DB)
    report_dir = st.sidebar.text_input("Папка отчета", DEFAULT_REPORT_DIR)
    interval_minutes = st.sidebar.number_input("Интервал измерений, минут", min_value=0.2, max_value=1440.0, value=10.0, step=1.0)
    duration_hours = st.sidebar.number_input("Длительность, часов", min_value=0.0, max_value=168.0, value=24.0, step=1.0)

    cloud_detected = is_probably_cloud_environment()
    demo_mode = st.sidebar.checkbox(
        "Облачный демо-режим",
        value=cloud_detected,
        help="Включите для Streamlit Cloud/VPS. В облаке нет Wi‑Fi-адаптера пользователя, поэтому реальные локальные измерения заменяются демонстрационными данными.",
    )
    if cloud_detected and demo_mode:
        st.sidebar.info("Обнаружена облачная Linux-среда без iw/nmcli. Реальная диагностика Wi‑Fi доступна только при локальном запуске, поэтому включен демо-режим.")

    st.sidebar.subheader("Яндекс Интернетометр")
    skip_speed_check = st.sidebar.checkbox("Не запускать проверку скорости", value=False)
    skip_upload = False
    yandex_url = st.sidebar.text_input("URL Интернетометра", value="https://yandex.com/internet", help="Если этот адрес не открывается в вашей сети, можно указать https://yandex.ru/internet/ или другой рабочий адрес.")
    yandex_timeout = st.sidebar.number_input("Timeout Интернетометра, секунд", min_value=60, max_value=900, value=240, step=10)
    yandex_headless = st.sidebar.checkbox("Headless-режим браузера", value=True, help="Если Яндекс не возвращает результат, отключите этот режим: откроется обычное окно Chromium.")

    st.sidebar.subheader("Пороги качества")
    thresholds = {
        "alert_on_disconnect": st.sidebar.checkbox("Уведомлять при отключении", value=True),
        "min_download_mbps": st.sidebar.number_input("Минимальный Download, Mbps", min_value=0.0, value=10.0, step=1.0),
        "min_upload_mbps": st.sidebar.number_input("Минимальный Upload, Mbps", min_value=0.0, value=3.0, step=1.0),
        "max_ping_ms": st.sidebar.number_input("Максимальный Ping, ms", min_value=0.0, value=100.0, step=5.0),
        "min_signal_percent": st.sidebar.number_input("Минимальный сигнал, %", min_value=0.0, max_value=100.0, value=45.0, step=5.0),
    }
    notify_desktop = st.sidebar.checkbox("Показывать системные уведомления", value=False)

    st.sidebar.subheader("Аналитика")
    location = st.sidebar.text_input(
        "Зона измерения",
        value="",
        help="Например: Комната 1, кухня, коридор. Используется для карты покрытия Wi‑Fi.",
    )
    scenario = st.sidebar.text_input(
        "Сценарий",
        value="",
        help="Например: До переноса роутера / После переноса роутера. Используется для сравнения.",
    )

    st.sidebar.subheader("Клиенты роутера")
    router_mode = st.sidebar.selectbox(
        "Метод подсчета клиентов",
        options=["disabled", "arp", "http-json"],
        format_func=lambda x: {
            "disabled": "Выключено",
            "arp": "ARP-кэш устройства",
            "http-json": "HTTP JSON API роутера",
        }.get(x, x),
    )
    router_url = st.sidebar.text_input("URL API роутера", value="", disabled=router_mode != "http-json")
    router_token = st.sidebar.text_input("Bearer token", value="", type="password", disabled=router_mode != "http-json")
    router_username = st.sidebar.text_input("Логин", value="", disabled=router_mode != "http-json")
    router_password = st.sidebar.text_input("Пароль", value="", type="password", disabled=router_mode != "http-json")

    st.sidebar.subheader("Родительский контроль")
    parental_dry_run = st.sidebar.checkbox(
        "Безопасный режим DRY-RUN",
        value=True,
        help="Если включено, действия pause/resume только записываются в журнал и не отправляются на роутер.",
    )
    parental_base_url = st.sidebar.text_input(
        "Base URL роутера для управления",
        value="",
        help="Например: http://192.168.1.1. Разрешены только локальные/private адреса.",
    )
    parental_pause_path = st.sidebar.text_input("Endpoint pause", value="/api/parental-control/pause")
    parental_resume_path = st.sidebar.text_input("Endpoint resume", value="/api/parental-control/resume")
    parental_token = st.sidebar.text_input("Token управления", value="", type="password")
    parental_username = st.sidebar.text_input("Логин управления", value="")
    parental_password = st.sidebar.text_input("Пароль управления", value="", type="password")

    st.sidebar.subheader("Фильтр сайтов")
    site_filter_dry_run = st.sidebar.checkbox(
        "Фильтр сайтов: DRY-RUN",
        value=True,
        help="Если включено, правила сайтов сохраняются и журналируются, но не отправляются на роутер.",
    )
    site_filter_base_url = st.sidebar.text_input(
        "Base URL роутера/DNS-фильтра",
        value="",
        help="Например: http://192.168.1.1 или http://pi.hole. Разрешены только локальные/private адреса.",
    )
    site_filter_block_path = st.sidebar.text_input("Endpoint block site", value="/api/parental-control/sites/block")
    site_filter_unblock_path = st.sidebar.text_input("Endpoint unblock site", value="/api/parental-control/sites/unblock")
    site_filter_sync_path = st.sidebar.text_input("Endpoint sync site rules", value="/api/parental-control/sites/sync")
    site_filter_token = st.sidebar.text_input("Token фильтра сайтов", value="", type="password")
    site_filter_username = st.sidebar.text_input("Логин фильтра сайтов", value="")
    site_filter_password = st.sidebar.text_input("Пароль фильтра сайтов", value="", type="password")

    return {
        "db_path": db_path,
        "report_dir": report_dir,
        "interval_minutes": interval_minutes,
        "duration_hours": duration_hours,
        "demo_mode": demo_mode,
        "skip_speed_check": skip_speed_check,
        "skip_upload": skip_upload,
        "yandex_url": yandex_url,
        "yandex_timeout": yandex_timeout,
        "yandex_headless": yandex_headless,
        "thresholds": thresholds,
        "notify_desktop": notify_desktop,
        "location": location,
        "scenario": scenario,
        "router_mode": router_mode,
        "router_url": router_url,
        "router_token": router_token,
        "router_username": router_username,
        "router_password": router_password,
        "parental_dry_run": parental_dry_run,
        "parental_base_url": parental_base_url,
        "parental_pause_path": parental_pause_path,
        "parental_resume_path": parental_resume_path,
        "parental_token": parental_token,
        "parental_username": parental_username,
        "parental_password": parental_password,
        "site_filter_dry_run": site_filter_dry_run,
        "site_filter_base_url": site_filter_base_url,
        "site_filter_block_path": site_filter_block_path,
        "site_filter_unblock_path": site_filter_unblock_path,
        "site_filter_sync_path": site_filter_sync_path,
        "site_filter_token": site_filter_token,
        "site_filter_username": site_filter_username,
        "site_filter_password": site_filter_password,
    }


def kpi_row(summary: Dict[str, Any], df: Optional[pd.DataFrame] = None) -> None:
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    stats = summary.get("stats", {})
    c1.metric("Измерений", summary.get("measurements", 0))
    c2.metric("Доступность", f"{summary.get('availability_percent') or 0}%")
    c3.metric("Средний Download", f"{stats.get('download_mbps', {}).get('avg') or '-'} Mbps")
    c4.metric("Средний Ping", f"{stats.get('ping_ms', {}).get('avg') or '-'} ms")
    c5.metric("Статус", quality_status(summary))
    if df is not None and not df.empty:
        expert_score = calculate_quality_score(df)
        c6.metric("Wi‑Fi Score", f"{expert_score['score']}/100")
    else:
        c6.metric("Wi‑Fi Score", "-")


def draw_chart(df: pd.DataFrame, y_cols: list[str], title: str) -> None:
    available = [col for col in y_cols if col in df.columns and pd.to_numeric(df[col], errors="coerce").notna().any()]
    if not available:
        st.info(f"Нет данных для графика: {title}")
        return
    chart_df = df[["timestamp", *available]].copy()
    fig = px.line(chart_df, x="timestamp", y=available, markers=True, title=title)
    fig.update_layout(legend_title_text="Параметр", xaxis_title="Время")
    st.plotly_chart(fig, use_container_width=True)


def render_download_button(path: Path, label: str, mime: str, key_prefix: str = "report") -> None:
    if path.exists():
        # Streamlit требует уникальный key для одинаковых кнопок загрузки.
        safe_name = path.name.replace(" ", "_").replace(".", "_")
        safe_label = label.replace(" ", "_")
        st.download_button(
            label,
            path.read_bytes(),
            file_name=path.name,
            mime=mime,
            key=f"download_{key_prefix}_{safe_label}_{safe_name}",
        )




def render_safe_devices_tab(db_path: str, config: Dict[str, Any]) -> None:
    init_safe_admin_db(db_path)
    st.subheader("Безопасное администрирование устройств")
    st.info(READ_ONLY_NOTICE)

    st.markdown(
        """
В этой версии отсутствуют функции отключения, блокировки, deauth, изменения MAC-фильтров и любые команды, которые могут повлиять на другие устройства.  
Раздел нужен для **инвентаризации**: увидеть известные устройства, подписать их, отметить доверенные/гостевые/подозрительные и подготовить рекомендации для ручной проверки в панели роутера.
"""
    )

    scan_mode = st.radio(
        "Источник безопасного обнаружения",
        options=["arp", "http-json"],
        format_func=lambda x: "ARP-кэш этого устройства" if x == "arp" else "Только чтение HTTP JSON API роутера",
        horizontal=True,
    )

    c1, c2 = st.columns([1, 2])
    with c1:
        scan_clicked = st.button("🔎 Безопасно обновить список", use_container_width=True)
    with c2:
        st.caption("Сканирование только читает локальный ARP-кэш или делает GET-запрос к API роутера. Оно не меняет сеть.")

    if scan_clicked:
        with st.spinner("Выполняется безопасное чтение списка устройств..."):
            devices, error = discover_devices(
                mode=scan_mode,
                url=config.get("router_url", ""),
                token=config.get("router_token", ""),
                username=config.get("router_username", ""),
                password=config.get("router_password", ""),
            )
            if error:
                st.warning(error)
            saved = upsert_devices(db_path, devices)
            st.success(f"Обновлено устройств в инвентаре: {saved}")
            st.rerun()

    inventory = fetch_inventory(db_path)
    summary = inventory_summary(inventory)
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Всего", summary["total"])
    m2.metric("Доверенные", summary["trusted"])
    m3.metric("Гостевые", summary["guest"])
    m4.metric("Неизвестные", summary["unknown"])
    m5.metric("Подозрительные", summary["suspicious"])

    st.subheader("Инвентарный список")
    if inventory.empty:
        st.info("Инвентарный список пуст. Нажми «Безопасно обновить список».")
    else:
        st.dataframe(inventory, use_container_width=True, hide_index=True)
        csv_path = Path("report/device_inventory.csv")
        if st.button("📤 Экспортировать инвентарный список CSV"):
            export_inventory_csv(db_path, csv_path)
            st.success(f"CSV создан: {csv_path}")
        if csv_path.exists():
            st.download_button(
                "Скачать device_inventory.csv",
                csv_path.read_bytes(),
                file_name="device_inventory.csv",
                mime="text/csv",
                key="download_device_inventory_csv",
            )

    st.subheader("Карточка устройства")
    if inventory.empty:
        st.caption("После обнаружения устройств здесь можно будет подписать устройство и назначить статус.")
    else:
        mac_options = inventory["mac"].tolist()
        selected_mac = st.selectbox("MAC-адрес", mac_options)
        selected = inventory[inventory["mac"] == selected_mac].iloc[0].to_dict()
        with st.form("device_metadata_form"):
            alias = st.text_input("Название устройства", value=str(selected.get("alias") or ""), placeholder="Например: Ноутбук студента")
            owner = st.text_input("Владелец/назначение", value=str(selected.get("owner") or ""), placeholder="Например: мой ноутбук, телефон, гостевое устройство")
            status = st.selectbox(
                "Статус",
                options=["unknown", "trusted", "guest", "suspicious"],
                index=["unknown", "trusted", "guest", "suspicious"].index(str(selected.get("trust_status") or "unknown")),
                format_func=lambda x: {
                    "unknown": "Неизвестное",
                    "trusted": "Доверенное",
                    "guest": "Гостевое",
                    "suspicious": "Подозрительное",
                }[x],
            )
            notes = st.text_area("Заметки", value=str(selected.get("notes") or ""), height=100)
            submitted = st.form_submit_button("Сохранить карточку")
        if submitted:
            update_device_metadata(
                db_path=db_path,
                mac=selected_mac,
                alias=alias,
                owner=owner,
                trust_status=status,
                notes=notes,
            )
            st.success("Карточка устройства сохранена")
            st.rerun()

    st.subheader("Рекомендации администратора")
    for rec in recommendations_for_inventory(inventory):
        st.write(f"• {rec}")

    st.subheader("Журнал безопасного администрирования")
    audit_log = fetch_audit_log(db_path, limit=100)
    if audit_log.empty:
        st.info("Журнал пока пуст.")
    else:
        st.dataframe(audit_log, use_container_width=True, hide_index=True)


def render_parental_control_tab(db_path: str, config: Dict[str, Any]) -> None:
    init_safe_admin_db(db_path)
    init_parental_control_db(db_path)

    st.subheader("Родительский контроль через официальный API роутера")
    st.info(PARENTAL_CONTROL_NOTICE)

    st.markdown(
        """
Этот раздел добавляет **управляемую, безопасную модель родительского контроля**.  
Приложение не отключает клиентов самостоятельно и не отправляет Wi‑Fi-фреймы. Оно может только:

1. отметить твое устройство как **главное / admin**;
2. отметить устройства детей как **child + управляемое**;
3. записывать правила и действия в журнал;
4. при выключенном DRY-RUN отправлять `pause` / `resume` только в официальный локальный API твоего роутера.

Если у роутера нет API, оставь DRY-RUN включенным и используй этот раздел как журнал родительского контроля, а реальные ограничения включай вручную в приложении/панели роутера.
"""
    )

    devices = fetch_parental_devices(db_path)
    if devices.empty:
        st.warning("Сначала обнови список устройств во вкладке «Устройства». После этого здесь появятся профили родительского контроля.")
        return

    st.subheader("Профили устройств")
    st.dataframe(devices, use_container_width=True, hide_index=True)

    mac_options = devices["mac"].tolist()
    selected_mac = st.selectbox("Выбери устройство", mac_options, key="parental_selected_mac")
    selected = devices[devices["mac"] == selected_mac].iloc[0].to_dict()

    with st.form("parental_profile_form"):
        role = st.selectbox(
            "Роль устройства",
            options=["unknown", "admin", "child", "guest"],
            index=["unknown", "admin", "child", "guest"].index(str(selected.get("role") or "unknown")),
            format_func=lambda x: {
                "unknown": "Неизвестное",
                "admin": "Главное / родительское устройство",
                "child": "Детское устройство",
                "guest": "Гостевое устройство",
            }[x],
        )
        managed = st.checkbox("Разрешить управление этим устройством", value=bool(selected.get("managed")))
        is_main_device = st.checkbox("Это мое главное устройство", value=bool(selected.get("is_main_device")))
        bedtime_start = st.text_input("Начало ночного ограничения", value=str(selected.get("bedtime_start") or ""), placeholder="Например: 22:00")
        bedtime_end = st.text_input("Конец ночного ограничения", value=str(selected.get("bedtime_end") or ""), placeholder="Например: 07:00")
        daily_limit_raw = st.number_input(
            "Дневной лимит, минут",
            min_value=0,
            max_value=1440,
            value=int(selected.get("daily_limit_minutes") or 0),
            step=15,
            help="0 означает, что лимит только записан как не задан. Автоматическое применение зависит от API роутера.",
        )
        notes = st.text_area("Заметки родительского контроля", value=str(selected.get("parental_notes") or ""), height=100)
        profile_submitted = st.form_submit_button("Сохранить профиль")

    if profile_submitted:
        if is_main_device and role != "admin":
            st.error("Главное устройство должно иметь роль admin.")
        elif managed and is_main_device:
            st.error("Главное устройство нельзя делать управляемым, чтобы случайно не отключить себя.")
        else:
            upsert_parental_profile(
                db_path=db_path,
                mac=selected_mac,
                role=role,
                managed=managed,
                is_main_device=is_main_device,
                bedtime_start=bedtime_start,
                bedtime_end=bedtime_end,
                daily_limit_minutes=daily_limit_raw if daily_limit_raw else None,
                notes=notes,
            )
            st.success("Профиль родительского контроля сохранен")
            st.rerun()

    st.subheader("Действия")
    dry_run = bool(config.get("parental_dry_run", True))
    if dry_run:
        st.warning("DRY-RUN включен: кнопки ниже только запишут действие в журнал, но не отправят запрос к роутеру.")
    else:
        st.error("DRY-RUN выключен: действия будут отправляться в локальный API роутера. Проверь base URL, endpoint-ы и права доступа.")

    cfg = RouterControlConfig(
        base_url=config.get("parental_base_url", ""),
        token=config.get("parental_token", ""),
        username=config.get("parental_username", ""),
        password=config.get("parental_password", ""),
        pause_path=config.get("parental_pause_path", "/api/parental-control/pause"),
        resume_path=config.get("parental_resume_path", "/api/parental-control/resume"),
        dry_run=dry_run,
    )

    c1, c2, c3 = st.columns(3)
    duration = c1.number_input("Пауза, минут", min_value=5, max_value=1440, value=60, step=5)
    confirm = c2.checkbox("Я подтверждаю, что это мое домашнее устройство/сеть")
    actor = c3.text_input("Кто выполняет действие", value="parent")

    a1, a2 = st.columns(2)
    with a1:
        if st.button("⏸ Поставить интернет на паузу", use_container_width=True, disabled=not confirm):
            ok, message = apply_parental_action(
                db_path=db_path,
                mac=selected_mac,
                action="pause",
                requested_by=actor,
                config=cfg,
                duration_minutes=int(duration),
            )
            if ok:
                st.success(message)
            else:
                st.error(message)
            st.rerun()
    with a2:
        if st.button("▶️ Разрешить интернет обратно", use_container_width=True, disabled=not confirm):
            ok, message = apply_parental_action(
                db_path=db_path,
                mac=selected_mac,
                action="resume",
                requested_by=actor,
                config=cfg,
                duration_minutes=None,
            )
            if ok:
                st.success(message)
            else:
                st.error(message)
            st.rerun()

    st.subheader("Как подключить к роутеру")
    st.code(
        """
POST http://192.168.1.1/api/parental-control/pause
Content-Type: application/json
Authorization: Bearer <token>

{
  "mac": "aa:bb:cc:dd:ee:ff",
  "action": "pause",
  "duration_minutes": 60,
  "source": "wifi-monitor-parental-control"
}
        """.strip(),
        language="http",
    )
    st.caption("У разных роутеров разные API. Если API нет, используй официальное приложение роутера, а здесь веди учет и журнал.")

    st.subheader("Рекомендации")
    for rec in parental_recommendations():
        st.write(f"• {rec}")

    st.subheader("Журнал родительского контроля")
    actions = fetch_control_actions(db_path, limit=200)
    if actions.empty:
        st.info("Действий пока нет.")
    else:
        st.dataframe(actions, use_container_width=True, hide_index=True)

def render_site_filter_tab(db_path: str, config: Dict[str, Any]) -> None:
    init_safe_admin_db(db_path)
    init_parental_control_db(db_path)
    init_site_filter_db(db_path)

    st.subheader("Ограничение доступа к сайтам")
    st.info(SITE_FILTER_NOTICE)

    st.markdown(
        """
Этот раздел нужен для **родительского контроля сайтов**.  
Он хранит правила вида: **устройство ребенка → домен → заблокировать**.

Реальное применение возможно только одним из безопасных способов:

1. через официальный локальный API роутера / DNS-фильтра;
2. через ручной импорт сгенерированных правил в роутер, Pi-hole, AdGuard Home или dnsmasq;
3. через настройку встроенного родительского контроля на самом роутере.

Приложение не перехватывает трафик, не подменяет DNS на чужих устройствах и не выполняет MITM.
"""
    )

    devices = fetch_parental_devices(db_path)
    if devices.empty:
        st.warning("Сначала обнови список устройств во вкладке «Устройства» и создай профили во вкладке «Родительский контроль».")
        return

    child_devices = devices[(devices["role"] == "child") & (devices["managed"].astype(int) == 1)]
    if child_devices.empty:
        st.warning("Нет управляемых детских устройств. Во вкладке «Родительский контроль» назначь устройству роль child и включи «управляемое».")
        st.dataframe(devices, use_container_width=True, hide_index=True)
        return

    def device_label(row: pd.Series) -> str:
        alias = str(row.get("alias") or row.get("hostname") or row.get("owner") or "").strip()
        return f"{row['mac']} — {alias}" if alias else str(row["mac"])

    child_rows = child_devices.to_dict("records")
    labels = [device_label(pd.Series(row)) for row in child_rows]
    selected_label = st.selectbox("Детское устройство", labels, key="site_filter_selected_device")
    selected_row = child_rows[labels.index(selected_label)]
    selected_mac = str(selected_row["mac"])

    st.caption(f"Выбрано устройство: `{selected_mac}`")

    with st.form("site_filter_rule_form"):
        st.write("### Добавить или обновить правило")
        domain = st.text_input(
            "Домен сайта",
            placeholder="Например: youtube.com, tiktok.com, instagram.com",
            help="Можно вставить полный URL — приложение возьмет домен. Например https://youtube.com/watch?v=...",
        )
        enabled = st.checkbox("Правило активно", value=True)
        c1, c2 = st.columns(2)
        schedule_start = c1.text_input("Начало ограничения", placeholder="Например: 20:00")
        schedule_end = c2.text_input("Конец ограничения", placeholder="Например: 07:00")
        days = st.text_input("Дни", placeholder="Например: mon,tue,wed,thu,fri или ежедневно")
        notes = st.text_area("Комментарий", placeholder="Например: ограничить соцсети вечером", height=90)
        submitted = st.form_submit_button("Сохранить правило")

    if submitted:
        try:
            rule_id = upsert_site_rule(
                db_path=db_path,
                mac=selected_mac,
                domain=domain,
                enabled=enabled,
                schedule_start=schedule_start,
                schedule_end=schedule_end,
                days=days,
                notes=notes,
            )
            st.success(f"Правило сохранено, ID: {rule_id}")
            st.rerun()
        except Exception as exc:
            st.error(str(exc))

    rules_all = fetch_site_rules(db_path)
    rules_device = fetch_site_rules(db_path, selected_mac)

    st.write("### Правила для выбранного устройства")
    if rules_device.empty:
        st.info("Для выбранного устройства пока нет правил.")
    else:
        st.dataframe(rules_device, use_container_width=True, hide_index=True)

        st.write("### Применить или удалить правило")
        rule_options = {
            f"#{int(row['id'])} — {row['domain']}": row.to_dict()
            for _, row in rules_device.iterrows()
        }
        selected_rule_label = st.selectbox("Правило", list(rule_options.keys()), key="selected_site_rule")
        selected_rule = rule_options[selected_rule_label]

        dry_run = bool(config.get("site_filter_dry_run", True))
        if dry_run:
            st.warning("DRY-RUN включен: действия будут только записаны в журнал, без отправки на роутер.")
        else:
            st.error("DRY-RUN выключен: действия будут отправляться в локальный API роутера/DNS-фильтра.")

        cfg = RouterSiteFilterConfig(
            base_url=config.get("site_filter_base_url", ""),
            token=config.get("site_filter_token", ""),
            username=config.get("site_filter_username", ""),
            password=config.get("site_filter_password", ""),
            block_path=config.get("site_filter_block_path", "/api/parental-control/sites/block"),
            unblock_path=config.get("site_filter_unblock_path", "/api/parental-control/sites/unblock"),
            sync_path=config.get("site_filter_sync_path", "/api/parental-control/sites/sync"),
            dry_run=dry_run,
        )

        c1, c2, c3, c4 = st.columns(4)
        actor = c1.text_input("Кто применяет", value="parent", key="site_filter_actor")
        confirm = c2.checkbox("Подтверждаю, что это моя сеть", key="site_filter_confirm")
        with c3:
            if st.button("🚫 Применить блокировку", use_container_width=True, disabled=not confirm):
                ok, message = apply_site_filter_action(
                    db_path=db_path,
                    mac=selected_mac,
                    domain=str(selected_rule["domain"]),
                    action="block",
                    requested_by=actor,
                    config=cfg,
                )
                if ok:
                    st.success(message)
                else:
                    st.error(message)
                st.rerun()
        with c4:
            if st.button("✅ Снять блокировку", use_container_width=True, disabled=not confirm):
                ok, message = apply_site_filter_action(
                    db_path=db_path,
                    mac=selected_mac,
                    domain=str(selected_rule["domain"]),
                    action="unblock",
                    requested_by=actor,
                    config=cfg,
                )
                if ok:
                    st.success(message)
                else:
                    st.error(message)
                st.rerun()

        delete_confirm = st.checkbox("Я хочу удалить выбранное правило из базы", key="delete_site_rule_confirm")
        if st.button("🗑 Удалить правило", disabled=not delete_confirm):
            delete_site_rule(db_path, int(selected_rule["id"]))
            st.success("Правило удалено")
            st.rerun()

    st.write("### Все правила фильтра сайтов")
    if rules_all.empty:
        st.info("Правил пока нет.")
    else:
        st.dataframe(rules_all, use_container_width=True, hide_index=True)

        dnsmasq_text = export_dnsmasq_rules(rules_all)
        hosts_text = export_hosts_rules(rules_all)
        router_json = export_router_policy_json(rules_all)

        b1, b2, b3 = st.columns(3)
        b1.download_button(
            "Скачать dnsmasq rules",
            dnsmasq_text.encode("utf-8"),
            file_name="wifi_monitor_site_block_dnsmasq.conf",
            mime="text/plain",
            key="download_dnsmasq_rules",
        )
        b2.download_button(
            "Скачать hosts rules",
            hosts_text.encode("utf-8"),
            file_name="wifi_monitor_site_block_hosts.txt",
            mime="text/plain",
            key="download_hosts_rules",
        )
        b3.download_button(
            "Скачать router policy JSON",
            router_json.encode("utf-8"),
            file_name="wifi_monitor_site_policy.json",
            mime="application/json",
            key="download_router_policy_json",
        )

        with st.expander("Предпросмотр router policy JSON"):
            st.code(router_json, language="json")

    st.write("### Какой запрос должен принимать роутер")
    st.code(
        """
POST http://192.168.1.1/api/parental-control/sites/block
Content-Type: application/json
Authorization: Bearer <token>

{
  "mac": "aa:bb:cc:dd:ee:ff",
  "domain": "youtube.com",
  "action": "block",
  "source": "wifi-monitor-parental-site-filter"
}
        """.strip(),
        language="http",
    )

    st.write("### Рекомендации")
    for rec in site_filter_recommendations():
        st.write(f"• {rec}")

    st.write("### Журнал фильтра сайтов")
    audit = fetch_site_filter_audit(db_path, limit=200)
    if audit.empty:
        st.info("Журнал пока пуст.")
    else:
        st.dataframe(audit, use_container_width=True, hide_index=True)


def render_expert_tab(df: pd.DataFrame, config: Dict[str, Any]) -> None:
    st.subheader("Wi‑Fi Expert Mode")
    st.caption("Интеллектуальный анализ качества сети: общая оценка, слабое место, рекомендации, проблемные интервалы и простой прогноз ухудшения.")

    if df.empty:
        st.info("Нет данных для экспертного анализа. Сделайте несколько измерений.")
        return

    score = calculate_quality_score(df)
    m1, m2, m3 = st.columns(3)
    m1.metric("Индекс качества", f"{score['score']}/100")
    m2.metric("Статус", score["status"])
    m3.metric("Главная проблема", score["main_problem"])

    components = score.get("components", {})
    if components:
        comp_df = pd.DataFrame([{"Компонент": k, "Оценка": v} for k, v in components.items()])
        fig = px.bar(comp_df, x="Компонент", y="Оценка", title="Из чего складывается Wi‑Fi Quality Score", range_y=[0, 100])
        st.plotly_chart(fig, use_container_width=True)

    st.write("### Автоматические рекомендации")
    for rec in generate_recommendations(df):
        st.write(f"• {rec}")

    st.write("### Прогноз ухудшения")
    prediction = predict_degradation(df)
    st.write(f"**{prediction['risk']}**")
    for message in prediction["messages"]:
        st.write(f"• {message}")

    st.write("### Проблемные интервалы")
    problems = find_problem_periods(df, config.get("thresholds", {}))
    if problems.empty:
        st.success("По текущим порогам проблемные периоды не найдены.")
    else:
        st.dataframe(problems, use_container_width=True, hide_index=True)


def render_coverage_tab(df: pd.DataFrame) -> None:
    st.subheader("Карта покрытия по зонам")
    st.caption("Укажите в боковой панели «Зона измерения» перед тестом: комната, кухня, коридор и т.д. После нескольких измерений система сравнит качество покрытия.")

    table = location_quality_table(df)
    if table.empty:
        st.info("Пока нет измерений с заполненной зоной. Введите зону в боковой панели и сделайте измерения в разных местах.")
        return

    st.dataframe(table, use_container_width=True, hide_index=True)
    fig = px.bar(table, x="Зона", y="Оценка", hover_data=["Средний сигнал, %", "Средний download, Mbps", "Средний ping, ms", "Главная проблема"], title="Сравнение качества Wi‑Fi по зонам", range_y=[0, 100])
    st.plotly_chart(fig, use_container_width=True)

    worst = table.iloc[0]
    best = table.sort_values("Оценка", ascending=False).iloc[0]
    st.info(f"Лучшая зона: {best['Зона']} ({best['Оценка']}/100). Самая слабая зона: {worst['Зона']} ({worst['Оценка']}/100).")


def render_compare_tab(df: pd.DataFrame) -> None:
    st.subheader("Сравнение «до / после»")
    st.caption("Укажите в боковой панели сценарий перед измерением, например «До переноса роутера» и «После переноса роутера».")

    if df.empty or "scenario" not in df.columns:
        st.info("Нет данных для сравнения сценариев.")
        return
    scenarios = sorted([x for x in df["scenario"].fillna("").astype(str).unique().tolist() if x.strip()])
    if len(scenarios) < 2:
        st.info("Нужно минимум два сценария. Например: «До переноса роутера» и «После переноса роутера».")
        return

    c1, c2 = st.columns(2)
    before = c1.selectbox("Сценарий ДО", options=scenarios, index=0)
    after_default = 1 if len(scenarios) > 1 else 0
    after = c2.selectbox("Сценарий ПОСЛЕ", options=scenarios, index=after_default)

    if before == after:
        st.warning("Выберите два разных сценария.")
        return

    result = compare_scenarios(df, before, after)
    if result.get("error"):
        st.error(result["error"])
        return

    m1, m2, m3 = st.columns(3)
    m1.metric("Оценка ДО", f"{result['before_score']['score']}/100")
    m2.metric("Оценка ПОСЛЕ", f"{result['after_score']['score']}/100")
    m3.metric("Изменение", f"{result['score_delta']:+d}")
    st.dataframe(result["metrics"], use_container_width=True, hide_index=True)

    if result["score_delta"] > 0:
        st.success("Качество сети улучшилось. Это удобно показать на защите как практический результат оптимизации.")
    elif result["score_delta"] < 0:
        st.warning("Качество сети стало хуже. Проверьте расположение роутера, помехи и нагрузку.")
    else:
        st.info("Общая оценка не изменилась, но отдельные метрики могли улучшиться или ухудшиться.")


def main() -> None:
    if not auth_gate():
        return

    st.title(APP_TITLE)
    st.caption("Локальное веб-приложение для сбора, анализа, визуализации и отчетности по параметрам Wi‑Fi-сети.")

    config = sidebar_config()
    if config.get("demo_mode"):
        st.warning("Включен облачный демо-режим: приложение показывает работу интерфейса, аналитики, графиков и отчетов на демонстрационных измерениях. Для реального считывания Wi‑Fi запустите проект локально на ноутбуке/ПК с Wi‑Fi-адаптером.")
    db_path = config["db_path"]
    report_dir = config["report_dir"]
    init_db(db_path)
    controller = get_controller()
    status = controller.status()

    with st.container(border=True):
        left, mid, right = st.columns([1.2, 1.2, 2])
        left.write("**Состояние:** " + ("запущен" if status["running"] else "остановлен"))
        mid.write(f"**Измерений за запуск:** {status['samples_done']}")
        right.write(f"**Последнее сообщение:** {status['last_message']}")
        if status.get("last_error"):
            st.error(status["last_error"])

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        if st.button("▶️ Старт мониторинга", use_container_width=True, disabled=status["running"]):
            if controller.start(config):
                st.success("Мониторинг запущен")
            else:
                st.warning("Мониторинг уже запущен")
            st.rerun()
    with col2:
        if st.button("⏹ Стоп", use_container_width=True, disabled=not status["running"]):
            controller.stop()
            st.warning("Остановка запрошена")
            st.rerun()
    with col3:
        if st.button("📍 Одно измерение", use_container_width=True):
            with st.spinner("Выполняется измерение..."):
                measurement = collect_sample(
                    db_path=db_path,
                    skip_speed_check=config["skip_speed_check"],
                    skip_upload=config["skip_upload"],
                    yandex_timeout=int(config["yandex_timeout"]),
                    yandex_headless=config["yandex_headless"],
                    yandex_url=config["yandex_url"],
                    thresholds=config["thresholds"],
                    router_mode=config["router_mode"],
                    router_url=config["router_url"],
                    router_token=config["router_token"],
                    router_username=config["router_username"],
                    router_password=config["router_password"],
                    notify_desktop=config["notify_desktop"],
                    demo_mode=config.get("demo_mode", False),
                    location=config.get("location", ""),
                    scenario=config.get("scenario", ""),
                )
            st.success(f"Измерение сохранено: {measurement.timestamp}")
            st.rerun()
    with col4:
        if st.button("📄 Сгенерировать отчет", use_container_width=True):
            with st.spinner("Создается отчет PDF/HTML/JSON/CSV..."):
                paths = make_full_report(db_path, report_dir)
            st.success(f"Отчет создан: {Path(report_dir).resolve()}")
            st.session_state["last_report_paths"] = {k: str(v) for k, v in paths.items()}

    df = fetch_measurements(db_path)
    summary = summarize_dataframe(df)

    tab_dashboard, tab_expert, tab_coverage, tab_compare, tab_charts, tab_table, tab_report, tab_alerts, tab_devices, tab_parental, tab_site_filter, tab_settings, tab_theory = st.tabs(
        ["Панель", "Эксперт", "Покрытие", "До/после", "Графики", "Таблица", "Отчет", "Уведомления", "Устройства", "Родительский контроль", "Фильтр сайтов", "Настройки", "Как работает"]
    )

    with tab_dashboard:
        kpi_row(summary, df)
        st.subheader("Последние измерения")
        if df.empty:
            st.info("Данных пока нет. Нажми «Одно измерение» или запусти мониторинг.")
        else:
            columns = [
                "timestamp", "connected", "ssid", "bssid", "signal_percent", "download_mbps",
                "upload_mbps", "ping_ms", "connection_count", "clients_count", "location", "scenario", "errors",
            ]
            st.dataframe(df[[c for c in columns if c in df.columns]].tail(10), use_container_width=True, hide_index=True)

    with tab_expert:
        render_expert_tab(df, config)

    with tab_coverage:
        render_coverage_tab(df)

    with tab_compare:
        render_compare_tab(df)

    with tab_charts:
        if df.empty:
            st.info("Нет данных для построения графиков.")
        else:
            draw_chart(df, ["download_mbps", "upload_mbps"], "Скорость Download/Upload за период")
            draw_chart(df, ["ping_ms"], "Ping за период")
            draw_chart(df, ["signal_percent"], "Уровень сигнала Wi-Fi")
            draw_chart(df, ["connection_count"], "Количество подключений и переподключений устройства")
            draw_chart(df, ["clients_count"], "Количество клиентов сети по данным роутера/ARP")

    with tab_table:
        st.subheader("Все измерения")
        st.dataframe(df, use_container_width=True, hide_index=True)
        if not df.empty:
            csv_bytes = df.to_csv(index=False).encode("utf-8-sig")
            st.download_button(
                "Скачать CSV",
                csv_bytes,
                file_name="measurements.csv",
                mime="text/csv",
                key="download_measurements_csv",
            )

    with tab_report:
        st.subheader("Сводный отчет")
        st.code(summary_to_text(summary), language="text")
        report_paths = {k: Path(v) for k, v in st.session_state.get("last_report_paths", {}).items()}
        if report_paths:
            st.write("Файлы последнего отчета:")
            b1, b2, b3, b4, b5 = st.columns(5)
            with b1:
                render_download_button(report_paths.get("pdf", Path("missing.pdf")), "Скачать PDF", "application/pdf")
            with b2:
                render_download_button(report_paths.get("html", Path("missing.html")), "Скачать HTML", "text/html")
            with b3:
                render_download_button(report_paths.get("summary_json", Path("missing.json")), "Скачать JSON", "application/json")
            with b4:
                render_download_button(report_paths.get("expert_txt", Path("missing.txt")), "Скачать экспертный TXT", "text/plain")
            with b5:
                render_download_button(report_paths.get("csv", Path("missing.csv")), "Скачать CSV", "text/csv")
        else:
            st.info("Нажми «Сгенерировать отчет», чтобы создать PDF, HTML, JSON, CSV и PNG-графики.")

    with tab_alerts:
        st.subheader("Журнал уведомлений")
        alerts = fetch_alerts(db_path, limit=200)
        if alerts.empty:
            st.info("Уведомлений пока нет.")
        else:
            st.dataframe(alerts, use_container_width=True, hide_index=True)

    with tab_devices:
        render_safe_devices_tab(db_path, config)

    with tab_parental:
        render_parental_control_tab(db_path, config)

    with tab_site_filter:
        render_site_filter_tab(db_path, config)

    with tab_settings:
        st.subheader("Авторизация")
        if is_auth_enabled():
            st.success("Авторизация включена")
        else:
            st.warning("Авторизация выключена. Можно задать локальный пароль ниже.")
        with st.form("set_password_form"):
            new_password = st.text_input("Новый пароль", type="password")
            submit_password = st.form_submit_button("Сохранить пароль")
        if submit_password:
            if len(new_password) < 6:
                st.error("Пароль должен быть не короче 6 символов")
            else:
                set_local_password(new_password)
                st.success("Пароль сохранен. При следующем запуске/обновлении потребуется вход.")

        st.subheader("Опасная зона")
        confirm_clear = st.checkbox("Я понимаю, что данные будут удалены")
        if st.button("Очистить базу данных", disabled=not confirm_clear):
            clear_data(db_path)
            st.success("База данных очищена")
            st.rerun()

    with tab_theory:
        st.markdown("""
        ### Как работает Wi‑Fi Monitor

        **Wi‑Fi Monitor** — локальное веб-приложение для диагностики и анализа беспроводной сети.
        Программа собирает параметры подключения, сохраняет их в базу данных SQLite и отображает
        результаты в виде таблиц, графиков и отчетов.

        **Основные этапы работы приложения:**

        1. Пользователь запускает приложение командой `streamlit run app.py`.
        2. Streamlit открывает локальный веб-интерфейс в браузере.
        3. Модуль сбора данных получает сведения о Wi‑Fi-сети, скорости, задержке и состоянии подключения.
        4. Результаты измерений сохраняются в базе данных SQLite.
        5. Аналитический модуль рассчитывает показатели качества сети и выявляет проблемные интервалы.
        6. Экспертный модуль формирует рекомендации по улучшению Wi‑Fi-соединения.
        7. Пользователь может просмотреть графики, таблицы, отчеты, зоны покрытия, а также настроить родительский контроль и фильтрацию сайтов.

        **Назначение модулей:**

        - `collector.py` — сбор измерений и параметров сети;
        - `database.py` — работа с базой данных SQLite;
        - `analytics.py` — расчет статистики и анализ данных;
        - `expert.py` — экспертная оценка Wi‑Fi Quality Score, рекомендации и поиск проблемных интервалов;
        - `reports.py` — формирование отчетов;
        - `parental_control.py` — функции родительского контроля;
        - `website_filter.py` — фильтрация сайтов и экспорт правил.

        Такой подход позволяет использовать программу как удобный инструмент для мониторинга,
        диагностики и оптимизации Wi‑Fi-сети без сложной настройки серверной инфраструктуры.
        """)

    if status["running"]:
        time.sleep(1)
        st.rerun()


if __name__ == "__main__":
    main()
