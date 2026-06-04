from __future__ import annotations

import re
import time
from typing import Optional, Sequence

from .models import SpeedResult

# Основной адрес. У некоторых провайдеров/сетей yandex.ru может не резолвиться,
# поэтому по умолчанию сначала пробуем международный домен yandex.com.
DEFAULT_YANDEX_INTERNETOMETER_URLS = (
    "https://yandex.com/internet",
    "https://yandex.ru/internet/",
    "https://yandex.ru/internet/en",
)

_NUMBER_RE = r"([0-9]+(?:[.,][0-9]+)?)"
_UNIT_RE = r"(?:Mbit/s|Mbps|Мбит/с|Мбит|мбит/с|мбит|Mb/s)"
_MS_RE = r"(?:ms|мс)"


def _to_float(value: str | None) -> Optional[float]:
    if not value:
        return None
    try:
        return round(float(value.replace(",", ".")), 2)
    except ValueError:
        return None


def _valid_ping(value: Optional[float]) -> Optional[float]:
    """Возвращает ping только если это похоже на реальное измерение.

    В веб-интерфейсе Яндекс Интернетометра до завершения проверки иногда
    встречается placeholder вида «0 ms». Для интернет-измерения это не
    реальный ping, поэтому не сохраняем его как результат.
    """
    if value is None:
        return None
    return value if value > 0 else None


def _clean_text(text: str) -> str:
    return (
        text.replace("\xa0", " ")
        .replace("\u202f", " ")
        .replace("\t", " ")
        .replace("\r", "\n")
    )


def _find_after_label(text: str, labels: list[str], unit_re: str) -> Optional[float]:
    """Ищет число рядом с одной из возможных подписей на странице."""
    normalized = _clean_text(text)
    for label in labels:
        # Чаще всего подпись идет перед значением.
        pattern = rf"{re.escape(label)}[\s:\-\n]*{_NUMBER_RE}\s*{unit_re}"
        match = re.search(pattern, normalized, flags=re.IGNORECASE)
        if match:
            return _to_float(match.group(1))

        # Иногда в интерфейсе число стоит до подписи.
        pattern = rf"{_NUMBER_RE}\s*{unit_re}[\s\S]{{0,100}}{re.escape(label)}"
        match = re.search(pattern, normalized, flags=re.IGNORECASE)
        if match:
            return _to_float(match.group(1))
    return None


def parse_yandex_internetometer_text(text: str) -> SpeedResult:
    """Извлекает download/upload/ping из текста страницы Яндекс Интернетометра.

    Интерфейс Яндекса может меняться, поэтому парсер не привязан к конкретным
    CSS-классам. Он ищет значения по русским и английским подписям.
    """
    normalized = _clean_text(text)

    download = _find_after_label(
        normalized,
        [
            "Входящее соединение",
            "Скорость входящего соединения",
            "Скачивание",
            "Download speed",
            "Download",
            "Incoming connection",
        ],
        _UNIT_RE,
    )
    upload = _find_after_label(
        normalized,
        [
            "Исходящее соединение",
            "Скорость исходящего соединения",
            "Отдача",
            "Upload speed",
            "Upload",
            "Outgoing connection",
        ],
        _UNIT_RE,
    )
    ping = _find_after_label(
        normalized,
        ["Пинг", "Задержка", "Latency", "Ping"],
        _MS_RE,
    )

    # Fallback для компактных блоков вида: Download 123.4 Mbps Upload 45.6 Mbps Ping 12 ms.
    if download is None:
        m = re.search(rf"(?:download|скачиван\w*|входящ\w*)[\s\S]{{0,100}}{_NUMBER_RE}\s*{_UNIT_RE}", normalized, re.I)
        if m:
            download = _to_float(m.group(1))
    if upload is None:
        m = re.search(rf"(?:upload|загрузк\w*|отдач\w*|исходящ\w*)[\s\S]{{0,100}}{_NUMBER_RE}\s*{_UNIT_RE}", normalized, re.I)
        if m:
            upload = _to_float(m.group(1))
    if ping is None:
        m = re.search(rf"(?:ping|пинг|latency|задержк\w*)[\s\S]{{0,100}}{_NUMBER_RE}\s*{_MS_RE}", normalized, re.I)
        if m:
            ping = _to_float(m.group(1))

    ping = _valid_ping(ping)

    return SpeedResult(
        download_mbps=download,
        upload_mbps=upload,
        ping_ms=ping,
        speedtest_server="Яндекс Интернетометр",
    )


def _click_first_available(page, labels: list[str]) -> bool:
    """Пробует нажать кнопку запуска теста в разных версиях UI Яндекса."""
    for label in labels:
        try:
            locator = page.get_by_role("button", name=re.compile(label, re.IGNORECASE))
            if locator.count() > 0:
                locator.first.click(timeout=7000)
                return True
        except Exception:
            pass
        try:
            locator = page.locator(f"text={label}")
            if locator.count() > 0:
                locator.first.click(timeout=7000)
                return True
        except Exception:
            pass
    return False


def _build_url_candidates(url: str | None = None, urls: Sequence[str] | None = None) -> list[str]:
    candidates: list[str] = []
    if url:
        candidates.append(url.strip())
    if urls:
        candidates.extend([u.strip() for u in urls if u and u.strip()])
    candidates.extend(DEFAULT_YANDEX_INTERNETOMETER_URLS)

    # Убираем дубли, сохраняя порядок.
    unique: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        normalized = candidate.rstrip("/")
        if normalized not in seen:
            seen.add(normalized)
            unique.append(candidate)
    return unique


def _open_first_working_url(page, candidates: list[str], timeout_ms: int) -> tuple[Optional[str], list[str]]:
    errors: list[str] = []
    for candidate in candidates:
        try:
            page.goto(candidate, wait_until="domcontentloaded", timeout=timeout_ms)
            return candidate, errors
        except Exception as exc:
            errors.append(f"{candidate}: {exc}")
    return None, errors


def run_yandex_internetometer(
    timeout: int = 240,
    headless: bool = True,
    url: str | None = None,
    urls: Sequence[str] | None = None,
) -> SpeedResult:
    """Измеряет скорость через Яндекс Интернетометр с помощью Playwright.

    Если один адрес не открывается, например yandex.ru дает ERR_NAME_NOT_RESOLVED,
    функция автоматически пробует другие адреса: yandex.com/internet и yandex.ru/internet/en.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return SpeedResult(
            speedtest_server="Яндекс Интернетометр",
            error=(
                "Не установлен Playwright или браузер Chromium. Выполните: "
                "pip install -r requirements.txt && python -m playwright install chromium. "
                f"Техническая ошибка: {exc}"
            ),
        )

    candidates = _build_url_candidates(url=url, urls=urls)
    deadline = time.time() + max(30, int(timeout))
    goto_timeout_ms = min(max(15_000, int(timeout * 1000 / 2)), 120_000)
    last_text = ""
    last_url = ""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=headless)
            context = browser.new_context(
                locale="ru-RU",
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0 Safari/537.36"
                ),
                viewport={"width": 1440, "height": 1000},
            )
            page = context.new_page()
            opened_url, open_errors = _open_first_working_url(page, candidates, goto_timeout_ms)
            if not opened_url:
                browser.close()
                return SpeedResult(
                    speedtest_server="Яндекс Интернетометр",
                    error=(
                        "Не удалось открыть Яндекс Интернетометр ни по одному адресу. "
                        "Чаще всего причина — DNS/провайдер/прокси/VPN/фаервол. "
                        "Проверьте, открывается ли https://yandex.com/internet в обычном браузере, "
                        "или укажите рабочий адрес в настройках приложения. Последние ошибки: "
                        + " || ".join(open_errors[-3:])
                    ),
                )
            last_url = opened_url

            _click_first_available(page, ["Измерить", "Проверить", "Test", "Start", "Начать"])

            best = SpeedResult(speedtest_server=f"Яндекс Интернетометр ({last_url})")
            while time.time() < deadline:
                try:
                    last_text = page.locator("body").inner_text(timeout=5000)
                except Exception:
                    last_text = page.content()

                result = parse_yandex_internetometer_text(last_text)
                if result.download_mbps is not None:
                    best.download_mbps = result.download_mbps
                if result.upload_mbps is not None:
                    best.upload_mbps = result.upload_mbps
                if result.ping_ms is not None and result.ping_ms > 0:
                    best.ping_ms = result.ping_ms

                if best.download_mbps is not None and best.upload_mbps is not None and best.ping_ms is not None:
                    browser.close()
                    return best
                time.sleep(2)

            browser.close()
            if best.download_mbps is not None or best.upload_mbps is not None or best.ping_ms is not None:
                missing = []
                if best.download_mbps is None:
                    missing.append("download")
                if best.upload_mbps is None:
                    missing.append("upload")
                if best.ping_ms is None:
                    missing.append("ping")
                best.error = "Частичный результат Яндекс Интернетометра; не удалось считать: " + ", ".join(missing)
                return best

            return SpeedResult(
                speedtest_server=f"Яндекс Интернетометр ({last_url})",
                error=(
                    "Яндекс Интернетометр открылся, но не вернул измеримые значения за отведенное время. "
                    "Попробуйте увеличить timeout или отключить headless-режим. "
                    f"Использованный адрес: {last_url}. "
                    f"Фрагмент страницы: {_clean_text(last_text)[:500]}"
                ),
            )
    except Exception as exc:
        return SpeedResult(
            speedtest_server=f"Яндекс Интернетометр ({last_url or 'не открыт'})",
            error=f"Ошибка Яндекс Интернетометра: {exc}",
        )
