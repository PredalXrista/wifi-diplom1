from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .analytics import quality_status, summarize_dataframe
from .expert import calculate_quality_score, find_problem_periods, generate_recommendations, location_quality_table, predict_degradation
from .database import export_measurements_csv, fetch_measurements
from .plots import make_charts


RUSSIAN_FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "C:/Windows/Fonts/arial.ttf",
]


def _register_font() -> str:
    for font_path in RUSSIAN_FONT_CANDIDATES:
        path = Path(font_path)
        if path.exists():
            try:
                pdfmetrics.registerFont(TTFont("DiplomaFont", str(path)))
                return "DiplomaFont"
            except Exception:
                continue
    return "Helvetica"


def _fmt(value: Any) -> str:
    if value is None or value != value:
        return "-"
    return str(value)


def summary_to_text(summary: Dict[str, Any]) -> str:
    stats = summary.get("stats", {})

    def stat_line(key: str, label: str, unit: str = "") -> str:
        data = stats.get(key, {})
        return f"{label}: min={_fmt(data.get('min'))}{unit}, avg={_fmt(data.get('avg'))}{unit}, max={_fmt(data.get('max'))}{unit}"

    lines = [
        "ОТЧЕТ ПО МОНИТОРИНГУ WI-FI",
        "",
        f"Период: {_fmt(summary.get('first_timestamp'))} - {_fmt(summary.get('last_timestamp'))}",
        f"Всего измерений: {_fmt(summary.get('measurements'))}",
        f"Измерений с подключением: {_fmt(summary.get('connected_measurements'))}",
        f"Доступность соединения: {_fmt(summary.get('availability_percent'))}%",
        f"Качественная оценка: {quality_status(summary)}",
        f"Количество подключений/переподключений устройства: {_fmt(summary.get('connection_count'))}",
        f"События подключения: {_fmt(summary.get('connection_events'))}",
        f"SSID: {', '.join(summary.get('ssid_list') or []) or '-'}",
        f"BSSID: {', '.join(summary.get('bssid_list') or []) or '-'}",
        "",
        stat_line("download_mbps", "Download", " Mbps"),
        stat_line("upload_mbps", "Upload", " Mbps"),
        stat_line("ping_ms", "Ping", " ms"),
        stat_line("signal_percent", "Сигнал", "%"),
        stat_line("link_speed_mbps", "Локальная скорость Wi-Fi-линка", " Mbps"),
        stat_line("clients_count", "Клиенты сети", ""),
        "",
        "Пояснение:",
        "Download/Upload отражают скорость доступа в интернет по результатам Яндекс Интернетометра.",
        "Количество подключений показывает сессии подключения данного устройства.",
        "Полный подсчет клиентов Wi-Fi возможен только через роутер/API или контроллер сети.",
    ]
    return "\n".join(lines)


def expert_analysis_to_text(df: pd.DataFrame) -> str:
    if df.empty:
        return "ЭКСПЕРТНЫЙ АНАЛИЗ\nНет данных для анализа."
    score = calculate_quality_score(df)
    prediction = predict_degradation(df)
    lines = [
        "ЭКСПЕРТНЫЙ АНАЛИЗ WI-FI",
        "",
        f"Wi-Fi Quality Score: {score['score']}/100",
        f"Статус: {score['status']}",
        f"Главная проблема: {score['main_problem']}",
        "",
        "Компоненты оценки:",
    ]
    for key, value in score.get("components", {}).items():
        lines.append(f"- {key}: {value}/100")
    lines.extend(["", "Автоматические рекомендации:"])
    for rec in generate_recommendations(df):
        lines.append(f"- {rec}")
    lines.extend(["", f"Прогноз: {prediction['risk']}"])
    for msg in prediction.get("messages", []):
        lines.append(f"- {msg}")

    problems = find_problem_periods(df)
    lines.extend(["", "Проблемные интервалы:"])
    if problems.empty:
        lines.append("- Не обнаружены по базовым порогам.")
    else:
        for _, row in problems.head(20).iterrows():
            lines.append(f"- {row['start']} — {row['end']}: {row['problem']} ({row['details']})")

    coverage = location_quality_table(df)
    if not coverage.empty:
        lines.extend(["", "Качество покрытия по зонам:"])
        for _, row in coverage.iterrows():
            lines.append(f"- {row['Зона']}: {row['Оценка']}/100, сигнал {row['Средний сигнал, %']}%, download {row['Средний download, Mbps']} Mbps")
    return "\n".join(lines)


def make_html_report(summary: Dict[str, Any], charts: Dict[str, Path], out_path: str | Path, df: Optional[pd.DataFrame] = None) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    chart_html = "\n".join(
        f'<section><h2>{html.escape(key)}</h2><img src="{html.escape(path.name)}" style="max-width:100%;border:1px solid #ddd;border-radius:8px"></section>'
        for key, path in charts.items()
    )
    content = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>Wi-Fi Monitor Report</title>
<style>
body {{ font-family: Arial, sans-serif; max-width: 1100px; margin: 32px auto; line-height: 1.5; color: #1f2937; }}
.card {{ border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; margin: 16px 0; background: #f9fafb; }}
pre {{ white-space: pre-wrap; background: #111827; color: #f9fafb; padding: 16px; border-radius: 12px; }}
img {{ margin: 8px 0 24px; }}
</style>
</head>
<body>
<h1>Отчет по мониторингу Wi-Fi</h1>
<div class="card"><pre>{html.escape(summary_to_text(summary))}</pre></div>
<div class="card"><pre>{html.escape(expert_analysis_to_text(df if df is not None else pd.DataFrame()))}</pre></div>
{chart_html}
</body>
</html>"""
    out_path.write_text(content, encoding="utf-8")
    return out_path


def make_pdf_report(summary: Dict[str, Any], charts: Dict[str, Path], out_path: str | Path, df: Optional[pd.DataFrame] = None) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    font_name = _register_font()
    styles = getSampleStyleSheet()
    styles["Title"].fontName = font_name
    styles["Heading2"].fontName = font_name
    styles["BodyText"].fontName = font_name

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        rightMargin=1.4 * cm,
        leftMargin=1.4 * cm,
        topMargin=1.3 * cm,
        bottomMargin=1.3 * cm,
    )
    story = []
    story.append(Paragraph("Отчет по мониторингу Wi-Fi", styles["Title"]))
    story.append(Spacer(1, 0.4 * cm))

    table_data = [
        ["Показатель", "Значение"],
        ["Период", f"{_fmt(summary.get('first_timestamp'))} - {_fmt(summary.get('last_timestamp'))}"],
        ["Всего измерений", _fmt(summary.get("measurements"))],
        ["Доступность соединения", f"{_fmt(summary.get('availability_percent'))}%"],
        ["Качественная оценка", quality_status(summary)],
        ["Количество подключений", _fmt(summary.get("connection_count"))],
        ["SSID", ", ".join(summary.get("ssid_list") or []) or "-"],
    ]
    stats = summary.get("stats", {})
    for key, label, unit in [
        ("download_mbps", "Download", " Mbps"),
        ("upload_mbps", "Upload", " Mbps"),
        ("ping_ms", "Ping", " ms"),
        ("signal_percent", "Сигнал", "%"),
        ("clients_count", "Клиенты", ""),
    ]:
        data = stats.get(key, {})
        table_data.append([label, f"min={_fmt(data.get('min'))}{unit}, avg={_fmt(data.get('avg'))}{unit}, max={_fmt(data.get('max'))}{unit}"])

    table = Table(table_data, colWidths=[5.0 * cm, 12.0 * cm])
    table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, -1), font_name),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E5E7EB")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F9FAFB")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("Экспертный анализ", styles["Heading2"]))
    expert_text = expert_analysis_to_text(df if df is not None else pd.DataFrame())
    for line in expert_text.split("\n")[:45]:
        story.append(Paragraph(line or " ", styles["BodyText"]))
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("Графики", styles["Heading2"]))
    story.append(Spacer(1, 0.2 * cm))

    for key, path in charts.items():
        if Path(path).exists():
            story.append(Paragraph(key, styles["Heading2"]))
            story.append(Image(str(path), width=17 * cm, height=8.16 * cm))
            story.append(Spacer(1, 0.3 * cm))

    story.append(PageBreak())
    story.append(Paragraph("Пояснение", styles["Heading2"]))
    story.append(Paragraph("Download и Upload отражают скорость доступа в интернет по результатам Яндекс Интернетометра. Количество подключений показывает сессии подключения данного устройства. Полный подсчет клиентов Wi-Fi возможен только через роутер, API или контроллер сети.", styles["BodyText"]))
    doc.build(story)
    return out_path


def make_full_report(db_path: str | Path, out_dir: str | Path = "report", since_hours: Optional[float] = None) -> Dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    df = fetch_measurements(db_path, since_hours=since_hours)
    summary = summarize_dataframe(df)
    charts = make_charts(df, out_dir)

    summary_txt = out_dir / "summary.txt"
    expert_txt = out_dir / "expert_analysis.txt"
    summary_json = out_dir / "summary.json"
    summary_txt.write_text(summary_to_text(summary), encoding="utf-8")
    expert_txt.write_text(expert_analysis_to_text(df), encoding="utf-8")
    summary_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    html_path = make_html_report(summary, charts, out_dir / "report.html", df=df)
    pdf_path = make_pdf_report(summary, charts, out_dir / "report.pdf", df=df)
    csv_path = export_measurements_csv(db_path, out_dir / "measurements.csv")

    return {
        "summary_txt": summary_txt,
        "summary_json": summary_json,
        "expert_txt": expert_txt,
        "html": html_path,
        "pdf": pdf_path,
        "csv": csv_path,
        **charts,
    }
