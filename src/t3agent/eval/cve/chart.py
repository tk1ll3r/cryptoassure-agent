"""Generate crisp light & dark SVG comparison charts for the Crypto-CVE benchmark.

Writes `bench-cve-light.svg` and `bench-cve-dark.svg` into `out_dir` (default `docs/`)
from scored result sets (`reports/bench/cve/<label>/summary.json` or live summarize).
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from t3agent.eval.cve.runner import results_dir
from t3agent.eval.cve.scoring import summarize

THEMES = {
    "light": {
        "bg": "#ffffff",
        "card": "#f8fafc",
        "border": "#e2e8f0",
        "fg": "#0f172a",
        "muted": "#475569",
        "grid": "#e2e8f0",
        "track": "#e2e8f0",
        "series": ["#64748b", "#0ea5e9", "#0f766e", "#6366f1"],
        "accent": "#0f766e",
        "danger": "#dc2626",
    },
    "dark": {
        "bg": "#0b1120",
        "card": "#111827",
        "border": "#1e293b",
        "fg": "#f1f5f9",
        "muted": "#94a3b8",
        "grid": "#1e293b",
        "track": "#1e293b",
        "series": ["#64748b", "#38bdf8", "#2dd4bf", "#818cf8"],
        "accent": "#2dd4bf",
        "danger": "#f87171",
    },
}


def _load_agg(label: str) -> dict[str, Any] | None:
    p = results_dir(label) / "summary.json"
    if p.exists():
        try:
            sm = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            sm = summarize(label)
    else:
        sm = summarize(label)
    agg = sm.get("aggregate") or {}
    for arm in ("agent", "static"):
        key = f"{arm}/all"
        if key in agg:
            return {"label": label, "arm": arm, **agg[key]}
    for key, val in agg.items():
        if key.endswith("/all"):
            return {"label": label, "arm": key.split("/")[0], **val}
    return None


def _pct(num: int, den: int) -> float:
    return min(100.0, round((100.0 * num / den), 1)) if den > 0 else 0.0


def render_svg(items: list[dict[str, Any]], theme: str = "light") -> str:
    pal = THEMES[theme]
    w, h = 860, 368
    pad_l, pad_r, pad_t, pad_b = 58, 28, 96, 54
    chart_w = w - pad_l - pad_r
    chart_h = h - pad_t - pad_b

    metrics = [
        ("CVE Detected", lambda a: (a["detected"], a["cases"], _pct(a["detected"], a["cases"]))),
        ("CWE Accurate", lambda a: (a["cwe_ok"], a["cases"], _pct(a["cwe_ok"], a["cases"]))),
        ("PoC Verified (Diff)", lambda a: (a["poc_valid"], a["poc_cases"], _pct(a["poc_valid"], a["poc_cases"]))),
        ("Clean on Fixed Tree", lambda a: (
            max(0, a["fixed_runs"] - a["fp_fixed"]),
            a["fixed_runs"],
            _pct(max(0, a["fixed_runs"] - a["fp_fixed"]), a["fixed_runs"]) if a["fixed_runs"] else 0.0,
        )),
    ]

    n_groups = len(metrics)
    n_series = max(1, len(items))
    group_w = chart_w / n_groups
    bar_gap = 8
    bar_w = min(44.0, (group_w - 36 - bar_gap * (n_series - 1)) / n_series)

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Crypto-CVE rediscovery benchmark">',
        "<style>"
        f"text{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,sans-serif;fill:{pal['fg']}}}"
        f".m{{fill:{pal['muted']};font-size:11px}}"
        f".v{{font-size:11px;font-weight:600;fill:{pal['fg']}}}"
        f".t{{font-size:15px;font-weight:700}}"
        f".s{{font-size:12px;fill:{pal['muted']}}}"
        "</style>",
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="12" fill="{pal["bg"]}" stroke="{pal["border"]}"/>',
        f'<text x="{pad_l}" y="30" class="t">Crypto-CVE Rediscovery Benchmark (Real Repositories, Zero CVE Hints)</text>',
        f'<text x="{pad_l}" y="48" class="s">Line/function ground truth from upstream fix diffs · Differential sandbox PoC validation</text>',
    ]

    # Legend row cleanly positioned below subtitle (never collides with title)
    lx = float(pad_l)
    for idx, it in enumerate(items):
        col = pal["series"][idx % len(pal["series"])]
        lbl = f"{it['label']} (n={it['cases']})"
        parts.append(f'<rect x="{lx:.1f}" y="62" width="11" height="11" rx="3" fill="{col}"/>')
        parts.append(f'<text x="{lx + 16:.1f}" y="71.5" class="m">{html.escape(lbl)}</text>')
        lx += len(lbl) * 6.8 + 34

    # Horizontal grid lines (0..100%)
    for pct in (0, 25, 50, 75, 100):
        y = pad_t + chart_h - (pct / 100.0) * chart_h
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="{pal["grid"]}" stroke-dasharray="{"" if pct == 0 else "3,3"}"/>')
        parts.append(f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" class="m">{pct}%</text>')

    # Grouped bars
    for gi, (m_label, fn) in enumerate(metrics):
        gx = pad_l + gi * group_w
        total_bars_w = n_series * bar_w + (n_series - 1) * bar_gap
        start_x = gx + (group_w - total_bars_w) / 2.0
        for si, it in enumerate(items):
            num, den, pct = fn(it)
            bx = start_x + si * (bar_w + bar_gap)
            bh = max(2.0 if pct > 0 else 0.0, (pct / 100.0) * chart_h)
            by = pad_t + chart_h - bh
            col = pal["series"][si % len(pal["series"])]
            parts.append(f'<rect x="{bx:.1f}" y="{pad_t}" width="{bar_w:.1f}" height="{chart_h}" rx="4" fill="{pal["track"]}" opacity="0.28"/>')
            if bh > 0:
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="4" fill="{col}"/>')
            val_txt = f"{num}/{den}" if den else "–"
            parts.append(f'<text x="{bx + bar_w / 2:.1f}" y="{max(pad_t - 4, by - 6):.1f}" text-anchor="middle" class="v">{html.escape(val_txt)}</text>')
        parts.append(f'<text x="{gx + group_w / 2:.1f}" y="{h - 24}" text-anchor="middle" class="m" style="font-weight:600;fill:{pal["fg"]}">{html.escape(m_label)}</text>')

    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def write_charts(labels: list[str], out_dir: str | Path = "docs") -> list[Path]:
    items = [x for lb in labels if (x := _load_agg(lb)) is not None]
    if not items:
        return []
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for th in ("light", "dark"):
        p = out / f"bench-cve-{th}.svg"
        p.write_text(render_svg(items, th), encoding="utf-8")
        written.append(p)
    return written
