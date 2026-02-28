"""
Finding card renderers for each detection category.

Each renderer builds a series of CustomTkinter frames inside a
scrollable parent, displaying severity badges, connection details,
metrics, and (where applicable) inline Matplotlib charts.
"""

from __future__ import annotations

from typing import Any, Dict, List

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from bloodhound.config import Theme as T


# ------------------------------------------------------------------
# Shared helpers
# ------------------------------------------------------------------

def make_card(
    parent: ctk.CTkBaseClass,
    severity: str = "MEDIUM",
) -> ctk.CTkFrame:
    """Create a themed finding card with severity-coloured border.

    Args:
        parent: Parent widget.
        severity: Finding severity level.

    Returns:
        A new :class:`CTkFrame` ready to receive content.
    """
    card = ctk.CTkFrame(
        parent,
        fg_color=T.BG_CARD,
        corner_radius=8,
        border_width=1,
        border_color=T.severity_color(severity),
    )
    card.pack(fill="x", padx=5, pady=4)
    return card


def add_detail_pair(
    parent: ctk.CTkFrame,
    label: str,
    value: str,
    row: int = 0,
    col: int = 0,
) -> None:
    """Add a label/value pair to a grid layout.

    Args:
        parent: Grid-managed parent frame.
        label: Dim-coloured metric label.
        value: Bright-coloured metric value.
        row: Grid row.
        col: Grid column.
    """
    parent.grid_columnconfigure(col, weight=1)
    frame = ctk.CTkFrame(parent, fg_color="transparent")
    frame.grid(row=row, column=col, sticky="w", padx=5, pady=2)
    ctk.CTkLabel(
        frame, text=label, font=("Consolas", 10), text_color=T.TEXT_DIM
    ).pack(anchor="w")
    ctk.CTkLabel(
        frame, text=value, font=("Consolas", 12, "bold"),
        text_color=T.TEXT_PRIMARY,
    ).pack(anchor="w")


def _severity_badge(
    parent: ctk.CTkFrame,
    severity: str,
) -> ctk.CTkLabel:
    """Add a coloured severity badge."""
    color = T.severity_color(severity)
    return ctk.CTkLabel(
        parent,
        text=severity,
        font=("Consolas", 10, "bold"),
        text_color="#000000",
        fg_color=color,
        corner_radius=4,
        width=70,
        height=20,
    )


def _fmt_bytes(num_bytes: int) -> str:
    """Human-readable byte formatting."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


# ------------------------------------------------------------------
# Beaconing renderer
# ------------------------------------------------------------------

def render_beaconing(
    parent: ctk.CTkScrollableFrame,
    findings: List[Dict[str, Any]],
) -> None:
    """Render C2 beaconing findings with interval charts.

    Args:
        parent: Scrollable frame to populate.
        findings: List of beaconing finding dicts.
    """
    for f in findings:
        card = make_card(parent, f["severity"])

        # Header row
        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=15, pady=(12, 5))
        _severity_badge(hdr, f["severity"]).pack(side="left")
        ctk.CTkLabel(
            hdr,
            text=f"  {f['src']}  →  {f['dst']}:{f['dst_port']}",
            font=("Consolas", 13, "bold"),
            text_color=T.TEXT_BRIGHT,
        ).pack(side="left", padx=8)

        # Metrics grid
        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(fill="x", padx=15, pady=5)
        add_detail_pair(details, "Connections", str(f["count"]), 0, 0)
        add_detail_pair(details, "Avg Interval", f"{f['mean_interval_sec']}s", 0, 1)
        add_detail_pair(details, "Regularity (CV)", f"{f['cv']:.4f}", 0, 2)
        add_detail_pair(details, "Duration", f"{f['duration_min']} min", 0, 3)

        # Inline interval chart
        intervals = f.get("intervals", [])
        if len(intervals) > 2:
            chart_frame = ctk.CTkFrame(
                card, fg_color=T.BG_DARK, height=120, corner_radius=6
            )
            chart_frame.pack(fill="x", padx=15, pady=(5, 12))
            chart_frame.pack_propagate(False)
            _draw_interval_chart(
                chart_frame, intervals, f["mean_interval_sec"]
            )


def _draw_interval_chart(
    parent: ctk.CTkFrame,
    intervals: List[float],
    mean_val: float,
) -> None:
    """Embed a matplotlib bar chart of connection intervals."""
    fig = Figure(figsize=(7, 1.2), dpi=100, facecolor=T.BG_DARK)
    ax = fig.add_subplot(111)
    ax.set_facecolor(T.BG_DARK)
    ax.bar(
        range(len(intervals)), intervals,
        color=T.RED_CRIT, alpha=0.7, width=0.8,
    )
    ax.axhline(
        y=mean_val, color=T.YELLOW_MED,
        linewidth=1, linestyle="--", alpha=0.8,
    )
    ax.set_xlim(-0.5, len(intervals) - 0.5)
    ax.tick_params(colors=T.TEXT_DIM, labelsize=7)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(T.BORDER)
    ax.set_ylabel("sec", fontsize=7, color=T.TEXT_DIM)
    fig.tight_layout(pad=0.3)
    canvas = FigureCanvasTkAgg(fig, master=parent)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True)


# ------------------------------------------------------------------
# DNS Tunneling renderer
# ------------------------------------------------------------------

def render_dns_tunneling(
    parent: ctk.CTkScrollableFrame,
    findings: List[Dict[str, Any]],
) -> None:
    """Render DNS tunneling findings with sample queries."""
    for f in findings:
        card = make_card(parent, f["severity"])

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=15, pady=(12, 5))
        _severity_badge(hdr, f["severity"]).pack(side="left")
        ctk.CTkLabel(
            hdr, text=f"  {f['domain']}",
            font=("Consolas", 13, "bold"), text_color=T.CYAN_DNS,
        ).pack(side="left", padx=8)

        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(fill="x", padx=15, pady=5)
        add_detail_pair(details, "Queries", str(f["query_count"]), 0, 0)
        add_detail_pair(details, "Suspicious", str(f["suspicious_count"]), 0, 1)
        add_detail_pair(details, "Avg Entropy", f"{f['avg_entropy']:.3f}", 0, 2)
        add_detail_pair(details, "Avg Length", f"{f['avg_subdomain_length']:.0f}", 0, 3)
        add_detail_pair(details, "TXT Queries", str(f["txt_record_queries"]), 1, 0)
        add_detail_pair(details, "Est. Data", _fmt_bytes(f["estimated_data_bytes"]), 1, 1)
        add_detail_pair(details, "Max Entropy", f"{f['max_entropy']:.3f}", 1, 2)

        samples = f.get("sample_queries", [])
        if samples:
            sf = ctk.CTkFrame(card, fg_color=T.BG_DARK, corner_radius=6)
            sf.pack(fill="x", padx=15, pady=(5, 12))
            ctk.CTkLabel(
                sf, text="Sample Queries:",
                font=("Consolas", 10, "bold"), text_color=T.TEXT_DIM,
            ).pack(anchor="w", padx=10, pady=(8, 4))
            for sq in samples[:4]:
                display = sq if len(sq) < 90 else sq[:87] + "..."
                ctk.CTkLabel(
                    sf, text=f"  {display}",
                    font=("Consolas", 10), text_color=T.TEXT_SECONDARY,
                    wraplength=700, anchor="w",
                ).pack(anchor="w", padx=10, pady=1)
            ctk.CTkLabel(sf, text="").pack(pady=2)


# ------------------------------------------------------------------
# NTLM renderer
# ------------------------------------------------------------------

def render_ntlm(
    parent: ctk.CTkScrollableFrame,
    findings: List[Dict[str, Any]],
) -> None:
    """Render NTLM hash findings with hex dumps."""
    for f in findings:
        card = make_card(parent, f["severity"])

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=15, pady=(12, 5))
        _severity_badge(hdr, f["severity"]).pack(side="left")
        ctk.CTkLabel(
            hdr, text=f"  {f['type']}",
            font=("Consolas", 13, "bold"), text_color=T.PURPLE_HASH,
        ).pack(side="left", padx=8)

        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(fill="x", padx=15, pady=5)
        add_detail_pair(details, "Source", f"{f['src']}:{f['src_port']}", 0, 0)
        add_detail_pair(details, "Dest", f"{f['dst']}:{f['dst_port']}", 0, 1)
        add_detail_pair(details, "Time", f["timestamp"], 0, 2)

        # Detail text
        df = ctk.CTkFrame(card, fg_color=T.BG_DARK, corner_radius=6)
        df.pack(fill="x", padx=15, pady=(5, 6))
        ctk.CTkLabel(
            df, text=f["detail"],
            font=("Consolas", 11), text_color=T.TEXT_PRIMARY,
            wraplength=700, anchor="w",
        ).pack(padx=10, pady=8, anchor="w")

        # Hex dump
        raw_hex = f.get("raw_hex", "")
        if raw_hex:
            hf = ctk.CTkFrame(card, fg_color=T.BG_DARK, corner_radius=6)
            hf.pack(fill="x", padx=15, pady=(0, 12))
            preview = raw_hex[:128]
            if len(raw_hex) > 128:
                preview += "..."
            formatted = " ".join(
                preview[j : j + 2] for j in range(0, min(len(preview), 128), 2)
            )
            ctk.CTkLabel(
                hf, text=f"HEX: {formatted}",
                font=("Consolas", 9), text_color=T.TEXT_DIM,
                wraplength=700, anchor="w",
            ).pack(padx=10, pady=6, anchor="w")


# ------------------------------------------------------------------
# Credentials renderer
# ------------------------------------------------------------------

def render_credentials(
    parent: ctk.CTkScrollableFrame,
    findings: List[Dict[str, Any]],
) -> None:
    """Render cleartext credential findings."""
    for f in findings:
        card = make_card(parent, f["severity"])

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=15, pady=(12, 5))
        _severity_badge(hdr, f["severity"]).pack(side="left")
        ctk.CTkLabel(
            hdr, text=f"  {f['type']}",
            font=("Consolas", 13, "bold"), text_color=T.ORANGE_HIGH,
        ).pack(side="left", padx=8)

        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(fill="x", padx=15, pady=5)
        add_detail_pair(details, "Source", f["src"], 0, 0)
        add_detail_pair(details, "Dest", f"{f['dst']}:{f['dst_port']}", 0, 1)
        add_detail_pair(details, "Time", f["timestamp"], 0, 2)

        df = ctk.CTkFrame(card, fg_color=T.BG_DARK, corner_radius=6)
        df.pack(fill="x", padx=15, pady=(5, 12))
        ctk.CTkLabel(
            df, text=f["detail"],
            font=("Consolas", 12, "bold"), text_color=T.ORANGE_HIGH,
            wraplength=700, anchor="w",
        ).pack(padx=10, pady=8, anchor="w")

        url = f.get("url", "")
        if url:
            ctk.CTkLabel(
                df, text=f"URL: {url}",
                font=("Consolas", 10), text_color=T.TEXT_DIM,
                wraplength=700, anchor="w",
            ).pack(padx=10, pady=(0, 8), anchor="w")


# ------------------------------------------------------------------
# Data Exfiltration renderer
# ------------------------------------------------------------------

def render_exfiltration(
    parent: ctk.CTkScrollableFrame,
    findings: List[Dict[str, Any]],
) -> None:
    """Render data exfiltration findings with asymmetry bars."""
    for f in findings:
        card = make_card(parent, f["severity"])

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=15, pady=(12, 5))
        _severity_badge(hdr, f["severity"]).pack(side="left")
        ctk.CTkLabel(
            hdr,
            text=f"  {f['src']}  →  {f['dst']}:{f['dst_port']}",
            font=("Consolas", 13, "bold"),
            text_color=T.TEXT_BRIGHT,
        ).pack(side="left", padx=8)

        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(fill="x", padx=15, pady=5)
        add_detail_pair(details, "Data Out", _fmt_bytes(f["bytes_out"]), 0, 0)
        add_detail_pair(details, "Data In", _fmt_bytes(f["bytes_in"]), 0, 1)
        add_detail_pair(details, "Ratio", f"{f['ratio']}:1", 0, 2)
        add_detail_pair(details, "Bandwidth", f"{f['bandwidth_kbps']} Kbps", 0, 3)
        add_detail_pair(details, "Packets Out", f"{f['packets_out']:,}", 1, 0)
        add_detail_pair(details, "Duration", f"{f['duration_sec']:.0f}s", 1, 1)

        # Asymmetry bar
        bar_frame = ctk.CTkFrame(
            card, fg_color=T.BG_DARK, corner_radius=6, height=40
        )
        bar_frame.pack(fill="x", padx=15, pady=(5, 12))
        bar_frame.pack_propagate(False)

        total = f["bytes_out"] + f["bytes_in"]
        out_pct = f["bytes_out"] / total if total > 0 else 0

        inner = ctk.CTkFrame(bar_frame, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=10, pady=8)

        ctk.CTkLabel(
            inner, text=f"OUT {out_pct:.0%}",
            font=("Consolas", 10, "bold"), text_color=T.YELLOW_MED,
        ).pack(side="left")

        bar_bg = ctk.CTkFrame(
            inner, height=10, fg_color=T.BG_INPUT, corner_radius=5
        )
        bar_bg.pack(side="left", fill="x", expand=True, padx=10)
        if out_pct > 0:
            ctk.CTkFrame(
                bar_bg, fg_color=T.YELLOW_MED, corner_radius=5,
            ).place(relx=0, rely=0, relwidth=min(out_pct, 1.0), relheight=1.0)

        ctk.CTkLabel(
            inner, text=f"IN {1 - out_pct:.0%}",
            font=("Consolas", 10, "bold"), text_color=T.BLUE_INFO,
        ).pack(side="right")


# ------------------------------------------------------------------
# Empty state
# ------------------------------------------------------------------

def render_empty(parent: ctk.CTkFrame) -> None:
    """Render a 'no findings' placeholder."""
    empty = ctk.CTkFrame(parent, fg_color="transparent")
    empty.place(relx=0.5, rely=0.4, anchor="center")
    ctk.CTkLabel(
        empty, text="✓", font=("Consolas", 48), text_color=T.GREEN_LOW,
    ).pack()
    ctk.CTkLabel(
        empty, text="NO FINDINGS",
        font=("Consolas", 16, "bold"), text_color=T.GREEN_LOW,
    ).pack(pady=(5, 2))
    ctk.CTkLabel(
        empty, text="No threats detected in this category",
        font=("Consolas", 12), text_color=T.TEXT_DIM,
    ).pack()
