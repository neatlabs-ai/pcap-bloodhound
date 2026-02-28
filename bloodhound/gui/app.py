"""
Main application window for PCAP Bloodhound.

Manages the full UI lifecycle: landing screen → progress screen →
results dashboard.  Analysis and test-PCAP generation run on
background threads to keep the GUI responsive.
"""

from __future__ import annotations

import logging
import os
import tempfile
import threading
import traceback
from datetime import datetime
from tkinter import filedialog, messagebox
from typing import Any, Dict, List, Optional

import customtkinter as ctk

from bloodhound.analyzer import PcapAnalyzer
from bloodhound.config import DetectionConfig, Theme as T
from bloodhound.exporters import export_json
from bloodhound.gui.renderers import (
    render_beaconing,
    render_credentials,
    render_dns_tunneling,
    render_empty,
    render_exfiltration,
    render_ntlm,
)

log = logging.getLogger("bloodhound.gui")


class PCAPBloodhound(ctk.CTk):
    """Top-level application window.

    Instantiate and call :meth:`mainloop` to launch the GUI::

        app = PCAPBloodhound()
        app.mainloop()
    """

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        self.title("PCAP BLOODHOUND — Passive Network Threat Hunter")
        self.geometry("1520x920")
        self.minsize(1200, 750)
        self.configure(fg_color=T.BG_DARK)

        self.results: Optional[Dict[str, List]] = None
        self.stats: Optional[Dict[str, Any]] = None
        self.current_file: Optional[str] = None

        self._build_ui()

    # ==================================================================
    # UI construction
    # ==================================================================

    def _build_ui(self) -> None:
        """Build the top-level layout: header + main frame + status bar."""
        self._build_header()
        self.main_frame = ctk.CTkFrame(
            self, fg_color=T.BG_DARK, corner_radius=0
        )
        self.main_frame.pack(fill="both", expand=True)
        self._show_dropzone()

    def _build_header(self) -> None:
        """Construct the fixed header bar and bottom status strip."""
        header = ctk.CTkFrame(
            self, height=56, fg_color=T.BG_PANEL, corner_radius=0
        )
        header.pack(fill="x")
        header.pack_propagate(False)

        # Title cluster
        title_frame = ctk.CTkFrame(header, fg_color="transparent")
        title_frame.pack(side="left", padx=20)
        ctk.CTkLabel(
            title_frame, text="●",
            font=("Courier", 18), text_color=T.RED_CRIT,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            title_frame, text="PCAP BLOODHOUND",
            font=("Consolas", 17, "bold"), text_color=T.TEXT_BRIGHT,
        ).pack(side="left")
        ctk.CTkLabel(
            title_frame, text="v1.0",
            font=("Consolas", 11), text_color=T.TEXT_DIM,
        ).pack(side="left", padx=(8, 0))

        # Action buttons
        btn_frame = ctk.CTkFrame(header, fg_color="transparent")
        btn_frame.pack(side="right", padx=20)
        self.export_btn = ctk.CTkButton(
            btn_frame, text="⬇ EXPORT JSON",
            font=("Consolas", 12, "bold"),
            fg_color=T.BG_INPUT, hover_color=T.BG_HOVER,
            text_color=T.TEXT_SECONDARY, border_width=1,
            border_color=T.BORDER, width=140, height=34,
            command=self._export_json, state="disabled",
        )
        self.export_btn.pack(side="right", padx=(10, 0))
        self.load_btn = ctk.CTkButton(
            btn_frame, text="◉ LOAD PCAP",
            font=("Consolas", 12, "bold"),
            fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER,
            text_color="#ffffff", width=140, height=34,
            command=self._load_file,
        )
        self.load_btn.pack(side="right")

        # Status bar
        self.status_bar = ctk.CTkFrame(
            self, height=28, fg_color="#060a0f", corner_radius=0
        )
        self.status_bar.pack(fill="x", side="bottom")
        self.status_bar.pack_propagate(False)
        self.status_label = ctk.CTkLabel(
            self.status_bar,
            text="  Ready — drop a PCAP to begin hunting",
            font=("Consolas", 11), text_color=T.TEXT_DIM, anchor="w",
        )
        self.status_label.pack(side="left", padx=10, fill="x")
        ctk.CTkLabel(
            self.status_bar, text="NEATLABS™",
            font=("Consolas", 10), text_color=T.TEXT_DIM, anchor="e",
        ).pack(side="right", padx=10)

    # ------------------------------------------------------------------
    # Screen: Drop zone (landing page)
    # ------------------------------------------------------------------

    def _show_dropzone(self) -> None:
        """Display the landing / file-selection screen."""
        self._clear_main()
        center = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        center.place(relx=0.5, rely=0.45, anchor="center")

        ctk.CTkLabel(
            center, text="⊕", font=("Consolas", 72), text_color=T.RED_CRIT,
        ).pack()
        ctk.CTkLabel(
            center, text="PCAP BLOODHOUND",
            font=("Consolas", 28, "bold"), text_color=T.TEXT_BRIGHT,
        ).pack(pady=(10, 4))
        ctk.CTkLabel(
            center, text="Drop a packet capture. The anomalies find you.",
            font=("Consolas", 14), text_color=T.TEXT_SECONDARY,
        ).pack(pady=(0, 24))

        # Feature tags
        tags_frame = ctk.CTkFrame(center, fg_color="transparent")
        tags_frame.pack(pady=(0, 30))
        tag_defs = [
            ("C2 Beaconing", T.RED_CRIT, T.RED_DIM),
            ("DNS Tunneling", T.CYAN_DNS, T.CYAN_DIM),
            ("NTLM Hashes", T.PURPLE_HASH, T.PURPLE_DIM),
            ("Cleartext Creds", T.ORANGE_HIGH, T.ORANGE_DIM),
            ("Data Exfil", T.YELLOW_MED, T.YELLOW_DIM),
        ]
        for text, fg, bg in tag_defs:
            ctk.CTkLabel(
                tags_frame, text=f"  {text}  ",
                font=("Consolas", 12, "bold"),
                text_color=fg, fg_color=bg,
                corner_radius=6, height=28,
            ).pack(side="left", padx=4)

        # Buttons
        ctk.CTkButton(
            center, text="◉  SELECT PCAP FILE",
            font=("Consolas", 15, "bold"),
            fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER,
            text_color="#ffffff", width=260, height=48,
            corner_radius=8, command=self._load_file,
        ).pack()
        ctk.CTkLabel(
            center, text="Supports .pcap and .pcapng files",
            font=("Consolas", 11), text_color=T.TEXT_DIM,
        ).pack(pady=(10, 0))

        ctk.CTkLabel(
            center, text="— or —",
            font=("Consolas", 12), text_color=T.TEXT_DIM,
        ).pack(pady=(14, 8))
        ctk.CTkButton(
            center, text="⚗  GENERATE TEST PCAP",
            font=("Consolas", 13, "bold"),
            fg_color=T.BG_INPUT, hover_color=T.BG_HOVER,
            text_color=T.BLUE_INFO, border_width=1,
            border_color=T.BORDER, width=260, height=42,
            corner_radius=8, command=self._generate_test_pcap,
        ).pack()
        ctk.CTkLabel(
            center, text="Creates a synthetic capture with all 5 threat types",
            font=("Consolas", 11), text_color=T.TEXT_DIM,
        ).pack(pady=(10, 0))

    # ------------------------------------------------------------------
    # Screen: Progress
    # ------------------------------------------------------------------

    def _show_progress(self, title: str = "ANALYSING CAPTURE") -> None:
        """Display the progress / loading screen."""
        self._clear_main()
        center = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        center.place(relx=0.5, rely=0.45, anchor="center")

        ctk.CTkLabel(
            center, text="⟳", font=("Consolas", 48), text_color=T.BLUE_INFO,
        ).pack()
        self._progress_title = ctk.CTkLabel(
            center, text=title,
            font=("Consolas", 20, "bold"), text_color=T.TEXT_BRIGHT,
        )
        self._progress_title.pack(pady=(10, 4))
        self._progress_detail = ctk.CTkLabel(
            center, text="Loading...",
            font=("Consolas", 12), text_color=T.TEXT_SECONDARY,
        )
        self._progress_detail.pack(pady=(0, 20))
        self._progress_bar = ctk.CTkProgressBar(
            center, width=400, height=8,
            fg_color=T.BG_INPUT, progress_color=T.ACCENT, corner_radius=4,
        )
        self._progress_bar.pack()
        self._progress_bar.set(0)
        self._progress_pct = ctk.CTkLabel(
            center, text="0%",
            font=("Consolas", 14, "bold"), text_color=T.TEXT_SECONDARY,
        )
        self._progress_pct.pack(pady=(10, 0))

    def _update_progress(self, pct: int, msg: str) -> None:
        """Thread-safe progress update (called via ``self.after``)."""
        try:
            self._progress_bar.set(pct / 100)
            self._progress_pct.configure(text=f"{pct}%")
            self._progress_detail.configure(text=msg)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Screen: Results dashboard
    # ------------------------------------------------------------------

    def _show_dashboard(self) -> None:
        """Build and display the results dashboard."""
        self._clear_main()

        # Sidebar
        sidebar = ctk.CTkFrame(
            self.main_frame, width=300,
            fg_color=T.BG_PANEL, corner_radius=0,
        )
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._build_sidebar(sidebar)

        # Content area
        content = ctk.CTkFrame(
            self.main_frame, fg_color=T.BG_DARK, corner_radius=0,
        )
        content.pack(side="left", fill="both", expand=True)
        self._build_content(content)

    def _build_sidebar(self, parent: ctk.CTkFrame) -> None:
        """Populate the sidebar with stats and threat summary."""
        assert self.stats is not None and self.results is not None

        self._sidebar_section(parent, "CAPTURE OVERVIEW", [
            ("Packets", f"{self.stats['total_packets']:,}"),
            ("Duration", _fmt_duration(self.stats.get("capture_duration", 0))),
            ("Total Data", _fmt_bytes(self.stats.get("total_bytes", 0))),
            ("Unique Src IPs", str(self.stats.get("unique_src_ips", 0))),
            ("Unique Dst IPs", str(self.stats.get("unique_dst_ips", 0))),
        ])
        self._sidebar_section(parent, "PROTOCOL BREAKDOWN", [
            ("TCP", f"{self.stats['tcp_packets']:,}"),
            ("UDP", f"{self.stats['udp_packets']:,}"),
            ("DNS Queries", f"{self.stats['dns_queries']:,}"),
            ("HTTP", f"{self.stats['http_packets']:,}"),
        ])

        # Divider
        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=15, pady=10
        )
        ctk.CTkLabel(
            parent, text="THREAT SUMMARY",
            font=("Consolas", 11, "bold"), text_color=T.TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(5, 8))

        threat_defs = [
            ("C2 Beaconing", "beaconing", T.RED_CRIT, T.RED_DIM),
            ("DNS Tunneling", "dns_tunneling", T.CYAN_DNS, T.CYAN_DIM),
            ("NTLM Hashes", "ntlm_hashes", T.PURPLE_HASH, T.PURPLE_DIM),
            ("Cleartext Creds", "cleartext_creds", T.ORANGE_HIGH, T.ORANGE_DIM),
            ("Data Exfil", "data_exfil", T.YELLOW_MED, T.YELLOW_DIM),
        ]
        total_findings = 0
        for label, key, fg, bg in threat_defs:
            count = len(self.results.get(key, []))
            total_findings += count
            row = ctk.CTkFrame(parent, fg_color="transparent", height=36)
            row.pack(fill="x", padx=15, pady=2)
            row.pack_propagate(False)
            ctk.CTkLabel(
                row, text=label, font=("Consolas", 12),
                text_color=fg, anchor="w",
            ).pack(side="left", padx=5)
            badge_bg = bg if count == 0 else fg
            badge_fg = T.TEXT_DIM if count == 0 else "#000000"
            ctk.CTkLabel(
                row, text=str(count), font=("Consolas", 12, "bold"),
                text_color=badge_fg, fg_color=badge_bg,
                corner_radius=10, width=36, height=24,
            ).pack(side="right", padx=5)

        # Totals
        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=15, pady=10
        )
        totals_frame = ctk.CTkFrame(parent, fg_color="transparent")
        totals_frame.pack(fill="x", padx=20)
        ctk.CTkLabel(
            totals_frame, text="TOTAL FINDINGS",
            font=("Consolas", 12, "bold"), text_color=T.TEXT_SECONDARY,
        ).pack(side="left")
        total_color = T.RED_CRIT if total_findings > 0 else T.GREEN_LOW
        ctk.CTkLabel(
            totals_frame, text=str(total_findings),
            font=("Consolas", 18, "bold"), text_color=total_color,
        ).pack(side="right")

        # Threat level badge
        if total_findings > 10:
            level, level_color = "CRITICAL", T.RED_CRIT
        elif total_findings > 5:
            level, level_color = "HIGH", T.ORANGE_HIGH
        elif total_findings > 0:
            level, level_color = "MEDIUM", T.YELLOW_MED
        else:
            level, level_color = "CLEAN", T.GREEN_LOW

        level_frame = ctk.CTkFrame(
            parent, fg_color=T.BG_CARD, corner_radius=8,
            border_width=1, border_color=T.BORDER,
        )
        level_frame.pack(fill="x", padx=15, pady=(15, 10))
        ctk.CTkLabel(
            level_frame, text="THREAT LEVEL",
            font=("Consolas", 10), text_color=T.TEXT_DIM,
        ).pack(pady=(10, 2))
        ctk.CTkLabel(
            level_frame, text=level,
            font=("Consolas", 22, "bold"), text_color=level_color,
        ).pack(pady=(0, 10))

        # Top ports
        top_protos = self.stats.get("top_protocols", [])
        if top_protos:
            ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
                fill="x", padx=15, pady=10
            )
            ctk.CTkLabel(
                parent, text="TOP PORTS",
                font=("Consolas", 11, "bold"), text_color=T.TEXT_DIM,
            ).pack(anchor="w", padx=20, pady=(5, 5))
            for proto, count in top_protos[:8]:
                row = ctk.CTkFrame(parent, fg_color="transparent", height=22)
                row.pack(fill="x", padx=20, pady=1)
                row.pack_propagate(False)
                ctk.CTkLabel(
                    row, text=proto, font=("Consolas", 10),
                    text_color=T.BLUE_INFO, anchor="w",
                ).pack(side="left")
                ctk.CTkLabel(
                    row, text=f"{count:,}", font=("Consolas", 10),
                    text_color=T.TEXT_DIM, anchor="e",
                ).pack(side="right")

    @staticmethod
    def _sidebar_section(
        parent: ctk.CTkFrame,
        title: str,
        items: List[tuple],
    ) -> None:
        """Add a labelled section of key-value pairs to the sidebar."""
        ctk.CTkLabel(
            parent, text=title,
            font=("Consolas", 11, "bold"), text_color=T.TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(15, 8))
        for label, value in items:
            row = ctk.CTkFrame(parent, fg_color="transparent", height=24)
            row.pack(fill="x", padx=20, pady=1)
            row.pack_propagate(False)
            ctk.CTkLabel(
                row, text=label, font=("Consolas", 12),
                text_color=T.TEXT_SECONDARY, anchor="w",
            ).pack(side="left")
            ctk.CTkLabel(
                row, text=value, font=("Consolas", 12, "bold"),
                text_color=T.TEXT_PRIMARY, anchor="e",
            ).pack(side="right")

    def _build_content(self, parent: ctk.CTkFrame) -> None:
        """Build the tabbed content area with finding renderers."""
        assert self.results is not None

        # Tab bar
        tab_bar = ctk.CTkFrame(
            parent, height=44, fg_color=T.BG_PANEL, corner_radius=0,
        )
        tab_bar.pack(fill="x")
        tab_bar.pack_propagate(False)
        self._tab_content = ctk.CTkFrame(
            parent, fg_color=T.BG_DARK, corner_radius=0,
        )
        self._tab_content.pack(fill="both", expand=True)

        tab_defs = [
            ("beaconing", "◎ C2 BEACONING", T.RED_CRIT, render_beaconing),
            ("dns_tunneling", "◈ DNS TUNNELING", T.CYAN_DNS, render_dns_tunneling),
            ("ntlm_hashes", "⚿ NTLM HASHES", T.PURPLE_HASH, render_ntlm),
            ("cleartext_creds", "⚠ CREDENTIALS", T.ORANGE_HIGH, render_credentials),
            ("data_exfil", "⬆ DATA EXFIL", T.YELLOW_MED, render_exfiltration),
        ]

        self._tabs: Dict[str, ctk.CTkFrame] = {}
        self._tab_buttons: Dict[str, ctk.CTkButton] = {}

        first_populated: Optional[str] = None

        for key, label, color, renderer in tab_defs:
            findings = self.results.get(key, [])
            count = len(findings)
            btn_text = f"{label} ({count})"
            btn = ctk.CTkButton(
                tab_bar, text=btn_text,
                font=("Consolas", 12, "bold"),
                fg_color="transparent", hover_color=T.BG_HOVER,
                text_color=color if count > 0 else T.TEXT_DIM,
                corner_radius=0, height=44, anchor="center",
                command=lambda k=key: self._switch_tab(k),
            )
            btn.pack(side="left", padx=1)
            self._tab_buttons[key] = btn

            # Build tab frame
            frame = ctk.CTkFrame(
                self._tab_content, fg_color=T.BG_DARK, corner_radius=0,
            )
            self._tabs[key] = frame
            if findings:
                scroll = ctk.CTkScrollableFrame(
                    frame, fg_color=T.BG_DARK,
                    scrollbar_button_color=T.BG_INPUT,
                    scrollbar_button_hover_color=T.BORDER_LIGHT,
                )
                scroll.pack(fill="both", expand=True, padx=10, pady=10)
                renderer(scroll, findings)
                if first_populated is None:
                    first_populated = key
            else:
                render_empty(frame)

        self._switch_tab(first_populated or "beaconing")

    def _switch_tab(self, key: str) -> None:
        """Show the selected tab, hide all others."""
        for k, frame in self._tabs.items():
            frame.pack_forget()
        self._tabs[key].pack(fill="both", expand=True)
        for k, btn in self._tab_buttons.items():
            btn.configure(
                fg_color=T.BG_INPUT if k == key else "transparent"
            )

    # ==================================================================
    # Actions
    # ==================================================================

    def _load_file(self) -> None:
        """Open a file dialog and start analysis."""
        filepath = filedialog.askopenfilename(
            title="Select PCAP File",
            filetypes=[
                ("PCAP Files", "*.pcap *.pcapng *.cap"),
                ("All Files", "*.*"),
            ],
        )
        if filepath:
            self._run_analysis(filepath)

    def _generate_test_pcap(self) -> None:
        """Generate a synthetic test PCAP and analyse it."""
        self._show_progress("GENERATING TEST PCAP")

        def progress_cb(pct: int, msg: str) -> None:
            self.after(0, lambda: self._update_progress(pct, msg))

        def status_cb(msg: str) -> None:
            self.after(
                0, lambda: self.status_label.configure(text=f"  {msg}")
            )

        def run() -> None:
            try:
                from bloodhound.test_pcap_generator import generate_test_pcap

                output = os.path.join(
                    tempfile.gettempdir(), "bloodhound_test_capture.pcap"
                )
                generate_test_pcap(output, progress_cb, status_cb)
                self.after(0, lambda: self._run_analysis(output))
            except Exception as exc:
                tb = traceback.format_exc()
                self.after(
                    0, lambda: self._on_analysis_error(str(exc), tb)
                )

        threading.Thread(target=run, daemon=True).start()

    def _run_analysis(self, filepath: str) -> None:
        """Run the analysis pipeline in a background thread."""
        self.current_file = filepath
        self._show_progress()

        def progress_cb(pct: int, msg: str) -> None:
            self.after(0, lambda: self._update_progress(pct, msg))

        def status_cb(msg: str) -> None:
            self.after(
                0, lambda: self.status_label.configure(text=f"  {msg}")
            )

        def run() -> None:
            try:
                analyzer = PcapAnalyzer(
                    filepath,
                    progress_cb=progress_cb,
                    status_cb=status_cb,
                )
                results, stats = analyzer.analyze()
                self.after(
                    0, lambda: self._on_analysis_complete(results, stats)
                )
            except Exception as exc:
                tb = traceback.format_exc()
                self.after(
                    0, lambda: self._on_analysis_error(str(exc), tb)
                )

        threading.Thread(target=run, daemon=True).start()

    def _on_analysis_complete(
        self,
        results: Dict[str, List],
        stats: Dict[str, Any],
    ) -> None:
        """Handle successful analysis completion."""
        self.results = results
        self.stats = stats
        self.export_btn.configure(state="normal")

        filename = os.path.basename(self.current_file or "")
        total = sum(len(v) for v in results.values() if isinstance(v, list))
        self.status_label.configure(
            text=(
                f"  {filename} — {stats['total_packets']:,} packets "
                f"analysed — {total} findings"
            )
        )
        self._show_dashboard()

    def _on_analysis_error(self, error: str, tb: str) -> None:
        """Handle analysis failure."""
        log.error("Analysis failed: %s\n%s", error, tb)
        self._show_dropzone()
        self.status_label.configure(text=f"  Error: {error}")
        messagebox.showerror("Analysis Error", f"{error}\n\n{tb}")

    def _export_json(self) -> None:
        """Export findings to a JSON report file."""
        if not self.results or not self.current_file:
            return
        filepath = filedialog.asksaveasfilename(
            title="Export Findings",
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json")],
            initialfile=(
                f"bloodhound_report_"
                f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            ),
        )
        if not filepath:
            return
        export_json(self.results, self.stats, self.current_file, filepath)
        self.status_label.configure(
            text=f"  Exported to {os.path.basename(filepath)}"
        )

    # ==================================================================
    # Helpers
    # ==================================================================

    def _clear_main(self) -> None:
        """Remove all children from the main content frame."""
        for widget in self.main_frame.winfo_children():
            widget.destroy()


# ------------------------------------------------------------------
# Formatting utilities (module-level, used by sidebar)
# ------------------------------------------------------------------

def _fmt_bytes(num_bytes: int) -> str:
    """Human-readable byte formatting."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _fmt_duration(seconds: float) -> str:
    """Format a duration in seconds to a human-readable string."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        return f"{seconds / 60:.1f}m"
    else:
        hours = int(seconds // 3600)
        mins = int((seconds % 3600) // 60)
        return f"{hours}h {mins}m"
