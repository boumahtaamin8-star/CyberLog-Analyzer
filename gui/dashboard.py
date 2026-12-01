import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from core.log_parser import parse_file
from core.detector import detect_repeated_failed_logins
from core.analyzer import build_summary
from utils.exporter import export_csv

BG = "#080D1A"
PANEL = "#111B2E"
FG = "#EAF2FF"
ACCENT = "#00BFFF"

SECONDARY = "#172640"
BORDER = "#263B5A"
MUTED = "#8BA3C7"

class CyberLogDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CyberLog Analyzer | SOC Dashboard")
        self.geometry("1180x720")
        self.minsize(900, 560)
        self.configure(bg=BG)
        self.events = []
        self.filtered_events = []
        self._style()
        self._build_ui()

    def _style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, foreground=FG,
                        fieldbackground=PANEL, rowheight=32, borderwidth=0)
        style.configure("Treeview.Heading", background=SECONDARY, foreground=ACCENT,
                        font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", "#164B78")], foreground=[("selected","white")])
        style.configure("TCombobox", fieldbackground=PANEL, background=SECONDARY,
                        foreground=FG)

    def _build_ui(self):
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=22, pady=(18, 10))
        tk.Label(header, text="CYBERLOG ANALYZER", bg=BG, fg=ACCENT,
                 font=("Segoe UI", 21, "bold")).pack(side="left")
        tk.Label(header, text="  |  Security Log Monitoring", bg=BG, fg="#a9bac4",
                 font=("Segoe UI", 11)).pack(side="left", pady=(8, 0))

        toolbar = tk.Frame(self, bg=BG)
        toolbar.pack(fill="x", padx=22, pady=8)
        self._button(toolbar, "Open Log File", self.open_file).pack(side="left", padx=(0, 8))
        self._button(toolbar, "Export CSV", self.export).pack(side="left", padx=8)
        self.file_label = tk.Label(toolbar, text="No file loaded", bg=BG, fg="#9fb0ba")
        self.file_label.pack(side="left", padx=14)

        cards = tk.Frame(self, bg=BG)
        cards.pack(fill="x", padx=22, pady=12)
        self.metrics = {}
        for key, label in [("total", "TOTAL EVENTS"), ("high", "HIGH"), ("critical", "CRITICAL"),
                           ("medium", "MEDIUM"), ("unique_ips", "UNIQUE IPs")]:
            card = tk.Frame(cards, bg=PANEL, padx=15, pady=12)
            card.pack(side="left", fill="both", expand=True, padx=(0, 9))
            tk.Label(card, text=label, bg=PANEL, fg="#9fb0ba",
                     font=("Segoe UI", 9, "bold")).pack(anchor="w")
            value = tk.Label(card, text="0", bg=PANEL, fg=FG,
                             font=("Segoe UI", 22, "bold"))
            value.pack(anchor="w", pady=(5, 0))
            self.metrics[key] = value

        filters = tk.Frame(self, bg=BG)
        filters.pack(fill="x", padx=22, pady=(8, 5))
        tk.Label(filters, text="Severity:", bg=BG, fg=FG).pack(side="left")
        self.severity_var = tk.StringVar(value="ALL")
        combo = ttk.Combobox(filters, textvariable=self.severity_var,
                             values=["ALL", "INFO", "MEDIUM", "HIGH", "CRITICAL"],
                             state="readonly", width=14)
        combo.pack(side="left", padx=8)
        combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filter())
        tk.Label(filters, text="Search:", bg=BG, fg=FG).pack(side="left", padx=(18, 5))
        self.search_var = tk.StringVar()
        search = tk.Entry(filters, textvariable=self.search_var, bg=PANEL, fg=FG,
                          insertbackground=FG, relief="flat", width=32)
        search.pack(side="left", ipady=6)
        search.bind("<KeyRelease>", lambda _e: self.apply_filter())

        table_frame = tk.Frame(self, bg=PANEL)
        table_frame.pack(fill="both", expand=True, padx=22, pady=(5, 10))
        columns = ("timestamp", "ip", "event_type", "severity", "message")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        widths = {"timestamp": 155, "ip": 125, "event_type": 175, "severity": 90, "message": 550}
        for col in columns:
            self.tree.heading(col, text=col.replace("_", " ").title())
            self.tree.column(col, width=widths[col], minwidth=80, anchor="w")
        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.tree.pack(side="top", fill="both", expand=True)
        xscroll.pack(side="bottom", fill="x")
        yscroll.pack(side="right", fill="y")
        self.tree.tag_configure("CRITICAL", foreground="#ff6b6b")
        self.tree.tag_configure("HIGH", foreground="#ff9f43")
        self.tree.tag_configure("MEDIUM", foreground="#ffd166")
        self.tree.tag_configure("INFO", foreground="#a8dadc")

        self.status = tk.Label(self, text="Ready | Load a log file to begin analysis",
                               bg=BG, fg="#9fb0ba", anchor="w")
        self.status.pack(fill="x", padx=22, pady=(0, 12))

    def _button(self, parent, label, command):
        return tk.Button(parent, text=label, command=command, bg="#075985",
                         fg="white", activebackground=ACCENT, activeforeground="#080D1A",
                         relief="flat", padx=16, pady=9, cursor="hand2",
                         font=("Segoe UI", 10, "bold"))

    def open_file(self):
        path = filedialog.askopenfilename(
            title="Select a log file",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            parsed = parse_file(path)
            alerts = detect_repeated_failed_logins(parsed, threshold=5)
            self.events = parsed + alerts
            self.file_label.config(text=path.split("/")[-1].split("\\")[-1])
            self.update_dashboard()
            self.status.config(text=f"Loaded {len(parsed)} log lines | Generated {len(alerts)} detection alert(s)")
        except OSError as exc:
            messagebox.showerror("File error", f"Could not read file:\n{exc}")

    def update_dashboard(self):
        summary = build_summary(self.events)
        for key, label in self.metrics.items():
            label.config(text=str(summary[key]))
        self.apply_filter()

    def apply_filter(self):
        severity = self.severity_var.get()
        query = self.search_var.get().lower().strip()
        self.filtered_events = [
            e for e in self.events
            if (severity == "ALL" or e["severity"] == severity)
            and (not query or query in " ".join(str(v) for v in e.values()).lower())
        ]
        for item in self.tree.get_children():
            self.tree.delete(item)
        for event in self.filtered_events:
            self.tree.insert("", "end", values=(
                event["timestamp"], event["ip"], event["event_type"],
                event["severity"], event["message"]
            ), tags=(event["severity"],))
        self.status.config(text=f"Showing {len(self.filtered_events)} of {len(self.events)} events")

    def export(self):
        if not self.events:
            messagebox.showinfo("Nothing to export", "Load a log file first.")
            return
        destination = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile="cyberlog_report.csv"
        )
        if destination:
            try:
                export_csv(self.events, destination)
                messagebox.showinfo("Export complete", f"Report saved to:\n{destination}")
            except OSError as exc:
                messagebox.showerror("Export error", str(exc))
