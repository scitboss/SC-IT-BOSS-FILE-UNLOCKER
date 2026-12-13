# scitboss_file_unlocker.py
# SC-IT BOSS FILE UNLOCKER  v1.3.0
# Developer: CHOWDHURY-VAI
# Windows 10/11 
#
# - Offline-first. User-supplied password lists only.
# - Originals never modified.
# - Robust dependency installer (works as .py and as bundled EXE).
# - UAC admin relaunch built-in.

import os, sys, csv, json, shutil, zipfile, subprocess, threading, traceback
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import webbrowser
from pathlib import Path
from datetime import datetime

APP_NAME    = "SC-IT BOSS FILE UNLOCKER"
APP_VERSION = "1.3.0"
DEV_NAME    = "CHOWDHURY-VAI"
DEV_LINKS = [
    ("GitHub",  "https://github.com/chowdhuryvai"),
    ("Website", "https://www.softkeybazar.com"),
    ("Website", "https://www.crackybay.com"),
    ("Website", "https://www.scitboss.com"),
]
HISTORY_FILE = Path.home() / ".scitboss_unlocker_history.json"

def is_frozen():
    return getattr(sys, "frozen", False)

# ---------- Dependency spec ----------
REQUIRED_PKGS = [
    ("msoffcrypto-tool", "msoffcrypto"),
    ("openpyxl",         "openpyxl"),
    ("python-docx",      "docx"),
    ("python-pptx",      "pptx"),
    ("PyPDF2",           "PyPDF2"),
    ("pikepdf",          "pikepdf"),
    ("pyzipper",         "pyzipper"),
    ("py7zr",            "py7zr"),
    ("rarfile",          "rarfile"),
]

DEPS = {}
def _probe_all():
    for pipname, impname in REQUIRED_PKGS:
        try:
            __import__(impname); DEPS[impname] = True
        except Exception:
            DEPS[impname] = False
_probe_all()

def missing_pkgs():
    return [(p, i) for p, i in REQUIRED_PKGS if not DEPS.get(i, False)]

# ---------- pip runner helpers ----------
def _python_for_pip():
    """Return a real Python interpreter for running pip.
    - Normal run: sys.executable IS Python → fine.
    - Frozen EXE: sys.executable is the EXE → find python on PATH or base.
    """
    if not is_frozen():
        return sys.executable
    for cand in ("py", "python", "python3"):
        p = shutil.which(cand)
        if p:
            return p
    base = getattr(sys, "_base_executable", None)
    if base and Path(base).exists():
        return base
    return None

def _pip_prefix():
    py = _python_for_pip()
    if not py:
        return None
    return [py, "-m", "pip"]

# ---------- admin helpers ----------
def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def relaunch_as_admin():
    try:
        import ctypes
        if is_frozen():
            exe = sys.executable; params = ""
        else:
            exe = sys.executable; params = f'"{os.path.abspath(__file__)}"'
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return ret > 32
    except Exception:
        return False

# ---------- Format detection ----------
FORMATS = {
    ".docx": "Word (OOXML)",  ".doc": "Word (legacy OLE)",
    ".xlsx": "Excel (OOXML)", ".xls": "Excel (legacy OLE)",
    ".pptx": "PowerPoint (OOXML)", ".ppt": "PowerPoint (legacy OLE)",
    ".pdf":  "PDF", ".zip": "ZIP", ".7z": "7Z", ".rar": "RAR",
    ".txt":  "Text", ".csv": "CSV",
}
def detect_format(path: Path) -> str:
    return FORMATS.get(path.suffix.lower(), "Unknown")

def sniff_encrypted(path: Path) -> str:
    ext = path.suffix.lower()
    try:
        if ext in (".docx", ".xlsx", ".pptx"):
            with open(path, "rb") as f: sig = f.read(8)
            if sig.startswith(b"\xD0\xCF\x11\xE0"):
                return "Encrypted (OOXML in OLE2 container)"
            return "Not encrypted (may have editing protection)"
        if ext == ".pdf":
            with open(path, "rb") as f: head = f.read(4096)
            return "Encrypted PDF (opening password)" if b"/Encrypt" in head else "Not encrypted"
        if ext == ".zip":
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if i.flag_bits & 0x1: return "Encrypted ZIP (AES/ZipCrypto)"
            return "Not encrypted"
        if ext == ".7z":  return "7Z archive (password may be required)"
        if ext == ".rar": return "RAR archive (password may be required)"
        if ext in (".doc", ".xls", ".ppt"): return "Legacy OLE — best-effort detection"
        if ext in (".txt", ".csv"): return "Plain text"
    except Exception as e:
        return f"Detection error: {e}"
    return "Unknown"

# ---------- Verifiers ----------
class UnsupportedFormat(Exception): pass

def verify_office(path, pwd):
    if not DEPS.get("msoffcrypto"): raise UnsupportedFormat("msoffcrypto-tool not installed")
    import msoffcrypto, io
    with open(path, "rb") as f:
        try:
            office = msoffcrypto.OfficeFile(f)
            office.load_key(password=pwd)
            office.decrypt(io.BytesIO())
            return True
        except Exception: return False

def verify_pdf(path, pwd):
    if DEPS.get("pikepdf"):
        import pikepdf
        try:
            with pikepdf.open(path, password=pwd): return True
        except Exception: return False
    if DEPS.get("PyPDF2"):
        import PyPDF2
        try:
            with open(path, "rb") as f:
                r = PyPDF2.PdfReader(f)
                if r.is_encrypted:
                    r.decrypt(pwd); return len(r.pages) > 0
                return True
        except Exception: return False
    raise UnsupportedFormat("pikepdf or PyPDF2 not installed")

def verify_zip(path, pwd):
    if DEPS.get("pyzipper"):
        import pyzipper
        try:
            with pyzipper.AESZipFile(path) as z:
                z.setpassword(pwd.encode()); z.testzip(); return True
        except Exception: pass
    try:
        with zipfile.ZipFile(path) as z:
            z.setpassword(pwd.encode()); z.testzip(); return True
    except Exception: return False

def verify_7z(path, pwd):
    if not DEPS.get("py7zr"): raise UnsupportedFormat("py7zr not installed")
    import py7zr
    try:
        with py7zr.SevenZipFile(path, mode="r", password=pwd) as z: z.getnames()
        return True
    except Exception: return False

def verify_rar(path, pwd):
    if not DEPS.get("rarfile"): raise UnsupportedFormat("rarfile + UnRAR.exe required")
    import rarfile
    try:
        with rarfile.RarFile(path) as r:
            r.setpassword(pwd); r.testrar(); return True
    except Exception: return False

def verify_legacy(path, pwd):
    raise UnsupportedFormat("Legacy .doc/.xls/.ppt not supported — convert to OOXML first")

VERIFIERS = {
    ".docx": verify_office, ".xlsx": verify_office, ".pptx": verify_office,
    ".pdf": verify_pdf, ".zip": verify_zip, ".7z": verify_7z, ".rar": verify_rar,
    ".doc": verify_legacy, ".xls": verify_legacy, ".ppt": verify_legacy,
}
def verify_password(path, pwd):
    fn = VERIFIERS.get(path.suffix.lower())
    if not fn: raise UnsupportedFormat(f"No verifier for {path.suffix}")
    return fn(path, pwd)

# ---------- Unlockers ----------
def unlock_office(src, pwd, outdir):
    if not DEPS.get("msoffcrypto"): raise UnsupportedFormat("msoffcrypto-tool not installed")
    import msoffcrypto
    out = outdir / (src.stem + "_UNLOCKED" + src.suffix)
    with open(src, "rb") as f:
        office = msoffcrypto.OfficeFile(f)
        office.load_key(password=pwd)
        with open(out, "wb") as o: office.decrypt(o)
    return out

def unlock_pdf(src, pwd, outdir):
    out = outdir / (src.stem + "_UNLOCKED.pdf")
    if DEPS.get("pikepdf"):
        import pikepdf
        with pikepdf.open(src, password=pwd) as pdf: pdf.save(out)
        return out
    if DEPS.get("PyPDF2"):
        import PyPDF2
        with open(src, "rb") as f:
            r = PyPDF2.PdfReader(f)
            if r.is_encrypted: r.decrypt(pwd)
            w = PyPDF2.PdfWriter()
            for p in r.pages: w.add_page(p)
            with open(out, "wb") as o: w.write(o)
        return out
    raise UnsupportedFormat("pikepdf or PyPDF2 not installed")

def unlock_zip(src, pwd, outdir):
    out = outdir / (src.stem + "_UNLOCKED"); out.mkdir(exist_ok=True)
    if DEPS.get("pyzipper"):
        import pyzipper
        try:
            with pyzipper.AESZipFile(src) as z:
                z.setpassword(pwd.encode()); z.extractall(out)
            return out
        except Exception: pass
    with zipfile.ZipFile(src) as z:
        z.setpassword(pwd.encode()); z.extractall(out)
    return out

def unlock_7z(src, pwd, outdir):
    if not DEPS.get("py7zr"): raise UnsupportedFormat("py7zr not installed")
    import py7zr
    out = outdir / (src.stem + "_UNLOCKED"); out.mkdir(exist_ok=True)
    with py7zr.SevenZipFile(src, mode="r", password=pwd) as z: z.extractall(out)
    return out

def unlock_rar(src, pwd, outdir):
    if not DEPS.get("rarfile"): raise UnsupportedFormat("rarfile + UnRAR.exe required")
    import rarfile
    out = outdir / (src.stem + "_UNLOCKED"); out.mkdir(exist_ok=True)
    with rarfile.RarFile(src) as r:
        r.setpassword(pwd); r.extractall(out)
    return out

UNLOCKERS = {
    ".docx": unlock_office, ".xlsx": unlock_office, ".pptx": unlock_office,
    ".pdf": unlock_pdf, ".zip": unlock_zip, ".7z": unlock_7z, ".rar": unlock_rar,
}

# ---------- Password list ----------
def load_password_list(paths):
    seen, out = set(), []
    for p in paths:
        p = Path(p)
        if not p.exists(): continue
        try:
            if p.suffix.lower() == ".csv":
                with open(p, "r", encoding="utf-8", errors="ignore", newline="") as f:
                    for row in csv.reader(f):
                        if row:
                            pw = row[0].strip()
                            if pw and pw not in seen: seen.add(pw); out.append(pw)
            else:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        pw = line.rstrip("\r\n")
                        if pw and pw not in seen: seen.add(pw); out.append(pw)
        except Exception as e: print(f"[warn] {p}: {e}")
    return out

# ---------- Scan worker ----------
class ScanWorker(threading.Thread):
    def __init__(self, filepath, passwords, outdir, on_progress, on_match, on_done, on_error):
        super().__init__(daemon=True)
        self.filepath, self.passwords, self.outdir = filepath, passwords, outdir
        self.on_progress, self.on_match, self.on_done, self.on_error = on_progress, on_match, on_done, on_error
        self._pause = threading.Event(); self._pause.set()
        self._stop = threading.Event()
    def pause(self):  self._pause.clear()
    def resume(self): self._pause.set()
    def stop(self):   self._stop.set(); self._pause.set()
    def run(self):
        total = len(self.passwords)
        try:
            for i, pw in enumerate(self.passwords):
                if self._stop.is_set():
                    self.on_done(False, None, "Stopped by user"); return
                self._pause.wait()
                if self._stop.is_set():
                    self.on_done(False, None, "Stopped by user"); return
                try: ok = verify_password(self.filepath, pw)
                except UnsupportedFormat as ue:
                    self.on_error(str(ue)); return
                except Exception as e:
                    self.on_error(f"Verification error: {e}"); return
                self.on_progress(i + 1, total)
                if ok:
                    out = None
                    unlocker = UNLOCKERS.get(self.filepath.suffix.lower())
                    if unlocker:
                        try: out = unlocker(self.filepath, pw, self.outdir)
                        except Exception as e:
                            self.on_match(pw, None, f"Match but unlock failed: {e}")
                            self.on_done(True, pw, "Match (unlock failed)"); return
                    self.on_match(pw, out, None)
                    self.on_done(True, pw, str(out) if out else "Match")
                    return
            self.on_done(False, None, "No match in list")
        except Exception:
            self.on_error(traceback.format_exc())

# ---------- History ----------
def load_history():
    if HISTORY_FILE.exists():
        try: return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        except Exception: return []
    return []
def save_history(h):
    try: HISTORY_FILE.write_text(json.dumps(h[-200:], indent=2), encoding="utf-8")
    except Exception: pass
def append_history(e):
    h = load_history(); h.append(e); save_history(h)

# ---------- GUI ----------
BG, PANEL, ACC, FG, SUB, BTN = "#14161a", "#1c1f26", "#ff8c1a", "#f5f5f5", "#9aa3ad", "#2a2f38"

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1180x760"); self.minsize(1000, 680)
        self.configure(bg=BG)
        self.filepath = None; self.passwords = []; self.output_dir = None
        self.worker = None; self.matched_pw = None
        self._build_style(); self._build_layout(); self.show_page("dashboard")
        self.after(500, self._first_run_check)

    def _build_style(self):
        s = ttk.Style(self)
        try: s.theme_use("clam")
        except Exception: pass
        s.configure("TFrame", background=BG); s.configure("Panel.TFrame", background=PANEL)
        s.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        s.configure("Title.TLabel", background=PANEL, foreground=ACC, font=("Segoe UI", 16, "bold"))
        s.configure("H1.TLabel", background=BG, foreground=ACC, font=("Segoe UI", 20, "bold"))
        s.configure("Sub.TLabel", background=BG, foreground=SUB, font=("Segoe UI", 9))
        s.configure("Accent.TButton", background=ACC, foreground="#111", font=("Segoe UI", 10, "bold"), padding=8)
        s.map("Accent.TButton", background=[("active", "#ffa64d")])
        s.configure("Dark.TButton", background=BTN, foreground=FG, font=("Segoe UI", 10), padding=8)
        s.map("Dark.TButton", background=[("active", "#3a414d")])
        s.configure("Side.TButton", background=BG, foreground=FG, font=("Segoe UI", 11), anchor="w", padding=14)
        s.map("Side.TButton", background=[("active", "#242932")], foreground=[("active", ACC)])
        s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG)
        s.configure("TProgressbar", troughcolor=PANEL, background=ACC, thickness=16)

    def _build_layout(self):
        sidebar = tk.Frame(self, bg="#0f1115", width=220); sidebar.pack(side="left", fill="y"); sidebar.pack_propagate(False)
        tk.Label(sidebar, text="SC-IT BOSS", bg="#0f1115", fg=ACC, font=("Segoe UI", 16, "bold")).pack(pady=(24, 2), padx=18, anchor="w")
        tk.Label(sidebar, text="FILE UNLOCKER", bg="#0f1115", fg=FG, font=("Segoe UI", 10)).pack(padx=18, anchor="w")
        tk.Frame(sidebar, bg=ACC, height=2).pack(fill="x", padx=18, pady=14)
        for key, label in [("dashboard","Dashboard"),("unlocker","File Unlocker"),
                           ("plist","Password List Manager"),("history","Scan History"),
                           ("deps","Setup Dependencies"),("settings","Settings"),
                           ("about","About Developer")]:
            ttk.Button(sidebar, text=f"  {label}", style="Side.TButton",
                       command=lambda k=key: self.show_page(k)).pack(fill="x", padx=8, pady=2)
        tk.Label(sidebar, text="DEVELOP BY", bg="#0f1115", fg=SUB, font=("Segoe UI", 8)).pack(side="bottom")
        tk.Label(sidebar, text=DEV_NAME, bg="#0f1115", fg=ACC, font=("Segoe UI", 11, "bold")).pack(side="bottom", pady=(0, 10))

        main = tk.Frame(self, bg=BG); main.pack(side="left", fill="both", expand=True)
        self.page_host = tk.Frame(main, bg=BG); self.page_host.pack(fill="both", expand=True, padx=20, pady=20)

        footer = tk.Frame(main, bg="#0f1115", height=34); footer.pack(fill="x", side="bottom")
        tk.Label(footer, text=f"DEVELOP BY {DEV_NAME}  |", bg="#0f1115", fg=SUB, font=("Segoe UI", 8)).pack(side="left", padx=10)
        for label, url in DEV_LINKS:
            l = tk.Label(footer, text=label, bg="#0f1115", fg=ACC, cursor="hand2", font=("Segoe UI", 8, "underline"))
            l.pack(side="left", padx=6); l.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
        mode = "ADMIN" if is_admin() else "OFFLINE"
        tk.Label(footer, text=mode, bg="#0f1115", fg="#3ddc84", font=("Segoe UI", 8, "bold")).pack(side="right", padx=10)

    def _first_run_check(self):
        _probe_all()
        miss = missing_pkgs()
        if miss:
            ans = messagebox.askyesno(
                APP_NAME,
                f"{len(miss)} optional libraries missing.\n\n"
                "Click Yes to auto-install from PyPI (needs internet once).\n\n"
                "Install now?")
            if ans:
                self.show_page("deps"); self._start_install()

    def _clear(self):
        for w in self.page_host.winfo_children(): w.destroy()

    def show_page(self, key):
        self._clear()
        {"dashboard": self._page_dashboard,"unlocker": self._page_unlocker,
         "plist": self._page_plist,"history": self._page_history,
         "deps": self._page_deps,"settings": self._page_settings,
         "about": self._page_about}[key]()

    # ----- Dashboard -----
    def _page_dashboard(self):
        ttk.Label(self.page_host, text="Dashboard", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Overview of your unlocking session", style="Sub.TLabel").pack(anchor="w", pady=(0, 16))
        cards = tk.Frame(self.page_host, bg=BG); cards.pack(fill="x")
        def card(title, val, color):
            f = tk.Frame(cards, bg=PANEL); f.pack(side="left", expand=True, fill="x", padx=6)
            tk.Label(f, text=title, bg=PANEL, fg=SUB, font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(12, 0))
            tk.Label(f, text=str(val), bg=PANEL, fg=color, font=("Segoe UI", 22, "bold")).pack(anchor="w", padx=14, pady=(0, 12))
        card("Selected File", self.filepath.name if self.filepath else "—", FG)
        card("Passwords Loaded", len(self.passwords), ACC)
        card("Format", detect_format(self.filepath) if self.filepath else "—", "#3ddc84")
        card("Admin", "Yes" if is_admin() else "No", "#3ddc84" if is_admin() else SUB)

        info = tk.Frame(self.page_host, bg=PANEL); info.pack(fill="both", expand=True, pady=16)
        ttk.Label(info, text="Dependency Status", style="Title.TLabel").pack(anchor="w", padx=14, pady=10)
        grid = tk.Frame(info, bg=PANEL); grid.pack(fill="x", padx=14, pady=(0, 14))
        for i, (pip, imp) in enumerate(REQUIRED_PKGS):
            ok = DEPS.get(imp, False)
            tk.Label(grid, text=f"• {imp}", bg=PANEL, fg=FG, font=("Consolas", 9)).grid(row=i, column=0, sticky="w", padx=6, pady=1)
            tk.Label(grid, text="✓ ready" if ok else "✗ missing", bg=PANEL,
                     fg="#3ddc84" if ok else "#ff5555", font=("Consolas", 9)).grid(row=i, column=1, sticky="w", padx=6, pady=1)
        if missing_pkgs():
            ttk.Button(info, text="Install Missing Dependencies", style="Accent.TButton",
                       command=lambda: (self.show_page("deps"), self._start_install())).pack(padx=14, pady=8, anchor="w")

    # ----- File Unlocker -----
    def _page_unlocker(self):
        ttk.Label(self.page_host, text="File Unlocker", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Test supplied passwords — original never modified", style="Sub.TLabel").pack(anchor="w", pady=(0, 14))
        top = tk.Frame(self.page_host, bg=PANEL); top.pack(fill="x", pady=(0, 10))
        row = tk.Frame(top, bg=PANEL); row.pack(fill="x", padx=14, pady=12)
        ttk.Button(row, text="Select File", style="Accent.TButton", command=self._pick_file).pack(side="left")
        self.file_lbl = tk.Label(row, text=self.filepath.name if self.filepath else "No file selected", bg=PANEL, fg=FG, font=("Segoe UI", 10))
        self.file_lbl.pack(side="left", padx=12)
        row2 = tk.Frame(top, bg=PANEL); row2.pack(fill="x", padx=14, pady=(0, 12))
        ttk.Button(row2, text="Load Password List(s)", style="Dark.TButton", command=self._pick_plists).pack(side="left")
        self.plist_lbl = tk.Label(row2, text=f"{len(self.passwords)} passwords loaded", bg=PANEL, fg=SUB, font=("Segoe UI", 9))
        self.plist_lbl.pack(side="left", padx=12)
        info = tk.Frame(self.page_host, bg=PANEL); info.pack(fill="x", pady=(0, 10))
        self.info_lbl = tk.Label(info, text=self._file_info_text(), bg=PANEL, fg=FG, justify="left", font=("Consolas", 9), anchor="w")
        self.info_lbl.pack(fill="x", padx=14, pady=10)
        prog = tk.Frame(self.page_host, bg=PANEL); prog.pack(fill="x", pady=(0, 10))
        self.prog = ttk.Progressbar(prog, mode="determinate"); self.prog.pack(fill="x", padx=14, pady=(12, 4))
        self.prog_lbl = tk.Label(prog, text="Ready", bg=PANEL, fg=SUB, font=("Segoe UI", 9))
        self.prog_lbl.pack(anchor="w", padx=14, pady=(0, 10))
        act = tk.Frame(self.page_host, bg=BG); act.pack(fill="x", pady=(0, 10))
        for label, cmd in [("START SCAN", self._start_scan),("PAUSE", self._pause_scan),
                           ("RESUME", self._resume_scan),("STOP", self._stop_scan)]:
            ttk.Button(act, text=label, style="Accent.TButton" if label == "START SCAN" else "Dark.TButton",
                       command=cmd).pack(side="left", padx=4)
        res = tk.Frame(self.page_host, bg=PANEL); res.pack(fill="x", pady=(0, 10))
        ttk.Label(res, text="Result", style="Title.TLabel").pack(anchor="w", padx=14, pady=(10, 4))
        pwrow = tk.Frame(res, bg=PANEL); pwrow.pack(fill="x", padx=14)
        tk.Label(pwrow, text="Password:", bg=PANEL, fg=SUB, font=("Segoe UI", 10)).pack(side="left")
        self.pw_var = tk.StringVar(value="—")
        self.pw_entry = ttk.Entry(pwrow, textvariable=self.pw_var, show="•", width=40)
        self.pw_entry.pack(side="left", padx=8)
        self.btn_show = ttk.Button(pwrow, text="Show", style="Dark.TButton", command=self._toggle_show)
        self.btn_show.pack(side="left", padx=4)
        ttk.Button(pwrow, text="Copy", style="Dark.TButton", command=self._copy_pw).pack(side="left", padx=4)
        self.result_lbl = tk.Label(res, text="", bg=PANEL, fg=SUB, justify="left", font=("Segoe UI", 9), anchor="w")
        self.result_lbl.pack(fill="x", padx=14, pady=(8, 12))
        out = tk.Frame(self.page_host, bg=PANEL); out.pack(fill="x")
        orow = tk.Frame(out, bg=PANEL); orow.pack(fill="x", padx=14, pady=12)
        ttk.Button(orow, text="Choose Output Folder", style="Dark.TButton", command=self._pick_outdir).pack(side="left")
        self.out_lbl = tk.Label(orow, text=str(self.output_dir) if self.output_dir else "Not selected", bg=PANEL, fg=SUB, font=("Segoe UI", 9))
        self.out_lbl.pack(side="left", padx=10)
        ttk.Button(orow, text="Open Output Folder", style="Dark.TButton", command=self._open_outdir).pack(side="right")

    def _file_info_text(self):
        if not self.filepath: return "No file selected."
        try:
            return (f"File      : {self.filepath.name}\n"
                    f"Format    : {detect_format(self.filepath)}\n"
                    f"Size      : {self.filepath.stat().st_size:,} bytes\n"
                    f"Protection: {sniff_encrypted(self.filepath)}")
        except Exception as e: return f"Info error: {e}"

    def _pick_file(self):
        p = filedialog.askopenfilename(title="Select a file",
            filetypes=[("Supported","*.docx *.doc *.xlsx *.xls *.pptx *.ppt *.pdf *.zip *.7z *.rar *.txt *.csv"),
                       ("All files","*.*")])
        if not p: return
        self.filepath = Path(p)
        if hasattr(self, "file_lbl"): self.file_lbl.config(text=self.filepath.name)
        if hasattr(self, "info_lbl"): self.info_lbl.config(text=self._file_info_text())

    def _pick_plists(self):
        ps = filedialog.askopenfilenames(title="Select password list(s)",
            filetypes=[("Password lists","*.txt *.csv"),("All files","*.*")])
        if not ps: return
        self.passwords = load_password_list(ps)
        if hasattr(self, "plist_lbl"): self.plist_lbl.config(text=f"{len(self.passwords)} passwords loaded")

    def _pick_outdir(self):
        d = filedialog.askdirectory(title="Choose output folder")
        if d: self.output_dir = Path(d)
        if hasattr(self, "out_lbl"): self.out_lbl.config(text=str(self.output_dir) if self.output_dir else "Not selected")

    def _open_outdir(self):
        if self.output_dir and self.output_dir.exists():
            try: os.startfile(str(self.output_dir))
            except Exception: webbrowser.open(self.output_dir.as_uri())
        else: messagebox.showinfo(APP_NAME, "No output folder selected.")

    def _toggle_show(self):
        if self.pw_entry.cget("show") == "•":
            self.pw_entry.config(show=""); self.btn_show.config(text="Hide")
        else:
            self.pw_entry.config(show="•"); self.btn_show.config(text="Show")

    def _copy_pw(self):
        v = self.pw_var.get()
        if v and v != "—":
            self.clipboard_clear(); self.clipboard_append(v)
            self.result_lbl.config(text="Password copied to clipboard.")

    def _start_scan(self):
        if not self.filepath or not self.filepath.exists():
            messagebox.showerror(APP_NAME, "Please select a valid file."); return
        if not self.passwords:
            messagebox.showerror(APP_NAME, "Please load a password list first."); return
        if not self.output_dir:
            messagebox.showerror(APP_NAME, "Please choose an output folder first."); return
        if self.worker and self.worker.is_alive():
            messagebox.showinfo(APP_NAME, "A scan is already running."); return
        self.prog["maximum"] = len(self.passwords); self.prog["value"] = 0
        self.result_lbl.config(text="Scanning…", fg=SUB)
        self.worker = ScanWorker(self.filepath, self.passwords, self.output_dir,
                                 self._on_prog, self._on_match, self._on_done, self._on_error)
        self.worker.start()

    def _pause_scan(self):
        if self.worker and self.worker.is_alive(): self.worker.pause(); self.result_lbl.config(text="Paused.")
    def _resume_scan(self):
        if self.worker and self.worker.is_alive(): self.worker.resume(); self.result_lbl.config(text="Resumed.")
    def _stop_scan(self):
        if self.worker and self.worker.is_alive(): self.worker.stop(); self.result_lbl.config(text="Stopping…")

    def _on_prog(self, i, total):
        self.prog["value"] = i
        self.prog_lbl.config(text=f"Testing {i}/{total}  ({i*100//max(total,1)}%)")
    def _on_match(self, pw, out, err):
        self.matched_pw = pw; self.pw_var.set(pw)
        msg = f"✓ Password found: {pw}"
        if out: msg += f"\nOutput: {out}"
        if err: msg += f"\n{err}"
        self.result_lbl.config(text=msg, fg="#3ddc84" if out else ACC)
    def _on_done(self, ok, pw, msg):
        self.result_lbl.config(text=msg, fg="#3ddc84" if ok else SUB)
        append_history({"time": datetime.now().isoformat(timespec="seconds"),
                        "file": str(self.filepath) if self.filepath else "",
                        "format": detect_format(self.filepath) if self.filepath else "",
                        "found": bool(ok), "password": pw or "", "result": msg})
    def _on_error(self, err):
        self.result_lbl.config(text=f"Error: {err}", fg="#ff5555")

    # ----- Password List Manager -----
    def _page_plist(self):
        ttk.Label(self.page_host, text="Password List Manager", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Load local TXT / CSV wordlists. Nothing is uploaded.", style="Sub.TLabel").pack(anchor="w", pady=(0, 14))
        bar = tk.Frame(self.page_host, bg=BG); bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Add List(s)", style="Accent.TButton", command=self._pick_plists).pack(side="left")
        ttk.Button(bar, text="Clear", style="Dark.TButton", command=self._clear_plists).pack(side="left", padx=6)
        self.plist_count = tk.Label(bar, text=f"Total: {len(self.passwords)}", bg=BG, fg=ACC, font=("Segoe UI", 11, "bold"))
        self.plist_count.pack(side="left", padx=14)
        box = tk.Frame(self.page_host, bg=PANEL); box.pack(fill="both", expand=True)
        self.plist_text = scrolledtext.ScrolledText(box, bg=PANEL, fg=FG, insertbackground=FG, font=("Consolas", 10), relief="flat")
        self.plist_text.pack(fill="both", expand=True, padx=4, pady=4)
        for p in self.passwords[:5000]: self.plist_text.insert("end", p + "\n")

    def _clear_plists(self):
        self.passwords = []
        if hasattr(self, "plist_count"): self.plist_count.config(text="Total: 0")
        if hasattr(self, "plist_text"): self.plist_text.delete("1.0", "end")
        if hasattr(self, "plist_lbl"): self.plist_lbl.config(text="0 passwords loaded")

    # ----- History -----
    def _page_history(self):
        ttk.Label(self.page_host, text="Scan History", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Recent scans (last 200).", style="Sub.TLabel").pack(anchor="w", pady=(0, 14))
        bar = tk.Frame(self.page_host, bg=BG); bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Refresh", style="Dark.TButton", command=lambda: self.show_page("history")).pack(side="left")
        ttk.Button(bar, text="Clear History", style="Dark.TButton", command=self._clear_history).pack(side="left", padx=6)
        cols = ("time","file","format","found","password")
        tv = ttk.Treeview(self.page_host, columns=cols, show="headings", height=18)
        for c, w in zip(cols,(150,380,160,80,200)):
            tv.heading(c, text=c.title()); tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True)
        for e in reversed(load_history()):
            tv.insert("", "end", values=(e.get("time",""), e.get("file",""), e.get("format",""),
                                          "YES" if e.get("found") else "no", e.get("password","")))
    def _clear_history(self):
        if messagebox.askyesno(APP_NAME, "Clear all scan history?"):
            save_history([]); self.show_page("history")

    # ----- Setup Dependencies -----
    def _page_deps(self):
        ttk.Label(self.page_host, text="Setup Dependencies", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Installs required libs from PyPI. Internet needed once (unless bundled in EXE).",
                  style="Sub.TLabel").pack(anchor="w", pady=(0, 14))
        f = tk.Frame(self.page_host, bg=PANEL); f.pack(fill="x", pady=(0, 10))
        self.dep_status_lbls = {}
        for i, (pip, imp) in enumerate(REQUIRED_PKGS):
            ok = DEPS.get(imp, False)
            tk.Label(f, text=pip, bg=PANEL, fg=FG, font=("Consolas", 9)).grid(row=i, column=0, sticky="w", padx=14, pady=2)
            lbl = tk.Label(f, text="✓ installed" if ok else "✗ missing", bg=PANEL,
                           fg="#3ddc84" if ok else "#ff5555", font=("Consolas", 9))
            lbl.grid(row=i, column=1, sticky="w", padx=14, pady=2)
            self.dep_status_lbls[imp] = lbl
        bar = tk.Frame(self.page_host, bg=BG); bar.pack(fill="x", pady=10)
        ttk.Button(bar, text="Install ALL Missing", style="Accent.TButton", command=self._start_install).pack(side="left")
        ttk.Button(bar, text="Repair (force reinstall)", style="Dark.TButton", command=self._force_reinstall).pack(side="left", padx=6)
        ttk.Button(bar, text="Re-check", style="Dark.TButton", command=self._recheck_deps).pack(side="left", padx=6)
        self.dep_log = scrolledtext.ScrolledText(self.page_host, height=12, bg="#0f1115", fg="#3ddc84",
                                                 insertbackground=FG, font=("Consolas", 9), relief="flat")
        self.dep_log.pack(fill="both", expand=True)
        prefix = _pip_prefix()
        self.dep_log.insert("end", f"Python {sys.version.split()[0]}  |  frozen={is_frozen()}\n")
        self.dep_log.insert("end", f"pip via: {' '.join(prefix) if prefix else 'NOT FOUND'}\nReady.\n")

    def _recheck_deps(self):
        _probe_all()
        for imp, lbl in self.dep_status_lbls.items():
            ok = DEPS.get(imp, False)
            lbl.config(text="✓ installed" if ok else "✗ missing", fg="#3ddc84" if ok else "#ff5555")

    def _run_pip(self, args, log_fn):
        try:
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUNBUFFERED"] = "1"
            creationflags = 0x08000000 if os.name == "nt" else 0
            log_fn("$ " + " ".join(args) + "\n")
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, env=env, creationflags=creationflags)
            for line in proc.stdout:
                log_fn(line)
            proc.wait()
            return proc.returncode == 0
        except Exception as e:
            log_fn(f"  ! launch failed: {e}\n")
            return False

    def _start_install(self):
        miss = missing_pkgs()
        if not miss:
            if hasattr(self, "dep_log"): self.dep_log.insert("end", "Nothing to install — all present.\n")
            return

        def log(text):
            if hasattr(self, "dep_log"):
                self.dep_log.insert("end", text); self.dep_log.see("end")

        def worker():
            try:
                prefix = _pip_prefix()
                if prefix is None:
                    log("\n[FATAL] No Python interpreter found to run pip.\n")
                    self.after(0, lambda: messagebox.showerror(
                        APP_NAME,
                        "Cannot locate Python to run pip.\n\n"
                        "Install Python 3.11/3.12 from python.org (check 'Add to PATH').\n"
                        "Then reopen this app and click Install again."))
                    return
                log(f"\nUsing: {' '.join(prefix)}\n")

                log("\n=== Upgrading pip / setuptools / wheel ===\n")
                self._run_pip(prefix + ["install", "--upgrade", "pip", "setuptools", "wheel",
                                        "--disable-pip-version-check"], log)

                failed = []
                for pipname, impname in miss:
                    log(f"\n=== Installing {pipname} ===\n")
                    ok = self._run_pip(
                        prefix + ["install", "--upgrade", "--no-cache-dir",
                                  "--disable-pip-version-check", pipname], log)
                    if not ok:
                        log(f"  ! retry with --pre for {pipname}\n")
                        ok = self._run_pip(
                            prefix + ["install", "--upgrade", "--pre", "--no-cache-dir",
                                      "--disable-pip-version-check", pipname], log)
                    if not ok:
                        failed.append(pipname); log(f"  ! {pipname} FAILED\n")

                _probe_all(); self.after(0, self._recheck_deps)

                if failed:
                    log("\n=== SOME PACKAGES STILL MISSING ===\n")
                    for p in failed: log(f"  - {p}\n")
                    log("\nFixes to try:\n"
                        "  • Use Python 3.11 or 3.12 (best wheel coverage)\n"
                        "  • Install MSVC redist: https://aka.ms/vs/17/release/vc_redist.x64.exe\n"
                        f"  • Manual: {prefix[0]} -m pip install --upgrade " + " ".join(failed) + "\n")
                else:
                    log("\n\u2713 All dependencies installed successfully.\n")
            except Exception:
                log("\n!! Installer crashed:\n" + traceback.format_exc())

        threading.Thread(target=worker, daemon=True).start()

    def _force_reinstall(self):
        def log(text):
            if hasattr(self, "dep_log"):
                self.dep_log.insert("end", text); self.dep_log.see("end")
        prefix = _pip_prefix()
        if prefix is None:
            messagebox.showerror(APP_NAME, "No Python interpreter found. Install Python 3.11/3.12 and retry.")
            return
        pkgs = [p for p, _ in REQUIRED_PKGS]
        def worker():
            log("\n=== FORCE REINSTALL ALL ===\n")
            self._run_pip(prefix + ["install", "--upgrade", "--force-reinstall",
                                    "--no-cache-dir", "--disable-pip-version-check"] + pkgs, log)
            _probe_all(); self.after(0, self._recheck_deps)
            log("\nForce-reinstall done.\n")
        threading.Thread(target=worker, daemon=True).start()

    # ----- Settings -----
    def _page_settings(self):
        ttk.Label(self.page_host, text="Settings", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text="Local-only. No telemetry.", style="Sub.TLabel").pack(anchor="w", pady=(0, 14))
        f = tk.Frame(self.page_host, bg=PANEL); f.pack(fill="x", pady=10)
        tk.Label(f, text="Default Output Folder:", bg=PANEL, fg=FG, font=("Segoe UI", 10)).pack(anchor="w", padx=14, pady=(12, 4))
        row = tk.Frame(f, bg=PANEL); row.pack(fill="x", padx=14, pady=(0, 12))
        ttk.Button(row, text="Choose", style="Dark.TButton", command=self._pick_outdir).pack(side="left")
        tk.Label(row, text=str(self.output_dir) if self.output_dir else "Not set", bg=PANEL, fg=SUB, font=("Segoe UI", 9)).pack(side="left", padx=10)

        f2 = tk.Frame(self.page_host, bg=PANEL); f2.pack(fill="x", pady=10)
        tk.Label(f2, text="Administrator", bg=PANEL, fg=ACC, font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        tk.Label(f2, text=f"Currently running as: {'ADMIN' if is_admin() else 'standard user'}",
                 bg=PANEL, fg=FG, font=("Segoe UI", 9)).pack(anchor="w", padx=14)
        if not is_admin():
            ttk.Button(f2, text="Relaunch as Administrator", style="Dark.TButton",
                       command=self._relaunch_admin).pack(anchor="w", padx=14, pady=10)
        tk.Label(f2, text=f"Running from: {sys.executable}", bg=PANEL, fg=SUB, font=("Consolas", 8)).pack(anchor="w", padx=14, pady=(0, 10))
        tk.Label(f2, text=f"Frozen EXE: {is_frozen()}  |  Python: {sys.version.split()[0]}",
                 bg=PANEL, fg=SUB, font=("Consolas", 8)).pack(anchor="w", padx=14, pady=(0, 10))

    def _relaunch_admin(self):
        if not messagebox.askyesno(APP_NAME, "Relaunch with admin rights? Current window will close."):
            return
        if relaunch_as_admin(): self.destroy()
        else: messagebox.showerror(APP_NAME, "Could not relaunch as administrator.")

    # ----- About -----
    def _page_about(self):
        ttk.Label(self.page_host, text="About Developer", style="H1.TLabel").pack(anchor="w")
        f = tk.Frame(self.page_host, bg=PANEL); f.pack(fill="x", pady=(14, 10))
        tk.Label(f, text=APP_NAME, bg=PANEL, fg=ACC, font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=18, pady=(16, 2))
        tk.Label(f, text=f"Version {APP_VERSION}  ·  Windows 10/11  ·  Python 3.10+", bg=PANEL, fg=SUB, font=("Segoe UI", 9)).pack(anchor="w", padx=18)
        tk.Frame(f, bg=ACC, height=2).pack(fill="x", padx=18, pady=12)
        tk.Label(f, text="DEVELOP BY", bg=PANEL, fg=SUB, font=("Segoe UI", 9)).pack(anchor="w", padx=18)
        tk.Label(f, text=DEV_NAME, bg=PANEL, fg=ACC, font=("Segoe UI", 16, "bold")).pack(anchor="w", padx=18, pady=(0, 10))
        for label, url in DEV_LINKS:
            l = tk.Label(f, text=f"{label}: {url}", bg=PANEL, fg=ACC, cursor="hand2", font=("Segoe UI", 10, "underline"))
            l.pack(anchor="w", padx=18, pady=2); l.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
        tk.Label(f, text="\nOffline-first. Files and passwords never leave this PC.",
                 bg=PANEL, fg="#3ddc84", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=18, pady=(10, 16))

# ---------- main ----------
def main():
    try: app = App()
    except Exception as e:
        print("GUI failed:", e); return
    app.mainloop()

if __name__ == "__main__":
    main()
