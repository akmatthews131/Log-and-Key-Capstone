#Log and Key Capstone Project - Alex Matthews
#It should be noted that generative AI was used to assist in the development of this project, including code generation and debugging.
#This includes the use of chatbot tools to assist in understanding along with code autocompletion within the IDE.  
#The final code was reviewed and tested to ensure it functions correctly.

from __future__ import annotations
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import tkinter as tk
from tkinter import ttk, messagebox
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional
import threading
import ctypes

# ── Archive location ──────────────────────────────────────────────────────────
if getattr(sys, "frozen", False):
    # Running as PyInstaller bundle
    ARCHIVE_DIR = Path(sys.executable).parent
else:
    # Running as a script
    ARCHIVE_DIR = Path(__file__).parent

ARCHIVE_FILE = ARCHIVE_DIR / "login_archive.jsonl"


# ── Data class ────────────────────────────────────────────────────────────────
@dataclass
class Login:
    user: str
    domain: str
    logon_type: int
    logon_type_name: str
    time: datetime
    computer: str
    ip: str

    @property
    def account_type(self) -> str:
        if self.domain == "MicrosoftAccount":
            return "Microsoft"
        if self.domain.upper() == self.computer.upper():
            return "Local"
        if not self.domain:
            return "Unknown"
        return "Domain"


# ── Parsing  ───────────────────────────────────────────────────────────────
def run_wevtutil(count: int) -> str:
    query = f"*[System[EventID={4624}]]"
    cmd = [ "wevtutil", "qe", "Security", f"/q:{query}", "/f:xml", f"/c:{count}", "/rd:true",]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        msg = (result.stderr or result.stdout).strip()
        raise RuntimeError(msg if msg else "wevtutil failed.")
    return result.stdout.strip()

# Wraps raw XML from wevtutil in a root tag to ensure it's well-formed for parsing.
def wrap_xml(xml_text: str) -> str:
    cleaned = "\n".join(
        line for line in xml_text.splitlines()
        if not line.strip().startswith("<?xml")
    )
    return f"<Events>{cleaned}</Events>"

# Adds Microsoft's event XML namespace to a tag for searching with ElementTree. Assisted by AI.
def ns(tag: str) -> str:
    return f"{{http://schemas.microsoft.com/win/2004/08/events/event}}{tag}"

# Extracts the text of a <Data Name="..."> element from an event, or "" if not found.
def get_field(event_elem: ET.Element, name: str) -> str:
    event_data = event_elem.find(ns("EventData"))
    if event_data is None:
        return ""
    for item in event_data.findall(ns("Data")):
        if item.attrib.get("Name") == name:
            return (item.text or "").strip()
    return ""

# Extracts a field from the <System> section of the event, or "" if not found.
def get_system_field(event_elem: ET.Element, tag: str) -> str:
    system = event_elem.find(ns("System"))
    if system is None:
        return ""
    elem = system.find(ns(tag))
    if elem is None or elem.text is None:
        return ""
    return elem.text.strip()


def parse_time(event_elem: ET.Element) -> Optional[datetime]:
    system = event_elem.find(ns("System"))
    if system is None:
        return None
    tc = system.find(ns("TimeCreated"))
    if tc is None:
        return None
    raw = tc.attrib.get("SystemTime", "")
    if not raw:
        return None
    try:
        base = raw.rstrip("Z")
        if "." in base:
            dt_part, frac = base.split(".", 1)
            frac = (frac + "000000")[:6]
            base = f"{dt_part}.{frac}"
        return datetime.fromisoformat(base).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def parse_login(event_elem: ET.Element) -> Optional[Login]:
    # Different logon types. 2 is interactive, 3 is network (SSH), 7 is unlock, and 10 is remote desktop. 
    USER_LOGON_TYPES = {2, 3, 7, 10}
    logon_type_str = get_field(event_elem, "LogonType")
    try:
        logon_type = int(logon_type_str)
    except ValueError:
        return None

    if logon_type not in USER_LOGON_TYPES:
        return None

    user = get_field(event_elem, "TargetUserName")
    domain = get_field(event_elem, "TargetDomainName")

    SYSTEM_ACCOUNTS = {
    "-", "", "ANONYMOUS LOGON", "SYSTEM",
    "LOCAL SERVICE", "NETWORK SERVICE",
    }

    # Added after testing. Found many logins from virtual accounts like DWM-1 and NT SERVICE\WdiServiceHost that are not real user logins. Showed up after Windows updates.
    SYSTEM_DOMAINS = {
        "Window Manager",
        "Font Driver Host",
        "NT AUTHORITY",
        "NT SERVICE",
    }

    SYSTEM_USER_PREFIXES = ("DWM-", "UMFD-")

    LOGON_TYPE_NAMES = {
        2:  "Interactive",
        3:  "Network (SSH)",
        7:  "Unlock",
        10: "Remote (RDP)",
    }

    # Filter system, service, and computer accounts
    if not user or user in SYSTEM_ACCOUNTS or user.endswith("$"):
        return None
    # Filter Windows virtual account domains (DWM, Font Driver Host, etc.)
    if domain in SYSTEM_DOMAINS:
        return None
    # Filter virtual account name prefixes (DWM-1, UMFD-0)
    if user.startswith(SYSTEM_USER_PREFIXES):
        return None

    time = parse_time(event_elem)
    if time is None:
        return None

    computer = get_system_field(event_elem, "Computer") or "-"

    ip = get_field(event_elem, "IpAddress")
    if not ip or ip in ("-", "::1", "::"):
        ip = get_field(event_elem, "WorkstationName") or "-"

    return Login(
        user=user,
        domain=domain,
        logon_type=logon_type,
        logon_type_name=LOGON_TYPE_NAMES.get(logon_type, str(logon_type)),
        time=time,
        computer=computer,
        ip=ip,
    )


def fmt_time(dt: datetime) -> str:
    return dt.astimezone(timezone(timedelta(hours=-5))).strftime("%Y-%m-%d %H:%M:%S CST")


#Implemented after testing. Had missing IPs for SSH logins. Generated with AI. 
def fetch_ssh_ip_map(window_seconds: int = 60) -> Dict[float, str]:
    """
    Query the OpenSSH/Operational log for "Accepted" events and return
    a mapping from event timestamp (as POSIX seconds) to source IP.

    OpenSSH on Windows often does not populate the IpAddress field in
    Security Event 4624. The matching authentication is recorded in the
    OpenSSH log instead (Event ID 4, "Accepted password|publickey for
    USER from IP port PORT"). We use this to fill in IPs that the
    Security log left blank.

    Returns an empty dict if the OpenSSH log is missing or unreadable;
    the caller falls back to its existing behavior.
    """
    cmd = [
        "wevtutil", "qe", "OpenSSH/Operational",
        "/q:*[System[EventID=4]]",
        "/f:xml", "/c:1000", "/rd:true",
    ]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return {}
    if result.returncode != 0 or not result.stdout.strip():
        return {}

    try:
        root = ET.fromstring(wrap_xml(result.stdout.strip()))
    except ET.ParseError:
        return {}

    # Match "Accepted password for USER from 1.2.3.4 port 12345 ssh2"
    # or  "Accepted publickey for USER from 1.2.3.4 port 12345 ssh2: ..."
    pattern = re.compile(
        r"Accepted\s+\S+\s+for\s+\S+\s+from\s+(\S+)\s+port\s+\d+",
        re.IGNORECASE,
    )

    ip_map: Dict[float, str] = {}
    for event_elem in root.findall(ns("Event")):
        time = parse_time(event_elem)
        if time is None:
            continue
        # OpenSSH puts its message in <EventData><Data>...</Data></EventData>
        # without a Name attribute, so we look at any Data element's text.
        event_data = event_elem.find(ns("EventData"))
        if event_data is None:
            continue
        for data in event_data.findall(ns("Data")):
            text = (data.text or "")
            match = pattern.search(text)
            if match:
                ip_map[time.timestamp()] = match.group(1)
                break

    return ip_map

#Implemented after testing. Had missing IPs for SSH logings. Generated with AI. 
def find_ssh_ip(login_time: datetime, ip_map: Dict[float, str], window_seconds: int = 60) -> Optional[str]:
    """
    Find the closest OpenSSH "Accepted" event within `window_seconds`
    of the given login time and return its source IP, or None.
    """
    if not ip_map:
        return None
    target = login_time.timestamp()
    best_ip = None
    best_delta = window_seconds + 1
    for ts, ip in ip_map.items():
        delta = abs(ts - target)
        if delta < best_delta:
            best_delta = delta
            best_ip = ip
    return best_ip if best_delta <= window_seconds else None


def get_logins(count: int) -> List[Login]:
    raw_xml = run_wevtutil(count)
    if not raw_xml:
        return []
    try:
        root = ET.fromstring(wrap_xml(raw_xml))
    except ET.ParseError as e:
        raise RuntimeError(f"Failed to parse event log XML: {e}") from e

    logins: List[Login] = []
    for event_elem in root.findall(ns("Event")):
        login = parse_login(event_elem)
        if login is not None:
            logins.append(login)

    # Deduplicate within this fetch by (user, second, logon_type)
    seen: Dict[tuple, Login] = {}
    for login in logins:
        key = (login.user, login.time.strftime("%Y-%m-%d %H:%M:%S"), login.logon_type)
        if key not in seen:
            seen[key] = login
    logins = list(seen.values())

    # Fill in missing IPs for Type 3 events from OpenSSH log
    ssh_ip_map = fetch_ssh_ip_map()
    if ssh_ip_map:
        for login in logins:
            if login.logon_type == 3 and login.ip in ("-", "::1", "::", ""):
                ip = find_ssh_ip(login.time, ssh_ip_map)
                if ip:
                    login.ip = ip

    logins.sort(key=lambda l: l.time, reverse=True)
    return logins


# ── Archive Functions ──────────────────────────────────────────────────────
def login_key(login: Login) -> tuple:
    #Unique identifier for archive deduplication.
    return (
        login.user,
        login.time.isoformat(),
        login.logon_type,
        login.computer,
    )


def login_to_dict(login: Login) -> dict:
    return {
        "user": login.user,
        "domain": login.domain,
        "logon_type": login.logon_type,
        "logon_type_name": login.logon_type_name,
        "time": login.time.isoformat(),
        "computer": login.computer,
        "ip": login.ip,
    }


def dict_to_login(d: dict) -> Login:
    return Login(
        user=d["user"],
        domain=d["domain"],
        logon_type=d["logon_type"],
        logon_type_name=d["logon_type_name"],
        time=datetime.fromisoformat(d["time"]),
        computer=d["computer"],
        ip=d["ip"],
    )


def load_archive() -> List[Login]:
    #Load all previously archived logins from disk, sorted newest-first.
    if not ARCHIVE_FILE.exists():
        return []
    logins: List[Login] = []
    with open(ARCHIVE_FILE, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                logins.append(dict_to_login(json.loads(line)))
            except (json.JSONDecodeError, KeyError, ValueError) as e:
                print(
                    f"[archive] Skipping malformed line {line_num}: {e}",
                    file=sys.stderr,
                )
    logins.sort(key=lambda l: l.time, reverse=True)
    return logins


def append_new_logins(new_logins: List[Login]) -> int:
    #Append logins not already archived. Returns count added.
    existing_keys = {login_key(l) for l in load_archive()}
    to_add = [l for l in new_logins if login_key(l) not in existing_keys]
    if not to_add:
        return 0

    with open(ARCHIVE_FILE, "a", encoding="utf-8") as f:
        for login in to_add:
            f.write(json.dumps(login_to_dict(login)) + "\n")

    return len(to_add)


# ── GUI ───────────────────────────────────────────────────────────────────────
#Generated initially with AI
class LoginViewer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Log and Key - Windows Login Viewer")
        self.geometry("1200x580")
        self.minsize(700, 400)
        self.configure(bg="#1a1a2e")

        # State
        self._view_mode = "live"
        self._live_logins: List[Login] = []     # Last merged Event Log + archive
        self._archive_logins: List[Login] = []  # Last loaded archive only
        self._displayed_logins: List[Login] = []  # Currently shown in table
        self._last_added = 0

        self.build_ui()
        self.refresh()

    def build_ui(self):
        # ── Header bar ────────────────────────────────────────────────────────

        header = tk.Frame(self, bg="#16213e", pady=10)
        header.pack(fill="x")

        tk.Label(
            header, text="Log and Key - Windows Login Viewer",
            bg="#16213e", fg="#e0e0e0",
            font=("verdana", 16, "bold"),
        ).pack(side="left", padx=16)

        ctrl = tk.Frame(header, bg="#16213e")
        ctrl.pack(side="right", padx=16)

        # View toggle button (sits to the left of Refresh)
        self._view_btn = tk.Button(
            ctrl, text="📁  View Archive",
            bg="#0f3460", fg="#e0e0e0",
            activebackground="#1a5276", activeforeground="white",
            relief="flat", font=("verdana", 10, "bold"),
            cursor="hand2", padx=12, pady=4,
            command=self.toggle_view,
        )
        self._view_btn.pack(side="left", padx=(0, 8))

        self._refresh_btn = tk.Button(
            ctrl, text="⟳  Refresh",
            bg="#0f3460", fg="#e0e0e0",
            activebackground="#1a5276", activeforeground="white",
            relief="flat", font=("verdana", 10, "bold"),
            cursor="hand2", padx=12, pady=4,
            command=self.refresh,
        )
        self._refresh_btn.pack(side="left")

        # ── Status bar ────────────────────────────────────────────────────────
        self._status_var = tk.StringVar(value="Loading...")
        status_bar = tk.Frame(self, bg="#16213e", pady=5)
        status_bar.pack(fill="x", side="bottom")
        tk.Label(
            status_bar, textvariable=self._status_var,
            bg="#16213e", fg="#888", font=("verdana", 9),
        ).pack(side="left", padx=16)

        # ── Table ─────────────────────────────────────────────────────────────
        table_frame = tk.Frame(self, bg="#1a1a2e")
        table_frame.pack(fill="both", expand=True, padx=12, pady=(8, 0))

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview",
            background="#1a1a2e",
            foreground="#e0e0e0",
            fieldbackground="#1a1a2e",
            rowheight=26,
            font=("verdana", 10),
        )
        style.configure("Treeview.Heading",
            background="#0f3460",
            foreground="#e0e0e0",
            font=("verdana", 10, "bold"),
            relief="flat",
        )
        style.map("Treeview",
            background=[("selected", "#0f3460")],
            foreground=[("selected", "#ffffff")],
        )
        style.map("Treeview.Heading",
            background=[("active", "#1a5276")],
        )

        Columns = ("User", "Account Type", "Domain", "Time", "Type", "Computer", "IP")

        self._tree = ttk.Treeview(
            table_frame,
            columns=Columns,
            show="headings",
            selectmode="browse",
        )

        col_widths = {
            "User": 220, "Account Type": 110, "Domain": 140, "Time": 200,
            "Type": 140, "Computer": 100, "IP": 110,
        }
        for col in Columns:
            self._tree.heading(col, text=col, command=lambda c=col: self.sort(c))
            self._tree.column(col, width=col_widths[col], anchor="w", minwidth=60)

        # Alternating row colors
        self._tree.tag_configure("odd",  background="#1a1a2e")
        self._tree.tag_configure("even", background="#16213e")

        # Type-specific highlight colors
        self._tree.tag_configure("unlock",      foreground="#5dade2")
        self._tree.tag_configure("interactive", foreground="#58d68d")
        self._tree.tag_configure("network",     foreground="#f39c12")
        self._tree.tag_configure("rdp",         foreground="#a569bd")

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scrollbar.set)

        self._tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.sort_col = "Time"
        self.sort_asc = False

    def type_tag(self, logon_type: int, row_tag: str) -> tuple:
        type_tag = {
            7:  "unlock",
            2:  "interactive",
            3:  "network",
            10: "rdp",
        }.get(logon_type, "")
        return (row_tag, type_tag) if type_tag else (row_tag,)

    def populate(self, logins: List[Login]):
        #Render the given list of logins into the table and update status.
        self._displayed_logins = logins
        self._tree.delete(*self._tree.get_children())
        for i, l in enumerate(logins):
            row_tag = "even" if i % 2 == 0 else "odd"
            tags = self.type_tag(l.logon_type, row_tag)
            self._tree.insert("", "end", values=(
                l.user,
                l.account_type,
                l.domain,
                fmt_time(l.time),
                l.logon_type_name,
                l.computer,
                l.ip,
            ), tags=tags)

        self.update_status()

    def update_status(self):
        #Build the status bar text based on current view mode.
        count = len(self._displayed_logins)
        plural = "s" if count != 1 else ""
        timestamp = datetime.now().strftime("%H:%M:%S")

        if self._view_mode == "live":
            mode_label = "Live view (Event Log)"
            added_msg = f"  •  {self._last_added} new archived" if self._last_added > 0 else ""
            self._status_var.set(
                f"{mode_label}  •  {count} login{plural}{added_msg}  •  "
                f"Last refreshed: {timestamp}"
            )
        else:
            mode_label = "Archive view (saved events only)"
            self._status_var.set(
                f"{mode_label}  •  {count} login{plural}  •  "
                f"File: {ARCHIVE_FILE.name}"
            )

    def toggle_view(self):
        #Switch between live merged view and archive-only view.
        if self._view_mode == "live":
            # Switching to archive view; reload from disk to reflect current state
            try:
                self._archive_logins = load_archive()
            except Exception as e:
                self.on_error(f"Failed to load archive: {e}")
                return
            self._view_mode = "archive"
            self._view_btn.config(text="🔴  View Live")
            self.populate(self._archive_logins)
        else:
            self._view_mode = "live"
            self._view_btn.config(text="📁  View Archive")
            self.populate(self._live_logins)

    def sort(self, col: str):
        if self.sort_col == col:
            self.sort_asc = not self.sort_asc
        else:
            self.sort_col = col
            self.sort_asc = True

        reverse = not self.sort_asc
        key_map = {
            "User":         lambda l: l.user.lower(),
            "Account Type": lambda l: l.account_type,
            "Domain":       lambda l: l.domain.lower(),
            "Time":         lambda l: l.time,
            "Type":         lambda l: l.logon_type_name,
            "Computer":     lambda l: l.computer.lower(),
            "IP":           lambda l: l.ip,
        }
        logins = sorted(self._displayed_logins, key=key_map[col], reverse=reverse)
        self.populate(logins)

    def refresh(self):
        self._refresh_btn.config(state="disabled", text="Loading...")
        self._view_btn.config(state="disabled")
        self._status_var.set("Fetching events...")

        def update():
            try:
                fresh = get_logins(50000)
                added = append_new_logins(fresh)
                archive = load_archive()

                def apply():
                    self._live_logins = fresh
                    self._archive_logins = archive
                    self._last_added = added
                    # Refresh updates whichever view is currently displayed
                    if self._view_mode == "live":
                        self.populate(self._live_logins)
                    else:
                        self.populate(self._archive_logins)

                self.after(0, apply)
            except RuntimeError as e:
                self.after(0, lambda: self.on_error(str(e)))
            except Exception as e:
                self.after(0, lambda: self.on_error(f"Unexpected error: {e}"))
            finally:
                def reenable():
                    self._refresh_btn.config(state="normal", text="⟳  Refresh")
                    self._view_btn.config(state="normal")
                self.after(0, reenable)

        threading.Thread(target=update, daemon=True).start()

    def on_error(self, msg: str):
        self._status_var.set(f"Error: {msg}")
        messagebox.showerror(
            "Error",
            f"{msg}\n\nMake sure you are running as Administrator.",
        )


if __name__ == "__main__":
    # Check admin rights up front; wevtutil cannot read the Security log without them. Implemented after testing. Generated with AI.
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        is_admin = False
 
    if not is_admin:
        # Show a native dialog before any Tk window appears.
        # MB_ICONERROR = 0x10
        ctypes.windll.user32.MessageBoxW(
            0,
            "Log and Key requires Administrator privileges to read the "
            "Windows Security event log.\n\n"
            "Please run the application as an administrator and try again.\n\n",
            "Log and Key - Administrator Required",
            0x10,
        )
        sys.exit(1)
    app = LoginViewer()
    app.mainloop()