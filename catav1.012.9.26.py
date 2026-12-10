#!/usr/bin/env python3
"""
catav 0.1.1 — a small, honest antivirus shell styled after Malwarebytes.

0.1.1: threat categories (Malware / PUP / PUM / Ransomware / Riskware),
a PUP heuristic pass (bundlers, browser hijackers, coin miners, fake
optimizers), a "Scanning registry objects" step that flags PUM-style
startup modifications (removable + restorable from quarantine), and
multi-select with SELECT ALL / NONE in Findings and Quarantine.
GUI: 2006-era classic look (silver window, blue banner), same blue.

catdefender 0.1: the detection engine. It runs every check in order —
SHA-256 signatures, ClamAV hashes, the MD5 database, YARA, then the
heuristics — and is credited on every finding. Its MD5 database loads public malware MD5
lists — every VirusShare list (VirusShare_00000.md5 … _00511.md5, ~43M
hashes collected from old samples up to today), the md5 column of the
MalwareBazaar feed, and any *.md5 / *.txt list you import (one hash per
line, optional name after it). Lists in ./md5 load on start. Hashes are
stored as 16-byte blobs; the full VirusShare set needs about 1.2 GB of disk.

Heuristic + SHA-256 + optional YARA. NOT a replacement for Defender.
600x400, centered. Tkinter only.

Signatures are a local SQLite table. PULL FROM MALWAREBAZAAR fills it
from the public recent-CSV feed, no API key needed.

Hashing: full file up to 256 MB so hashes match published values.
Above that the file is not hashed and is marked unverified rather
than silently mismatching.

ClamAV: real ClamAV hash databases are read natively — .hdb/.hsb
(whole-file MD5/SHA-1/SHA-256), .mdb/.msb (PE section hashes) and their
PUA variants (.hdu/.hsu/.mdu/.msu), loose or inside main/daily .cvd/.cld
containers (CVD MD5 checked). Pre-baked: the EICAR test hashes ship
built-in, and any database dropped in ./clamav (next to this script) or
found in a local ClamAV install is imported automatically on start.
Only hash signatures are used; ClamAV's body/logical/bytecode
signatures need the ClamAV engine and are skipped.

Custom definitions (1999–2026): plain-text packs, one per line
    <md5|sha1|sha256>:<size|*>:<name>:<year>
with year 1999..2026, in *.catdef files. Packs in ./defs load on start;
IMPORT CUSTOM DEFS adds more. Matches show as "<name> [<year>]".

Heuristics engine: Malwarebytes-style detection names
(Trojan.Injector, Ransom.Gen, Malware.Heuristic.1001 …) from weighted
indicators — imports, PE layout, script behavior. Threat scan order
follows Malwarebytes: memory → startup → file system.

HIPS: an original user-mode Host Intrusion Prevention engine modeled on
how Comodo's HIPS behaves (modes Safe / Paranoid / Training, Allow/Block
prompts with "remember", suspend-while-asking). It polls once a second,
so it is a guard rail, not a kernel driver: very short-lived processes
can slip past it. Process control needs `psutil`; startup-entry and
hosts-file guarding work without it.

Optional deps: `pefile` (entropy, imports, section hashes),
`yara-python` (rules in ./rules), `psutil` (memory scan, HIPS).
"""
import os
import io
import re
import sys
import csv
import time
import uuid
import queue
import sqlite3
import tarfile
import contextlib
import shutil
import hashlib
import threading
import pathlib
import urllib.error
import urllib.request
import tkinter as tk
from tkinter import font as tkfont, messagebox, filedialog, simpledialog

VERSION = "0.1.1"
TITLE = f"catav {VERSION}"
ENGINE = "catdefender 0.1"   # detection engine name

W, H = 600, 400

# 2006-era classic palette — the blue is unchanged from 0.1
BG      = "#ece9d8"   # classic window face
SURF    = "#ffffff"   # white panels
LINE    = "#aca899"   # 3D shadow / hairlines
TEXT    = "#000000"   # primary
DIM     = "#4d4d4d"   # secondary
FAINT   = "#8c8c8c"   # tertiary
BLUE    = "#0a84ff"   # same blue as 0.1
BLUE_HI = "#3d9fff"   # same hover blue as 0.1
GREEN   = "#1f9d3a"
RED     = "#d42a2a"
BTN_BG  = "#f4f3ee"   # raised classic buttons, blue text
BTN_HOV = "#ffffff"   # button hover
HDR     = "#0a5fc0"   # banner strip (darker shade of the same blue)
HDR_TXT = "#ffffff"   # banner text

# HUD geometry (progress bar + scan button share this span)
BAR_X, BAR_W = 24, 558

BASE = pathlib.Path.home() / ".catav"
QUAR = BASE / "quarantine"
DB = BASE / "catav.sqlite"
RULES = pathlib.Path(__file__).resolve().parent / "rules"

EXEC_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".msi", ".com", ".pif", ".jar", ".lnk"}
DOC_EXT = {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".txt",
           ".zip", ".rar", ".mp3", ".xls", ".xlsx"}
SUSPICIOUS_SEGS = {"temp", "tmp", "downloads", ".cache"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
SCAN_CAP = 60_000
MAX_DEPTH = 12
FULL_HASH_LIMIT = 256_000_000
MB_FEED = "https://bazaar.abuse.ch/export/csv/recent/"
HEX = set("0123456789abcdef")

SHIELD_PTS = [(90, 74), (132, 90), (132, 128), (90, 168), (48, 128), (48, 90)]

# ------------------------------------------------------------ ClamAV data
# extension -> table: "file" = whole-file hash, "sect" = PE section hash
CLAM_EXT = {".hdb": "file", ".hdu": "file", ".hsb": "file", ".hsu": "file",
            ".mdb": "sect", ".mdu": "sect", ".msb": "sect", ".msu": "sect"}
CLAM_CONTAINERS = {".cvd", ".cld"}
CLAM_LOCAL = pathlib.Path(__file__).resolve().parent / "clamav"
CLAM_SYSTEM = [pathlib.Path(p) for p in (
    "/var/lib/clamav", "/var/clamav", "/usr/local/share/clamav",
    "/usr/local/var/lib/clamav", "/opt/homebrew/var/lib/clamav",
    r"C:\ProgramData\ClamAV\db", r"C:\Program Files\ClamAV\database")]
CLAM_MIRROR = os.environ.get("CATAV_CLAM_MIRROR",
                             "https://database.clamav.net").rstrip("/")
CLAM_BATCH = 50_000
# pre-baked: the EICAR test file (68 bytes) as MD5, SHA-1 and SHA-256
CLAM_SEED = [
    ("44d88612fea8a8f36de82e1278abb02f", 68, "Win.Test.EICAR_HDB-1"),
    ("3395856ce81f2b7382dee72602f798b642f14140", 68, "Win.Test.EICAR_HDB-1"),
    ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", 68,
     "Win.Test.EICAR_HDB-1"),
]

# custom definition packs, dated 1999-2026
DEF_EXT = ".catdef"
DEF_YEARS = (1999, 2026)
DEF_LOCAL = pathlib.Path(__file__).resolve().parent / "defs"

# MD5 engine (VirusShare lists, MalwareBazaar md5s, plain md5 lists)
MD5_EXT = ".md5"
MD5_IMPORT_EXT = {".md5", ".txt"}
MD5_LOCAL = pathlib.Path(__file__).resolve().parent / "md5"
MD5_BATCH = 100_000
MD5_NAME = "Malware.Hash.MD5"
VS_URL = "https://virusshare.com/hashfiles/VirusShare_{:05d}.md5"
VS_LAST = 511            # newest list when 0.1.1 shipped; higher numbers still try
VS_SPLIT = 149           # lists below hold 131,072 hashes, from here on 65,536

# Malwarebytes threat-scan steps (progress window)
SCAN_STEPS = ("Checking for updates", "Pre-scan operations", "Scanning memory objects",
              "Scanning startup objects", "Scanning registry objects",
              "Scanning file system", "Heuristics analysis")

# -------------------------------------------------- Malwarebytes-style heur
HEUR_READ = 2_000_000
MB_SEV3, MB_SEV2 = 70, 45          # score thresholds -> finding score 3 / 2
SCRIPT_EXT = {".ps1", ".vbs", ".js", ".bat", ".cmd", ".lnk"}
# (family, weight, tag, (any-of set A, any-of set B)) — both sets must hit
MB_API = [
    ("Trojan.Injector", 40, "process-injection APIs",
     ({"virtualallocex", "writeprocessmemory"},
      {"createremotethread", "ntcreatethreadex", "queueuserapc", "setthreadcontext",
       "ntunmapviewofsection", "zwunmapviewofsection", "rtlcreateuserthread"})),
    ("Trojan.Downloader", 30, "download-and-run APIs",
     ({"urldownloadtofilea", "urldownloadtofilew", "internetopenurla",
       "internetopenurlw", "winhttpopen", "internetreadfile"},
      {"shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
       "winexec", "createprocessa", "createprocessw"})),
    ("Spyware.Keylogger", 35, "keyboard-hook APIs",
     ({"setwindowshookexa", "setwindowshookexw"},
      {"getasynckeystate", "getkeyboardstate"})),
    ("Ransom.Gen", 30, "bulk-encryption APIs",
     ({"cryptencrypt", "bcryptencrypt", "cryptgenkey"},
      {"findfirstfilea", "findfirstfilew", "findfirstfileexw", "findnextfilea",
       "findnextfilew"})),
    ("Malware.AntiAnalysis", 10, "anti-debug APIs",
     ({"checkremotedebuggerpresent", "ntqueryinformationprocess"},
      {"isdebuggerpresent", "ntsetinformationthread"})),
]
# (patterns, weight, tag, family) — matched ASCII and UTF-16LE, lowercased
MB_STR = [
    ((b"vssadmin delete shadows", b"vssadmin.exe delete shadows",
      b"wbadmin delete catalog", b"shadowcopy delete",
      b"recoveryenabled no"), 45, "shadow-copy wipe", "Ransom.Gen"),
    ((b"-encodedcommand", b" -enc ", b" -ec "), 25, "encoded PowerShell",
     "Trojan.PowerShell"),
    ((b"frombase64string",), 15, "base64 payload", "Trojan.Script"),
    ((b"downloadstring", b"downloadfile", b"invoke-webrequest", b"net.webclient",
      b"start-bitstransfer", b"msxml2.xmlhttp", b"winhttp.winhttprequest"),
     20, "web download", "Trojan.Downloader"),
    ((b"iex(", b"iex (", b"| iex", b"invoke-expression"), 20,
     "dynamic execution", "Trojan.PowerShell"),
    ((b"-windowstyle hidden", b"-w hidden", b"-nop -w"), 15, "hidden window",
     "Trojan.PowerShell"),
    ((b"set-mppreference", b"add-mppreference", b"disableantispyware",
      b"disablerealtimemonitoring"), 35, "Defender tampering", "Trojan.Disabler"),
    ((b"certutil -urlcache", b"certutil.exe -urlcache", b"bitsadmin /transfer",
      b"mshta http", b"/i:http"), 30, "LOLBin download", "Trojan.Downloader"),
    ((b"schtasks /create", b"currentversion\\run",
      b"\\start menu\\programs\\startup"), 15, "persistence", "Trojan.Persistence"),
    ((b"wscript.shell", b"activexobject", b"shell.application"), 10,
     "shell automation", "Trojan.Script"),
    ((b"fromcharcode", b"chrw(", b"[char]"), 10, "char-code obfuscation",
     "Trojan.Script"),
    ((b"/dev/tcp/", b"nc -e ", b"bash -i >&"), 35, "reverse shell",
     "Backdoor.Shell"),
]
# PUP pass — only reported when the malware score stays under MB_SEV2
MB_PUP_MIN = 40
MB_PUP = [
    ((b"opencandy", b"installcore", b"amonetize", b"somoto", b"/offerscreen",
      b"bundled offer"), 40, "bundled-offer installer", "PUP.Optional.Bundler"),
    ((b"secure preferences", b"search_provider_overrides", b"homepage_is_newtabpage",
      b"\\mozilla\\firefox\\profiles"), 25, "browser settings writer",
     "PUP.Optional.BrowserHijack"),
    ((b"stratum+tcp://", b"stratum+ssl://", b"xmrig", b"cryptonight",
      b"--donate-level"), 50, "coin-miner strings", "RiskWare.CoinMiner"),
    ((b"registry errors found", b"pc optimizer", b"speed up your pc",
      b"errors detected on your pc"), 25, "scare-style optimizer", "PUP.Optional.Optimizer"),
]
# PUM pass over startup objects (registry Run values, startup folders)
PUM_READ = 65_536
# threat categories shown in Findings, by detection-name prefix
MB_CATS = (("pum.", "PUM"), ("pup.", "PUP"), ("ransom", "Ransomware"),
           ("riskware", "Riskware"), ("unverified", "Unverified"))
REG_QPATH = "<registry>"   # quar.qpath marker for a removed startup value
PACKER_SECT = {b"upx0", b"upx1", b".aspack", b".adata", b".petite", b".mpress1",
               b".themida", b".vmp0", b".vmp1", b"pec2", b".nsp0", b".enigma1"}
# names for the classic catav checks, Malwarebytes style
MB_LEGACY = [
    ("double extension", "Malware.Heuristic.1001"),
    ("hidden executable", "Malware.Heuristic.1002"),
    ("executable in a temp", "Generic.Malware.Suspicious"),
    ("large file", "Unverified.LargeFile"),
    ("packed/encrypted", "Malware.Packer.Gen"),
]

# --------------------------------------------------------------------- HIPS
HIPS_MODES = ("OFF", "SAFE", "PARANOID", "TRAINING")
HIPS_POLL = 1.0
HIPS_ASK_TIMEOUT = 60          # seconds; on timeout: allow once / keep
HIPS_MAX_PENDING = 3           # suspended processes awaiting an answer
HIPS_MAX_ALERTS = 4            # open alert windows
HIPS_HASH_LIMIT = 64_000_000
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe",
                "certutil.exe", "bitsadmin.exe", "sh", "bash", "dash", "zsh"}
LOLBIN_ARGS = ("-enc", "-encodedcommand", "frombase64string", "downloadstring",
               "invoke-expression", "iex(", "-w hidden", "-windowstyle hidden",
               "javascript:", "vbscript:", "/i:http", "scrobj.dll", "-urlcache",
               "/transfer", "/dev/tcp/", "base64 -d |", "| sh", "| bash")
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                  "msaccess.exe", "acrord32.exe", "acrobat.exe"}
RUN_KEYS = (r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
if os.name == "nt":
    _sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    HOSTS = pathlib.Path(_sysroot) / "System32" / "drivers" / "etc" / "hosts"
    TRUSTED_DIRS = [_sysroot.rstrip("\\") + "\\"]
else:
    HOSTS = pathlib.Path("/etc/hosts")
    TRUSTED_DIRS = ["/usr/", "/bin/", "/sbin/", "/lib", "/System/",
                    "/Library/Apple/", "/snap/"]

try:
    import pefile
except Exception:
    pefile = None

try:
    import yara
except Exception:
    yara = None

try:
    import psutil
except Exception:
    psutil = None

_compiled_rules = None
_rules_tried = False
_seeded = False


# ------------------------------------------------------------------ storage
@contextlib.contextmanager
def db():
    global _seeded
    BASE.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:
            con.execute("CREATE TABLE IF NOT EXISTS sigs(sha256 TEXT PRIMARY KEY, name TEXT)")
            con.execute("CREATE TABLE IF NOT EXISTS quar("
                        "id TEXT, orig TEXT, qpath TEXT, sha TEXT, reason TEXT,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            con.execute("CREATE TABLE IF NOT EXISTS ignored(path TEXT, size INTEGER,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            if not _seeded:
                _schema_ext(con)
                _seeded = True
            yield con
    finally:
        con.close()


def _schema_ext(con):
    """ClamAV + HIPS tables, created once per process, EICAR pre-baked."""
    con.execute("CREATE TABLE IF NOT EXISTS clam(hash TEXT, size INTEGER, name TEXT,"
                "PRIMARY KEY(hash, size)) WITHOUT ROWID")
    con.execute("CREATE TABLE IF NOT EXISTS clam_sect(hash TEXT, size INTEGER, name TEXT,"
                "PRIMARY KEY(hash, size)) WITHOUT ROWID")
    con.execute("CREATE TABLE IF NOT EXISTS clam_files(name TEXT PRIMARY KEY,"
                "size INTEGER, mtime REAL)")
    con.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS md5db(h BLOB PRIMARY KEY, src INTEGER)"
                " WITHOUT ROWID")
    con.execute("CREATE TABLE IF NOT EXISTS md5_src(id INTEGER PRIMARY KEY,"
                " name TEXT UNIQUE)")
    con.execute("CREATE TABLE IF NOT EXISTS hips_rules(path TEXT PRIMARY KEY, action TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS hips_log(ts TEXT DEFAULT CURRENT_TIMESTAMP,"
                "kind TEXT, target TEXT, action TEXT, why TEXT)")
    before = con.total_changes
    con.executemany("INSERT OR IGNORE INTO clam VALUES(?,?,?)", CLAM_SEED)
    have = con.execute("SELECT 1 FROM meta WHERE k='clam_total'").fetchone()
    if con.total_changes != before or not have:
        _clam_total(con)


def _clam_total(con):
    n = (con.execute("SELECT COUNT(*) FROM clam").fetchone()[0]
         + con.execute("SELECT COUNT(*) FROM clam_sect").fetchone()[0])
    con.execute("INSERT OR REPLACE INTO meta VALUES('clam_total', ?)", (str(n),))
    return n


def scalar(sql, default=0):
    try:
        with db() as con:
            r = con.execute(sql).fetchone()
            return r[0] if r else default
    except (sqlite3.Error, OSError):
        return default


def sig_count():
    return scalar("SELECT COUNT(*) FROM sigs")


def md5_count():
    try:
        return int(scalar("SELECT v FROM meta WHERE k='md5_total'"))
    except (TypeError, ValueError):
        return 0


def clam_count():
    try:
        return int(scalar("SELECT v FROM meta WHERE k='clam_total'"))
    except (TypeError, ValueError):
        return 0


def quar_count():
    return scalar("SELECT COUNT(*) FROM quar")


def load_ignores():
    try:
        with db() as con:
            return {(p, s) for p, s in con.execute("SELECT path, size FROM ignored")}
    except (sqlite3.Error, OSError):
        return set()


# --------------------------------------------------------------- detection
def sha256_of(path, limit=None):
    h = hashlib.sha256()
    read = 0
    try:
        with open(path, "rb") as f:
            while limit is None or read < limit:
                n = 1 << 20 if limit is None else min(1 << 20, limit - read)
                b = f.read(n)
                if not b:
                    break
                h.update(b)
                read += len(b)
    except OSError:
        return None
    return h.hexdigest()


def _md5():
    try:
        return hashlib.md5(usedforsecurity=False)
    except TypeError:
        return hashlib.md5()


def multi_hash(path):
    """(md5, sha1, sha256) of the whole file in one read pass."""
    m, s1, s2 = _md5(), hashlib.sha1(), hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                m.update(b)
                s1.update(b)
                s2.update(b)
    except OSError:
        return None
    return m.hexdigest(), s1.hexdigest(), s2.hexdigest()


def entropy(data):
    import math
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def get_rules():
    global _compiled_rules, _rules_tried
    if yara is None or _rules_tried:
        return _compiled_rules
    _rules_tried = True
    if not RULES.is_dir():
        return None
    files = {}
    for i, p in enumerate(sorted(RULES.glob("*.yar"))):
        files[f"r{i}"] = str(p)
    if not files:
        return None
    try:
        _compiled_rules = yara.compile(filepaths=files)
    except Exception:
        _compiled_rules = None
    return _compiled_rules


class ClamDB:
    """Per-thread read handle on the imported ClamAV hash tables."""

    def __init__(self):
        self.con = None
        self.any = False
        self.has_sect = False
        self.has_md5 = False
        try:
            with db():
                pass
            self.con = sqlite3.connect(DB, timeout=10)
            self.has_sect = self.con.execute(
                "SELECT 1 FROM clam_sect LIMIT 1").fetchone() is not None
            self.has_md5 = self.con.execute(
                "SELECT 1 FROM md5db LIMIT 1").fetchone() is not None
            self.any = self.has_sect or self.has_md5 or self.con.execute(
                "SELECT 1 FROM clam LIMIT 1").fetchone() is not None
        except (sqlite3.Error, OSError):
            self.close()

    def __bool__(self):
        return self.con is not None and self.any

    def close(self):
        if self.con is not None:
            try:
                self.con.close()
            except sqlite3.Error:
                pass
        self.con = None

    def match_file(self, hashes, size):
        try:
            r = self.con.execute(
                "SELECT name FROM clam WHERE hash IN (?,?,?) AND size IN (?,-1) LIMIT 1",
                (*hashes, size)).fetchone()
        except sqlite3.Error:
            return None
        return r[0] if r else None

    def match_md5(self, md5hex):
        try:
            r = self.con.execute(
                "SELECT s.name FROM md5db m LEFT JOIN md5_src s ON s.id = m.src"
                " WHERE m.h = ?", (bytes.fromhex(md5hex),)).fetchone()
        except (sqlite3.Error, ValueError):
            return None
        return (r[0] or MD5_NAME) if r else None

    def match_sections(self, path):
        pe = None
        try:
            pe = pefile.PE(path, fast_load=True)
            for s in pe.sections[:16]:
                size = s.SizeOfRawData
                data = s.get_data()[:size]
                if not data:
                    continue
                hs = (_md5(), hashlib.sha1(), hashlib.sha256())
                for h in hs:
                    h.update(data)
                r = self.con.execute(
                    "SELECT name FROM clam_sect WHERE hash IN (?,?,?) AND size IN (?,-1)"
                    " LIMIT 1", (*(h.hexdigest() for h in hs), size)).fetchone()
                if r:
                    return r[0]
        except Exception:
            return None
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass
        return None


def _both_enc(pat):
    return pat, pat.decode("ascii").encode("utf-16le")


def mb_heuristics(path, size, ext):
    """Malwarebytes-style weighted heuristics. Return (reason, score) or None."""
    try:
        with open(path, "rb") as f:
            head = f.read(HEUR_READ)
    except OSError:
        return None
    low = head.lower()
    score, hits = 0, []                       # hits: (weight, tag, family)

    is_pe = head[:2] == b"MZ"
    if is_pe or ext in SCRIPT_EXT:
        for pats, w, tag, fam in MB_STR:
            if any(e in low for p in pats for e in _both_enc(p)):
                score += w
                hits.append((w, tag, fam))

    if is_pe:
        imports, layout = set(), []
        pe = None
        if pefile:
            try:
                pe = pefile.PE(path, fast_load=True)
                pe.parse_data_directories(directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                    for imp in e.imports:
                        if imp.name:
                            imports.add(imp.name.decode("ascii", "ignore").lower())
                secs = pe.sections
                if any(s.Name.rstrip(b"\x00").lower() in PACKER_SECT for s in secs):
                    layout.append((20, "packer section", "Malware.Packer.Gen"))
                ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                home = next((i for i, s in enumerate(secs) if s.contains_rva(ep)), None)
                if ep and home is None:
                    layout.append((15, "entry point outside sections", "Malware.Heuristic"))
                elif (home is not None and len(secs) > 1 and home == len(secs) - 1
                      and secs[home].Characteristics & 0x80000000):
                    layout.append((10, "entry point in last writable section",
                                   "Malware.Heuristic"))
                if not imports:
                    layout.append((15, "no import table", "Malware.Heuristic"))
                elif (len(imports) <= 6 and "getprocaddress" in imports
                      and imports & {"loadlibrarya", "loadlibraryw"}):
                    layout.append((15, "dynamic API resolution only", "Malware.Heuristic"))
                if pe.FILE_HEADER.TimeDateStamp > time.time() + 172_800:
                    layout.append((5, "future link timestamp", "Malware.Heuristic"))
            except Exception:
                pass
            finally:
                if pe is not None:
                    try:
                        pe.close()
                    except Exception:
                        pass
        else:
            for _, _, _, sets in MB_API:
                for s in sets:
                    imports |= {a for a in s if a.encode() in low}
        for w, tag, fam in layout:
            score += w
            hits.append((w, tag, fam))
        for fam, w, tag, (a, b) in MB_API:
            if imports & a and imports & b:
                score += w
                hits.append((w, tag, fam))

    if score >= MB_SEV3:
        sev = 3
    elif score >= MB_SEV2:
        sev = 2
    else:
        return _pup_pass(low, is_pe, ext)
    hits.sort(key=lambda x: -x[0])
    fam = hits[0][2]
    return f"mbheur: {fam} — {', '.join(t for _, t, _ in hits[:3])}", sev


def _pup_pass(low, is_pe, ext):
    """PUP/Riskware strings. Return (reason, 1) or None."""
    if not (is_pe or ext in SCRIPT_EXT or ext == ".msi"):
        return None
    score, hits = 0, []
    for pats, w, tag, fam in MB_PUP:
        if any(e in low for p in pats for e in _both_enc(p)):
            score += w
            hits.append((w, tag, fam))
    if score < MB_PUP_MIN:
        return None
    hits.sort(key=lambda x: -x[0])
    return f"mbheur: {hits[0][2]} — {', '.join(t for _, t, _ in hits[:3])}", 1


def pum_checks(ignored=()):
    """PUM-style findings over startup objects: [(path, reason, score, size)].

    Registry Run values use their autorun key as the path ("reg|HKCU|…"),
    so quarantine can remove the value and restore can write it back.
    """
    out = []
    for key, (val, kind) in autorun_entries().items():
        if kind == "reg":
            path, size, text = key, 0, val
            tgt = autorun_target(key, val, kind)
        elif kind == "dir":
            path = key.split("|", 1)[1]
            try:
                size = os.path.getsize(path)
                with open(path, "rb") as f:
                    raw = f.read(PUM_READ)
            except OSError:
                continue
            text = raw.replace(b"\x00", b"").decode("latin-1")
            tgt = None
        else:
            continue
        if (path, size) in ignored:
            continue
        low = text.lower()
        tsegs = ({s.lower() for s in pathlib.PureWindowsPath(tgt).parts}
                 | {s.lower() for s in pathlib.PurePosixPath(tgt).parts}) if tgt else set()
        hostname = pathlib.PureWindowsPath(tgt).name.lower() if tgt else ""
        if any(a in low for a in LOLBIN_ARGS):
            out.append((path, "pum: PUM.Optional.ScriptLauncher — startup runs a script "
                              "host with download/encoded arguments", 3, size))
        elif hostname in SCRIPT_HOSTS and kind == "reg":
            out.append((path, "pum: PUM.Optional.ScriptHost — startup value launches "
                              f"{hostname}", 2, size))
        elif tsegs & SUSPICIOUS_SEGS:
            out.append((path, "pum: PUM.Optional.TempAutorun — startup launches from a "
                              "temp/download folder", 2, size))
    return out


def mb_category(name):
    n = name.lower()
    return next((c for pre, c in MB_CATS if n.startswith(pre)), "Malware")


def finding_loc(path):
    return autorun_label(path) if path.startswith("reg|") else path


def mb_label(reason):
    """(detection name, detail) for a finding, Malwarebytes style."""
    if reason.startswith("hips: "):
        name, detail = mb_label(reason[6:])
        return name, f"HIPS · {detail}"
    if reason.startswith("mbheur: ") or reason.startswith("pum: "):
        name, _, detail = reason.split(": ", 1)[1].partition(" — ")
        return name, detail
    for pre, src in (("signature: ", "SHA-256 signature"), ("clamav: ", "ClamAV hash"),
                     ("md5: ", f"{ENGINE} · MD5"),
                     ("yara: ", "YARA rule")):
        if reason.startswith(pre):
            return reason[len(pre):], src
    for key, name in MB_LEGACY:
        if reason.startswith(key):
            return name, reason
    return "Malware.Heuristic", reason


def inspect(path, size, sigs, heuristics=True, clam=None):
    """Return (reason, score) or None. Score 1-3."""
    p = pathlib.Path(path)
    name = p.name.lower()
    segs = {s.lower() for s in p.parts}
    ext = p.suffix.lower()

    if ext not in EXEC_EXT:
        return None

    # full hash under the limit so values match published hashes
    if (sigs or clam) and size <= FULL_HASH_LIMIT:
        hs = multi_hash(path) if clam else None
        h = hs[2] if hs else (sha256_of(path) if sigs else None)
        if sigs and h and h in sigs:
            return f"signature: {sigs[h]}", 3
        if hs:
            cname = clam.match_file(hs, size)
            if cname:
                return f"clamav: {cname}", 3
            if clam.has_md5:
                mname = clam.match_md5(hs[0])
                if mname:
                    return f"md5: {mname}", 3
        if clam is not None and clam.has_sect and pefile:
            cname = clam.match_sections(path)
            if cname:
                return f"clamav: {cname}", 3

    rules = get_rules()
    if rules is not None:
        try:
            for m in rules.match(path, timeout=30):
                return f"yara: {m.rule}", 3
        except Exception:
            pass

    if not heuristics:
        return None

    # cheap structural checks before PE / size checks
    dots = name.split(".")
    if len(dots) > 2 and f".{dots[-1]}" in EXEC_EXT and f".{dots[-2]}" in DOC_EXT:
        return f"double extension (.{dots[-2]}.{dots[-1]})", 3
    if name.startswith(".") and ext in EXEC_EXT:
        return "hidden executable", 2
    if segs & SUSPICIOUS_SEGS and ext in (".exe", ".scr", ".js", ".vbs"):
        return "executable in a temp/download location", 1

    if size > FULL_HASH_LIMIT:
        return "large file, signature unverified", 1

    if pefile:
        pe = None
        try:
            pe = pefile.PE(path, fast_load=True)
            for s in pe.sections[:8]:
                if entropy(s.get_data(length=4096)) > 7.3:
                    return "packed/encrypted PE section", 2
        except Exception:
            pass
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass
    return mb_heuristics(path, size, ext)


def scan_targets(deep):
    home = pathlib.Path.home()
    if deep:
        roots = [home]
    else:
        roots = [home / n for n in ("Downloads", "Desktop", "Documents")]
        if os.name == "nt":
            t = os.environ.get("TEMP")
            if t:
                roots.append(pathlib.Path(t))
        else:
            roots.append(home / ".cache")
    return [r for r in roots if r.is_dir()]


def fetch_bazaar(limit=4000, md5_out=None):
    """Pull recent SHA-256s from the public MalwareBazaar CSV feed.

    md5_out (a list) also collects (md5, name) for the MD5 engine.
    """
    headers = {"User-Agent": f"catav/{VERSION}"}
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if key:
        headers["Auth-Key"] = key
    req = urllib.request.Request(MB_FEED, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read().decode("utf-8-sig", "replace")
    body = [ln for ln in io.StringIO(raw) if ln.strip() and not ln.startswith("#")]
    rows, seen = [], set()
    try:
        for f in csv.reader(body, skipinitialspace=True):
            if len(f) < 9:
                continue
            sha = f[1].strip().strip('"').lower()
            if len(sha) != 64 or not all(c in HEX for c in sha) or sha in seen:
                continue
            sig = f[8].strip()
            if sig.lower() in ("", "n/a", "null"):
                sig = ""
            name = sig or f[5].strip() or "unknown"
            seen.add(sha)
            rows.append((sha, name))
            if md5_out is not None:
                md5 = f[2].strip().strip('"').lower()
                if len(md5) == 32 and all(c in HEX for c in md5):
                    md5_out.append((md5, name))
            if len(rows) >= limit:
                break
    except csv.Error:
        pass
    return rows


# ------------------------------------------------------------ ClamAV import
def _clam_rows(lines, kind):
    """hdb/hsb: hash:size:name[:flevel]   mdb/msb: size:hash:name[:flevel]"""
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        f = ln.split(":")
        if len(f) < 3:
            continue
        h, sz = (f[1], f[0]) if kind == "sect" else (f[0], f[1])
        h = h.lower()
        if len(h) not in (32, 40, 64) or not all(c in HEX for c in h):
            continue
        if sz == "*":
            sz = -1
        else:
            try:
                sz = int(sz)
            except ValueError:
                continue
        yield h, sz, f[2]


def _def_rows(lines):
    """catdef: hash:size:name:year — year must fall in DEF_YEARS."""
    lo, hi = DEF_YEARS
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        f = [x.strip() for x in ln.split(":")]
        if len(f) < 4:
            continue
        h, sz, name, year = f[0].lower(), f[1], f[2], f[3]
        if len(h) not in (32, 40, 64) or not all(c in HEX for c in h) or not name:
            continue
        try:
            year = int(year)
            sz = -1 if sz == "*" else int(sz)
        except ValueError:
            continue
        if lo <= year <= hi:
            yield h, sz, f"{name} [{year}]"


def _clam_insert(con, rows, kind, say, label):
    table = "clam_sect" if kind == "sect" else "clam"
    sql = f"INSERT OR IGNORE INTO {table} VALUES(?,?,?)"
    before, seen, batch = con.total_changes, 0, []
    for r in rows:
        batch.append(r)
        if len(batch) >= CLAM_BATCH:
            con.executemany(sql, batch)
            con.commit()
            seen += len(batch)
            batch = []
            if say:
                say(f"clamav {label}: {seen:,} rows…")
    if batch:
        con.executemany(sql, batch)
        con.commit()
    return con.total_changes - before


def _md5_rows(lines, default):
    """md5 list: <md5>[ <name>] per line; '#' comments; also md5:name / md5,name."""
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = re.split(r"[\s:,;]+", ln, maxsplit=1)
        h = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""
        if len(h) != 32 or not all(c in HEX for c in h):
            continue
        yield h, (rest.strip() or default)


def md5_add(con, rows, say=None, label="md5"):
    """Insert (md5hex, name) rows into the MD5 engine. Returns new rows."""
    srcs, batch, added, seen = {}, [], 0, 0
    sql = "INSERT OR IGNORE INTO md5db VALUES(?,?)"

    def sid(name):
        if name not in srcs:
            con.execute("INSERT OR IGNORE INTO md5_src(name) VALUES(?)", (name,))
            srcs[name] = con.execute("SELECT id FROM md5_src WHERE name=?",
                                     (name,)).fetchone()[0]
        return srcs[name]

    def flush():
        nonlocal added, batch
        before = con.total_changes
        con.executemany(sql, batch)
        added += con.total_changes - before
        con.commit()
        batch = []

    for h, name in rows:
        batch.append((bytes.fromhex(h), sid(name)))
        if len(batch) >= MD5_BATCH:
            seen += len(batch)
            flush()
            if say:
                say(f"md5 {label}: {seen:,} rows…")
    if batch:
        flush()
    if added:
        r = con.execute("SELECT v FROM meta WHERE k='md5_total'").fetchone()
        total = (int(r[0]) if r else 0) + added
        con.execute("INSERT OR REPLACE INTO meta VALUES('md5_total', ?)", (str(total),))
        con.commit()
    return added


def import_md5(path, say=None, label=None, record=True):
    """Import one plain MD5 list (*.md5 / *.txt). Returns new rows.

    record=False leaves clam_files alone so the caller can mark the
    import done only after everything has committed.
    """
    path = pathlib.Path(path)
    st = path.stat()
    with db():
        pass
    con = sqlite3.connect(DB, timeout=30)
    try:
        with open(path, encoding="latin-1", newline="") as fh:
            added = md5_add(con, _md5_rows(fh, f"{MD5_NAME} [{path.stem}]"),
                            say, label or path.name)
        if record:
            con.execute("INSERT OR REPLACE INTO clam_files VALUES(?,?,?)",
                        (label or str(path), st.st_size, st.st_mtime))
            con.commit()
    finally:
        con.close()
    return added


def import_clam(path, say=None):
    """Import one ClamAV database (.cvd/.cld or loose hash db). Returns new rows."""
    path = pathlib.Path(path)
    ext = path.suffix.lower()
    if ext in MD5_IMPORT_EXT:
        return import_md5(path, say)
    st = path.stat()
    with db():
        pass
    con = sqlite3.connect(DB, timeout=30)
    added = 0
    try:
        if ext in CLAM_CONTAINERS:
            with open(path, "rb") as fh:
                hdr = fh.read(512)
                if not hdr.startswith(b"ClamAV-VDB:"):
                    raise ValueError(f"{path.name}: not a ClamAV CVD/CLD")
                fields = hdr.decode("ascii", "replace").rstrip("\x00 ").split(":")
                if ext == ".cvd" and len(fields) > 5 and len(fields[5]) == 32:
                    md = _md5()
                    for b in iter(lambda: fh.read(1 << 20), b""):
                        md.update(b)
                    if md.hexdigest() != fields[5].lower():
                        raise ValueError(f"{path.name}: CVD checksum mismatch")
                    fh.seek(512)
                with tarfile.open(fileobj=fh, mode="r|*") as tf:
                    for m in tf:
                        mext = pathlib.PurePosixPath(m.name).suffix.lower()
                        if not m.isfile() or mext not in CLAM_EXT:
                            continue
                        stream = tf.extractfile(m)
                        if stream is None:
                            continue
                        text = (ln.decode("latin-1") for ln in iter(stream.readline, b""))
                        added += _clam_insert(con, _clam_rows(text, CLAM_EXT[mext]),
                                              CLAM_EXT[mext], say, m.name)
        elif ext in CLAM_EXT:
            with open(path, encoding="latin-1", newline="") as fh:
                added += _clam_insert(con, _clam_rows(fh, CLAM_EXT[ext]),
                                      CLAM_EXT[ext], say, path.name)
        elif ext == DEF_EXT:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                added += _clam_insert(con, _def_rows(fh), "file", say, path.name)
        else:
            raise ValueError(f"{path.name}: unsupported ClamAV file")
        con.execute("INSERT OR REPLACE INTO clam_files VALUES(?,?,?)",
                    (str(path), st.st_size, st.st_mtime))
        _clam_total(con)
        con.commit()
    finally:
        con.close()
    return added


def clam_sources():
    """Pre-baked databases: ./clamav, ./defs, ~/.catav/clamav, ClamAV installs."""
    out = []
    for d in (CLAM_LOCAL, DEF_LOCAL, MD5_LOCAL, BASE / "clamav", *CLAM_SYSTEM):
        try:
            if not d.is_dir():
                continue
            for p in sorted(d.iterdir()):
                sx = p.suffix.lower()
                if p.is_file() and (sx in CLAM_CONTAINERS or sx in CLAM_EXT
                                    or sx == DEF_EXT or sx == MD5_EXT):
                    out.append(p)
        except OSError:
            continue
    return out


def clam_known(p):
    try:
        st = p.stat()
        with db() as con:
            r = con.execute("SELECT size, mtime FROM clam_files WHERE name=?",
                            (str(p),)).fetchone()
        return bool(r) and r[0] == st.st_size and r[1] == st.st_mtime
    except (sqlite3.Error, OSError):
        return True


def vs_done(i):
    return scalar(f"SELECT 1 FROM clam_files WHERE name='virusshare:{int(i)}'") == 1


def fetch_virusshare(i):
    """Download one VirusShare MD5 list into ~/.catav/md5. Returns its path."""
    dest_dir = BASE / "md5"
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = f"VirusShare_{int(i):05d}.md5"
    dest = dest_dir / name
    part = dest.with_name(name + ".part")
    url = VS_URL.format(int(i))
    hdrs = {"User-Agent": f"catav/{VERSION}"}
    md = _md5()
    got = 0
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs),
                                    timeout=120) as r, open(part, "wb") as f:
            want = r.headers.get("Content-Length")
            for b in iter(lambda: r.read(1 << 20), b""):
                f.write(b)
                md.update(b)
                got += len(b)
        if want is not None and want.isdigit() and got != int(want):
            raise OSError(f"{name}: truncated ({got:,} of {int(want):,} bytes)")
        _vs_verify(part, name, md.hexdigest(), url + ".md5", hdrs, int(i))
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, dest)
    return dest


def _vs_verify(part, name, digest, sum_url, hdrs, i):
    """Check against the published <name>.md5.md5; if none is published,
    require the full published hash count for that list number."""
    try:
        with urllib.request.urlopen(urllib.request.Request(sum_url, headers=hdrs),
                                    timeout=30) as r:
            text = r.read(4096).decode("ascii", "replace")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        text = None
    if text is not None:
        m = re.search(r"\b[0-9a-fA-F]{32}\b", text)
        if not m:
            raise OSError(f"{name}: checksum file unreadable")
        if m.group(0).lower() != digest:
            raise OSError(f"{name}: checksum mismatch")
        return
    want = 131_072 if i < VS_SPLIT else 65_536
    with open(part, encoding="latin-1", newline="") as fh:
        n = sum(1 for _ in _md5_rows(fh, ""))
    if n != want:
        raise OSError(f"{name}: {n:,} hashes, expected {want:,} (no checksum published)")


def parse_ranges(text, hi=None):
    """'0-511', '500-511, 3' -> sorted list of ints."""
    out = set()
    for chunk in re.split(r"[,\s]+", text.strip()):
        if not chunk:
            continue
        a, _, b = chunk.partition("-")
        a = int(a)
        b = int(b) if b else a
        if b < a:
            a, b = b, a
        if hi is not None and b - a > hi:
            raise ValueError("range too large")
        out.update(range(a, b + 1))
    return sorted(out)


def fetch_clam(name="daily.cvd"):
    dest_dir = BASE / "clamav"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    part = dest.with_name(name + ".part")
    req = urllib.request.Request(f"{CLAM_MIRROR}/{name}",
                                 headers={"User-Agent": f"catav/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r, open(part, "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
    except urllib.error.HTTPError as exc:
        raise OSError(f"ClamAV mirror refused ({exc.code}); get {name} with "
                      "freshclam or cvdupdate, then IMPORT CLAMAV DB") from exc
    os.replace(part, dest)
    return dest


# ----------------------------------------------------- startup / processes
def autorun_entries():
    """Persistence points: {key: (fingerprint, kind)}, kind in reg/dir/rc."""
    out = {}
    home = pathlib.Path.home()
    rcs = []
    if os.name == "nt":
        try:
            import winreg
            for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"),
                                (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
                for sub in RUN_KEYS:
                    try:
                        with winreg.OpenKey(hive, sub) as k:
                            i = 0
                            while True:
                                try:
                                    nm, val, _ = winreg.EnumValue(k, i)
                                except OSError:
                                    break
                                out[f"reg|{hname}|{sub}|{nm}"] = (str(val), "reg")
                                i += 1
                    except OSError:
                        continue
        except ImportError:
            pass
        rel = pathlib.Path("Microsoft/Windows/Start Menu/Programs/Startup")
        dirs = [pathlib.Path(os.environ[v]) / rel
                for v in ("APPDATA", "ProgramData") if os.environ.get(v)]
    elif sys.platform == "darwin":
        dirs = [home / "Library/LaunchAgents"]
        rcs = [home / ".zprofile", home / ".zshrc", home / ".bash_profile"]
    else:
        dirs = [home / ".config/autostart", home / ".config/systemd/user"]
        rcs = [home / ".bashrc", home / ".profile", home / ".bash_profile",
               home / ".zshrc"]
    for d in dirs:
        try:
            for p in d.iterdir():
                if p.is_file():
                    st = p.stat()
                    out[f"dir|{p}"] = (f"{st.st_size}:{st.st_mtime_ns}", "dir")
        except OSError:
            continue
    for p in rcs:
        try:
            st = p.stat()
            out[f"rc|{p}"] = (f"{st.st_size}:{st.st_mtime_ns}", "rc")
        except OSError:
            continue
    return out


def autorun_target(key, value, kind):
    if kind == "dir":
        return key.split("|", 1)[1]
    if kind != "reg":
        return None
    v = os.path.expandvars(value.strip())
    if v.startswith('"'):
        return v[1:].split('"', 1)[0]
    m = re.match(r"^(.*?\.(?:exe|com|bat|cmd|scr|pif|vbs|js))\b", v, re.I)
    return m.group(1) if m else (v.split() or [""])[0]


def autorun_label(key):
    parts = key.split("|")
    if parts[0] == "reg":
        return f"{parts[1]}\\{parts[2]}\\{'|'.join(parts[3:])}"
    return key.split("|", 1)[1]


def running_images():
    if psutil is None:
        return []
    out, seen = [], set()
    try:
        for p in psutil.process_iter(["exe"]):
            exe = (p.info or {}).get("exe")
            if exe and exe not in seen and os.path.isfile(exe):
                seen.add(exe)
                out.append(exe)
    except Exception:
        pass
    return out


def startup_images():
    out = []
    for k, (v, kind) in autorun_entries().items():
        t = autorun_target(k, v, kind)
        if t and t not in out and os.path.isfile(t):
            out.append(t)
    return out


def read_hosts():
    try:
        if HOSTS.stat().st_size > 4_000_000:
            return None
        return HOSTS.read_bytes()
    except OSError:
        return None


# --------------------------------------------------------------- HIPS core
def hips_log(kind, target, action, why=""):
    try:
        with db() as con:
            con.execute("INSERT INTO hips_log(kind,target,action,why) VALUES(?,?,?,?)",
                        (kind, target, action, why))
    except (sqlite3.Error, OSError):
        pass


def hips_rules():
    try:
        with db() as con:
            return dict(con.execute("SELECT path, action FROM hips_rules"))
    except (sqlite3.Error, OSError):
        return {}


def hips_set_rule(path, action):
    try:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO hips_rules VALUES(?,?)", (path, action))
    except (sqlite3.Error, OSError):
        pass


def hash_verdict(path, cache=None):
    """Signature / ClamAV verdict for one file, cached by (path, size, mtime)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if st.st_size > HIPS_HASH_LIMIT:
        return None
    key = (path, st.st_size, st.st_mtime_ns)
    if cache is not None and key in cache:
        return cache[key]
    res = None
    hs = multi_hash(path)
    if hs:
        try:
            with db() as con:
                r = con.execute("SELECT name FROM sigs WHERE sha256=?", (hs[2],)).fetchone()
                if r:
                    res = f"signature: {r[0]}"
                else:
                    r = con.execute("SELECT name FROM clam WHERE hash IN (?,?,?)"
                                    " AND size IN (?,-1) LIMIT 1",
                                    (*hs, st.st_size)).fetchone()
                    if r:
                        res = f"clamav: {r[0]}"
                    else:
                        r = con.execute(
                            "SELECT s.name FROM md5db m LEFT JOIN md5_src s"
                            " ON s.id = m.src WHERE m.h = ?",
                            (bytes.fromhex(hs[0]),)).fetchone()
                        if r:
                            res = f"md5: {r[0] or MD5_NAME}"
        except (sqlite3.Error, OSError):
            pass
    if cache is not None:
        if len(cache) > 4096:
            cache.clear()
        cache[key] = res
    return res


def hips_trusted(exe):
    if not exe:
        return False
    e = os.path.normcase(exe)
    return any(e.startswith(os.path.normcase(d)) for d in TRUSTED_DIRS)


def hips_judge(info, cache):
    """("bad"|"suspicious"|None, why) for a newly started process."""
    exe = info["exe"]
    name = info["name"].lower()
    cmd = info["cmd"].lower()
    parent = info["parent"].lower()
    if exe and os.path.isfile(exe):
        hit = hash_verdict(exe, cache)
        if hit:
            return "bad", hit
    if name in SCRIPT_HOSTS and parent in OFFICE_PARENTS:
        return "suspicious", f"{parent} launched {name}"
    if name in SCRIPT_HOSTS and any(a in cmd for a in LOLBIN_ARGS):
        return "suspicious", "script host with download/encoded arguments"
    dots = name.split(".")
    if len(dots) > 2 and f".{dots[-2]}" in DOC_EXT:
        return "suspicious", "double-extension process name"
    if exe and {s.lower() for s in pathlib.Path(exe).parts} & SUSPICIOUS_SEGS:
        return "suspicious", "running from a temp/download location"
    return None, ""


class Hips:
    """Comodo-style HIPS behavior, original user-mode implementation.

    SAFE      ask only about suspicious activity, block known-bad hashes
    PARANOID  ask about every new application outside system dirs
    TRAINING  learn: everything new becomes an allow rule
    Processes are suspended while an alert is open, then resumed or killed.
    """

    def __init__(self, q):
        self.q = q
        self.mode = "OFF"
        self._evt = None
        self._thread = None
        self._lock = threading.Lock()
        self.pending = {}
        self.hash_cache = {}
        self.hosts_reset = None

    def set_mode(self, mode):
        self.mode = mode
        if mode == "OFF":
            if self._evt is not None:
                self._evt.set()
            self._evt = self._thread = None
            return
        if self._thread is None or not self._thread.is_alive():
            self._evt = threading.Event()
            self._thread = threading.Thread(target=self._run, args=(self._evt,),
                                            daemon=True)
            self._thread.start()

    # -- process control (pid + create time guards against pid reuse)
    @staticmethod
    def _proc(pid, ct):
        if psutil is None:
            return None
        try:
            p = psutil.Process(pid)
            return p if p.create_time() == ct else None
        except psutil.Error:
            return None

    def suspend(self, pid, ct):
        p = self._proc(pid, ct)
        if p is None:
            return False
        try:
            p.suspend()
        except psutil.Error:
            return False
        with self._lock:
            self.pending[pid] = ct
        return True

    def resume(self, pid, ct):
        with self._lock:
            self.pending.pop(pid, None)
        p = self._proc(pid, ct)
        if p is not None:
            try:
                p.resume()
            except psutil.Error:
                pass

    def kill(self, pid, ct):
        with self._lock:
            self.pending.pop(pid, None)
        p = self._proc(pid, ct)
        if p is None:
            return
        p.kill()

    def release_all(self):
        with self._lock:
            items = list(self.pending.items())
        for pid, ct in items:
            self.resume(pid, ct)

    # -- monitor loop
    def _run(self, evt):
        me = os.getpid()
        try:
            known = set(psutil.pids()) if psutil else set()
            autoruns = autorun_entries()
            hosts = read_hosts()
            while not evt.wait(HIPS_POLL):
                mode = self.mode
                if mode == "OFF":
                    break
                rules = hips_rules()
                if psutil is not None:
                    now = set(psutil.pids())
                    for pid in sorted(now - known):
                        self._on_process(pid, mode, rules, me)
                    known = now
                cur = autorun_entries()
                for k, (v, kind) in cur.items():
                    old = autoruns.get(k)
                    if old is None or old[0] != v:
                        self._on_autorun(k, v, kind, old is None, mode)
                autoruns = cur
                if self.hosts_reset is not None:
                    hosts, self.hosts_reset = self.hosts_reset, None
                h = read_hosts()
                if h is not None and hosts is not None and h != hosts:
                    self._on_hosts(hosts, mode)
                if h is not None:
                    hosts = h
        except Exception as exc:
            self.q.put(("say", f"hips stopped: {exc}"))

    def _on_process(self, pid, mode, rules, me):
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                ppid = p.ppid()
                if pid == me or ppid == me:
                    return
                name, ct = p.name(), p.create_time()
                try:
                    exe = p.exe()
                except (psutil.Error, OSError):
                    exe = ""
                try:
                    cmd = " ".join(p.cmdline())
                except (psutil.Error, OSError):
                    cmd = ""
            try:
                parent = psutil.Process(ppid).name()
            except (psutil.Error, OSError):
                parent = ""
        except (psutil.Error, OSError):
            return
        key = os.path.normcase(exe or name)
        target = exe or name
        info = {"pid": pid, "ct": ct, "name": name, "exe": exe, "cmd": cmd,
                "parent": parent, "key": key}
        act = rules.get(key)
        if act == "block":
            try:
                self.kill(pid, ct)
            except psutil.Error:
                pass
            hips_log("process", target, "blocked (rule)")
            self.q.put(("say", f"hips: blocked {name}"))
            return
        if act == "allow":
            return
        verdict, why = hips_judge(info, self.hash_cache)
        if verdict == "bad":
            try:
                self.kill(pid, ct)
            except psutil.Error:
                pass
            hips_log("process", target, "blocked (known bad)", why)
            try:
                size = os.path.getsize(exe)
            except OSError:
                size = 0
            if exe:
                self.q.put(("hit", exe, f"hips: {why}", 3, size))
            self.q.put(("say", f"hips: blocked {name} · {why}"))
            return
        if mode == "TRAINING":
            hips_set_rule(key, "allow")
            hips_log("process", target, "learned", why)
            return
        if verdict == "suspicious" or (mode == "PARANOID" and not hips_trusted(exe)):
            why = why or "new application (paranoid mode)"
            with self._lock:
                full = len(self.pending) >= HIPS_MAX_PENDING
            if full:
                hips_log("process", target, "allowed (alert overflow)", why)
                return
            self.suspend(pid, ct)
            self.q.put(("hips_ask", "process", info, why))

    def _on_autorun(self, key, value, kind, new, mode):
        label = autorun_label(key)
        what = "new startup entry" if new else "startup entry changed"
        if mode == "TRAINING":
            hips_log("autorun", label, "learned", what)
            return
        why = what
        tgt = autorun_target(key, value, kind)
        if tgt and os.path.isfile(tgt):
            hit = hash_verdict(tgt, self.hash_cache)
            if hit:
                why = f"{what} · {hit}"
        self.q.put(("hips_ask", "autorun",
                    {"key": key, "value": value, "kind": kind, "label": label,
                     "target": tgt}, why))

    def _on_hosts(self, old, mode):
        if mode == "TRAINING":
            hips_log("hosts", str(HOSTS), "learned", "hosts file modified")
            return
        self.q.put(("hips_ask", "hosts", {"old": old}, "hosts file was modified"))


def hips_remove_reg(key):
    import winreg
    _, hive, sub, name = key.split("|", 3)
    h = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
    with winreg.OpenKey(h, sub, 0, winreg.KEY_SET_VALUE) as k:
        winreg.DeleteValue(k, name)


def _reg_split(key):
    import winreg
    _, hive, sub, name = key.split("|", 3)
    h = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
    return winreg, h, sub, name


def reg_read(key):
    winreg, h, sub, name = _reg_split(key)
    with winreg.OpenKey(h, sub) as k:
        return winreg.QueryValueEx(k, name)          # (value, type)


def reg_write(key, value, typ):
    winreg, h, sub, name = _reg_split(key)
    with winreg.CreateKeyEx(h, sub, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, typ, value)


# --------------------------------------------------------------------- app
class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.findings = []
        self.scanned = 0
        self.heuristics = True
        self.n_sigs = 0
        self.n_quar = 0
        self.results_win = None
        self.scan_failed = False
        self._pulling = False
        self._importing = False
        self.hips = Hips(self.q)
        self.hips_alerts = 0
        self.scan_win = None

        root.title(TITLE)
        root.configure(bg=BG)
        root.resizable(False, False)

        root.update_idletasks()
        x = max(0, (root.winfo_screenwidth() - W) // 2)
        y = max(0, (root.winfo_screenheight() - H) // 2)
        root.geometry(f"{W}x{H}+{x}+{y}")

        self.ui_s = self._sans(8)
        self.ui = self._sans(9)
        self.mono = self._mono(9)
        self.mono_s = self._mono(8)
        self.head = self._sans(15, "bold")
        self.big = self._sans(20, "bold")
        self.hero = self._sans(11, "bold")

        self.c = tk.Canvas(root, width=W, height=H, bg=BG, highlightthickness=0)
        self.c.place(x=0, y=0)
        self._chrome()
        self._tiles()
        self._bar()
        self._hips_btn()
        self.set_shield(100)
        self._recount()
        self._refresh()
        root.protocol("WM_DELETE_WINDOW", self._close)
        self.root.after(60, self._poll)
        self.root.after(400, self._clam_autoload)

    def _sans(self, size, weight="normal"):
        if not hasattr(self, "_sans_fams"):
            self._sans_fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Tahoma", "Verdana", "Segoe UI", "SF Pro Text", "Helvetica Neue",
                                "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC",
                                "Meiryo", "Malgun Gothic",
                                "DejaVu Sans", "Liberation Sans", "Arial")
                    if f in self._sans_fams), "TkDefaultFont")
        return (fam, size, weight)

    def _mono(self, size, weight="normal"):
        if not hasattr(self, "_mono_fams"):
            self._mono_fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Consolas", "SF Mono",
                                "Sarasa Mono SC", "Noto Sans Mono CJK SC", "MS Gothic",
                                "DejaVu Sans Mono", "Liberation Mono", "Courier New")
                    if f in self._mono_fams), "TkFixedFont")
        return (fam, size, weight)

    def _top(self, title, w=520, h=300):
        t = tk.Toplevel(self.root)
        t.title(title)
        t.configure(bg=BG)
        t.resizable(False, False)
        self.root.update_idletasks()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        x = max(0, rx + (W - w) // 2)
        y = max(0, ry + (H - h) // 2)
        t.geometry(f"{w}x{h}+{x}+{y}")
        return t

    def _btn(self, parent, text, cmd, primary=False):
        b = tk.Button(parent, text=text, command=cmd, bg=BTN_BG, fg=BLUE,
                      activebackground=BTN_HOV, activeforeground=BLUE_HI,
                      relief="raised", bd=2, highlightthickness=1,
                      highlightbackground=BLUE if primary else LINE,
                      highlightcolor=BLUE, padx=10, pady=4,
                      font=self.ui, cursor="hand2")
        b.bind("<Enter>", lambda e: b.configure(bg=BTN_HOV, fg=BLUE_HI))
        b.bind("<Leave>", lambda e: b.configure(bg=BTN_BG, fg=BLUE))
        return b

    def _banner(self, c, w, h):
        """2006-style banner: vertical gradient in the same blue, gloss line."""
        top, bot = (0x0a, 0x84, 0xff), tuple(int(x, 16) for x in
                                              (HDR[1:3], HDR[3:5], HDR[5:7]))
        for y in range(h):
            t = y / max(1, h - 1)
            col = "#%02x%02x%02x" % tuple(round(a + (b - a) * t) for a, b in zip(top, bot))
            c.create_line(0, y, w, y, fill=col)
        c.create_line(0, 1, w, 1, fill=BLUE_HI)
        c.create_line(0, h - 1, w, h - 1, fill=LINE)

    # ---------------------------------------------------------------- chrome
    def _chrome(self):
        c = self.c
        # header strip
        self._banner(c, W, 58)
        c.create_text(18, 14, anchor="nw", text=TITLE.upper(), fill=HDR_TXT, font=self.head)
        c.create_text(18, 38, anchor="nw",
                      text="HEURISTIC + HASH · NOT A REPLACEMENT FOR DEFENDER",
                      fill="#d6e8ff", font=self.ui_s)

        # status pill (top-right), driven by _pill()
        self.pill_box = c.create_rectangle(452, 18, 582, 40, fill=BTN_BG,
                                           outline=GREEN, width=1)
        self.pill_dot = c.create_oval(462, 25, 470, 33, fill=GREEN, outline="")
        self.pill_t = c.create_text(478, 29, anchor="w", text="NO THREATS",
                                    fill=GREEN, font=self.ui_s)

        # shield card
        self._card(24, 64, 156, 174)

        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=LINE, fill="", width=6)
        self.fill = c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                                     fill=BLUE, outline="")
        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=BLUE, fill="", width=6)
        self.score_t = c.create_text(90, 116, text="100", fill=BG, font=self.big)
        c.create_text(90, 138, text="SHIELD", fill=DIM, font=self.ui_s)

        self.v_scanned = self._stat(164, 64, "SCANNED", "0")
        self.v_sigs = self._stat(164, 122, "SIGNATURES", "0")
        self.v_threats = self._stat(376, 64, "THREATS", "0")
        self.v_quar = self._stat(376, 122, "QUARANTINE", "0")

    def _card(self, x0, y0, x1, y1, accent=None):
        self.c.create_rectangle(x0, y0, x1, y1, fill=SURF, outline=LINE)
        if accent:
            self.c.create_rectangle(x0, y0, x0 + 3, y1, fill=accent, outline="")

    def _stat(self, x, y, label, value):
        self._card(x, y, x + 206, y + 52, accent=BLUE)
        self.c.create_text(x + 14, y + 8, anchor="nw", text=label, fill=DIM, font=self.ui_s)
        return self.c.create_text(x + 14, y + 20, anchor="nw", text=value,
                                  fill=TEXT, font=self.big)

    def _pill(self):
        if self.busy:
            col, txt = BLUE, "SCANNING"
        elif self.findings:
            col, txt = RED, f"AT RISK · {len(self.findings)}"
        else:
            col, txt = GREEN, "NO THREATS"
        self.c.itemconfigure(self.pill_box, outline=col)
        self.c.itemconfigure(self.pill_dot, fill=col)
        self.c.itemconfigure(self.pill_t, text=txt, fill=col)

    def _tiles(self):
        mods = [("DEEP SCAN", lambda: self.scan(True)),
                ("QUARANTINE", self.win_quar),
                ("SIGNATURES", self.win_sigs),
                ("LOG", self.win_log),
                ("HEURISTICS: ON", self.toggle_heur),
                ("RESTORE ALL", self.restore_all),
                ("IGNORE LIST", self.win_ignored)]
        for i, (label, cmd) in enumerate(mods):
            x, y = 24 + (i % 3) * 188, 182 + (i // 3) * 48
            tw = 182
            if i >= 3:                      # second row: four tiles across
                x, y, tw = 24 + (i - 3) * 141, 230, 135
            b = tk.Button(self.root, text=label, command=cmd, bg=BTN_BG, fg=BLUE,
                          activebackground=BTN_HOV, activeforeground=BLUE_HI,
                          relief="raised", bd=2, highlightthickness=1,
                          highlightbackground=LINE, highlightcolor=BLUE,
                          font=self.ui, cursor="hand2")
            b.bind("<Enter>", lambda e, w=b: w.configure(bg=BTN_HOV, fg=BLUE_HI))
            b.bind("<Leave>", lambda e, w=b: w.configure(bg=BTN_BG, fg=BLUE))
            b.place(x=x, y=y, width=tw, height=40)
            if i == 4:
                self.bt_heur = b

    def _bar(self):
        self.btn = tk.Button(self.root, text="SCAN",
                             command=lambda: self.scan(False),
                             bg=BTN_BG, fg=BLUE,
                             activebackground=BTN_HOV, activeforeground=BLUE_HI,
                             relief="raised", bd=2, highlightthickness=1,
                             highlightbackground=BLUE, highlightcolor=BLUE_HI,
                             font=self.hero, cursor="hand2")
        self.btn.bind("<Enter>", lambda e: self.btn.configure(bg=BTN_HOV))
        self.btn.bind("<Leave>", lambda e: self.btn.configure(bg=BTN_BG))
        self.btn.place(x=BAR_X, y=284, width=BAR_W, height=44)
        self.c.create_rectangle(BAR_X, 338, BAR_X + BAR_W, 341, fill=LINE, outline="")
        self.prog = self.c.create_rectangle(BAR_X, 338, BAR_X, 341, fill=BLUE, outline="")
        self.status = self.c.create_text(BAR_X, 348, anchor="nw",
                                         text=f"ready · {ENGINE} · quick scan: profile dirs",
                                         fill=DIM, font=self.ui_s)
        self.c.create_text(BAR_X, 374, anchor="nw",
                           text="QUARANTINE: ~/.catav/quarantine · ON-DEMAND ONLY",
                           fill=FAINT, font=self.ui_s)
        self._btn(self.root, "ABOUT", self.win_about).place(x=486, y=366, width=96, height=22)

    def _hips_btn(self):
        # header slot left of the status pill, same black/blue button style
        b = self.bt_hips = tk.Button(self.root, text="HIPS: OFF", command=self.cycle_hips,
                                     bg=BTN_BG, fg=BLUE,
                                     activebackground=BTN_HOV, activeforeground=BLUE_HI,
                                     relief="raised", bd=2, highlightthickness=1,
                                     highlightbackground=LINE, highlightcolor=BLUE,
                                     font=self.ui_s, cursor="hand2")
        b.bind("<Enter>", lambda e: b.configure(bg=BTN_HOV, fg=BLUE_HI))
        b.bind("<Leave>", lambda e: b.configure(bg=BTN_BG, fg=BLUE))
        b.place(x=330, y=18, width=114, height=22)

    def say(self, m):
        self.c.itemconfigure(self.status, text=m)

    def _recount(self):
        self.n_sigs = sig_count() + clam_count() + md5_count()
        self.n_quar = quar_count()

    def _refresh(self):
        self.c.itemconfigure(self.v_sigs, text=str(self.n_sigs))
        self.c.itemconfigure(self.v_quar, text=str(self.n_quar))
        self.c.itemconfigure(self.v_threats, text=str(len(self.findings)),
                             fill=RED if self.findings else TEXT)
        self.c.itemconfigure(self.v_scanned, text=str(self.scanned))
        self._pill()

    def set_shield(self, s):
        s = max(0, min(100, s))
        t = s / 100.0
        bottom = 168
        pts = [(x, bottom - (bottom - y) * t) for x, y in SHIELD_PTS]
        self.c.coords(self.fill, *[v for pt in pts for v in pt])
        self.c.itemconfigure(self.score_t, text=str(s),
                             fill=BG if s > 55 else TEXT)

    def toggle_heur(self):
        self.heuristics = not self.heuristics
        self.bt_heur.configure(text=f"HEURISTICS: {'ON' if self.heuristics else 'OFF'}")
        self.say(f"heuristics {'enabled' if self.heuristics else 'disabled'}")

    def cycle_hips(self):
        mode = HIPS_MODES[(HIPS_MODES.index(self.hips.mode) + 1) % len(HIPS_MODES)]
        self.hips.set_mode(mode)
        self.bt_hips.configure(text=f"HIPS: {mode}",
                               highlightbackground=LINE if mode == "OFF" else BLUE)
        hips_log("mode", mode, "set")
        if mode != "OFF" and psutil is None:
            self.say(f"hips {mode.lower()} · startup + hosts only (pip install psutil)")
        else:
            self.say(f"hips {mode.lower()}")

    def _close(self):
        try:
            self.hips.set_mode("OFF")
            self.hips.release_all()
        finally:
            self.root.destroy()

    # ------------------------------------------------------------------ scan
    def scan(self, deep):
        if self.busy:
            return
        self.busy = True
        self.scan_failed = False
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        self.findings, self.scanned = [], 0
        self.btn.configure(state="disabled", text="SCANNING…",
                           bg=BTN_BG, fg=FAINT, disabledforeground=FAINT)
        self.set_shield(100)
        self.c.coords(self.prog, BAR_X, 338, BAR_X, 341)
        self.say("loading signatures…")
        self.win_scan(deep)
        threading.Thread(target=self._work, args=(deep,), daemon=True).start()

    def _probe(self, fp, sigs, heur, ignored, clam, done, n, flagged=None):
        """One memory/startup object, same accounting as the file walk."""
        if fp in done:
            return n
        done.add(fp)
        try:
            size = os.path.getsize(fp)
        except OSError:
            return n
        if size > 2_000_000_000 or (fp, size) in ignored:
            return n
        n += 1
        try:
            hit = inspect(fp, size, sigs, heur, clam=clam)
        except Exception:
            hit = None
        if hit:
            self.q.put(("hit", fp, hit[0], hit[1], size))
            if flagged is not None:
                flagged.add(fp)
        if n % 25 == 0:
            self.q.put(("prog", n))
        return n

    def _work(self, deep):
        n = 0
        heur = self.heuristics  # snapshot
        clam = None
        try:
            try:
                with db() as con:
                    sigs = dict(con.execute("SELECT sha256, name FROM sigs"))
            except (sqlite3.Error, OSError):
                sigs = {}
            self.q.put(("step", 0))
            clam = ClamDB()
            self.q.put(("step", 1))
            ignored = load_ignores()
            own = os.path.normcase(os.path.abspath(BASE))
            roots = scan_targets(deep)
            if not roots:
                self.q.put(("say", "no scan roots found"))
                return
            # Malwarebytes threat-scan order:
            # memory → startup → registry → file system
            done, flagged = set(), set()
            self.q.put(("step", 2))
            self.q.put(("say", "scanning memory objects…"))
            for fp in running_images():
                if n >= SCAN_CAP:
                    break
                n = self._probe(fp, sigs, heur, ignored, clam, done, n, flagged)
            self.q.put(("step", 3))
            self.q.put(("say", "scanning startup objects…"))
            for fp in startup_images():
                if n >= SCAN_CAP:
                    break
                n = self._probe(fp, sigs, heur, ignored, clam, done, n, flagged)
            self.q.put(("step", 4))
            self.q.put(("say", "scanning registry objects…"))
            if heur:
                try:
                    pums = pum_checks(ignored)
                except Exception:
                    pums = []
                for path, reason, score, size in pums:
                    n += 1
                    if path not in flagged:
                        flagged.add(path)
                        self.q.put(("hit", path, reason, score, size))
            done |= flagged
            self.q.put(("step", 5))
            self.q.put(("say", f"scanning {len(roots)} root(s)…"))
            capped = n >= SCAN_CAP
            for r in roots:
                if capped:
                    break
                for dp, dn, fn in os.walk(r):
                    if capped:
                        break
                    rel = os.path.relpath(dp, r)
                    depth = 0 if rel == "." else rel.count(os.sep) + 1
                    if depth >= MAX_DEPTH:
                        dn[:] = []
                        continue
                    dn[:] = [d for d in dn
                             if d not in SKIP_DIRS
                             and os.path.normcase(os.path.abspath(os.path.join(dp, d))) != own][:60]
                    for f in fn:
                        fp = os.path.join(dp, f)
                        if fp in done:
                            continue
                        try:
                            size = os.path.getsize(fp)
                        except OSError:
                            continue
                        if size > 2_000_000_000 or (fp, size) in ignored:
                            continue
                        n += 1
                        try:
                            hit = inspect(fp, size, sigs, heur, clam=clam)
                        except Exception:
                            hit = None
                        if hit:
                            self.q.put(("hit", fp, hit[0], hit[1], size))
                        if n % 25 == 0:
                            self.q.put(("prog", n))
                        if n >= SCAN_CAP:
                            capped = True
                            break
            self.q.put(("step", 6))
        except Exception as exc:
            self.q.put(("fail", f"scan aborted: {exc}"))
        finally:
            if clam is not None:
                clam.close()
            self.q.put(("done", n))

    # ------------------------------------------------------------------ poll
    def _poll(self):
        try:
            while True:
                try:
                    msg = self.q.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._dispatch(msg)
                except Exception:
                    pass
        except Exception:
            pass
        try:
            self._refresh()
        except tk.TclError:
            return
        try:
            self.root.after(80, self._poll)
        except tk.TclError:
            pass

    def _dispatch(self, msg):
        k = msg[0]
        if k == "hit":
            self.findings.append(msg[1:])
            self.say(f"threat: {msg[2]}")
        elif k == "prog":
            self.scanned = msg[1]
            self.c.coords(self.prog, BAR_X, 338,
                          BAR_X + min(BAR_W, msg[1] * BAR_W // SCAN_CAP), 341)
        elif k == "say":
            self.say(msg[1])
        elif k == "fail":
            self.scan_failed = True
            self.say(msg[1])
        elif k == "recount":
            self._recount()
            self._sig_label()
        elif k == "done":
            self._done(msg[1])
        elif k == "step":
            self._scan_step(msg[1])
        elif k == "hips_ask":
            self.win_hips_ask(msg[1], msg[2], msg[3])

    def _done(self, n):
        self._scan_close()
        self.busy = False
        self.scanned = n
        self.btn.configure(state="normal", text="SCAN",
                           bg=BTN_BG, fg=BLUE, disabledforeground=FAINT)
        self.c.coords(self.prog, BAR_X, 338, BAR_X, 341)
        self.set_shield(max(0, 100 - len(self.findings) * 12))
        if not self.scan_failed:
            self.say(f"{n} files · {len(self.findings)} finding(s)")
        self._refresh()
        if self.scan_failed:
            messagebox.showwarning(TITLE, "Scan did not finish.\n\nSee the status line.")
        elif self.findings:
            self.win_results()
        else:
            messagebox.showinfo(TITLE, f"{ENGINE}: nothing found.\n\nHeuristics only — "
                                       "this is not a clean bill of health.")

    # ------------------------------------------------------- scan progress
    def win_scan(self, deep):
        """Malwarebytes-style threat scan page: step list, live counters."""
        self._scan_close()
        t = self.scan_win = self._top("Threat Scan", 360, 270)
        c = tk.Canvas(t, width=360, height=270, bg=BG, highlightthickness=0)
        c.place(x=0, y=0)
        self._banner(c, 360, 40)
        c.create_text(16, 20, anchor="w", fill=HDR_TXT, font=self.hero,
                      text="DEEP SCAN" if deep else "THREAT SCAN")
        c.create_text(344, 20, anchor="e", fill="#d6e8ff", font=self.ui_s,
                      text=f"engine: {ENGINE}")
        self.scan_rows = []
        for i, label in enumerate(SCAN_STEPS):
            y = 58 + i * 24
            dot = c.create_oval(18, y - 6, 30, y + 6, outline=FAINT, width=2, fill="")
            mark = c.create_text(24, y, text="", fill=BG, font=self.ui_s)
            txt = c.create_text(42, y, anchor="w", text=label, fill=FAINT, font=self.ui)
            self.scan_rows.append((dot, mark, txt))
        self.scan_c = c
        self.scan_info = c.create_text(18, 238, anchor="w", fill=DIM, font=self.ui_s,
                                       text="items scanned 0 · threats 0")
        self.scan_step = -1
        t.protocol("WM_DELETE_WINDOW", lambda: None)   # closes when the scan ends
        self._scan_tick()

    def _scan_step(self, i):
        if self.scan_win is None or not self.scan_win.winfo_exists():
            return
        c = self.scan_c
        for j, (dot, mark, txt) in enumerate(self.scan_rows):
            if j < i:
                c.itemconfigure(dot, outline=GREEN, fill=GREEN)
                c.itemconfigure(mark, text="✓")
                c.itemconfigure(txt, fill=TEXT)
            elif j == i:
                c.itemconfigure(dot, outline=BLUE, fill=BLUE)
                c.itemconfigure(mark, text="")
                c.itemconfigure(txt, fill=BLUE_HI)
        self.scan_step = i

    def _scan_tick(self):
        if self.scan_win is None or not self.scan_win.winfo_exists():
            return
        self.scan_c.itemconfigure(
            self.scan_info,
            text=f"items scanned {self.scanned:,} · threats {len(self.findings)}",
            fill=RED if self.findings else DIM)
        self.scan_win.after(250, self._scan_tick)

    def _scan_close(self):
        if self.scan_win is not None and self.scan_win.winfo_exists():
            self.scan_win.destroy()
        self.scan_win = None

    # --------------------------------------------------------------- results
    def win_results(self):
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        t = self.results_win = self._top("Findings", 560, 320)
        head = tk.Label(t, bg=BG, fg=TEXT, font=self.ui, anchor="w")
        head.pack(fill="x", padx=10, pady=(8, 0))
        lb = self._sel_list(t)

        def count(_e=None):
            cats = {}
            for _, reason, _, _ in self.findings:
                c = mb_category(mb_label(reason)[0])
                cats[c] = cats.get(c, 0) + 1
            split = " · ".join(f"{v} {k}" for k, v in sorted(cats.items()))
            head.configure(text=f"{ENGINE} · {len(self.findings)} threat(s) · "
                                f"{len(lb.curselection())} selected"
                                + (f"   ({split})" if split else ""))

        def refill():
            lb.delete(0, "end")
            for path, reason, score, _ in self.findings:
                name, detail = mb_label(reason)
                lb.insert("end", f"[{score}] {mb_category(name):<10} {name}  ·  "
                                 f"{detail}  ·  {finding_loc(path)}")
            count()

        refill()
        lb.selection_set(0, "end")      # Malwarebytes style: everything checked
        count()
        lb.bind("<<ListboxSelect>>", count)

        def quar():
            indices = sorted(lb.curselection(), reverse=True)
            if not indices:
                return
            for i in indices:
                path, reason, _, _ = self.findings[i]
                if self.quarantine(path, reason):
                    del self.findings[i]
            refill()
            self._rescore()

        def ignore():
            indices = sorted(lb.curselection(), reverse=True)
            if not indices:
                return
            try:
                with db() as con:
                    for i in indices:
                        path, _, _, size = self.findings[i]
                        con.execute("INSERT INTO ignored(path,size) VALUES(?,?)",
                                    (path, size))
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            for i in indices:
                del self.findings[i]
            refill()
            self._rescore()
            self.say(f"ignored {len(indices)} path(s)")

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=10, pady=(0, 10))
        self._sel_buttons(row, lb, count)
        self._btn(row, "QUARANTINE SELECTED", quar, primary=True).pack(side="left", padx=(0, 6))
        self._btn(row, "IGNORE SELECTED", ignore).pack(side="left")

    # -------------------------------------------------- multi-select lists
    def _sel_list(self, parent):
        """White classic listbox: click, Shift/Ctrl-click, drag, Ctrl+A."""
        fr = tk.Frame(parent, bg=LINE, bd=0)
        fr.pack(fill="both", expand=True, padx=10, pady=(6, 8))
        sb = tk.Scrollbar(fr, orient="vertical")
        lb = tk.Listbox(fr, bg=SURF, fg=TEXT, selectbackground=BLUE,
                        selectforeground=HDR_TXT, relief="sunken", bd=1,
                        font=self.mono, activestyle="none", highlightthickness=0,
                        selectmode="extended", exportselection=False,
                        yscrollcommand=sb.set)
        sb.configure(command=lb.yview)
        sb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)

        def all_(_e=None):
            lb.selection_set(0, "end")
            lb.event_generate("<<ListboxSelect>>")
            return "break"

        lb.bind("<Control-a>", all_)
        lb.bind("<Control-A>", all_)
        return lb

    def _sel_buttons(self, row, lb, after):
        def pick(on):
            if on:
                lb.selection_set(0, "end")
            else:
                lb.selection_clear(0, "end")
            after()

        self._btn(row, "SELECT ALL", lambda: pick(True)).pack(side="left", padx=(0, 6))
        self._btn(row, "NONE", lambda: pick(False)).pack(side="left", padx=(0, 12))

    def _rescore(self):
        self.set_shield(max(0, 100 - len(self.findings) * 12))
        self._refresh()

    def quarantine(self, path, reason):
        if path.startswith("reg|"):
            return self._quarantine_reg(path, reason)
        try:
            sha = sha256_of(path) or ""
            qid = uuid.uuid4().hex
            qp = QUAR / f"{qid}.quar"
            with db() as con:
                con.execute("INSERT INTO quar(id,orig,qpath,sha,reason) VALUES(?,?,?,?,?)",
                            (qid, path, str(qp), sha, reason))
            try:
                shutil.move(path, qp)
            except OSError:
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise
            self._recount()
            self.say(f"quarantined → {qid[:8]}")
            return True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not quarantine:\n{exc}")
            return False

    def _quarantine_reg(self, key, reason):
        """PUM: save the Run value in the quar table, then delete it."""
        try:
            value, typ = reg_read(key)
            if not isinstance(value, str):
                raise OSError("startup value is not a string; left in place")
            qid = uuid.uuid4().hex
            with db() as con:
                con.execute("INSERT INTO quar(id,orig,qpath,sha,reason) VALUES(?,?,?,?,?)",
                            (qid, key, REG_QPATH, f"{typ}|{value}", reason))
            try:
                hips_remove_reg(key)
            except OSError:
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise
            self._recount()
            self.say(f"startup value removed → {qid[:8]}")
            return True
        except (OSError, ImportError, KeyError, ValueError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not quarantine:\n{exc}")
            return False

    # ------------------------------------------------------------------ HIPS
    def win_hips_ask(self, kind, info, why):
        """Comodo-style alert: the process stays suspended until answered."""
        if kind == "process":
            target = info["exe"] or info["name"]
            head = f"{info['name']} (pid {info['pid']}) wants to run"
            detail = f"{target}\n{info['cmd'][:300]}\nparent: {info['parent'] or '?'}"

            def allow(remember, timed=False):
                self.hips.resume(info["pid"], info["ct"])
                if remember:
                    hips_set_rule(info["key"], "allow")
                hips_log("process", target, "allowed" + (" (timeout)" if timed else "")
                         + (" + rule" if remember else ""), why)

            def block(remember):
                try:
                    self.hips.kill(info["pid"], info["ct"])
                except Exception:
                    pass
                if remember:
                    hips_set_rule(info["key"], "block")
                hips_log("process", target, "blocked" + (" + rule" if remember else ""), why)
                self.say(f"hips: blocked {info['name']}")

            actions = [("ALLOW", allow), ("BLOCK", block)]
            default = lambda: allow(False, timed=True)
            can_remember = True
        elif kind == "autorun":
            target = info["label"]
            head = "Startup entry"
            detail = f"{info['label']}\n{info['value'][:300]}"

            def keep(_r):
                hips_log("autorun", target, "kept", why)

            def remove(_r):
                if info["kind"] == "reg":
                    hips_remove_reg(info["key"])
                    hips_log("autorun", target, "removed", why)
                    self.say("hips: startup entry removed")
                elif self.quarantine(info["key"].split("|", 1)[1], f"hips: {why}"):
                    hips_log("autorun", target, "quarantined", why)

            actions = [("KEEP", keep)]
            if info["kind"] in ("reg", "dir"):
                actions.append(("REMOVE", remove))
            default = lambda: keep(False)
            can_remember = False
        else:
            target = str(HOSTS)
            head = "Protected file changed"
            detail = f"{HOSTS}\nDNS overrides in this file can redirect sites."

            def keep(_r):
                hips_log("hosts", target, "kept", why)

            def revert(_r):
                HOSTS.write_bytes(info["old"])
                self.hips.hosts_reset = info["old"]
                hips_log("hosts", target, "reverted", why)
                self.say("hips: hosts file reverted")

            actions = [("KEEP", keep), ("REVERT", revert)]
            default = lambda: keep(False)
            can_remember = False

        if self.hips_alerts >= HIPS_MAX_ALERTS:
            default()
            hips_log(kind, target, "auto (alert overflow)", why)
            return
        self.hips_alerts += 1

        t = self._top("HIPS alert", 460, 230)
        try:
            t.attributes("-topmost", True)
        except tk.TclError:
            pass
        tk.Frame(t, bg=RED, width=4).pack(side="left", fill="y")
        body = tk.Frame(t, bg=BG)
        body.pack(side="left", fill="both", expand=True, padx=12, pady=10)
        tk.Label(body, text=head, bg=BG, fg=TEXT, font=self.hero,
                 anchor="w").pack(fill="x")
        tk.Label(body, text=why, bg=BG, fg=RED, font=self.ui_s, anchor="w",
                 wraplength=420, justify="left").pack(fill="x", pady=(2, 6))
        tk.Label(body, text=detail, bg=SURF, fg=DIM, font=self.mono_s, anchor="nw",
                 wraplength=420, justify="left").pack(fill="both", expand=True)
        remember = tk.BooleanVar(value=False)
        foot = tk.Frame(body, bg=BG)
        foot.pack(fill="x", pady=(8, 0))
        state = {"done": False, "left": HIPS_ASK_TIMEOUT}

        def finish(fn):
            if state["done"]:
                return
            state["done"] = True
            self.hips_alerts -= 1
            if t.winfo_exists():
                t.destroy()
            try:
                fn()
            except Exception as exc:
                messagebox.showerror(TITLE, f"HIPS action failed:\n{exc}")

        for label, fn in actions:
            self._btn(foot, label, lambda f=fn: finish(lambda: f(remember.get())),
                      primary=label in ("BLOCK", "REMOVE", "REVERT")
                      ).pack(side="left", padx=(0, 6))
        if can_remember:
            tk.Checkbutton(foot, text="remember", variable=remember, bg=BG, fg=DIM,
                           selectcolor=BTN_BG, activebackground=BG,
                           activeforeground=BLUE_HI, font=self.ui_s,
                           highlightthickness=0, bd=0).pack(side="left", padx=4)
        clock = tk.Label(foot, bg=BG, fg=FAINT, font=self.ui_s)
        clock.pack(side="right")
        t.protocol("WM_DELETE_WINDOW", lambda: finish(default))

        def tick():
            if state["done"]:
                return
            if state["left"] <= 0:
                finish(default)
                return
            clock.configure(text=f"auto in {state['left']}s")
            state["left"] -= 1
            t.after(1000, tick)

        tick()

    # ------------------------------------------------------------- windows
    def win_quar(self):
        t = self._top("Quarantine", 560, 320)
        head = tk.Label(t, bg=BG, fg=TEXT, font=self.ui, anchor="w")
        head.pack(fill="x", padx=10, pady=(8, 0))
        lb = self._sel_list(t)
        rows = []
        try:
            with db() as con:
                rows = con.execute(
                    "SELECT id,orig,reason,ts FROM quar ORDER BY ts DESC").fetchall()
        except sqlite3.Error:
            pass
        for qid, orig, reason, ts in rows:
            name, _ = mb_label(reason)
            lb.insert("end", f"{qid[:8]}  {(ts or '')[:16]}  {mb_category(name):<10} "
                             f"{name}  ·  {finding_loc(orig)}")

        def count(_e=None):
            head.configure(text=f"{len(rows)} item(s) in quarantine · "
                                f"{len(lb.curselection())} selected")

        count()
        lb.bind("<<ListboxSelect>>", count)

        def restore():
            indices = sorted(lb.curselection(), reverse=True)
            if not indices:
                return
            for i in indices:
                qid, orig, _, _ = rows[i]
                if self._restore(qid, orig, quiet=len(indices) > 1):
                    lb.delete(i)
                    rows.pop(i)
            left = len(lb.curselection())
            if left:
                messagebox.showerror(TITLE, f"{left} item(s) could not be restored.")
            count()

        def purge():
            sel = lb.curselection()
            if not sel:
                return
            if not messagebox.askyesno("Delete", f"Permanently delete {len(sel)} item(s)?"):
                return
            for i in sorted(sel, reverse=True):
                if self._purge(rows[i][0]):
                    lb.delete(i)
                    rows.pop(i)
            count()

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=10, pady=(0, 10))
        self._sel_buttons(row, lb, count)
        self._btn(row, "RESTORE SELECTED", restore).pack(side="left", padx=(0, 6))
        self._btn(row, "DELETE PERMANENTLY", purge, primary=True).pack(side="left")

    def win_ignored(self):
        """Ignore list: paths skipped by scans; select and delete to un-ignore."""
        t = self._top("Ignore list", 560, 320)
        head = tk.Label(t, bg=BG, fg=TEXT, font=self.ui, anchor="w")
        head.pack(fill="x", padx=10, pady=(8, 0))
        lb = self._sel_list(t)
        rows = []
        try:
            with db() as con:
                rows = con.execute("SELECT rowid, path, size, ts FROM ignored"
                                   " ORDER BY ts DESC").fetchall()
        except (sqlite3.Error, OSError):
            pass
        for _, path, size, ts in rows:
            lb.insert("end", f"{(ts or '')[:16]}  {size if size is not None else '?':>12}"
                             f"  {finding_loc(path or '')}")

        def count(_e=None):
            head.configure(text=f"{len(rows)} ignored path(s) · "
                                f"{len(lb.curselection())} selected")

        count()
        lb.bind("<<ListboxSelect>>", count)

        def delete():
            sel = sorted(lb.curselection(), reverse=True)
            if not sel:
                return
            try:
                with db() as con:
                    con.executemany("DELETE FROM ignored WHERE rowid=?",
                                    [(rows[i][0],) for i in sel])
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc), parent=t)
                return
            for i in sel:
                lb.delete(i)
                rows.pop(i)
            count()
            self.say(f"removed {len(sel)} ignore entr{'y' if len(sel) == 1 else 'ies'}")

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=10, pady=(0, 10))
        self._sel_buttons(row, lb, count)
        self._btn(row, "DELETE SELECTED", delete, primary=True).pack(side="left")

    def _restore(self, qid, orig, quiet=False):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath, sha FROM quar WHERE id=?", (qid,)).fetchone()
            if not r:
                return True
            if r[0] == REG_QPATH:
                typ, _, value = (r[1] or "").partition("|")
                try:
                    reg_write(orig, value, int(typ))
                except (ImportError, KeyError, ValueError) as exc:
                    raise OSError(f"cannot restore startup value: {exc}") from exc
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                self.say(f"restored startup value → {autorun_label(orig)}")
                self._recount()
                self._refresh()
                return True
            if not os.path.exists(r[0]):
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise OSError(f"quarantined copy is missing; record removed\n{r[0]}")
            dest = pathlib.Path(orig)
            dest.parent.mkdir(parents=True, exist_ok=True)
            base, k = dest, 0
            while dest.exists():
                k += 1
                tag = "restored" if k == 1 else f"restored{k}"
                dest = base.with_name(f"{base.stem}.{tag}{base.suffix}")
            shutil.move(r[0], dest)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say(f"restored → {dest.name}")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            if not quiet:
                messagebox.showerror(TITLE, f"Could not restore:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def _purge(self, qid):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if r and r[0] != REG_QPATH:
                pathlib.Path(r[0]).unlink(missing_ok=True)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say("deleted permanently")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not delete:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def restore_all(self):
        if not messagebox.askyesno("Restore all", "Put every quarantined file back?"):
            return
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig FROM quar").fetchall()
        except (sqlite3.Error, OSError):
            return
        done = sum(1 for qid, orig in rows if self._restore(qid, orig, quiet=True))
        self.say(f"restored {done} file(s)")
        if done < len(rows):
            messagebox.showerror(TITLE,
                                 f"{len(rows) - done} file(s) could not be restored.")

    # ------------------------------------------------------------ ClamAV
    def _clam_import_bg(self, paths, fetch=None, vs=None):
        if self._importing or (not paths and not fetch and not vs):
            return
        self._importing = True

        def work():
            ran = {}                        # kind -> new rows, in run order
            try:
                todo = list(paths)
                if fetch:
                    self.q.put(("say", f"downloading ClamAV {fetch}…"))
                    todo.append(fetch_clam(fetch))
                for p in todo:
                    self.q.put(("say", f"importing {pathlib.Path(p).name}…"))
                    sx = pathlib.Path(p).suffix.lower()
                    kind = ("md5" if sx in MD5_IMPORT_EXT else
                            "custom defs" if sx == DEF_EXT else "clamav")
                    ran[kind] = ran.get(kind, 0) + import_clam(
                        p, say=lambda m: self.q.put(("say", m)))
                if vs:
                    ran["virusshare md5"] = self._vs_pull(vs)
                self.q.put(("say", " · ".join(f"{k}: {v:,} new" for k, v in ran.items())
                                   or "nothing imported"))
            except Exception as exc:
                self.q.put(("say", f"clamav failed: {exc}"))
            finally:
                self._importing = False
                self.q.put(("recount",))

        threading.Thread(target=work, daemon=True).start()

    def _vs_pull(self, lists):
        """Worker thread: download + import VirusShare lists, skip done ones."""
        total, missing = 0, 0
        say = lambda m: self.q.put(("say", m))
        for k, i in enumerate(lists, 1):
            if vs_done(i):
                continue
            say(f"virusshare {i:05d} ({k}/{len(lists)}): downloading…")
            try:
                path = fetch_virusshare(i)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    missing += 1
                    if missing >= 3:
                        break              # past the newest list
                    continue
                raise
            missing = 0
            try:
                st = path.stat()
                total += import_md5(path, say, label=path.name, record=False)
                # only now, with every batch committed, mark the list done
                with db() as con:
                    con.execute("INSERT OR REPLACE INTO clam_files VALUES(?,?,?)",
                                (f"virusshare:{i}", st.st_size, st.st_mtime))
            finally:
                path.unlink(missing_ok=True)   # rows are in the db; keep disk small
            self.q.put(("recount",))
        return total

    def _clam_autoload(self):
        todo = [p for p in clam_sources() if not clam_known(p)]
        if todo:
            self._clam_import_bg(todo)

    def win_sigs(self):
        t = self._top("Signatures", 540, 340)
        self.sig_lbl = tk.Label(t, bg=BG, fg=DIM, font=self.ui_s)
        self.sig_lbl.pack(anchor="w", padx=10, pady=(10, 4))
        self._sig_label()
        box = tk.Text(t, height=7, bg=SURF, fg=TEXT, insertbackground=TEXT,
                      relief="flat", font=self.mono, highlightthickness=0, bd=0)
        box.pack(fill="both", expand=True, padx=10)

        def add():
            n, md5s = 0, []
            try:
                with db() as con:
                    before = con.total_changes
                    for line in box.get("1.0", "end").splitlines():
                        parts = line.split(None, 1)
                        if len(parts) != 2:
                            continue
                        sha = parts[0].lower()
                        if len(sha) == 64 and all(c in HEX for c in sha):
                            con.execute("INSERT OR IGNORE INTO sigs VALUES(?,?)",
                                        (sha, parts[1].strip()))
                        elif len(sha) == 32 and all(c in HEX for c in sha):
                            md5s.append((sha, parts[1].strip()))
                    n = con.total_changes - before
                    n += md5_add(con, md5s)
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            box.delete("1.0", "end")
            self.say(f"added {n} signature(s)")
            self._recount()
            self._refresh()
            self._sig_label()

        def pull():
            if self._pulling:
                return
            self._pulling = True
            self.say("pulling MalwareBazaar feed…")

            def work():
                try:
                    md5s = []
                    rows = fetch_bazaar(md5_out=md5s)
                    if not rows:
                        self.q.put(("say", "feed returned no usable rows"))
                        return
                    with db() as con:
                        before = con.total_changes
                        con.executemany("INSERT OR IGNORE INTO sigs VALUES(?,?)", rows)
                        new = con.total_changes - before
                        new5 = md5_add(con, md5s)
                    self.q.put(("say", f"pulled {len(rows)} signatures ({new} new)"
                                       f" · {new5} new md5"))
                    self.q.put(("recount",))
                except Exception as exc:
                    self.q.put(("say", f"feed failed: {exc}"))
                finally:
                    self._pulling = False

            threading.Thread(target=work, daemon=True).start()

        def clam_import():
            if self._importing:
                self.say("clamav import already running")
                return
            start = next((d for d in (CLAM_LOCAL, *CLAM_SYSTEM, BASE / "clamav")
                          if d.is_dir()), pathlib.Path.home())
            paths = filedialog.askopenfilenames(
                parent=t, title="ClamAV databases", initialdir=str(start),
                filetypes=[("ClamAV databases",
                            "*.cvd *.cld *.hdb *.hsb *.mdb *.msb *.hdu *.hsu *.mdu *.msu"),
                           ("All files", "*.*")])
            if paths:
                self._clam_import_bg(paths)

        def def_import():
            if self._importing:
                self.say("import already running")
                return
            start = DEF_LOCAL if DEF_LOCAL.is_dir() else pathlib.Path.home()
            paths = filedialog.askopenfilenames(
                parent=t, title=f"Custom definitions {DEF_YEARS[0]}–{DEF_YEARS[1]}",
                initialdir=str(start),
                filetypes=[("catav definitions", f"*{DEF_EXT}"), ("All files", "*.*")])
            if paths:
                self._clam_import_bg(paths)

        def clam_pull():
            if self._importing:
                self.say("clamav import already running")
                return
            self._clam_import_bg([], fetch="daily.cvd")

        def vs_pull():
            if self._importing:
                self.say("import already running")
                return
            ans = simpledialog.askstring(
                "VirusShare MD5",
                f"Lists to pull (0–{VS_LAST}+), e.g.  0-{VS_LAST}  or  500-{VS_LAST}\n"
                "All lists ≈ 43 million hashes, ≈ 2 GB database.",
                initialvalue=f"0-{VS_LAST}", parent=t)
            if not ans:
                return
            try:
                lists = parse_ranges(ans, hi=4096)
            except ValueError:
                messagebox.showerror(TITLE, "Use numbers like 0-511 or 3, 7, 10-20.",
                                     parent=t)
                return
            if len(lists) > 50 and not messagebox.askyesno(
                    "VirusShare MD5", f"Download and import {len(lists)} lists?\n"
                    "This takes a while and a lot of disk.", parent=t):
                return
            self._clam_import_bg([], vs=lists)

        def md5_import():
            if self._importing:
                self.say("import already running")
                return
            start = MD5_LOCAL if MD5_LOCAL.is_dir() else pathlib.Path.home()
            paths = filedialog.askopenfilenames(
                parent=t, title="MD5 hash lists", initialdir=str(start),
                filetypes=[("MD5 lists", "*.md5 *.txt"), ("All files", "*.*")])
            if paths:
                self._clam_import_bg(paths)

        row = tk.Frame(t, bg=BG)
        row.pack(pady=(10, 6))
        self._btn(row, "ADD", add).pack(side="left", padx=(0, 6))
        self._btn(row, "PULL FROM MALWAREBAZAAR", pull, primary=True).pack(side="left")
        row2 = tk.Frame(t, bg=BG)
        row2.pack(pady=(0, 6))
        self._btn(row2, "IMPORT CLAMAV DB", clam_import).pack(side="left", padx=(0, 6))
        self._btn(row2, "PULL CLAMAV DAILY", clam_pull, primary=True).pack(side="left", padx=(0, 6))
        self._btn(row2, "CUSTOM DEFS", def_import).pack(side="left")
        row3 = tk.Frame(t, bg=BG)
        row3.pack(pady=(0, 10))
        self._btn(row3, "PULL VIRUSSHARE MD5", vs_pull, primary=True).pack(
            side="left", padx=(0, 6))
        self._btn(row3, "IMPORT MD5 LIST", md5_import).pack(side="left")

    def _sig_label(self):
        lbl = getattr(self, "sig_lbl", None)
        if lbl is None or not lbl.winfo_exists():
            return
        lbl.configure(text="One per line:  <sha256|md5> <name>      "
                           f"{ENGINE} md5: {md5_count():,} hashes")

    def win_about(self):
        t = self._top("About catav", 460, 300)
        tk.Label(t, text=TITLE.upper(), bg=BG, fg=TEXT, font=self.hero,
                 anchor="w").pack(fill="x", padx=14, pady=(12, 0))
        tk.Label(t, text=f"{ENGINE} · © AC Kondo Technologies 1999–2026",
                 bg=BG, fg=DIM, font=self.ui_s, anchor="w").pack(fill="x", padx=14)
        tk.Label(t, text=("Credit to the antivirus developers and researchers of the past "
                          "whose work this builds on, and to the open projects it uses:\n"
                          "ClamAV hash databases · abuse.ch MalwareBazaar · VirusShare "
                          "MD5 lists · YARA · pefile · psutil"),
                 bg=BG, fg=TEXT, font=self.ui, anchor="w", justify="left",
                 wraplength=420).pack(fill="x", padx=14, pady=(12, 0))
        tk.Label(t, text=("Detection names follow Malwarebytes-style naming for readability "
                          "only. This project is not affiliated with any antivirus vendor, "
                          "and it is not a replacement for Defender."),
                 bg=BG, fg=DIM, font=self.ui_s, anchor="w", justify="left",
                 wraplength=420).pack(fill="x", padx=14, pady=(10, 0))
        self._btn(t, "CLOSE", t.destroy, primary=True).pack(pady=(14, 0))

    def win_log(self):
        t = self._top("Log")
        box = tk.Text(t, bg=SURF, fg=TEXT, relief="flat", font=self.mono,
                      wrap="none", highlightthickness=0, bd=0)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        try:
            with db() as con:
                rows = con.execute(
                    "SELECT ts,reason,orig FROM quar ORDER BY ts DESC").fetchall()
                hrows = con.execute(
                    "SELECT ts,kind,action,target,why FROM hips_log "
                    "ORDER BY ts DESC LIMIT 500").fetchall()
            lines = [f"{ts}  {r}  {o}" for ts, r, o in rows]
            if hrows:
                lines += ["", "— HIPS —"]
                lines += [f"{ts}  {k}  {a}  {tg}  {w or ''}".rstrip()
                          for ts, k, a, tg, w in hrows]
            box.insert("end", "\n".join(lines).strip("\n") or "Empty.")
        except (sqlite3.Error, OSError) as exc:
            box.insert("end", f"Log error: {exc}")


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
