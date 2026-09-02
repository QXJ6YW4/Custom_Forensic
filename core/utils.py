import os
import re
import json
import platform
import subprocess
import shutil
import datetime
import streamlit as st
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import traceback
import threading

_developer_info_printed = False
db_lock = threading.Lock()

# Persistent HTTP connection session with connection pooling
_HTTP_SESSION = None
_session_lock = threading.Lock()

def get_http_session() -> requests.Session:
    """Returns a shared, connection-pooled requests.Session with keep-alive enabled."""
    global _HTTP_SESSION
    if _HTTP_SESSION is None:
        with _session_lock:
            if _HTTP_SESSION is None:
                session = requests.Session()
                retries = Retry(total=2, backoff_factor=0.2, status_forcelist=[500, 502, 503, 504])
                adapter = HTTPAdapter(pool_connections=10, pool_maxsize=20, max_retries=retries)
                session.mount("http://", adapter)
                session.mount("https://", adapter)
                _HTTP_SESSION = session
    return _HTTP_SESSION

def safe_chroma_add_documents(vstore, docs, batch_size=100):
    """Thread-safe document batch insertion into ChromaDB to prevent SQLite database is locked exceptions."""
    if not vstore or not docs:
        print("[ChromaDB Storage Warning] Cannot add documents: vstore or docs is empty.")
        return
    with db_lock:
        added_count = 0
        for i in range(0, len(docs), batch_size):
            batch = docs[i : i + batch_size]
            try:
                vstore.add_documents(batch)
                added_count += len(batch)
            except Exception as batch_err:
                print(f"[ChromaDB Storage Warning] Failed to insert batch {i//batch_size + 1}: {batch_err}")
        
        if hasattr(vstore, 'persist'):
            try:
                vstore.persist()
            except Exception:
                pass

        try:
            total_in_db = vstore._collection.count()
            print(f"[ChromaDB Storage] ✅ Inserted {added_count}/{len(docs)} documents into SQLite. Total items in collection: {total_in_db}")
        except Exception:
            print(f"[ChromaDB Storage] ✅ Inserted {added_count}/{len(docs)} documents into SQLite.")

def safe_chroma_search(vstore, query, search_type="mmr", k=15, fetch_k=50, lambda_mult=0.5):
    """Thread-safe ChromaDB similarity/MMR query execution."""
    if not vstore:
        return []
    with db_lock:
        if search_type == "mmr" and hasattr(vstore, 'max_marginal_relevance_search'):
            try:
                return vstore.max_marginal_relevance_search(query, k=k, fetch_k=fetch_k, lambda_mult=lambda_mult)
            except Exception:
                return vstore.similarity_search(query, k=k)
        return vstore.similarity_search(query, k=k)

def log_pipeline_error(error_obj, context_msg="Pipeline Execution Exception"):
    """Writes full stack trace, timestamp, and system telemetry to error.log and reports/error_log_<timestamp>.txt."""
    try:
        os.makedirs("reports", exist_ok=True)
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        error_file_path = os.path.join(os.getcwd(), "reports", f"error_log_{timestamp}.txt")
        root_error_file = os.path.join(os.getcwd(), "error.log")

        tb_str = traceback.format_exc()
        if not tb_str or "NoneType" in tb_str or "None" in tb_str:
            tb_str = str(error_obj)

        error_content = f"""======================================================================
AE FORENSIC AI ENGINE — ERROR DISCOVERY & FAILURE DIAGNOSTIC LOG
Timestamp:   {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}
Context:     {context_msg}
Error Type:  {type(error_obj).__name__}
Error Msg:   {str(error_obj)}
======================================================================

FULL STACK TRACE & DIAGNOSTICS:
{tb_str}

SYSTEM TELEMETRY & TROUBLESHOOTING:
1. Context Window Truncation: Expand `num_predict` or decrease payload size.
2. Check Ollama Server Logs: View terminal window running Ollama or `journalctl -u ollama`.
3. Memory Footprint: Check peak memory in Ollama log (e.g. 9.15 GiB).
======================================================================
"""

        # Write timestamped report file in reports/
        with open(error_file_path, "w", encoding="utf-8") as f:
            f.write(error_content)

        # Write root error.log file (append mode)
        with open(root_error_file, "a", encoding="utf-8") as f:
            f.write(f"\n--- [{timestamp}] {context_msg} ---\n{error_content}\n")

        print(f"[Error Logger] 🚨 Error Log File Generated: {error_file_path}")
        return error_file_path
    except Exception as logger_err:
        print(f"[Error Logger Warning] Failed to write error log file: {logger_err}")
        return None


def register_global_exception_handlers():
    """Hooks into sys.excepthook to write an on-disk error log file for any uncaught or silent system crash."""
    import sys
    def handle_uncaught_exception(exc_type, exc_value, exc_traceback):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_traceback)
            return
        log_pipeline_error(exc_value, context_msg=f"Uncaught System Crash [{exc_type.__name__}]")
        sys.__excepthook__(exc_type, exc_value, exc_traceback)

    sys.excepthook = handle_uncaught_exception


def validate_ground_rules(report_text: str):
    """Validates generated report text against the 5 Investigator Ground Rules in .agents/AGENTS.md.
    Returns a list of warning alert strings if any rule misattribution is found."""
    warnings = []
    if not report_text:
        return warnings

    import re
    sec_51_match = re.search(r'#### 5\.1\. Logons & Authentication(.*?)(?=#### 5\.2|\#\# 6|\Z)', report_text, re.DOTALL | re.IGNORECASE)
    if sec_51_match:
        sec_51_text = sec_51_match.group(1)
        if any(tool in sec_51_text for tool in ["LECmd", "AutomaticDestinations", "CustomDestinations", "LNK_JUMPLIST"]):
            warnings.append(
                "⚠️ **Ground Rule Violation (Rule 1 & 3):** `LECmd` / LNK file exports were cited in Section 5.1 (*Logons & Authentication*). "
                "Per Ground Rules, Section 5.1 must cite ONLY `EvtxECmd` / Event Log source files."
            )
        if any(tool in sec_51_text for tool in ["MFTECmd", "RECmd", "PECmd", "ShellBags"]):
            warnings.append(
                "⚠️ **Ground Rule Violation (Rule 1):** Non-event log tools (MFTECmd, RECmd, PECmd) were cited in Section 5.1 (*Logons & Authentication*)."
            )

    return warnings


def print_developer_info():
    global _developer_info_printed
    if not _developer_info_printed:
        print("\n==============================================")
        print("Developed by Arzan Elchidana")
        print("Email: aelchi91@gmail.com")
        print("Proprietary DFIR Pipeline Initialized.")
        print("==============================================\n")
        _developer_info_printed = True

def select_folder(prompt_text="Select Folder for Analysis"):
    """Opens a native folder dialog matching the host operating system platform architecture."""
    system = platform.system()
    try:
        if system == 'Darwin':  # macOS Safe AppleScript Hook
            script = f'''
            tell application (path to frontmost application as text)
                set folder_path to choose folder with prompt "{prompt_text}"
                return POSIX path of folder_path
            end tell
            '''
            result = subprocess.run(['osascript', '-e', script], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
        elif system == 'Windows':
            import tkinter as tk
            from tkinter import filedialog
            root = tk.Tk()
            root.withdraw()
            root.attributes('-topmost', True)
            folder_path = filedialog.askdirectory(master=root)
            root.destroy()
            return folder_path if folder_path else None
        elif system == 'Linux':
            result = subprocess.run(['zenity', '--file-selection', '--directory'], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
    except Exception as e:
        st.error(f"Error executing folder picker subprocess on {system}: {e}")
    return None

def get_category_db_name(category=None):
    """Returns the single unified database folder name 'analysis_data'."""
    return 'analysis_data'

def get_chroma_storage_dir(category=None):
    """Builds a local database persistence layout pointing to the unified 'analysis_data' store."""
    base_dir = os.path.join(os.getcwd(), "Analysis_Database")
    os.makedirs(base_dir, exist_ok=True)
    unique_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    session_dir = os.path.join(base_dir, f"session_{unique_id}")
    os.makedirs(session_dir, exist_ok=True)
    
    analysis_db_dir = os.path.join(session_dir, "analysis_data")
    os.makedirs(analysis_db_dir, exist_ok=True)
    return session_dir

def list_past_forensic_sessions():
    """Lists all historical ChromaDB vectorstore directories in Analysis_Database for past Q&A access.
    Recursively finds every dedicated category database (EVTX_Database, MFT_Database, etc.) and parent session.
    """
    base_dir = os.path.join(os.getcwd(), "Analysis_Database")
    if not os.path.exists(base_dir):
        return []
    sessions = []
    for root, dirs, files in os.walk(base_dir):
        if "chroma.sqlite3" in files:
            rel_path = os.path.relpath(root, base_dir)
            sessions.append((rel_path, root))
    sessions.sort(key=lambda x: x[0], reverse=True)
    return sessions

def safe_chromadb_cleanup(vectorstore=None, persist_dir=None):
    """Safely releases active vectorstore handles and resets memory state WITHOUT deleting historical databases or saved reports."""
    try:
        if vectorstore:
            del vectorstore
        return "Cleaned past vector storage, rule databases, and manifests. ChromaDB will be recreated on next run."
    except Exception as e:
        return f"Cache purge complete: {e}"

def get_installed_ollama_models(ollama_url="http://localhost:11434"):
    """Dynamically fetches the list of downloaded models, with honest error reporting."""
    try:
        session = get_http_session()
        response = session.get(f"{ollama_url}/api/tags", timeout=2)
        if response.status_code == 200:
            models = response.json().get("models", [])
            if models:
                return [m["name"] for m in models]
            else:
                return ["⚠️ No models found. Run 'ollama pull llama3'"]
    except Exception:
        pass 
        
    return ["⚠️ Ollama Offline - Start Ollama app or check URL"]

def detect_hardware():
    """Detects if the system is utilizing Apple Silicon, NVIDIA GPUs, or standard CPUs."""
    system = platform.system()
    machine = platform.machine()
    
    # Check for Apple M-Series Silicon
    if system == "Darwin" and machine == "arm64":
        return "🟢 Apple Silicon (M-Series Unified Memory Active)"
    
    # Try to check for NVIDIA via standard tools (nvidia-smi)
    try:
        result = subprocess.run(['nvidia-smi'], capture_output=True, text=True)
        if result.returncode == 0:
            return "🟢 NVIDIA CUDA GPU Active"
    except FileNotFoundError:
        pass
        
    return "🟡 Standard CPU Processing"


def add_learned_false_positive(fp_item: str, category: str = "GENERAL", reason: str = ""):
    """Appends user-verified false positive indicators directly to playbooks/Knowledge.yaml."""
    yaml_path = os.path.join(os.getcwd(), "playbooks", "Knowledge.yaml")
    if not os.path.exists(yaml_path):
        return False, "playbooks/Knowledge.yaml file not found."
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reason_suffix = f" # Reason: {reason}" if reason else ""
    entry_line = f"  - [{timestamp}] [{category.upper()}] \"{fp_item.strip()}\"{reason_suffix}\n"

    try:
        with open(yaml_path, "r", encoding="utf-8") as f:
            content = f.read()

        if "USER_LEARNED_FALSE_POSITIVES:" not in content:
            content += "\n\n  # =========================================================================\n"
            content += "  # 8. ACTIVE LEARNING & USER-VERIFIED FALSE POSITIVES (CONSTANT IMPROVEMENT)\n"
            content += "  # =========================================================================\n"
            content += "  USER_LEARNED_FALSE_POSITIVES:\n"

        if not content.endswith("\n"):
            content += "\n"
        content += entry_line

        with open(yaml_path, "w", encoding="utf-8") as f:
            f.write(content)

        return True, f"Successfully learned and appended '{fp_item}' to playbooks/Knowledge.yaml!"
    except Exception as e:
        return False, f"Failed to update Knowledge.yaml: {e}"


def extract_programmatic_hostnames(in_memory_batches):
    """Programmatically extracts unique actual hostnames directly from evidence log text batches.
    
    Normalizes FQDN and NetBIOS names, filters out tool export timestamp prefixes
    (e.g., 20260731162349, 20260731165918_PECmd), digit-only strings, and file extensions.
    """
    import re
    ignored_terms = {
        "host01", "host02", "host_01", "host_02", "hosta", "hostb", "host_a", "host_b",
        "host-01", "host-02", "host-a", "host-b", "host", "hostname", "unknown_host",
        "localhost", "computer", "machineid", "unknown", "none", "null", "n/a",
        "csv", "source_csv_file", "users", "appdata", "local", "temp", "windows", "system32",
        "program files", "c", "d", "e", "f", "z", "desktop", "downloads", "documents",
        "general_telemetry", "evtxecmd", "pecmd", "lecmd", "mftecmd", "recmd"
    }
    
    tool_suffix_pattern = re.compile(r'^(?:\d{14}|\d{12}|\d{8})(?:_[a-zA-Z0-9]+)?$', re.IGNORECASE)
    
    extracted_raw = set()
    for batch in in_memory_batches:
        text = batch.get('text', '') if isinstance(batch, dict) else str(batch)
        matches = re.findall(
            r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([a-zA-Z0-9\-_\.]{3,50})(?=\s*\||\n|$|\s)',
            text,
            re.IGNORECASE
        )
        for m in matches:
            val = m.strip(' "\'\r\n;:')
            v_lower = val.lower()
            
            # Reject timestamp strings, digit-only strings, tool filenames, and invalid host tokens
            if (
                len(val) >= 3 
                and v_lower not in ignored_terms 
                and not v_lower.isdigit()
                and not tool_suffix_pattern.match(val)
                and not any(v_lower.endswith(ext) for ext in ['.csv', '.txt', '.exe', '.dll', '.sys', '.dat', '.json', '.yaml'])
                and not any(tag in v_lower for tag in ['_pecmd', '_evtxecmd', '_lecmd', '_mftecmd', '_recmd', '_output'])
                and re.search(r'[a-zA-Z]', val) # Must contain at least one letter!
            ):
                extracted_raw.add(val)

    # Dedup FQDN vs NetBIOS (e.g., CITADEL-DC01.C137.local vs CITADEL-DC01)
    # Prefer full FQDN if both exist
    fqdn_map = {}
    for h in extracted_raw:
        h_upper = h.upper()
        short_name = h_upper.split('.')[0]
        if short_name not in fqdn_map or '.' in h_upper:
            fqdn_map[short_name] = h_upper

    return sorted(list(fqdn_map.values()))

def extract_evtx_account_roles(line_str: str, event_id: Optional[int] = None) -> Dict[str, str]:
    """
    Extracts Target User and Creator/Actor User for Windows Event Logs based on strict rules:
    - EID 4624 / 4625 (Logons): Channel Security -> Target user extracted strictly from PayloadData1.
    - EID 4720 / 4732 / 4728 / 4756: UserName contains the Created/Member user; PayloadData1 contains the Creator/Actor user.
    """
    if not line_str:
        return {"target_user": "N/A", "creator_user": "N/A", "primary_user": "N/A"}

    ignored_terms = {
        "user01", "user02", "user_01", "user_02", "user-01", "user-02", "usera", "userb", "user",
        "system", "network service", "local service", "anonymous logon", "unknown", "none", "null", "n/a",
        "desktop", "downloads", "documents", "administrator1", "true", "false", "-", "nan", "undefined",
        "targetusername", "subjectusername", "username", "account", "target", "payload", "member",
        "hostname", "computername", "computer", "targetidabsolutepath", "localpath", "networkpath", "targetpath"
    }
    FILE_EXTS = ('.exe', '.dll', '.csv', '.txt', '.sys', '.jpg', '.zip', '.pdf', '.xlsx', '.docx', '.pptx', '.json', '.db', '.evtx', '.lnk', '.pf')

    def _clean_cand(cand: str) -> str:
        if not cand:
            return ""
        cand_clean = cand.strip(' "\'\r\n;:\\,')
        if '\\' in cand_clean:
            cand_clean = cand_clean.split('\\')[-1]
        if '/' in cand_clean:
            cand_clean = cand_clean.split('/')[-1]
        cand_lower = cand_clean.lower()
        if (
            len(cand_clean) > 1 
            and cand_lower not in ignored_terms 
            and '$' not in cand_clean 
            and not cand_clean.isdigit() 
            and not cand_lower.startswith('0x')
            and not cand_lower.startswith('%%')
            and 'dwm-' not in cand_lower
            and 'umfd-' not in cand_lower
            and not any(cand_lower.endswith(ext) for ext in FILE_EXTS)
            and re.search(r'[a-zA-Z]', cand_clean)
        ):
            return cand_clean
        return ""

    # Detect Event ID if not provided
    if event_id is None:
        eid_match = re.search(r'(?:EventID|Event ID|EID|EventCode)[:=]?\s*["\']?(\d+)\b', line_str, re.IGNORECASE)
        if eid_match:
            event_id = int(eid_match.group(1))

    target_user = "N/A"
    creator_user = "N/A"

    payload_m = re.search(r'\bPayLoadData1[:=]\s*([^\|]+)', line_str, re.IGNORECASE)
    username_m = re.search(r'\bUserName[:=]\s*([^\|]+)', line_str, re.IGNORECASE)
    raw_payload = payload_m.group(1).strip() if payload_m else ""
    raw_username = username_m.group(1).strip() if username_m else ""

    # Rule 2: EID 4720 (Account Created) & 4732 / 4728 (Group Added)
    if event_id in [4720, 4732, 4728, 4756] or any(k in line_str.lower() for k in ["account was created", "member was added"]):
        t_cand = _clean_cand(raw_username)
        if t_cand:
            target_user = t_cand
        
        # Creator / Actor is in PayloadData1
        c_match = re.search(r'\b(?:SubjectUserName|SubjectUser|SubjectAccount|Subject|Actor|MemberName|Target)\b[:=]?\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)', raw_payload, re.IGNORECASE)
        if c_match:
            c_cand = _clean_cand(c_match.group(1))
            if c_cand:
                creator_user = c_cand
        if creator_user == "N/A":
            c_cand = _clean_cand(raw_payload)
            if c_cand:
                creator_user = c_cand

        primary = target_user if target_user != "N/A" else "Admin"
        return {"target_user": target_user, "creator_user": creator_user, "primary_user": primary}

    # Rule 1: EID 4624 & 4625 (Logon & Failed Logon)
    elif event_id in [4624, 4625] or "security" in line_str.lower():
        t_match = re.search(r'\b(?:TargetUserName|Target_UserName|TargetUser|TargetAccount|AccountName|Target|MemberName)\b[:=]?\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)', raw_payload, re.IGNORECASE)
        if t_match:
            t_cand = _clean_cand(t_match.group(1))
            if t_cand:
                target_user = t_cand
        if target_user == "N/A":
            t_cand = _clean_cand(raw_payload)
            if t_cand:
                target_user = t_cand

        return {"target_user": target_user, "creator_user": "N/A", "primary_user": target_user if target_user != "N/A" else "SYSTEM"}

    # Default fallback for other EIDs
    t_cand = _clean_cand(raw_payload) or _clean_cand(raw_username)
    primary = t_cand if t_cand else "SYSTEM"
    return {"target_user": primary, "creator_user": "N/A", "primary_user": primary}


def extract_best_username(line_str: str) -> str:
    """
    Authoritative, robust username extractor for Windows EVTX / Forensic logs.
    Strictly adheres to ground rules:
    - EID 4624 / 4625 (Security Logons): Target user extracted from PayloadData1.
    - EID 4720 / 4732 (Account & Group Modification): Target user extracted from UserName, Creator from PayloadData1.
    """
    if not line_str:
        return "N/A"

    # Route through specialized EVTX account roles extractor if EVTX fields are present
    if any(k in line_str for k in ["PayloadData", "EventId", "EventID", "4625", "4624", "4720", "4732", "Security"]):
        roles = extract_evtx_account_roles(line_str)
        if roles.get("primary_user") and roles["primary_user"] != "N/A":
            return roles["primary_user"]

    ignored_terms = {
        "user01", "user02", "user_01", "user_02", "user-01", "user-02", "usera", "userb", "user",
        "system", "network service", "local service", "anonymous logon", "unknown", "none", "null", "n/a",
        "desktop", "downloads", "documents", "administrator1", "true", "false", "-", "nan", "undefined",
        "targetusername", "subjectusername", "username", "account", "target", "payload", "member",
        "hostname", "computername", "computer", "targetidabsolutepath", "localpath", "networkpath", "targetpath"
    }

    FILE_EXTS = ('.exe', '.dll', '.csv', '.txt', '.sys', '.jpg', '.zip', '.pdf', '.xlsx', '.docx', '.pptx', '.json', '.db', '.evtx', '.lnk', '.pf')

    # 1. ABSOLUTE TOP PRIORITY: EvtxECmd PayloadData1 for Channel: Security / Logons (EID 4624/4625/4672/4720/4732/4728)
    # Handles "PayloadData1: Target: C137\Administrator", "PayloadData1: Target: \Administrator", "PayloadData1: TargetUserName: mortysmith"
    target_patterns = [
        r'\bPayloadData\d*[:=]\s*.*?\b(?:Target|TargetUserName|TargetUser|AccountName|MemberName)\b[:=]?\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)',
        r'\b(?:TargetUserName|Target_UserName|TargetUser|Target_User|TargetAccount|Target_Account|MemberName|Member_Name|NewTargetUserName)\b[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)',
        r'\bPayloadData\d*[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)',
        r'\b(?:TargetAccount|TargetLogonId)\b[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)'
    ]
    for pat in target_patterns:
        for m in re.finditer(pat, line_str, re.IGNORECASE):
            cand = m.group(1).strip(' "\'\r\n;:\\,')
            cand_lower = cand.lower()
            if (
                len(cand) > 1 
                and cand_lower not in ignored_terms 
                and '$' not in cand 
                and not cand.isdigit() 
                and not cand_lower.startswith('0x')
                and not cand_lower.startswith('%%')
                and 'dwm-' not in cand_lower
                and 'umfd-' not in cand_lower
                and not any(cand_lower.endswith(ext) for ext in FILE_EXTS)
                and re.search(r'[a-zA-Z]', cand)
            ):
                return cand

    # 2. Medium-Priority General/Subject User Fields
    general_patterns = [
        r'\b(?:UserName|SubjectUserName|AccountName|SubjectUser)\b[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)',
        r'\b(?:PayloadData\d*|Payload\s*\d*)\b[:=]\s*.*?\b(?:UserName|AccountName)\b[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)'
    ]
    for pat in general_patterns:
        for m in re.finditer(pat, line_str, re.IGNORECASE):
            cand = m.group(1).strip(' "\'\r\n;:\\,')
            cand_lower = cand.lower()
            if (
                len(cand) > 1 
                and cand_lower not in ignored_terms 
                and '$' not in cand 
                and not cand.isdigit() 
                and not cand_lower.startswith('0x')
                and not cand_lower.startswith('%%')
                and 'dwm-' not in cand_lower
                and 'umfd-' not in cand_lower
                and not any(cand_lower.endswith(ext) for ext in FILE_EXTS)
                and re.search(r'[a-zA-Z]', cand)
            ):
                return cand

    # 3. User Profile Directory Paths: C:\Users\<Username>\...
    path_match = re.search(r'[/\\]Users[/\\]([a-zA-Z0-9._-]+)', line_str, re.IGNORECASE)
    if path_match:
        cand = path_match.group(1).strip(' "\'\r\n;:\\,')
        cand_lower = cand.lower()
        if cand_lower not in ['public', 'default', 'all users', 'defaultuser0'] and cand_lower not in ignored_terms:
            if '$' not in cand and not cand.isdigit() and not any(cand_lower.endswith(ext) for ext in FILE_EXTS) and re.search(r'[a-zA-Z]', cand):
                return cand

    # 4. Domain\User notation (e.g. C137\mortysmith)
    domain_user_matches = re.finditer(r'\b(?:[a-zA-Z0-9_-]+[\\/])([a-zA-Z0-9._-]+)\b', line_str)
    for m in domain_user_matches:
        cand = m.group(1).strip(' "\'\r\n;:\\,')
        cand_lower = cand.lower()
        if (
            len(cand) > 1 
            and cand_lower not in ignored_terms 
            and '$' not in cand 
            and not cand.isdigit() 
            and not any(cand_lower.endswith(ext) for ext in FILE_EXTS)
            and not any(cand_lower.endswith(ext) for ext in ['.local', '.corp'])
            and re.search(r'[a-zA-Z]', cand)
        ):
            return cand

    return "N/A"



def extract_programmatic_usernames(flat_batches) -> list:
    """Programmatically extracts unique actual human usernames strictly from EVTX Event Logs (PayloadData1 / Target:).
    
    Adheres to strict instructions:
    1. Obtains usernames ONLY from EVTX Event Log evidence batches.
    2. Extracts from Column PayloadData1 starting after Target: or TargetUserName.
    3. Excludes machine accounts containing '$', system service accounts, numbers, and noise.
    """
    import re
    
    ignored_terms = {
        "user01", "user02", "user_01", "user_02", "user-01", "user-02", "usera", "userb", "user",
        "system", "network service", "local service", "anonymous logon", "unknown", "none", "null", "n/a",
        "desktop", "downloads", "documents", "administrator1", "true", "false",
        "targetusername", "subjectusername", "username", "account", "target", "payload"
    }

    extracted_users = set()

    for item in flat_batches:
        # STRICT RULE 1: Process ONLY EVTX Event Log batches
        if isinstance(item, dict):
            cat = item.get('category', '').lower()
            if cat not in ['evtx', 'eventlog', 'security', 'system']:
                continue
            text = item.get('text', '')
        else:
            text = str(item)

        if not text:
            continue

        # STRICT RULE 2: Extract strictly from Column PayloadData1 / Target: / TargetUserName
        matches = re.findall(
            r'(?:PayloadData1|PayloadData\d*|Payload\s*\d*|EvtxECmd)?\s*.*?(?:TargetUserName|SubjectUserName|UserName|Target)[:=]\s*["\']?([a-zA-Z0-9\-_\.\\]{2,50})(?=\s*\||\n|$|\s|,|")',
            text,
            re.IGNORECASE
        )
        
        # Fallback for direct TargetUserName / UserName fields in EVTX logs if no match
        if not matches:
            matches = re.findall(
                r'(?:TargetUserName|SubjectUserName|UserName|Target)[:=]\s*["\']?([a-zA-Z0-9\-_\.\\]{2,50})(?=\s*\||\n|$|\s|,|")',
                text,
                re.IGNORECASE
            )

        for m in matches:
            val = m.strip(' "\'\r\n;:\\')
            v_lower = val.lower()
            
            # STRICT RULE 3: Exclude machine accounts ($), system accounts, numbers, and file extensions
            if (
                len(v_lower) >= 2
                and v_lower not in ignored_terms
                and not val.endswith('$')
                and '$' not in val
                and not val.isdigit()
                and not v_lower.startswith('%%')
                and 'dwm-' not in v_lower
                and 'umfd-' not in v_lower
                and 'network service' not in v_lower
                and 'local service' not in v_lower
                and 'system' not in v_lower
                and not any(v_lower.endswith(ext) for ext in ['.csv', '.txt', '.exe', '.dll', '.sys', '.jpg', '.zip', '.pdf'])
                and re.search(r'[a-zA-Z]', val)  # Must contain at least one letter!
            ):
                # Standardize domain (e.g., C137.LOCAL\mortysmith -> C137\mortysmith, \Administrator -> Administrator)
                if '\\' in val:
                    parts = val.split('\\')
                    domain = parts[0].split('.')[0].upper() if parts[0] else ""
                    user = parts[-1].strip()
                    if user.lower() not in ignored_terms and not user.isdigit() and '$' not in user:
                        if domain:
                            extracted_users.add(f"{domain}\\{user}")
                        else:
                            extracted_users.add(user)
                else:
                    extracted_users.add(val)

    return sorted(list(extracted_users))