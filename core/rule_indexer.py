# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/rule_indexer.py
# Sigma + YARA Rule Auto-Downloader & ChromaDB Indexer (Dual-RAG Architecture)

import os
import json
import hashlib
import shutil
import subprocess
import warnings
import re as regex_module
import streamlit as st
from langchain_core.documents import Document
from langchain_ollama import OllamaEmbeddings

warnings.filterwarnings("ignore", category=DeprecationWarning)
try:
    from langchain_core._api.deprecation import LangChainDeprecationWarning
    warnings.filterwarnings("ignore", category=LangChainDeprecationWarning)
except ImportError:
    pass

try:
    from langchain_chroma import Chroma
except ImportError:
    from langchain_community.vectorstores import Chroma

# ==========================================
# CONFIGURATION
# ==========================================
# --- Sigma ---
SIGMA_REPO_URL = "https://github.com/SigmaHQ/sigma.git"
SIGMA_LOCAL_DIR = os.path.join(os.getcwd(), "sigma_rules")
SIGMA_RULES_SUBDIR = os.path.join(SIGMA_LOCAL_DIR, "rules")
SIGMA_MANIFEST_PATH = os.path.join(SIGMA_LOCAL_DIR, ".index_manifest.json")

# --- YARA ---
YARA_REPO_URL = "https://github.com/Yara-Rules/rules.git"
YARA_LOCAL_DIR = os.path.join(os.getcwd(), "yara_rules")
YARA_MANIFEST_PATH = os.path.join(YARA_LOCAL_DIR, ".index_manifest.json")

# --- Shared ChromaDB ---
RULES_DB_DIR = os.path.join(os.getcwd(), "Sigma_Yara_DB")
EMBED_BATCH_SIZE = 50  # Spoon-feed embeddings to prevent socket crashes


# ==========================================
# SHARED UTILITIES
# ==========================================
def _file_hash(filepath):
    """Generate a SHA-256 hash of a file's contents for change detection."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        hasher.update(f.read())
    return hasher.hexdigest()


def _download_or_update_repo(repo_url, local_dir, label, ui_status=None):
    """Clone a git repo if missing, or git pull if it exists."""
    try:
        if os.path.exists(os.path.join(local_dir, ".git")):
            if ui_status:
                ui_status.info(f"🔄 **Pulling latest {label} rules...**")
            print(f"[Rule Indexer] Pulling latest {label} rules...")
            result = subprocess.run(
                ["git", "-C", local_dir, "pull", "--ff-only"],
                capture_output=True, text=True, timeout=120
            )
            if result.returncode != 0:
                print(f"[Rule Indexer] Git pull warning ({label}): {result.stderr}")
            return True
        else:
            if ui_status:
                ui_status.info(f"📥 **First-time download: Cloning {label} repository...**\n\n*This is a one-time operation.*")
            print(f"[Rule Indexer] Cloning {label} repository (first-time setup)...")
            result = subprocess.run(
                ["git", "clone", "--depth", "1", repo_url, local_dir],
                capture_output=True, text=True, timeout=300
            )
            if result.returncode != 0:
                print(f"[Rule Indexer] Git clone FAILED ({label}): {result.stderr}")
                if ui_status:
                    ui_status.error(f"🛑 Git clone failed ({label}): {result.stderr[:200]}")
                return False
            return True
    except subprocess.TimeoutExpired:
        print(f"[Rule Indexer] Git operation timed out ({label}).")
        if ui_status:
            ui_status.error(f"🛑 Git operation timed out ({label}). Check your internet connection.")
        return False
    except Exception as e:
        print(f"[Rule Indexer] Git operation failed ({label}): {e}")
        return False


def _load_manifest(manifest_path):
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save_manifest(manifest_path, manifest_data):
    try:
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2)
    except Exception as e:
        print(f"[Rule Indexer] Failed to save manifest {manifest_path}: {e}")


# ==========================================
# MASTER SYNC FUNCTION (SIGMA + YARA)
# ==========================================
def sync_threat_rules(ollama_url="http://localhost:11434", embed_model="nomic-embed-text", 
                      ui_status=None, enable_sigma=True, enable_yara=True):
    """Downloads/updates Sigma HQ and YARA repositories, detects new/modified rules,
    and indexes rule deltas into a shared ChromaDB vectorstore. Automatically resets 
    the vectorstore if the embedding model dimensions change (e.g., switching to bge-m3).
    """
    if not enable_sigma and not enable_yara:
        print("[Rule Indexer] Both Sigma and YARA disabled by user. Skipping sync.")
        return {"status": "disabled", "sigma_total": 0, "yara_total": 0, "new_indexed": 0}

    # Ensure RULES_DB_DIR exists
    os.makedirs(RULES_DB_DIR, exist_ok=True)
    db_file_exists = os.path.exists(os.path.join(RULES_DB_DIR, "chroma.sqlite3"))

    # If ChromaDB directory doesn't exist yet, force manifest reset to index all rules
    if not db_file_exists:
        if os.path.exists(SIGMA_MANIFEST_PATH):
            os.remove(SIGMA_MANIFEST_PATH)
        if os.path.exists(YARA_MANIFEST_PATH):
            os.remove(YARA_MANIFEST_PATH)

    all_new_docs = []
    sigma_total = 0
    yara_total = 0
    needs_embedding = not db_file_exists

    # 1. SIGMA PROCESSING
    if enable_sigma:
        if _download_or_update_repo(SIGMA_REPO_URL, SIGMA_LOCAL_DIR, "Sigma HQ", ui_status):
            sigma_manifest = _load_manifest(SIGMA_MANIFEST_PATH)
            new_sigma_manifest = {}
            sigma_new = 0
            sigma_deleted = 0

            target_dir = SIGMA_RULES_SUBDIR if os.path.exists(SIGMA_RULES_SUBDIR) else SIGMA_LOCAL_DIR
            for root, _, files in os.walk(target_dir):
                if ".git" in root:
                    continue
                for file in files:
                    if file.endswith((".yml", ".yaml")):
                        filepath = os.path.join(root, file)
                        rel_path = os.path.relpath(filepath, SIGMA_LOCAL_DIR)
                        curr_hash = _file_hash(filepath)
                        new_sigma_manifest[rel_path] = curr_hash
                        sigma_total += 1

                        if rel_path not in sigma_manifest or sigma_manifest[rel_path] != curr_hash or not db_file_exists:
                            try:
                                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                                    content = f.read()
                                doc = Document(
                                    page_content=content,
                                    metadata={
                                        "source_rule": rel_path,
                                        "rule_type": "sigma",
                                        "filename": file
                                    }
                                )
                                all_new_docs.append(doc)
                                sigma_new += 1
                            except Exception as read_err:
                                print(f"[Sigma] Error reading {rel_path}: {read_err}")

            for old_path in sigma_manifest:
                if old_path not in new_sigma_manifest:
                    sigma_deleted += 1

            _save_manifest(SIGMA_MANIFEST_PATH, new_sigma_manifest)
            if sigma_new > 0 or sigma_deleted > 0 or not db_file_exists:
                needs_embedding = True
                print(f"[Sigma] Delta scan: {sigma_new} new/modified, {sigma_deleted} deleted out of {sigma_total:,} total rules.")
            else:
                print("[Sigma] ✅ Rules DB is up to date.")

    # 2. YARA PROCESSING
    if enable_yara:
        if _download_or_update_repo(YARA_REPO_URL, YARA_LOCAL_DIR, "YARA Rules", ui_status):
            yara_manifest = _load_manifest(YARA_MANIFEST_PATH)
            new_yara_manifest = {}
            yara_new = 0
            yara_deleted = 0

            for root, _, files in os.walk(YARA_LOCAL_DIR):
                if ".git" in root:
                    continue
                for file in files:
                    if file.endswith((".yar", ".yara")):
                        filepath = os.path.join(root, file)
                        rel_path = os.path.relpath(filepath, YARA_LOCAL_DIR)
                        curr_hash = _file_hash(filepath)
                        new_yara_manifest[rel_path] = curr_hash
                        yara_total += 1

                        if rel_path not in yara_manifest or yara_manifest[rel_path] != curr_hash or not db_file_exists:
                            try:
                                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                                    content = f.read()
                                doc = Document(
                                    page_content=content,
                                    metadata={
                                        "source_rule": rel_path,
                                        "rule_type": "yara",
                                        "filename": file
                                    }
                                )
                                all_new_docs.append(doc)
                                yara_new += 1
                            except Exception as read_err:
                                print(f"[YARA] Error reading {rel_path}: {read_err}")

            for old_path in yara_manifest:
                if old_path not in new_yara_manifest:
                    yara_deleted += 1

            _save_manifest(YARA_MANIFEST_PATH, new_yara_manifest)
            if yara_new > 0 or yara_deleted > 0 or not db_file_exists:
                needs_embedding = True
                print(f"[YARA] Delta scan: {yara_new} new/modified, {yara_deleted} deleted out of {yara_total:,} total rules.")
            elif not yara_new and not yara_deleted:
                print("[YARA] ✅ Rules DB is up to date.")

    # 3. EMBED NEW RULES INTO SHARED CHROMADB (WITH AUTO-RESET ON DIMENSION MISMATCH)
    if (needs_embedding or not db_file_exists) and all_new_docs:
        if ui_status:
            ui_status.info(f"🧠 **Embedding {len(all_new_docs):,} threat rules into Rules Database (Sigma + YARA)...**")
        
        embeddings = OllamaEmbeddings(model=embed_model, base_url=ollama_url)
        os.makedirs(RULES_DB_DIR, exist_ok=True)
        db_exists = os.path.exists(os.path.join(RULES_DB_DIR, "chroma.sqlite3"))
        
        try:
            for i in range(0, len(all_new_docs), EMBED_BATCH_SIZE):
                batch = all_new_docs[i : i + EMBED_BATCH_SIZE]
                batch_num = (i // EMBED_BATCH_SIZE) + 1
                total_batches = (len(all_new_docs) + EMBED_BATCH_SIZE - 1) // EMBED_BATCH_SIZE
                
                print(f"[Rule Indexer] Embedding batch {batch_num}/{total_batches} ({len(batch)} rules)...")
                if ui_status:
                    ui_status.info(f"🧠 **Embedding threat rules into Rules DB: batch {batch_num} of {total_batches}...**")
                
                if not db_exists and i == 0:
                    vectorstore = Chroma.from_documents(
                        documents=batch,
                        embedding=embeddings,
                        persist_directory=RULES_DB_DIR
                    )
                    db_exists = True
                else:
                    vectorstore = Chroma(
                        persist_directory=RULES_DB_DIR,
                        embedding_function=embeddings
                    )
                    vectorstore.add_documents(batch)
            
            print(f"[Rule Indexer] ✅ Sync complete. {len(all_new_docs)} rules embedded into Rules DB.")
        except Exception as embed_err:
            err_str = str(embed_err)
            if "connection" in err_str.lower() or "failed to connect" in err_str.lower():
                print(f"[Rule Indexer] ⚠️ Ollama service offline/unreachable ({embed_err}). Skipped vector store creation. ThreatDetectionAgent will run all rules in memory.")
                if ui_status:
                    ui_status.warning(f"⚠️ **Ollama Offline:** Vector database sync skipped. ThreatDetectionAgent will evaluate 100% of rules in memory.")
                return {"status": "ollama_offline", "sigma_total": sigma_total, "yara_total": yara_total, "new_indexed": 0}
            elif any(k in err_str.lower() for k in ["dimension", "invalidargumenterror", "expecting embedding", "readonly", "1032", "internalerror", "permission"]):
                print(f"[Rule Indexer] ⚠️ ChromaDB lock/readonly error detected ({embed_err}). Purging and resetting rules vectorstore...")
                if ui_status:
                    ui_status.warning(f"🔄 **Database lock detected. Resetting Rules DB...**")
                
                if os.path.exists(RULES_DB_DIR):
                    shutil.rmtree(RULES_DB_DIR, ignore_errors=True)
                if os.path.exists(SIGMA_MANIFEST_PATH):
                    os.remove(SIGMA_MANIFEST_PATH)
                if os.path.exists(YARA_MANIFEST_PATH):
                    os.remove(YARA_MANIFEST_PATH)
                
                # Re-run sync from scratch with clean dimensions and permissions
                return sync_threat_rules(ollama_url=ollama_url, embed_model=embed_model, ui_status=ui_status, enable_sigma=enable_sigma, enable_yara=enable_yara)
            else:
                raise embed_err
    else:
        print("[Rule Indexer] ✅ All threat intelligence is up to date. Rules DB ready.")
    
    if ui_status:
        ui_status.success(f"✅ **Threat Intelligence Rules DB synced.** Sigma: {sigma_total:,} | YARA: {yara_total:,}")
    
    return {
        "status": "synced",
        "sigma_total": sigma_total,
        "yara_total": yara_total,
        "new_indexed": len(all_new_docs)
    }


def sync_sigma_rules(ollama_url="http://localhost:11434", embed_model="nomic-embed-text", ui_status=None):
    """Backward-compatible wrapper. Calls sync_threat_rules with sigma only."""
    return sync_threat_rules(ollama_url=ollama_url, embed_model=embed_model, 
                             ui_status=ui_status, enable_sigma=True, enable_yara=False)


def load_sigma_db(ollama_url="http://localhost:11434", embed_model="nomic-embed-text"):
    """Connect to the persistent Rules ChromaDB and return it as a retriever."""
    if not os.path.exists(os.path.join(RULES_DB_DIR, "chroma.sqlite3")):
        print("[Rule Indexer] No Rules DB found. Skipping Dual-RAG.")
        return None
    
    try:
        embeddings = OllamaEmbeddings(model=embed_model, base_url=ollama_url)
        vectorstore = Chroma(
            persist_directory=RULES_DB_DIR,
            embedding_function=embeddings
        )
        count = vectorstore._collection.count()
        print(f"[Rule Indexer] 🟢 Rules DB connected. {count:,} rules available (Sigma + YARA).")
        return vectorstore
    except Exception as e:
        err_str = str(e)
        if any(k in err_str.lower() for k in ["dimension", "expecting embedding", "invalidargumenterror", "readonly", "1032", "internalerror", "permission"]):
            print(f"[Rule Indexer] ⚠️ Rules DB error/lock for '{embed_model}'. Resetting store...")
            if os.path.exists(RULES_DB_DIR):
                shutil.rmtree(RULES_DB_DIR, ignore_errors=True)
        else:
            print(f"[Rule Indexer] Failed to load Rules DB: {e}")
        return None


def get_sigma_db_status():
    """Quick check for sidebar status indicator."""
    if not os.path.exists(os.path.join(RULES_DB_DIR, "chroma.sqlite3")):
        return {"active": False, "count": 0}
    
    try:
        db_size = os.path.getsize(os.path.join(RULES_DB_DIR, "chroma.sqlite3"))
        if db_size > 0:
            return {"active": True, "count": -1}
    except Exception:
        pass
    
    return {"active": False, "count": 0}


def extract_yara_strings(yara_dir=None):
    """Extract actionable string literals from ALL downloaded YARA rules for Pre-Filter injection.

    Walks every .yar/.yara file, extracts quoted strings from the `strings:` sections,
    and returns a deduplicated set of lowercase patterns (≥4 chars, no hex/regex noise).
    """
    if yara_dir is None:
        yara_dir = YARA_LOCAL_DIR

    patterns = set()
    generic_noise = {
        'file', 'path', 'user', 'admin', 'system', 'exe', 'dll', 'lnk', 'lock',
        'entry', 'local', 'network', 'time', 'date', 'type', 'name', 'value',
        'data', 'info', 'root', 'share', 'folder', 'directory', 'created',
        'accessed', 'modified', 'bytes', 'size', 'this', 'that', 'with', 'from',
        'rule', 'meta', 'strings', 'condition', 'true', 'false', 'none', 'null',
        'description', 'author', 'reference', 'hash', 'them',
    }

    if not os.path.exists(yara_dir):
        print(f"[Rule Indexer] YARA directory not found at {yara_dir}. Skipping extract_yara_strings().")
        return patterns

    count = 0
    for root, _, files in os.walk(yara_dir):
        if ".git" in root:
            continue
        for f in files:
            if f.endswith((".yar", ".yara")):
                filepath = os.path.join(root, f)
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as yf:
                        content = yf.read()

                    # Extract quoted string literals (double-quoted ASCII strings)
                    str_matches = regex_module.findall(r'"([^"]{4,80})"', content)
                    for s in str_matches:
                        s_clean = s.strip().lower()
                        # Skip hex sequences, regex-like patterns, generic noise,
                        # YARA variable assignments ($0 =, $a =), and repeated punctuation
                        if (
                            len(s_clean) >= 4
                            and s_clean not in generic_noise
                            and not regex_module.search(r'[{}()\[\]<>\\n\\r\\t\x00-\x1f]', s_clean)
                            and not all(c in '0123456789abcdef ' for c in s_clean)
                            and not regex_module.match(r'^\$\w+\s*=', s_clean)  # Skip YARA variable assignments
                            and not regex_module.match(r'^[!@#$%^&*=+\-_.,;:]{4,}$', s_clean)  # Skip repeated punctuation
                            and len(set(s_clean.replace(' ', ''))) >= 3  # Require ≥3 distinct chars
                        ):
                            patterns.add(s_clean)
                            count += 1
                except Exception:
                    continue

    print(f"[Rule Indexer] extract_yara_strings(): Extracted {len(patterns)} unique patterns from {count} raw YARA string hits.")
    return patterns


def extract_sigma_event_ids(sigma_dir=None):
    """Extract Event IDs from ALL downloaded Sigma rule detection blocks for Pre-Filter injection.

    Walks every .yml/.yaml Sigma rule, parses the `detection:` block for `EventID` fields,
    and returns a deduplicated set of string Event IDs.
    """
    if sigma_dir is None:
        sigma_dir = SIGMA_RULES_SUBDIR if os.path.exists(SIGMA_RULES_SUBDIR) else SIGMA_LOCAL_DIR

    event_ids = set()

    if not os.path.exists(sigma_dir):
        print(f"[Rule Indexer] Sigma directory not found at {sigma_dir}. Skipping extract_sigma_event_ids().")
        return event_ids

    for root, _, files in os.walk(sigma_dir):
        if ".git" in root:
            continue
        for f in files:
            if f.endswith((".yml", ".yaml")):
                filepath = os.path.join(root, f)
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as yf:
                        content = yf.read()

                    # Fast regex extraction of EventID values from Sigma YAML detection blocks
                    # Matches patterns like: EventID: 4624, EventID: [4624, 4625], EventID|contains: '46'
                    eid_matches = regex_module.findall(r'EventID[^:]*:\s*(\[?[\d,\s]+\]?)', content, regex_module.IGNORECASE)
                    for match in eid_matches:
                        # Handle both single values and lists: "4624" or "[4624, 4625, 4672]"
                        ids = regex_module.findall(r'(\d+)', match)
                        for eid in ids:
                            if 1 <= int(eid) <= 99999:
                                event_ids.add(eid)

                except Exception:
                    continue

    print(f"[Rule Indexer] extract_sigma_event_ids(): Extracted {len(event_ids)} unique Event IDs from Sigma detection blocks.")
    return event_ids


def extract_playbook_indicators(playbook_dir=None):
    """Dynamically parses 100% of Event IDs, TTPs, keywords, and indicators from all playbook files in playbooks/.

    Uses fast JSON disk caching (.playbook_indicators_cache.json) to eliminate startup overhead.
    Guarantees that ANY Event ID or keyword added to Knowledge.yaml or any playbook file
    is automatically extracted into memory without requiring any code changes.
    """
    if playbook_dir is None:
        playbook_dir = os.path.join(os.getcwd(), "playbooks")

    cache_file = os.path.join(playbook_dir, ".playbook_indicators_cache.json")
    event_ids = set()
    keywords = set()
    excluded_fp_eids = set()

    if not os.path.exists(playbook_dir):
        return {"event_ids": event_ids, "keywords": keywords}

    # Check cache freshness against file mtimes
    needs_rebuild = not os.path.exists(cache_file)
    if not needs_rebuild:
        try:
            cache_mtime = os.path.getmtime(cache_file)
            for root, _, files in os.walk(playbook_dir):
                for f in files:
                    if f.endswith((".yml", ".yaml", ".md", ".txt")) and not f.startswith("."):
                        if os.path.getmtime(os.path.join(root, f)) > cache_mtime:
                            needs_rebuild = True
                            break
                if needs_rebuild:
                    break
        except Exception:
            needs_rebuild = True

    if not needs_rebuild:
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                data = json.load(cf)
                print(f"[Rule Indexer] ⚡ Loaded {len(data.get('event_ids', []))} Playbook EIDs and {len(data.get('keywords', []))} Playbook Keywords from disk cache.")
                return {
                    "event_ids": set(data.get("event_ids", [])),
                    "keywords": set(data.get("keywords", []))
                }
        except Exception:
            pass

    # Perform full parse of playbook files
    for root, _, files in os.walk(playbook_dir):
        for f in files:
            if f.endswith((".yml", ".yaml", ".md", ".txt")) and not f.startswith("."):
                filepath = os.path.join(root, f)
                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as pf:
                        content = pf.read()

                    # Separate active threat heuristic content from user-learned false positives
                    if "USER_LEARNED_FALSE_POSITIVES:" in content:
                        parts = content.split("USER_LEARNED_FALSE_POSITIVES:", 1)
                        threat_content = parts[0]
                        fp_content = parts[1]
                        
                        # Collect explicit false-positive Event IDs
                        fp_eid_matches = regex_module.findall(r'\[EVENT\s*ID\]\s*["\']?(\d+)["\']?', fp_content, regex_module.IGNORECASE)
                        for fe in fp_eid_matches:
                            excluded_fp_eids.add(fe)
                    else:
                        threat_content = content

                    # 1. Extract ALL explicit EID patterns: EID:4624, EIDs:1000-1002, EID:4700/4701, Event ID 4625, Event 21, event_id: [21, 22, 23]
                    eid_matches = regex_module.findall(r'(?:EIDs?|Event\s*IDs?|event_id)[^\d\n]*(\[?[\d,\s\-\/]+\]?)', threat_content, regex_module.IGNORECASE)
                    for match in eid_matches:
                        # Extract single numbers and ranges
                        for num in regex_module.findall(r'(\d+)', match):
                            if 1 <= int(num) <= 99999:
                                event_ids.add(num)
                        range_matches = regex_module.findall(r'(\d+)\s*-\s*(\d+)', match)
                        for start, end in range_matches:
                            for r_val in range(int(start), int(end) + 1):
                                event_ids.add(str(r_val))

                    # 2. Universal standalone Event ID regex scanner (captures any 1-5 digit Event ID tagged in text)
                    universal_eids = regex_module.findall(r'\b(?:EID|Event|ID)[:\s]+(\d{1,5})\b', threat_content, regex_module.IGNORECASE)
                    for eid in universal_eids:
                        if 1 <= int(eid) <= 99999:
                            event_ids.add(eid)

                    # 3. Extract technical terms (executables, registry keys, commands, privileges, failure codes)
                    terms = regex_module.findall(r'([a-zA-Z0-9_\-\.\\\:\$]{3,})', threat_content)
                    for t in terms:
                        t_clean = t.lower().strip(':.\\')
                        if len(t_clean) >= 3 and t_clean not in ["the", "and", "for", "with", "this", "that", "from", "dfir_detection_heuristics"]:
                            keywords.add(t_clean)

                except Exception as read_err:
                    print(f"[Rule Indexer] Error parsing playbook file {f}: {read_err}")

    # Remove user-learned false positive Event IDs from active threat EID set
    event_ids = event_ids - excluded_fp_eids

    # Cache results to disk
    try:
        with open(cache_file, "w", encoding="utf-8") as cf:
            json.dump({
                "event_ids": list(event_ids),
                "keywords": list(keywords)
            }, cf, indent=2)
    except Exception as cache_err:
        print(f"[Rule Indexer] Warning: Failed to write playbook cache: {cache_err}")

    print(f"[Rule Indexer] extract_playbook_indicators(): Extracted {len(event_ids)} unique Event IDs & {len(keywords)} terms from playbook directory.")
    return {"event_ids": event_ids, "keywords": keywords}


def get_playbook_heuristics_config(playbook_dir=None):
    """Dynamically extracts structured baseline service vendor prefixes and forensic responder tool names
    directly from playbooks/Knowledge.yaml so Python triage/scoring stays 100% playbook-driven.
    """
    if playbook_dir is None:
        playbook_dir = os.path.join(os.getcwd(), "playbooks")

    baseline_services = []
    baseline_binaries = []
    responder_tools = []
    learned_fps = []

    kb_path = os.path.join(playbook_dir, "Knowledge.yaml")
    if os.path.exists(kb_path):
        try:
            with open(kb_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            svc_match = regex_module.search(r'BASELINE_SERVICE_PREFIXES:\s*\[([^\]]+)\]', content)
            if svc_match:
                baseline_services = [
                    s.strip().strip('"\'') for s in svc_match.group(1).split(',') if s.strip().strip('"\'')
                ]

            bin_match = regex_module.search(r'BASELINE_OS_AND_INSTALLER_BINARIES:\s*\[([^\]]+)\]', content)
            if bin_match:
                baseline_binaries = [
                    s.strip().strip('"\'') for s in bin_match.group(1).split(',') if s.strip().strip('"\'')
                ]

            resp_match = regex_module.search(r'FORENSIC_RESPONDER_TOOLS:\s*\[([^\]]+)\]', content)
            if resp_match:
                responder_tools = [
                    s.strip().strip('"\'') for s in resp_match.group(1).split(',') if s.strip().strip('"\'')
                ]

            if "USER_LEARNED_FALSE_POSITIVES:" in content:
                fp_part = content.split("USER_LEARNED_FALSE_POSITIVES:", 1)[1]
                for q in regex_module.findall(r'"([^"]+)"', fp_part):
                    if q.strip():
                        learned_fps.append(q.strip())
        except Exception as e:
            print(f"[Rule Indexer] Warning reading structured playbook config: {e}")

    return {
        "baseline_service_prefixes": baseline_services,
        "baseline_os_and_installer_binaries": baseline_binaries,
        "forensic_responder_tools": responder_tools,
        "learned_false_positives": learned_fps,
    }



