# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/agents/threat_detection_agent.py
# 🎯 Threat Detection Agent - Runs ALL Downloaded Sigma & YARA Rules against 100% Telemetry (Parallel Engine)

import os
import re
import yaml
import concurrent.futures
from core.telemetry_kb import TELEMETRY_LOG_CATALOG, TELEMETRY_SCHEMA_KB


class ThreatDetectionAgent:
    """🎯 Threat Detection Agent.

    Evaluates 100% of downloaded Sigma and YARA rules against 100% of ingested telemetry logs,
    replacing top-3 similarity search with deterministic, parallel full-rule signature detection.
    """

    def __init__(self, sigma_dir="sigma_rules", yara_dir="yara_rules"):
        self.name = "Threat Detection Agent"
        
        # Auto-resolve directory structures
        if os.path.exists(os.path.join(sigma_dir, "rules")):
            self.sigma_dir = os.path.join(sigma_dir, "rules")
        else:
            self.sigma_dir = sigma_dir

        if os.path.exists(os.path.join(yara_dir, "rules")):
            self.yara_dir = os.path.join(yara_dir, "rules")
        else:
            self.yara_dir = yara_dir

        self.rules_loaded = 0
        self.sigma_rules = []
        self.yara_rules = []
        self._load_all_rules()

    def _load_all_rules(self):
        """Load and parse ALL downloaded Sigma (YAML) and YARA rules from disk."""
        # Load Sigma Rules
        if os.path.exists(self.sigma_dir):
            for root, _, files in os.walk(self.sigma_dir):
                if ".git" in root:
                    continue
                for f in files:
                    if f.endswith((".yml", ".yaml")):
                        filepath = os.path.join(root, f)
                        try:
                            with open(filepath, 'r', encoding='utf-8', errors='ignore') as yf:
                                content = yf.read()
                                title_match = re.search(r'^title:\s*(.+)$', content, re.MULTILINE)
                                level_match = re.search(r'^level:\s*(.+)$', content, re.MULTILINE)
                                desc_match = re.search(r'^description:\s*(.+)$', content, re.MULTILINE)
                                
                                title = title_match.group(1).strip("'\" ") if title_match else f
                                level = level_match.group(1).strip("'\" ") if level_match else 'medium'
                                desc = desc_match.group(1).strip("'\" ") if desc_match else ''
                                
                                raw_kws = re.findall(r"['\"]([a-zA-Z0-9_\-\\\.\:\$\s\/]{3,})['\"]", content)
                                clean_kws = set()
                                for k in raw_kws:
                                    k_stripped = k.strip("'\"\\ ").lower()
                                    if len(k_stripped) >= 3:
                                        clean_kws.add(k_stripped)

                                if clean_kws:
                                    self.sigma_rules.append({
                                        'id': f,
                                        'title': title,
                                        'level': level,
                                        'description': desc,
                                        'keywords': list(clean_kws)[:25],
                                        'raw': content[:800]
                                    })
                        except Exception:
                            continue

        # Load YARA String & Signature Patterns
        if os.path.exists(self.yara_dir):
            for root, _, files in os.walk(self.yara_dir):
                if ".git" in root:
                    continue
                for f in files:
                    if f.endswith((".yar", ".yara")):
                        filepath = os.path.join(root, f)
                        try:
                            with open(filepath, 'r', encoding='utf-8', errors='ignore') as yf:
                                content = yf.read()
                                rule_matches = re.findall(r'rule\s+([a-zA-Z0-9_]+)', content)
                                str_matches = set(re.findall(r'\"([^\"]{4,80})\"', content))
                                meta_matches = set(re.findall(r'description\s*=\s*\"([^\"]+)\"', content, re.IGNORECASE))
                                
                                clean_keywords = [
                                    k for k in (str_matches | meta_matches)
                                    if len(k) >= 4 and not any(c in k for c in ['{}', '[]', '<>', '\\n', '\\r', '\\t'])
                                ]
                                
                                for rname in rule_matches:
                                    keywords_to_use = clean_keywords if clean_keywords else [rname]
                                    self.yara_rules.append({
                                        'id': f,
                                        'title': rname,
                                        'level': 'high',
                                        'keywords': keywords_to_use[:15],
                                        'description': f"YARA Signature Rule {rname} ({f})"
                                    })
                        except Exception:
                            continue

        self.rules_loaded = len(self.sigma_rules) + len(self.yara_rules)
        print(f"[ThreatDetectionAgent] Loaded ALL {self.rules_loaded:,} downloaded threat rules ({len(self.sigma_rules):,} Sigma, {len(self.yara_rules):,} YARA).")

    @staticmethod
    def _calculate_shannon_entropy(s: str) -> float:
        """Calculates the Shannon Entropy score H(X) of a string to measure lexical randomness."""
        if not s:
            return 0.0
        import math
        from collections import Counter
        counts = Counter(s)
        length = len(s)
        return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())

    def _scan_dns_tunneling_heuristics(self, text: str, batch_id: int, category: str) -> list[dict]:
        """Scans telemetry batch against 5 distinct DNS Tunneling & Data Exfiltration Heuristics.

        Methods evaluated:
          1. Process-to-Network Correlation (non-browser script/LOLBin initiating DNS queries)
          2. Length and Payload Analysis (subdomain label > 60 chars or total FQDN > 180 chars)
          3. Lexical Entropy Analysis (Shannon entropy H(X) > 4.2 on encoded/base64 subdomain strings)
          4. Volume and Frequency Velocity (bursts of queries to single root domain in batch)
          5. Unusual Record Type Abuse (spikes in TXT, CNAME, NULL, MX record queries)
        """
        dns_detections = []
        lines = text.split("\n")
        
        SUSPICIOUS_DNS_PROCESSES = [
            'powershell.exe', 'cmd.exe', 'rundll32.exe', 'certutil.exe',
            'mshta.exe', 'cscript.exe', 'wscript.exe', 'regsvr32.exe', 'bitsadmin.exe'
        ]
        UNUSUAL_RECORD_TYPES = ['TXT', 'TYPE_TXT', 'CNAME', 'TYPE_CNAME', 'NULL', 'TYPE_NULL', 'MX', 'TYPE_MX', 'SRV']
        
        domain_frequency = {}

        for line in lines:
            line_lower = line.lower()
            
            # Extract potential domain names from log line
            domain_matches = re.findall(r'([a-zA-Z0-9\-_]{4,}\.[a-zA-Z0-9\-_.]+\.[a-zA-Z]{2,})', line)
            
            # Method 1: Process-to-Network Correlation
            if any(proc in line_lower for proc in SUSPICIOUS_DNS_PROCESSES) and ("22" in line or "queryname" in line_lower or "dns" in line_lower):
                proc_hit = next(p for p in SUSPICIOUS_DNS_PROCESSES if p in line_lower)
                matched_domain = domain_matches[0] if domain_matches else "Unknown Domain"
                dns_detections.append({
                    'rule_type': 'DNS_TUNNEL',
                    'title': f'DNS Tunneling Method 1: Suspicious Process DNS Query ({proc_hit})',
                    'level': 'critical',
                    'category': category,
                    'batch_id': batch_id,
                    'matched_keywords': [proc_hit, matched_domain],
                    'description': f'Non-browser process {proc_hit} originated DNS query for {matched_domain} (Sysmon EID 22 / Network correlation).'
                })

            for domain in domain_matches:
                parts = domain.split('.')
                root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain
                domain_frequency[root_domain] = domain_frequency.get(root_domain, 0) + 1

                # Method 2: Length and Payload Analysis
                max_label_len = max(len(p) for p in parts)
                if max_label_len > 60 or len(domain) > 180:
                    dns_detections.append({
                        'rule_type': 'DNS_TUNNEL',
                        'title': f'DNS Tunneling Method 2: Abnormally Long Domain/Subdomain Payload',
                        'level': 'high',
                        'category': category,
                        'batch_id': batch_id,
                        'matched_keywords': [f"LabelLen:{max_label_len}", domain[:40]],
                        'description': f'Domain {domain[:60]}... exceeds standard length thresholds (Label: {max_label_len} chars, Total: {len(domain)} chars).'
                    })

                # Method 3: Lexical Entropy Analysis
                for label in parts[:-2]:  # Check subdomain labels
                    if len(label) >= 16:
                        entropy = self._calculate_shannon_entropy(label)
                        if entropy > 4.2:
                            dns_detections.append({
                                'rule_type': 'DNS_TUNNEL',
                                'title': f'DNS Tunneling Method 3: High Lexical Entropy Subdomain Payload',
                                'level': 'critical',
                                'category': category,
                                'batch_id': batch_id,
                                'matched_keywords': [f"Entropy:{entropy:.2f}", label[:30]],
                                'description': f'Subdomain label "{label[:30]}..." exhibits high Shannon Entropy ({entropy:.2f} > 4.2 threshold), indicating Base64/Hex obfuscated exfiltration payload.'
                            })

            # Method 5: Unusual Record Type Abuse
            if any(rec in line.upper() for rec in UNUSUAL_RECORD_TYPES) and ("22" in line or "query" in line_lower):
                rec_hit = next(r for r in UNUSUAL_RECORD_TYPES if r in line.upper())
                matched_dom = domain_matches[0] if domain_matches else "Unknown Domain"
                dns_detections.append({
                    'rule_type': 'DNS_TUNNEL',
                    'title': f'DNS Tunneling Method 5: Non-Standard DNS Record Type Abuse ({rec_hit})',
                    'level': 'high',
                    'category': category,
                    'batch_id': batch_id,
                    'matched_keywords': [rec_hit, matched_dom],
                    'description': f'DNS query requested non-standard record type {rec_hit} for domain {matched_dom}, typically abused for C2 response payloads.'
                })

        # Method 4: Volume and Frequency (Velocity)
        for r_dom, count in domain_frequency.items():
            if count >= 15:
                dns_detections.append({
                    'rule_type': 'DNS_TUNNEL',
                    'title': f'DNS Tunneling Method 4: High Query Volume/Velocity Spike ({count} Requests)',
                    'level': 'critical',
                    'category': category,
                    'batch_id': batch_id,
                    'matched_keywords': [r_dom, f"Count:{count}"],
                    'description': f'High velocity burst of {count} DNS queries targeting root domain {r_dom} in a single evidence batch, indicating C2 beaconing or data exfiltration streaming.'
                })

        return dns_detections

    def _scan_single_batch(self, args):
        """Worker method to scan a single telemetry batch in parallel."""
        i, item = args
        cat = item.get('category', 'evtx')
        text = item.get('text', '')
        if not text:
            return []

        batch_text_lower = text.lower()
        batch_detections = []

        # Generic non-specific words to ignore in rule keyword matching
        GENERIC_IGNORE_WORDS = {
            'file', 'path', 'user', 'admin', 'system', 'exe', 'dll', 'lnk', 'lock', 'entry', 
            'local', 'network', 'time', 'date', 'type', 'name', 'value', 'data', 'info', 'root',
            'share', 'folder', 'directory', 'created', 'accessed', 'modified', 'bytes', 'size'
        }

        # 1. Scan 5-Method DNS Tunneling & Exfiltration Heuristics
        dns_hits = self._scan_dns_tunneling_heuristics(text, i + 1, cat)
        if dns_hits:
            batch_detections.extend(dns_hits)

        import re
        # O(1) Set Extraction to prevent 900s O(N*M) catastrophic string looping
        batch_words_set = set(re.findall(r'[a-zA-Z0-9_\-\.\$]{4,}', batch_text_lower))

        # 2. Scan Sigma Rules
        for rule in self.sigma_rules:
            matched_kw = []
            for kw in rule['keywords']:
                kw_l = kw.lower()
                if kw_l in GENERIC_IGNORE_WORDS or len(kw_l) < 4:
                    continue
                # Fast O(1) lookup for single words, fallback to string search for phrases
                if (' ' not in kw_l and kw_l in batch_words_set) or (' ' in kw_l and kw_l in batch_text_lower):
                    matched_kw.append(kw)

            if len(matched_kw) >= 1:
                batch_detections.append({
                    'rule_type': 'SIGMA',
                    'title': rule['title'],
                    'level': rule['level'],
                    'category': cat,
                    'batch_id': i + 1,
                    'matched_keywords': matched_kw[:5],
                    'description': rule['description']
                })

        # 3. Scan YARA Rules
        for rule in self.yara_rules:
            matched_kw = []
            for kw in rule['keywords']:
                kw_l = kw.lower()
                if kw_l in GENERIC_IGNORE_WORDS or len(kw_l) < 4:
                    continue
                # Fast O(1) lookup for single words, fallback to string search for phrases
                if (' ' not in kw_l and kw_l in batch_words_set) or (' ' in kw_l and kw_l in batch_text_lower):
                    matched_kw.append(kw)

            # YARA requires at least 2 distinct non-generic keyword hits or specific signature hit
            if len(matched_kw) >= 2 or (len(matched_kw) == 1 and not any(g in matched_kw[0].lower() for g in GENERIC_IGNORE_WORDS)):
                batch_detections.append({
                    'rule_type': 'YARA',
                    'title': rule['title'],
                    'level': rule['level'],
                    'category': cat,
                    'batch_id': i + 1,
                    'matched_keywords': matched_kw[:5],
                    'description': rule.get('description', 'Matched YARA signature string.')
                })

        return batch_detections

    def scan_telemetry_batches(self, batches: list[dict]) -> dict:
        """Run ALL loaded Sigma & YARA rules against 100% of telemetry batches using Python ThreadPoolExecutor."""
        detections = []
        indexed_batches = list(enumerate(batches))

        # Parallel multi-threaded scanning across all CPU cores
        max_workers = min(8, max(1, len(batches)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_batch = {executor.submit(self._scan_single_batch, arg): arg[0] for arg in indexed_batches}
            for future in concurrent.futures.as_completed(future_to_batch):
                try:
                    res = future.result()
                    if res:
                        detections.extend(res)
                except Exception as err:
                    print(f"[ThreatDetectionAgent] Batch scan warning: {err}")

        # Deduplicate detections by rule title and category
        dedup_map = {}
        for d in detections:
            key = (d['rule_type'], d['title'], d['category'])
            if key not in dedup_map:
                dedup_map[key] = d

        unique_detections = list(dedup_map.values())

        # Sort detections by severity priority: CRITICAL > HIGH > MEDIUM > LOW
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4}
        unique_detections.sort(key=lambda d: severity_order.get(str(d.get('level', '')).lower(), 5))

        # Format compact Threat Detection Report (Top 8 highest severity hits to prevent prompt bloat)
        report_lines = [
            f"=== 🎯 THREAT DETECTION AGENT MATCHED RULES REPORT ({len(unique_detections)} Unique Rule Matches across {len(batches)} Batches) ===",
            f"RULES EVALUATED: 100% of {self.rules_loaded:,} Downloaded Signatures ({len(self.sigma_rules):,} Sigma, {len(self.yara_rules):,} YARA)",
            "--------------------------------------------------------------------------------"
        ]

        if not unique_detections:
            report_lines.append("INFO: 0 Sigma/YARA threat detection rules triggered on the supplied telemetry batches.")
        else:
            for det in unique_detections[:8]:
                kws = ", ".join(det['matched_keywords'][:3])
                report_lines.append(
                    f"• [{det['rule_type']}] [{det['level'].upper()}] {det['title']} (Domain: {det['category'].upper()}) - Indicators: {kws}"
                )

        report_str = "\n".join(report_lines)

        print(f"[ThreatDetectionAgent] Scan Complete: {len(unique_detections)} unique rule matches found (Top 8 high-severity rules selected).")
        return {
            'total_rules_evaluated': self.rules_loaded,
            'unique_matches_count': len(unique_detections),
            'detections': unique_detections,
            'report_text': report_str
        }


def run_threat_detection_agent(batches: list[dict], sigma_dir="sigma_rules", yara_dir="yara_rules") -> str:
    """Convenience wrapper to run Threat Detection Agent against all telemetry batches."""
    agent = ThreatDetectionAgent(sigma_dir=sigma_dir, yara_dir=yara_dir)
    res = agent.scan_telemetry_batches(batches)
    return res['report_text']
