# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/agents/ingestion_triage_agent.py
# Ingestion & Triage Router Agent for Evidence Parsing and Artifact Classification

import os
import polars as pl
import pandas as pd

COLUMN_ALIASES = {
    # EVTX
    'Time Created': 'TimeCreated',
    'Event Id': 'EventId',
    'Provider Name': 'Provider',
    'Map Description': 'MapDescription',
    'User Id': 'UserId',
    'User Name': 'UserName',
    'Remote Host': 'RemoteHost',
    'Payload Data1': 'PayloadData1',
    'Payload Data2': 'PayloadData2',
    'Payload Data3': 'PayloadData3',
    'Payload Data4': 'PayloadData4',
    'Payload Data5': 'PayloadData5',
    'Payload Data6': 'PayloadData6',
    'Executable Info': 'ExecutableInfo',
    # MFT
    'Parent Path': 'ParentPath',
    'File Name': 'FileName',
    'Is Directory': 'IsDirectory',
    'Has Ads': 'HasAds',
    'Is Ads': 'IsAds',
    'u Sec Zeros': 'uSecZeros',
    'Si Flags': 'SiFlags',
    'Last Modified0x10': 'LastModified0x10',
    'Last Record Change0x10': 'LastRecordChange0x10',
    'Last Access0x10': 'LastAccess0x10',
    'Zone Id Contents': 'ZoneIdContents',
    'File Size': 'FileSize',
    'Entry Number': 'EntryNumber',
    'In Use': 'InUse',
    'Parent Entry Number': 'ParentEntryNumber',
    # LNK
    'Target Created': 'TargetCreated',
    'Target Modified': 'TargetModified',
    'Target Accessed': 'TargetAccessed',
    'Working Directory': 'WorkingDirectory',
    'Local Path': 'LocalPath',
    'Network Path': 'NetworkPath',
    'Common Path': 'CommonPath',
    'File Attributes': 'FileAttributes',
    'Volume Serial Number': 'VolumeSerialNumber',
    'Drive Type': 'DriveType',
    'Volume Label': 'VolumeLabel',
    'Target ID Absolute Path': 'TargetIDAbsolutePath',
    'Machine ID': 'MachineID',
    'Machine MAC Address': 'MachineMACAddress',
    'MAC Vendor': 'MACVendor',
    # Prefetch
    'Last Run': 'LastRun',
    'Executable Name': 'ExecutableName',
    'Run Time': 'RunTime',
    # AmCache
    'Link Date': 'LinkDate',
    'Full Path': 'FullPath',
    'File Extension': 'FileExtension',
    'Product Name': 'ProductName',
    'Is Pe File': 'IsPeFile',
    'File Key Last Write Timestamp': 'FileKeyLastWriteTimestamp',
    'Source Filename': 'SourceFilename',
    # General
    'Source File': 'SourceFile',
}

SOURCE_SIGNATURES = {
    'evtx':             ['TimeCreated', 'EventId', 'Provider', 'Computer', 'Channel', 'MapDescription'],
    'mft':              ['Created0x10', 'ParentPath', 'FileName', 'Extension'],
    'jumplist_auto':    ['TargetCreated', 'AppIdDescription', 'RelativePath', 'InteractionCount'],
    'jumplist_custom':  ['TargetCreated', 'AppIdDescription', 'EntryName', 'RelativePath'],
    'lnk':              ['TargetCreated', 'LocalPath', 'WorkingDirectory'],
    'lnk_relative':     ['TargetCreated', 'RelativePath', 'WorkingDirectory'],
    'shellbags':        ['LastInteracted', 'BagPath', 'AbsolutePath', 'ShellType', 'Value'],
    'registry_recmd':   ['LastWriteTimestamp', 'HivePath', 'KeyPath', 'ValueName', 'ValueData'],
    'registry_ntuser':  ['LastInteracted', 'MRUPosition', 'ShellType'],
    'amcache_entries':  ['LinkDate', 'ProgramName', 'SHA1', 'FullPath', 'FileDescription'],
    'amcache_unassoc':  ['LinkDate', 'ProgramName', 'SHA1', 'FullPath'],
    'amcache_programs': ['LastWriteTimestamp', 'ProgramName_0', 'ProgramVersion_1', 'VendorName_2'],
    'amcache':          ['LinkDate', 'SHA1', 'FullPath'],
    'shimcache':        ['LastModifiedTimeUTC', 'Path', 'Executed', 'ControlSet'],
    'prefetch':         ['LastRun', 'ExecutableName'],
}

SPECIALIST_AGENT_ROUTING = {
    'evtx':             'evtx',
    'mft':              'mft',
    'lnk':              'lnk_jumplist',
    'lnk_relative':     'lnk_jumplist',
    'jumplist_auto':    'lnk_jumplist',
    'jumplist_custom':  'lnk_jumplist',
    'prefetch':         'execution',
    'amcache_entries':  'execution',
    'amcache_unassoc':  'execution',
    'amcache_programs': 'execution',
    'amcache':          'execution',
    'shimcache':        'execution',
    'registry_ntuser':  'registry_shellbags',
    'registry_recmd':   'registry_shellbags',
    'shellbags':        'registry_shellbags',
}


class IngestionTriageAgent:
    """📥 Ingestion & Triage Router Agent.

    Inspects incoming evidence files, normalizes schemas via Polars, auto-detects
    forensic tool signatures, and routes evidence datasets to domain specialist agents.
    """

    def __init__(self):
        self.name = "Ingestion & Triage Router Agent"

    def normalize_columns(self, df: pl.DataFrame) -> pl.DataFrame:
        """Normalize spaced/variant headers to canonical names."""
        rename_map = {old: new for old, new in COLUMN_ALIASES.items() if old in df.columns}
        if rename_map:
            return df.rename(rename_map)
        return df

    def detect_signature(self, columns: list[str]) -> str:
        """Detect artifact source signature from column list."""
        col_set = set(columns)
        for source, headers in SOURCE_SIGNATURES.items():
            if all(h in col_set for h in headers):
                return source
        return 'unknown'

    def route_to_specialist(self, df: pl.DataFrame, filename: str = None) -> str:
        """Determine target specialist agent domain (evtx, mft, lnk_jumplist, execution, registry_shellbags)."""
        if df is None or df.is_empty():
            if filename:
                fn_lower = filename.lower()
                if 'mft' in fn_lower: return 'mft'
                if 'lnk' in fn_lower or 'jumplist' in fn_lower: return 'lnk_jumplist'
                if 'prefetch' in fn_lower or 'amcache' in fn_lower or 'shimcache' in fn_lower: return 'execution'
                if 'registry' in fn_lower or 'shellbag' in fn_lower: return 'registry_shellbags'
            return 'evtx'
        cols = df.columns
        signature = self.detect_signature(cols)
        if signature != 'unknown':
            return SPECIALIST_AGENT_ROUTING.get(signature, 'evtx')

        # Fallback signature check
        col_set = set(cols)
        if 'EventId' in col_set or 'TimeCreated' in col_set:
            return 'evtx'
        elif 'Created0x10' in col_set or 'ParentPath' in col_set:
            return 'mft'
        elif 'TargetCreated' in col_set or 'AppIdDescription' in col_set:
            return 'lnk_jumplist'
        elif 'LinkDate' in col_set or 'ExecutableName' in col_set or 'Path' in col_set:
            return 'execution'
        elif 'HivePath' in col_set or 'BagPath' in col_set or 'LastInteracted' in col_set:
            return 'registry_shellbags'
        return 'evtx'

    def triage_report(self, file_path: str, df: pl.DataFrame, original_count: int, kept_count: int, dropped_count: int, context_label: str) -> dict:
        """Generate structured diagnostic triage telemetry for UI and terminal logging."""
        target_domain = self.route_to_specialist(df)
        fname = os.path.basename(file_path)
        summary = (
            f"[IngestionTriageAgent] 📥 {fname} ➔ Routed to {target_domain.upper()} Specialist Agent "
            f"(Scanned {original_count:,} rows ➔ Dropped {dropped_count:,} ➔ Kept {kept_count:,} | {context_label} context)"
        )
        print(summary)
        return {
            'filename': fname,
            'target_domain': target_domain,
            'original_count': original_count,
            'kept_count': kept_count,
            'dropped_count': dropped_count,
            'context_label': context_label,
            'summary': summary
        }
