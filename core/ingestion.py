# core/ingestion.py
import os
import re
import uuid
import polars as pl
import pandas as pd
import streamlit as st
from langchain_core.documents import Document


# ==========================================
# COLUMN NORMALIZATION
# Maps spaced/variant column headers → canonical PascalCase names.
# Applied early so all downstream logic uses consistent names regardless
# of which forensic tool exported the CSV (e.g., EZ Tools spaced vs PascalCase).
# ==========================================
COLUMN_ALIASES = {
    # Hostnames & Computer Names
    'Computer Name': 'Computer',
    'ComputerName': 'Computer',
    'Host Name': 'Hostname',
    'HostName': 'Hostname',
    'Machine ID': 'MachineID',
    'MachineID': 'MachineID',
    'Device Name': 'DeviceName',
    'DeviceName': 'DeviceName',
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
    'Last Modified0x30': 'LastModified0x30',
    'Last Record Change0x30': 'LastRecordChange0x30',
    'Last Access0x30': 'LastAccess0x30',
    'Zone Id Contents': 'ZoneIdContents',
    'File Size': 'FileSize',
    'Entry Number': 'EntryNumber',
    'In Use': 'InUse',
    'Parent Entry Number': 'ParentEntryNumber',
    # LNK & JumpLists
    'Source Created': 'SourceCreated',
    'Source Modified': 'SourceModified',
    'Source Accessed': 'SourceAccessed',
    'Tracker Created On': 'TrackerCreatedOn',
    'Target Created': 'TargetCreated',
    'Target Modified': 'TargetModified',
    'Target Accessed': 'TargetAccessed',
    'Working Directory': 'WorkingDirectory',
    'Local Path': 'LocalPath',
    'Network Path': 'NetworkPath',
    'Common Path': 'CommonPath',
    'Command Line Arguments': 'CommandLineArguments',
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
    # AmCache (KAPE & EZTools formats)
    'Link Date': 'LinkDate',
    'Full Path': 'FullPath',
    'File Extension': 'FileExtension',
    'Product Name': 'ProductName',
    'Is Pe File': 'IsPeFile',
    'File Key Last Write Timestamp': 'FileKeyLastWriteTimestamp',
    'Source Filename': 'SourceFilename',
    'Program Name': 'ProgramName',
    'Program ID': 'ProgramID',
    'Volume ID': 'VolumeID',
    'Volume ID Last Write Timestamp': 'VolumeIDLastWriteTimestamp',
    'File ID': 'FileID',
    'File ID Last Write Timestamp': 'FileIDLastWriteTimestamp',
    'MFT Entry Number': 'MFTEntryNumber',
    'MFT Sequence Number': 'MFTSequenceNumber',
    'File Size': 'FileSize',
    'File Version String': 'FileVersionString',
    'File Version Number': 'FileVersionNumber',
    'File Description': 'FileDescription',
    'Size Of Image': 'SizeOfImage',
    'PE Header Hash': 'PEHeaderHash',
    'PE Header Checksum': 'PEHeaderChecksum',
    'Bin Product Version': 'BinProductVersion',
    'Bin File Version': 'BinFileVersion',
    'Linker Version': 'LinkerVersion',
    'Binary Type': 'BinaryType',
    'Is Local': 'IsLocal',
    'Guess Program ID': 'GuessProgramID',
    'Last Modified': 'LastModified',
    'Last Modified Store': 'LastModifiedStore',
    'Language ID': 'LanguageID',
    'Company Name': 'CompanyName',
    'Switch Back Context': 'SwitchBackContext',
    # Registry & RECmd Variants
    'Batch Key Path': 'BatchKeyPath',
    'Batch Value Name': 'BatchValueName',
    'Cache Entry Position': 'CacheEntryPosition',
    'Modified Time': 'ModifiedTime',
    'Name Key Last Write': 'NameKeyLastWrite',
    'Parameters Key Last Write': 'ParametersKeyLastWrite',
    'Last Executed': 'LastExecuted',
    'Opened On': 'OpenedOn',
    'Extension Last Opened': 'ExtensionLastOpened',
    'Run Counter': 'RunCounter',
    'Focus Count': 'FocusCount',
    'Focus Time': 'FocusTime',
    'Value Name': 'ValueName',
    'Target Name': 'TargetName',
    'Lnk Name': 'LnkName',
    'Mru Position': 'MruPosition',
    'Bag Path': 'BagPath',
    'Node Slot': 'NodeSlot',
    'Created On': 'CreatedOn',
    'Modified On': 'ModifiedOn',
    'Accessed On': 'AccessedOn',
    'Last Write Time': 'LastWriteTime',
    'First Interacted': 'FirstInteracted',
    'Last Interacted': 'LastInteracted',
    # General
    'Source File': 'SourceFile',
}


def _normalize_polars_columns(df: pl.DataFrame) -> pl.DataFrame:
    """Rename spaced/variant column headers to canonical PascalCase names in Polars."""
    rename_map = {old: new for old, new in COLUMN_ALIASES.items() if old in df.columns}
    if rename_map:
        return df.rename(rename_map)
    return df


# ==========================================
# SOURCE DETECTION SIGNATURES
# Each entry maps a source key → list of required columns (canonical names only).
# Detection uses first-match, so more-specific signatures come first.
# ==========================================
source_mappings = {
    # EVTX (6 required columns)
    'evtx':             ['TimeCreated', 'EventId', 'Provider', 'Computer', 'Channel', 'MapDescription'],

    # MFT (4 required columns)
    'mft':              ['Created0x10', 'ParentPath', 'FileName', 'Extension'],

    # JumpLists (4 required columns — check BEFORE lnk)
    'jumplist_auto':    ['TargetCreated', 'AppIdDescription', 'RelativePath', 'InteractionCount'],
    'jumplist_custom':  ['TargetCreated', 'AppIdDescription', 'EntryName', 'RelativePath'],

    # LNK — two export formats (3-4 required columns)
    'lnk':              ['TargetCreated', 'LocalPath', 'WorkingDirectory'],
    'lnk_relative':     ['TargetCreated', 'RelativePath', 'WorkingDirectory'],

    # ShellBags (3-5 required columns — check BEFORE registry_ntuser)
    'shellbags':        ['LastInteracted', 'BagPath', 'AbsolutePath', 'ShellType', 'Value'],
    'shellbags_ntuser': ['BagPath', 'AbsolutePath', 'ShellType'],

    # Registry (2-5 required columns)
    'registry_recmd':      ['LastWriteTimestamp', 'HivePath', 'KeyPath', 'ValueName', 'ValueData'],
    'registry_ntuser':     ['LastInteracted', 'MRUPosition', 'ShellType'],
    'registry_appcompat':  ['BatchKeyPath', 'ProgramName', 'ModifiedTime'],
    'registry_firewall':   ['Action', 'BatchKeyPath', 'App'],
    'registry_services':   ['BatchKeyPath', 'ImagePath'],
    'registry_recentdocs': ['BatchKeyPath', 'TargetName'],
    'registry_userassist': ['BatchKeyPath', 'ProgramName'],

    # AmCache — most specific first (2-5 required columns)
    'amcache_entries':    ['LinkDate', 'ProgramName', 'SHA1', 'FullPath', 'FileDescription'],
    'amcache_unassoc':    ['LinkDate', 'ProgramName', 'SHA1', 'FullPath'],
    'amcache_assoc_kape': ['VolumeIDLastWriteTimestamp', 'FileIDLastWriteTimestamp', 'FullPath'],
    'amcache_unassoc_kape':['VolumeIDLastWriteTimestamp', 'SHA1', 'FullPath'],
    'amcache_programs':   ['LastWriteTimestamp', 'ProgramName_0', 'ProgramVersion_1', 'VendorName_2'],
    'amcache_kape':       ['ProgramName', 'SHA1', 'FullPath'],
    'amcache_kape_id':    ['ProgramName', 'ProgramID', 'FullPath'],
    'amcache_kape_desc':  ['ProgramName', 'FileDescription', 'FullPath'],
    'amcache_generic':    ['ProgramName', 'FullPath'],
    'amcache':            ['LinkDate', 'SHA1', 'FullPath'],

    # ShimCache (4 required columns)
    'shimcache':        ['LastModifiedTimeUTC', 'Path', 'Executed', 'ControlSet'],

    # Prefetch (2 required columns — least specific, check last)
    'prefetch':         ['LastRun', 'ExecutableName'],
}

SOURCE_CATEGORY = {
    'evtx':                 'evtx',
    'mft':                  'mft',
    'lnk':                  'lnk',
    'lnk_relative':         'lnk',
    'prefetch':             'prefetch',
    'registry_ntuser':      'registry',
    'registry_recmd':       'registry',
    'registry_appcompat':   'registry',
    'registry_firewall':    'registry',
    'registry_services':    'registry',
    'registry_recentdocs':  'registry',
    'registry_userassist':  'registry',
    'jumplist_auto':        'jumplist',
    'jumplist_custom':      'jumplist',
    'amcache_entries':      'amcache',
    'amcache_unassoc':      'amcache',
    'amcache_assoc_kape':   'amcache',
    'amcache_unassoc_kape': 'amcache',
    'amcache_programs':     'amcache',
    'amcache_kape':         'amcache',
    'amcache_kape_id':      'amcache',
    'amcache_kape_desc':    'amcache',
    'amcache_generic':      'amcache',
    'amcache':              'amcache',
    'shimcache':            'shimcache',
    'shellbags':            'shellbags',
    'shellbags_ntuser':     'shellbags',
}

SPECIALIST_AGENT_DOMAINS = {
    'evtx':                 'evtx',
    'mft':                  'mft',
    'lnk':                  'lnk_jumplist',
    'lnk_relative':         'lnk_jumplist',
    'jumplist_auto':        'lnk_jumplist',
    'jumplist_custom':      'lnk_jumplist',
    'prefetch':             'execution',
    'amcache_entries':      'execution',
    'amcache_unassoc':      'execution',
    'amcache_assoc_kape':   'execution',
    'amcache_unassoc_kape': 'execution',
    'amcache_programs':     'execution',
    'amcache_kape':         'execution',
    'amcache_kape_id':      'execution',
    'amcache_kape_desc':    'execution',
    'amcache_generic':      'execution',
    'amcache':              'execution',
    'shimcache':            'execution',
    'registry_ntuser':      'registry_shellbags',
    'registry_recmd':       'registry_shellbags',
    'registry_appcompat':   'registry_shellbags',
    'registry_firewall':    'registry_shellbags',
    'registry_services':    'registry_shellbags',
    'registry_recentdocs':  'registry_shellbags',
    'registry_userassist':  'registry_shellbags',
    'shellbags':            'registry_shellbags',
    'shellbags_ntuser':     'registry_shellbags',
}

keep_cols = [
    # EVTX
    'TimeCreated', 'EventId', 'Channel', 'Computer', 'UserId', 'MapDescription',
    'UserName', 'RemoteHost', 'Provider', 'ProcessId', 'ThreadId',
    'PayloadData1', 'PayloadData2', 'PayloadData3', 'PayloadData4',
    'PayloadData5', 'PayloadData6', 'ExecutableInfo', 'SourceFile', 'Keywords',

    # MFT
    'EntryNumber', 'InUse', 'ParentEntryNumber', 'ParentPath', 'FileName', 'Extension',
    'FileSize', 'IsDirectory', 'HasAds', 'IsAds', 'SI<FN', 'uSecZeros', 'Copied',
    'SiFlags', 'Created0x10', 'LastModified0x10', 'LastRecordChange0x10', 'LastAccess0x10',
    'Created0x30', 'LastModified0x30', 'LastRecordChange0x30', 'LastAccess0x30',
    'ZoneIdContents',

    # LNK & JumpList Interaction Metadata
    'SourceCreated', 'SourceModified', 'SourceAccessed', 'TrackerCreatedOn',
    'TargetCreated', 'TargetModified', 'TargetAccessed', 'WorkingDirectory',
    'FileAttributes', 'VolumeSerialNumber', 'DriveType', 'VolumeLabel', 'NetworkPath',
    'CommonPath', 'LocalPath', 'Arguments', 'CommandLineArguments', 'TargetIDAbsolutePath',
    'MachineID', 'MachineMACAddress', 'MACVendor', 'RelativePath',

    # Prefetch
    'RunTime', 'ExecutableName', 'LastRun',

    # Registry (NTUser / UsrClass / RECmd / EZTools)
    'MRUPosition', 'AbsolutePath', 'ShellType', 'Value', 'LastWriteTime', 'MFTEntry',
    'FirstInteracted', 'LastInteracted', 'SourceFilename',
    'HivePath', 'HiveType', 'Description', 'Category', 'KeyPath', 'ValueName',
    'ValueType', 'ValueData', 'LastWriteTimestamp',
    'BatchKeyPath', 'BatchValueName', 'CacheEntryPosition', 'ModifiedTime',
    'Action', 'Active', 'Dir', 'Protocol', 'LPort', 'RPort', 'Name', 'Desc', 'App',
    'DisplayName', 'StartMode', 'ServiceType', 'NameKeyLastWrite', 'ParametersKeyLastWrite',
    'Group', 'ImagePath', 'ServiceDLL', 'RequiredPrivileges', 'Extension', 'TargetName', 'LnkName', 'MruPosition',
    'OpenedOn', 'ExtensionLastOpened', 'RunCounter', 'FocusCount', 'FocusTime', 'LastExecuted',

    # AmCache
    'LinkDate', 'FileKeyLastWriteTimestamp', 'SHA1', 'FullPath',
    'FileExtension', 'ProductName', 'IsPeFile', 'Created', 'LastModified', 'LastModifiedStore',
    'ProgramName', 'ProgramID', 'VolumeID', 'VolumeIDLastWriteTimestamp', 'FileID', 'FileIDLastWriteTimestamp',
    'MFTEntryNumber', 'MFTSequenceNumber', 'FileVersionString', 'FileVersionNumber',
    'FileDescription', 'SizeOfImage', 'PEHeaderHash', 'PEHeaderChecksum', 'BinProductVersion',
    'BinFileVersion', 'LinkerVersion', 'BinaryType', 'IsLocal', 'GuessProgramID', 'LanguageID',
    'CompanyName', 'SwitchBackContext', 'ProgramName_0', 'ProgramVersion_1', 'VendorName_2',

    # ShimCache
    'ControlSet', 'Path', 'LastModifiedTimeUTC', 'Executed',

    # JumpList
    'AppId', 'AppIdDescription', 'EntryName', 'InteractionCount', 'PinStatus',

    # ShellBags
    'BagPath', 'CreatedOn', 'ModifiedOn', 'AccessedOn', 'NodeSlot', 'Slot', 'ChildBags',
    'ExtensionBlockCount', 'HasExplored', 'Miscellaneous',
]


def parse_csv_file(file_path, threat_regex=None, enable_filter=True, return_debug=False, case_context=None, global_start=None, global_end=None, original_filename=None):
    """Parse a forensic CSV/TSV using multi-threaded Polars with encoding & auto-delimiter detection."""
    try:
        # Auto-detect delimiter from first line (check for tabs or semicolons vs commas)
        sep = ','
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as sample_f:
                first_line = sample_f.readline()
                if '\t' in first_line and first_line.count('\t') >= first_line.count(','):
                    sep = '\t'
                elif ';' in first_line and first_line.count(';') > first_line.count(','):
                    sep = ';'
        except Exception:
            sep = ','

        df = None
        # Tier 1: Try Polars native fast C/Rust multi-threaded reader
        try:
            df = pl.read_csv(file_path, separator=sep, ignore_errors=True)
        except Exception:
            # Tier 2: Try UTF-8 with lossy encoding
            try:
                df = pl.read_csv(file_path, separator=sep, encoding="utf-8-lossy", ignore_errors=True)
            except Exception:
                pass

        # Tier 3: Fallback to Pandas chardet/latin-1 detection if native Polars fails or single-column string
        if df is None or df.is_empty() or len(df.columns) == 1:
            try:
                import chardet
                with open(file_path, 'rb') as raw_f:
                    detected = chardet.detect(raw_f.read(100000))
                    enc = detected.get('encoding', 'latin-1')
                pdf = pd.read_csv(file_path, sep=sep if sep != ',' else None, engine='python' if sep != ',' else 'c', encoding=enc)
                df = pl.from_pandas(pdf)
            except Exception:
                pdf = pd.read_csv(file_path, sep=sep if sep != ',' else None, engine='python' if sep != ',' else 'c', encoding='latin-1')
                df = pl.from_pandas(pdf)

        if df is None or df.is_empty():
            return pl.DataFrame()

        # Strip BOM artifacts from column names (\ufeff)
        cleaned_cols = [c.lstrip('\ufeff').strip() for c in df.columns]
        df = df.rename(dict(zip(df.columns, cleaned_cols)))

        # Normalize column headers: spaced → canonical PascalCase
        df = _normalize_polars_columns(df)

        # Ignore/drop all rows where MapDescription column is blank, null, or empty whitespace
        for map_col in ['MapDescription', 'Map Description', 'Map_Description']:
            if map_col in df.columns:
                try:
                    df = df.filter(
                        pl.col(map_col).is_not_null() &
                        (pl.col(map_col).cast(pl.String).str.strip_chars() != "")
                    )
                except Exception:
                    pass

        detected_source = None
        primary_time_col = None

        for source, headers in source_mappings.items():
            if all(h in df.columns for h in headers):
                detected_source = source
                break

        default_time_cols = [
            'VolumeIDLastWriteTimestamp', 'FileIDLastWriteTimestamp', 'FileKeyLastWriteTimestamp',
            'LastWriteTimestamp', 'LastWriteTime', 'ModifiedTime', 'NameKeyLastWrite', 'ParametersKeyLastWrite',
            'OpenedOn', 'ExtensionLastOpened', 'LastExecuted', 'TimeCreated', 'SourceModified', 'TrackerCreatedOn',
            'TargetCreated', 'TargetModified', 'TargetAccessed', 'LastRun', 'RunTime', 'LastModifiedTimeUTC',
            'CreatedOn', 'ModifiedOn', 'AccessedOn', 'FirstInteracted', 'LastInteracted', 'LinkDate', 'Created',
            'LastModified', 'LastModifiedStore', 'SourceCreated', 'SourceAccessed',
            'Created0x10', 'Created0x30', 'LastModified0x10', 'LastModified0x30', 'LastRecordChange0x10',
            'LastRecordChange0x30', 'LastAccess0x10', 'LastAccess0x30', 'InstallDateEpoch_a', 'InstallDateEpoch_b',
            'Timestamp', 'Date'
        ]

        # Source-aware timestamp priority (per Knowledge.yaml ARTIFACT_INTERACTION_TIMESTAMPS_AND_TIMEZONE_AUDIT):
        # For JumpLists and LNK shortcuts, prioritize user/attacker shortcut interaction timestamps
        # (LastModified / SourceModified / TrackerCreatedOn) over TargetCreated (when target binary/file was originally compiled).
        if detected_source in ('jumplist_auto', 'jumplist_custom', 'lnk', 'lnk_relative'):
            priority_cols = [
                'LastModified', 'SourceModified', 'TrackerCreatedOn', 'SourceCreated',
                'SourceAccessed', 'TargetModified', 'TargetAccessed', 'TargetCreated'
            ]
            candidate_time_cols = priority_cols + [c for c in default_time_cols if c not in priority_cols]
        elif detected_source == 'mft':
            priority_cols = [
                'Created0x10', 'LastModified0x10', 'LastRecordChange0x10',
                'Created0x30', 'LastModified0x30', 'LastRecordChange0x30',
                'LastAccess0x10', 'LastAccess0x30'
            ]
            candidate_time_cols = priority_cols + [c for c in default_time_cols if c not in priority_cols]
        else:
            candidate_time_cols = default_time_cols

        available_time_cols = [c for c in candidate_time_cols if c in df.columns]
        if available_time_cols:
            invalid_epoch_prefixes = ("1970-01-01", "1969-12-31", "0000-00-00", "1601-01-01")
            coalesce_exprs = []
            for c in available_time_cols:
                s_expr = pl.col(c).cast(pl.String).str.strip_chars()
                coalesce_exprs.append(
                    pl.when(
                        (s_expr == "")
                        | (s_expr.str.to_lowercase().is_in(["n/a", "na", "null", "none"]))
                        | s_expr.str.starts_with(invalid_epoch_prefixes[0])
                        | s_expr.str.starts_with(invalid_epoch_prefixes[1])
                        | s_expr.str.starts_with(invalid_epoch_prefixes[2])
                        | s_expr.str.starts_with(invalid_epoch_prefixes[3])
                    )
                    .then(None)
                    .otherwise(s_expr)
                )
            df = df.with_columns(
                pl.coalesce(coalesce_exprs).fill_null("N/A").alias('Standardized_Time')
            )
        else:
            # Synthetic Timestamp Fallback: Assign "N/A" timestamp so data is NEVER dropped
            df = df.with_columns(pl.lit("N/A").alias('Standardized_Time'))

        # Force strict YYYY-MM-DD HH:MM:SS format using Pandas vectorization
        if 'Standardized_Time' in df.columns:
            try:
                time_series = df['Standardized_Time'].to_pandas()
                time_series_clean = time_series.replace("N/A", pd.NA)
                formatted_series = pd.to_datetime(time_series_clean, format='mixed', errors='coerce').dt.strftime('%Y-%m-%d %H:%M:%S')
                formatted_series = formatted_series.fillna(time_series).fillna("N/A")
                df = df.with_columns(pl.Series('Standardized_Time', formatted_series))
            except Exception:
                pass

        # Retain canonical columns
        available_cols = list(dict.fromkeys([col for col in keep_cols if col in df.columns]))
        if 'Standardized_Time' not in available_cols:
            available_cols.insert(0, 'Standardized_Time')

        df = df.select(available_cols)
        
        # ----------------------------------------------------------------------
        # IMMUTABLE EVIDENCE LEDGER INGESTION (100% RETENTION BEFORE ANY FILTERING)
        # Captures ALL rows including timeless / static config records before timestamp filter.
        # ----------------------------------------------------------------------
        try:
            from core.services.case_service import CaseService
            active_case_id = "CASE_ACTIVE"
            if hasattr(st, 'session_state') and getattr(st.session_state, 'active_case_id', None):
                active_case_id = st.session_state.active_case_id
            
            cs = CaseService()
            cs.get_or_create_case(case_name="Active Investigation", case_id=active_case_id)
            file_sha256 = cs.compute_file_sha256(file_path)[:8]
            
            # Attach deterministic evidence_id column to DataFrame
            num_rows = len(df)
            evidence_ids = [f"EVID-{file_sha256}-{idx:06d}" for idx in range(1, num_rows + 1)]
            df = df.with_columns(pl.Series("evidence_id", evidence_ids))
            full_df = df.clone()

            cs.ingest_full_dataframe_to_ledger(
                case_id=active_case_id,
                file_path=file_path,
                df=full_df,
                artifact_type=detected_source or "UNKNOWN",
                original_filename=original_filename
            )
        except Exception as ledger_err:
            full_df = df.clone()
            print(f"[Ingestion Warning] Could not write full_df to evidence ledger: {ledger_err}")

        # Chronological Filtering (Applied only to AI pre-filter stream, NOT the evidence ledger)
        if 'Standardized_Time' in df.columns:
            df = df.filter(pl.col('Standardized_Time') != "N/A")

        # NATIVE CHRONOLOGICAL FILTERING (Only applied if user EXPLICITLY set global_start and global_end in UI)
        if 'Standardized_Time' in df.columns and global_start and global_end:
            try:
                df = df.filter(
                    (pl.col('Standardized_Time') >= str(global_start)) & 
                    (pl.col('Standardized_Time') <= str(global_end))
                )
            except Exception:
                pass

        feature_cols = [c for c in df.columns if c != 'Standardized_Time']
        if feature_cols and not df.is_empty():
            df = df.filter(~pl.all_horizontal([pl.col(c).is_null() for c in feature_cols]))

        # High-Speed Native Polars Chronological Event Sorting
        if 'Standardized_Time' in df.columns:
            try:
                df = df.sort('Standardized_Time')
            except Exception:
                pass

        filtered_df = df

        # ==========================================
        # RUST MULTI-THREADED POLARS PRE-FILTER ENGINE
        # Uses SIMD parallel expressions over all CPU cores
        # ==========================================
        if enable_filter and threat_regex is not None and not filtered_df.is_empty():
            from core.pre_filter import NEVER_FILTER_SOURCES, WIDER_CONTEXT_SOURCES, _detect_source_type
            source_type = _detect_source_type(filtered_df)

            if source_type in NEVER_FILTER_SOURCES:
                print(f"[Pre-Filter] {os.path.basename(file_path)}: Source type '{source_type}' — BYPASS.")
            else:
                original_count = len(df)

                # Extract regex pattern string for Polars str.contains compatibility
                pattern_str = threat_regex.pattern if hasattr(threat_regex, 'pattern') else str(threat_regex)

                # Vectorized multi-threaded regex check across feature columns
                hit_expr = pl.any_horizontal([
                    pl.col(c).cast(pl.String).str.contains(pattern_str)
                    for c in feature_cols
                ])

                # Timeline Context Windowing via Polars Shift
                if source_type in WIDER_CONTEXT_SOURCES:
                    context_mask = (
                        hit_expr
                        | hit_expr.shift(1).fill_null(False) | hit_expr.shift(-1).fill_null(False)
                        | hit_expr.shift(2).fill_null(False) | hit_expr.shift(-2).fill_null(False)
                    )
                    context_label = "N-2..N+2"
                else:
                    context_mask = (
                        hit_expr
                        | hit_expr.shift(1).fill_null(False) | hit_expr.shift(-1).fill_null(False)
                    )
                    context_label = "N-1..N+1"

                filtered_df = filtered_df.filter(context_mask)

                dropped_count = original_count - len(filtered_df)
                kept_count = len(filtered_df)

                if kept_count == 0:
                    filtered_df = full_df.clone()
                    print(f"[Pre-Filter] ⚠️ {os.path.basename(file_path)}: Regex matched 0/{original_count} rows. SAFETY VALVE: keeping ALL {len(filtered_df):,} rows.")
                else:
                    src_label = f" [{source_type}]" if source_type else ""
                    print(f"[Pre-Filter]{src_label} {os.path.basename(file_path)}: Multi-threaded scan {original_count:,} rows -> Dropped {dropped_count:,} -> Kept {kept_count:,} ({context_label} context).")
        dbg = {
            'filename': os.path.basename(file_path),
            'source_type': detected_source,
            'original_count': len(full_df),
            'kept_count': len(filtered_df),
            'summary': f"[Ingestion] 📄 {os.path.basename(file_path)}: {len(full_df):,} rows parsed."
        }

        if return_debug:
            return full_df, filtered_df, dbg
        return full_df, filtered_df

    except Exception as e:
        print(f"Error parsing forensic CSV {file_path}: {e}")
        err_debug = {
            'filename': os.path.basename(file_path),
            'source_type': 'error',
            'original_count': 0,
            'kept_count': 0,
            'summary': f"🛑 Error parsing `{os.path.basename(file_path)}`: {e}"
        }
        if return_debug:
            return None, None, err_debug
        return None, None


def chunk_logs_to_memory_batches(df: pl.DataFrame, filename="Unknown", max_chars_per_batch=45000, max_batches_per_file=None):
    """Group filtered logs into compact, high-density in-memory text batches for fast Map Phase execution.

    Args:
        df: Filtered Polars DataFrame.
        filename: Name of the source file.
        max_chars_per_batch: 45,000 chars (~11k tokens) - maximum safe payload for a single LLM API call before it hangs.
        max_batches_per_file: Removed limit to ensure all data is processed.

    Returns:
        list[str]: Formatted compact text blocks ready for LLM Map processing.
    """
    batches = []
    if df is None or df.is_empty():
        return batches

    # Convert Polars DataFrame rows to dictionary records for fast formatting
    records = df.to_dicts()
    current_rows = []
    current_chars = 0

    for i, row in enumerate(records):
        # Prioritize system hostname if present in row
        host_val = None
        for h_col in ['Computer', 'MachineID', 'Hostname', 'ComputerName']:
            if h_col in row and row[h_col] and str(row[h_col]).strip():
                host_val = str(row[h_col]).strip()
                break

        if not host_val:
            # Strip temporary upload_<hex>_ prefix if present
            clean_fname = re.sub(r'^upload_[0-9a-fA-F]{6,12}_', '', filename)
            # Extract hostname prefix from filename (e.g. CITADEL-DC01_LECmd.csv), rejecting ANY numeric KAPE timestamp prefix
            f_match = re.search(
                r'^([a-zA-Z0-9\-_\.]{3,45})_(?:LECmd|PECmd|RECmd|EvtxECmd|MFTECmd|AutomaticDestinations|CustomDestinations|Amcache|AppCompatCache|UsrClass|NTUSER|Output)',
                clean_fname,
                re.IGNORECASE
            )
            if f_match:
                candidate = f_match.group(1).strip()
                cand_low = candidate.lower()
                if (
                    not candidate.isdigit()
                    and not re.match(r'^\d{8,16}(?:_\w+)?$', candidate)
                    and cand_low not in {"output", "export", "kape", "triage", "batch", "administrator", "default", "public"}
                    and re.search(r'[a-zA-Z]', candidate)
                ):
                    host_val = candidate

        ev_id = row.get('evidence_id') or row.get('EvidenceID')
        entry = []
        if ev_id:
            entry.append(f"[{ev_id}]")
        if 'Standardized_Time' in row and row['Standardized_Time']:
            entry.append(f"Time: {row['Standardized_Time']}")
        if host_val:
            entry.append(f"Computer: {host_val}")
        entry.append(f"Source_CSV_File: {filename}")

        for col, val in row.items():
            if col not in ['evidence_id', 'EvidenceID', 'Standardized_Time', 'Computer', 'MachineID', 'Hostname', 'ComputerName'] and val is not None and str(val).strip() != "":
                entry.append(f"{col}: {val}")

        row_str = " | ".join(entry)
        row_len = len(row_str) + 1

        if current_rows and (current_chars + row_len > max_chars_per_batch):
            batch_text = "\n".join(current_rows)
            if batch_text.strip():
                batches.append(batch_text.strip())
            current_rows = []
            current_chars = 0

        current_rows.append(row_str)
        current_chars += row_len

    if current_rows:
        batch_text = "\n".join(current_rows)
        if batch_text.strip():
            batches.append(batch_text.strip())

    return batches


def chunk_logs(df, filename="Unknown", chunk_size=100, max_chars_per_chunk=35000, category="unknown"):
    """Convert Polars or Pandas DataFrame into LangChain Document chunks for ChromaDB Q&A indexing."""
    chunks = []
    if df is None:
        return chunks

    if isinstance(df, pl.DataFrame):
        if df.is_empty():
            return chunks
        records = df.to_dicts()
    elif isinstance(df, pd.DataFrame):
        if df.empty:
            return chunks
        records = df.to_dict('records')
    else:
        return chunks

    current_batch_rows = []
    current_batch_chars = 0
    start_row_idx = 0

    for i, row in enumerate(records):
        entry = [f"Source_File: {filename}"]
        if 'Standardized_Time' in row and row['Standardized_Time']:
            entry.append(f"Time: {row['Standardized_Time']}")

        for col, val in row.items():
            if col != 'Standardized_Time' and val is not None and str(val).strip() != "":
                entry.append(f"{col}: {val}")

        row_text = " | ".join(entry)
        row_len = len(row_text) + 1

        if current_batch_rows and (len(current_batch_rows) >= chunk_size or (current_batch_chars + row_len > max_chars_per_chunk)):
            chunk_str = "\n".join(current_batch_rows)
            if chunk_str.strip():
                doc = Document(
                    page_content=chunk_str.strip(),
                    metadata={"source_batch": f"row_{start_row_idx}_to_{start_row_idx + len(current_batch_rows)}", "source_file": filename, "category": category}
                )
                chunks.append(doc)
            current_batch_rows = []
            current_batch_chars = 0
            start_row_idx = i

        current_batch_rows.append(row_text)
        current_batch_chars += row_len

    if current_batch_rows:
        chunk_str = "\n".join(current_batch_rows)
        if chunk_str.strip():
            doc = Document(
                page_content=chunk_str.strip(),
                metadata={"source_batch": f"row_{start_row_idx}_to_{len(records)}", "source_file": filename, "category": category}
            )
            chunks.append(doc)

    return chunks


def detect_specialist_domain(df):
    """Delegate domain detection to IngestionTriageAgent."""
    from core.agents.ingestion_triage_agent import IngestionTriageAgent
    agent = IngestionTriageAgent()
    return agent.route_to_specialist(df)


def ingest_forensic_evidence(file_obj, file_name, is_upload=True, threat_regex=None, enable_prefilter=True, case_context=None, global_start=None, global_end=None, force_category=None):
    """High-level wrapper for app.py to ingest forensic evidence from an upload object or local file path."""
    import tempfile
    import uuid
    
    # Save upload to temporary file if needed
    if is_upload and hasattr(file_obj, 'getbuffer'):
        temp_dir = tempfile.gettempdir()
        # Add UUID to perfectly guarantee NO multi-file collision if names are identical
        temp_path = os.path.join(temp_dir, f"upload_{uuid.uuid4().hex[:8]}_{file_name}")
        with open(temp_path, "wb") as f:
            f.write(file_obj.getbuffer())
        target_path = temp_path
    elif isinstance(file_obj, str):
        target_path = file_obj
    else:
        target_path = getattr(file_obj, 'name', str(file_obj))

    try:
        full_df, filtered_df, debug_info = parse_csv_file(
            target_path,
            threat_regex=threat_regex,
            enable_filter=enable_prefilter,
            return_debug=True,
            case_context=case_context,
            global_start=global_start,
            global_end=global_end,
            original_filename=file_name
        )
        if full_df is None or full_df.is_empty():
            dbg = debug_info if debug_info else {'filename': file_name, 'summary': f"ℹ️ `{file_name}`: 0 data rows in file (empty export)."}
            dbg['summary'] = f"ℹ️ `{file_name}`: 0 data rows in file (empty export file)."
            return {'status': 'skipped', 'error': '0 data rows in file (empty export)', 'debug_info': dbg, 'chunks': [], 'batches': []}
        
        # Determine category via router or smart signature override
        detected_cat = detect_specialist_domain(full_df)
        
        if force_category:
            # Phase 1 explicit category: Only override if the file's columns have ZERO overlap with EVTX signature
            # This prevents registry CSVs (ETW/Services exports) from polluting the EVTX database,
            # but preserves true EVTX files that were correctly placed in Phase 1.
            evtx_signature_cols = {'TimeCreated', 'EventId', 'Provider', 'Computer', 'Channel', 'MapDescription'}
            col_set = set(full_df.columns)
            evtx_overlap = evtx_signature_cols & col_set
            if detected_cat and detected_cat != force_category and detected_cat not in ['evtx', 'unknown'] and len(evtx_overlap) < 3:
                # File has fewer than 3 EVTX signature columns — it's definitely NOT an EVTX export
                category = detected_cat
                print(f"[Ingestion Router] 🎯 `{file_name}` column signature matched `{detected_cat.upper()}` (only {len(evtx_overlap)} EVTX cols found) — overriding forced queue category `{force_category}`.")
            else:
                category = force_category
        else:
            # Phase 2 auto-detection: Use detected category directly
            category = detected_cat if detected_cat else 'evtx'
        
        # STRICT COLUMN PRUNING: Drop unused metadata bloat while retaining ALL forensic path, timestamp, provider, and anomaly columns
        if category == 'evtx':
            evtx_keep = [
                'Standardized_Time', 'TimeCreated', 'EventId', 'Channel', 'Provider', 'Computer',
                'MapDescription', 'Map Description', 'UserName', 'RemoteHost',
                'PayloadData1', 'PayloadData2', 'PayloadData3', 'PayloadData4',
                'ExecutableInfo', 'SourceFile'
            ]
            avail = [c for c in evtx_keep if c in filtered_df.columns]
            if avail: filtered_df = filtered_df.select(avail)
        elif category == 'mft':
            mft_keep = [
                'Standardized_Time', 'ParentPath', 'FileName', 'Extension', 'FileSize',
                'IsDirectory', 'InUse', 'SI<FN', 'uSecZeros', 'Copied',
                'Created0x10', 'Created0x30', 'LastModified0x10', 'LastRecordChange0x10',
                'HasAds', 'ZoneIdContents', 'SourceFile'
            ]
            avail = [c for c in mft_keep if c in filtered_df.columns]
            if avail: filtered_df = filtered_df.select(avail)
        elif category in ['lnk', 'jumplist', 'lnk_jumplist']:
            lnk_keep = [
                'Standardized_Time', 'LastModified', 'SourceModified', 'TargetCreated', 'TargetModified', 'TargetAccessed',
                'TargetIDAbsolutePath', 'LocalPath', 'CommonPath', 'RelativePath', 'NetworkPath', 'Path',
                'WorkingDirectory', 'Arguments', 'CommandLineArguments', 'AppIdDescription', 'EntryName',
                'MachineID', 'SourceFile'
            ]
            avail = [c for c in lnk_keep if c in filtered_df.columns]
            if avail: filtered_df = filtered_df.select(avail)
        elif category in ['registry', 'shellbags', 'registry_shellbags']:
            reg_keep = [
                'Standardized_Time', 'Category', 'Description', 'HivePath', 'KeyPath', 'BatchKeyPath',
                'ValueName', 'BatchValueName', 'ValueData', 'Value', 'BagPath', 'AbsolutePath',
                'ImagePath', 'ProgramName', 'TargetName', 'App', 'DisplayName', 'StartMode',
                'LastWriteTimestamp', 'LastInteracted', 'ModifiedTime', 'SourceFile'
            ]
            avail = [c for c in reg_keep if c in filtered_df.columns]
            if avail: filtered_df = filtered_df.select(avail)
        elif category in ['execution', 'prefetch', 'amcache', 'shimcache']:
            exec_keep = [
                'Standardized_Time', 'ExecutableName', 'LastRun', 'RunCount', 'FullPath', 'SHA1',
                'ProgramName', 'FileDescription', 'ProductName', 'Path', 'Executed',
                'SourceFilename', 'SourceFile'
            ]
            avail = [c for c in exec_keep if c in filtered_df.columns]
            if avail: filtered_df = filtered_df.select(avail)
        
        # Generate in-memory batches for the AI Map Phase using FILTERED df (Massive speed boost)
        raw_batches = chunk_logs_to_memory_batches(filtered_df, filename=file_name)
        typed_batches = [{'category': category, 'batch': b} for b in raw_batches]
        
        # Generate Q&A chunks for ChromaDB using FILTERED df (Massively reduces database size)
        chunks = chunk_logs(filtered_df, filename=file_name, category=category)
        
        return {
            'status': 'success',
            'df': full_df,
            'category': category,
            'debug_info': debug_info,
            'chunks': chunks,
            'batches': typed_batches
        }
    except Exception as err:
        return {
            'status': 'error',
            'error': str(err),
            'debug_info': {'filename': file_name, 'summary': f"Error parsing {file_name}: {err}"},
            'chunks': [],
            'batches': []
        }


def embed_agent_reports_to_chroma(vstore=None, agent_reports_dir=None, embed_model_name="nomic-embed-text", ollama_url="http://127.0.0.1:11434"):
    """Safely chunks and embeds agent .md reports into ChromaDB without choking local embedding models."""
    from core.utils import get_chroma_storage_dir, safe_chroma_add_documents
    
    if agent_reports_dir is None:
        agent_reports_dir = os.path.join(get_chroma_storage_dir(), "agent_reports")

    if not os.path.exists(agent_reports_dir):
        return

    # Auto-instantiate Chroma store if vstore is None
    if vstore is None:
        try:
            from langchain_community.vectorstores import Chroma
            from langchain_ollama import OllamaEmbeddings
            embeddings_obj = OllamaEmbeddings(model=embed_model_name, base_url=ollama_url)
            analysis_db_dir = os.path.join(get_chroma_storage_dir(), "analysis_data")
            os.makedirs(analysis_db_dir, exist_ok=True)
            vstore = Chroma(
                collection_name="analysis_data_collection",
                embedding_function=embeddings_obj,
                persist_directory=analysis_db_dir
            )
            import streamlit as st
            st.session_state.vectorstore = vstore
        except Exception as init_err:
            print(f"[RAG Synchronization Error] Could not initialize Chroma vstore: {init_err}")
            return

    try:
        from langchain_text_splitters import RecursiveCharacterTextSplitter
        from langchain_core.documents import Document
    except ImportError:
        from langchain.text_splitter import RecursiveCharacterTextSplitter
        from langchain_core.documents import Document

    text_splitter = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=150)
    raw_documents = []

    for filename in os.listdir(agent_reports_dir):
        if filename.endswith(".md"):
            filepath = os.path.join(agent_reports_dir, filename)
            try:
                with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read().strip()
                    if content:
                        raw_documents.append(
                            Document(
                                page_content=content,
                                metadata={
                                    "Source_CSV_File": f"AGENT_REPORT_{filename}",
                                    "Artifact_Type": "AI_Synthesis_Report",
                                    "Filename": filename
                                }
                            )
                        )
            except Exception as read_err:
                print(f"[RAG Synchronization Warning] Error reading {filename}: {read_err}")

    if raw_documents:
        try:
            chunked_docs = text_splitter.split_documents(raw_documents)
            safe_chroma_add_documents(vstore, chunked_docs)
            print(f"[RAG Synchronization] ✅ Safely indexed {len(chunked_docs)} report chunks into ChromaDB.")
        except Exception as embed_err:
            print(f"[RAG Synchronization Warning] Failed to index AI .md reports into ChromaDB: {embed_err}")