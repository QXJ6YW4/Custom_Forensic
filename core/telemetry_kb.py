# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/telemetry_kb.py
# Standard Telemetry Catalog & Forensic Log Knowledge Base

TELEMETRY_LOG_CATALOG = {
    'evtx': {
        'name': 'Windows Event Logs (EVTX)',
        'description': 'Security, System, PowerShell, Sysmon, WinRM, TaskScheduler event logs.',
        'canonical_columns': ['TimeCreated', 'EventId', 'Provider', 'Computer', 'Channel', 'MapDescription', 'UserName', 'RemoteHost'],
        'key_event_ids': [4624, 4625, 4672, 4688, 4768, 4769, 4776, 7045, 4104, 104, 1102, 1],
        'domain': 'evtx'
    },
    'mft': {
        'name': 'Master File Table ($MFT)',
        'description': 'NTFS Master File Table records, timestomping indicators, and Alternate Data Streams (ADS).',
        'canonical_columns': ['Created0x10', 'ParentPath', 'FileName', 'Extension', 'IsDirectory', 'HasAds', 'uSecZeros', 'LastModified0x10'],
        'key_indicators': ['$STANDARD_INFORMATION (0x10)', '$FILE_NAME (0x30)', 'ADS Zone.Identifier', 'uSecZeros'],
        'domain': 'mft'
    },
    'lnk': {
        'name': 'LNK Shortcut Files',
        'description': 'Windows LNK shortcut headers, target paths, volume serial numbers, and MAC addresses.',
        'canonical_columns': ['TargetCreated', 'LocalPath', 'RelativePath', 'WorkingDirectory', 'VolumeSerialNumber', 'MachineID', 'MachineMACAddress'],
        'domain': 'lnk_jumplist'
    },
    'jumplist': {
        'name': 'JumpLists (Auto/Custom Destinations)',
        'description': 'Automatic and Custom JumpLists tracking user interaction counts and target application IDs (AppId).',
        'canonical_columns': ['TargetCreated', 'AppIdDescription', 'EntryName', 'RelativePath', 'InteractionCount', 'PinStatus'],
        'domain': 'lnk_jumplist'
    },
    'prefetch': {
        'name': 'Windows Prefetch',
        'description': 'Execution history tracking binary run times, run counts, and execution timestamps.',
        'canonical_columns': ['LastRun', 'ExecutableName', 'RunTime'],
        'domain': 'execution'
    },
    'amcache': {
        'name': 'AmCache Registry Hive',
        'description': 'Application installation records, SHA1 file hashes, program vendors, and compilation link dates.',
        'canonical_columns': ['LinkDate', 'ProgramName', 'SHA1', 'FullPath', 'FileDescription', 'VendorName'],
        'domain': 'execution'
    },
    'shimcache': {
        'name': 'ShimCache (AppCompatCache)',
        'description': 'Application compatibility execution flags, paths, control set numbers, and last modification times.',
        'canonical_columns': ['LastModifiedTimeUTC', 'Path', 'Executed', 'ControlSet'],
        'domain': 'execution'
    },
    'registry': {
        'name': 'Windows Registry Hives (RECmd / NTUser / HKCU / HKLM)',
        'description': 'System and user registry hives tracking persistence (Run/RunOnce, Services, Tasks) and UserAssist entries.',
        'canonical_columns': ['LastWriteTimestamp', 'HivePath', 'KeyPath', 'ValueName', 'ValueData', 'MRUPosition'],
        'domain': 'registry_shellbags'
    },
    'shellbags': {
        'name': 'ShellBags (UsrClass.dat / NTUser.dat)',
        'description': 'Explorer folder navigation trails, bag paths, and folder interaction timestamps.',
        'canonical_columns': ['LastInteracted', 'BagPath', 'AbsolutePath', 'CreatedOn', 'ModifiedOn', 'ShellType'],
        'domain': 'registry_shellbags'
    }
}

TELEMETRY_SCHEMA_KB = {
    'evtx': {
        'what_log_contains': 'Authentication attempts, process execution trees, privilege token assignments, new service installations, PowerShell ScriptBlock logs, and audit log clearing events.',
        'high_severity_patterns': ['EventId:4625', 'EventId:1102', 'EventId:104', 'EventId:7045', 'EventId:4104', 'SeDebugPrivilege', 'winword.exe', 'powershell.exe -enc', 'cmd.exe /c']
    },
    'mft': {
        'what_log_contains': 'FileSystem metadata, file creation/modification timestamps, timestomping shifts between 0x10 ($SI) and 0x30 ($FN), microsecond zeroing, and Alternate Data Streams (ADS).',
        'high_severity_patterns': ['HasAds: True', 'uSecZeros: True', 'Zone.Identifier', '\\Windows\\Temp\\', '\\ProgramData\\', 'InUse: False']
    },
    'lnk_jumplist': {
        'what_log_contains': 'User file access history, local/relative target paths, remote SMB network share accesses (\\\\server\\c$), volume serial numbers, MAC addresses, and AppId interaction counts.',
        'high_severity_patterns': ['\\\\ADMIN$', '\\\\C$', 'InteractionCount', 'TargetIDAbsolutePath']
    },
    'execution': {
        'what_log_contains': 'Binary execution evidence across Prefetch, AmCache, and ShimCache including SHA1 hashes, execution counts, compilation link dates, and Executed=True flags.',
        'high_severity_patterns': ['vssadmin.exe', 'certutil.exe', 'psexec.exe', 'schtasks.exe', 'Executed: True', 'AppData\\Local\\Temp', 'Users\\Public']
    },
    'registry_shellbags': {
        'what_log_contains': 'System/User Registry persistence mechanisms (Run/RunOnce, Services, Scheduled Tasks, WMI consumers) and ShellBags suspect folder navigation history.',
        'high_severity_patterns': ['CurrentVersion\\Run', 'CurrentVersion\\RunOnce', 'Services\\', 'Userinit', 'ShellBags', 'BagPath']
    }
}


def get_telemetry_catalog():
    """Return standard telemetry catalog."""
    return TELEMETRY_LOG_CATALOG


def get_schema_kb(domain='evtx'):
    """Return schema knowledge base for a specific telemetry domain."""
    return TELEMETRY_SCHEMA_KB.get(domain, TELEMETRY_SCHEMA_KB['evtx'])
