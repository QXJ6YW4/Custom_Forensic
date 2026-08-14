# AE Forensic AI Engine - Ground Rules & Artifact Tool Mappings

The following ground rules defined by the investigator MUST be strictly enforced across all AI agents, sub-agents, pre-filters, and report synthesis prompts:

## Master Artifact Tool Reference Mapping Table

1. **`EvtxECmd` / `EvtxECmd_Output.csv` / `.evtx`**  
   -> **Windows Event Logs ONLY** (Logons EID 4624/4625, Service Installs EID 7045, Process Creations EID 4688, Log Cleared EID 1102, Privilege Escalation EID 4672).  
   *STRICT RULE: CITE ONLY EvtxECmd for Logons & Authentication (Section 5.1). NEVER cite LECmd, MFTECmd, RECmd, or PECmd for Logons & Authentication.*

2. **`MFTECmd_$MFT` / `MFTECmd` / `$MFT`**  
   -> **MFT File System Records ONLY** ($MFT record allocations, MACB timestamps, directory file creations/deletions).

3. **`AutomaticDestinations` / `CustomDestinations` / `LECmd` / `LECmd_Output.csv`**  
   -> **Link Files & JumpLists ONLY** (User file interaction trails, target file paths, LocalPath, NetworkPath, Volume Serial Numbers).  
   *STRICT RULE: CITE ONLY LECmd / AutomaticDestinations / CustomDestinations for LNK/JumpList file accesses (Section 5.6). NEVER cite LECmd for Event Logs or Logons.*

4. **`RECmd` / `NTUSER` / `UsrClass` / `ShellBags`**  
   -> **Registry Hives & ShellBags ONLY** (Run keys, UserAssist, ShellBags folder navigation, MountedDevices).

5. **`Prefetch` / `Amcache` / `Shimcache` / `PECmd` / `BAM`**  
   -> **Program Execution Activity ONLY** (Binary execution counts, last run times, executable paths).

---

## Synthesis Rules & Section Citations
- **Section 5.1 (Logons & Authentication):** Must cite ONLY `EvtxECmd`. If no Event Logs were provided for a host, state: *"No Security Event Logs (EvtxECmd) were provided for this host"*.
- **Section 5.3 (Process Execution & Persistence):** Must cite `Prefetch`, `Amcache`, `Shimcache`, `PECmd`, `BAM`, or `EvtxECmd (7045/4688)`.
- **Section 5.6 (Files & Folders Accessed):** Must cite `LECmd`, `AutomaticDestinations`, `CustomDestinations`, `MFTECmd_$MFT`, or `RECmd (ShellBags)`.
