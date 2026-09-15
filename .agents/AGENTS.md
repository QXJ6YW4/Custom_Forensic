# AE Forensic AI Engine - Ground Rules & Artifact Tool Mappings

# AGENT CODE GENERATION & REFACTORING RULES

## 1. FILE INTEGRITY & NO DUPLICATE DEFINITIONS
- When modifying a file, ALWAYS inspect the entire file first.
- NEVER append new class/function definitions to the bottom of an existing file if that class/function already exists.
- Fully rewrite the target class/function in place or overwrite the entire file cleanly.
- After every edit, verify there is only ONE declaration of each class/function.

## 2. FORENSIC DATA PRESERVATION (NO AGGRESSIVE DROPPING)
- In parser/filter functions (e.g., LNK, EVTX, MFT, Registry), NEVER discard events simply because they lack threat keywords.
- Tag unflagged events as "Baseline Activity" rather than returning None or dropping them.
- File path regexes MUST support spaces, UNC shares (`\\`), and special characters without truncation.

## 3. MODULAR ARCHITECTURE OVER MONOLITHIC PROMPT PATCHING
- Never attempt to solve LLM token truncation by adding stronger prompt adjectives.
- When synthesizing multi-agent outputs, enforce multi-pass or Map-Reduce architectures (e.g., Pass 1: Executive Summary, Pass 2: Timeline Table, Pass 3: Host Sections).

## 4. MANDATORY TEST VERIFICATION
- After any code modification, run the automated test suite (`python3 -m unittest discover tests`) via terminal.
- Do NOT declare a task complete if tests fail or if syntax errors exist.

## 5. STRICT TIMESTAMP & HOSTNAME INTEGRITY (ZERO EPOCH DATES)
- NEVER allow default or epoch timestamps (`1970-01-01 00:00:00`, `1970-`, `1969-`, `0000-00-00`) in parser outputs, telemetry feeds, or report tables.
- Any line lacking an authentic timestamp is NOT a forensic log event and must be rejected during specialist line parsing.
- Verifier Node must programmatically flag ANY occurrence of `1970-01-01` or `Unknown_Host` as a Critical Integrity Violation and prevent final certification until purged.
- Sub-agent heuristic alert summaries must never be prepended into raw log evidence lines.

---

## Master Artifact Tool Reference Mapping Table

The following ground rules defined by the investigator MUST be strictly enforced across all AI agents, sub-agents, pre-filters, and report synthesis prompts:

1. **`EvtxECmd` / `EvtxECmd_Output.csv` / `.evtx`**  
   -> **Windows Event Logs ONLY** (Logons EID 4624/4625, Service Installs EID 7045, Process Creations EID 4688, Log Cleared EID 1102, Privilege Escalation EID 4672, Account Modifications EID 4720/4732).  
   *STRICT LOGON USERNAME RULE: ONLY for Event ID 4624 (Successful Logon) and 4625 (Failed Logon, Channel: `Security`), ALWAYS extract the Target Username from the `PayloadData1` column (e.g. `Target: DOMAIN\Username` or `Target: \Username`). NEVER use the `UserName` column (which contains `-\-` or the calling machine account `WIN-XXX$`).*  
   *STRICT OTHER EVENT IDS USERNAME RULE: For ALL OTHER Event IDs (including Security Group Creation & Enumeration EID 4731/4799, Logon Group Token & SID Assignment EID 4627, Admin Privileges EID 4672, Service Installations EID 7045, Process Creations EID 4688), ALWAYS extract the user strictly from the `UserName` / `User Name` column. NEVER look at `PayloadData1` for these events because `PayloadData1` contains security group names (e.g. `Builtin\Remote Desktop Users`), SIDs (`S-1-5-18`), or logon tokens (`INTERACTIVE`), which are NOT human users.*  
   *STRICT ACCOUNT MODIFICATION RULE: For EID 4720 (User Account Created) and EID 4732 (Member Added to Local Group), the `UserName` column contains the TARGET username created or added, while the `PayloadData1` column contains the CREATOR / ACTOR username who performed the action.*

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
