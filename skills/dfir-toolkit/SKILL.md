---
name: dfir-toolkit
description: "Invoke this skill when you have to examine incident evidence on disk: Windows event logs (EVTX), disk images (raw/E01), registry hives, memory images, pcap files, suspicious binaries or Office documents, or YARA rules to run. Lists the preinstalled DFIR tools and the read-only recipes for each."
---

# DFIR toolkit (preinstalled, offline)

These tools are installed in the image; do not download or install others (installs need operator approval). Everything here reads evidence: **never modify an original**.

## Chain of custody first

1. Work on a copy in your workspace, never on the operator's original path.
2. Hash before you start and again when you finish, and record both in a fact:
   `sha256sum evidence.E01 > evidence.E01.sha256` … `sha256sum -c evidence.E01.sha256`
3. Quote tool output verbatim in record_fact evidence: that is what lets a fact (and a finding through evidence_fact_ids) prove a goal.

## Windows event logs (EVTX)

- **Hunt with Sigma (Hayabusa, rules bundled)**: `hayabusa dfir-timeline -d ./evtx -o timeline.csv -w -q -U` (whole directory, UTC), `-f Security.evtx` for one file, `-C` to overwrite. Add `-m medium` to drop low/informational hits. Quick overview: `hayabusa computer-metrics -d ./evtx`, `hayabusa logon-summary -d ./evtx -o logons` (writes two CSVs), `hayabusa search -d ./evtx -k mimikatz`. Hayabusa can also read EVTX inside an image: `-f image.E01 --e01`. Do not run `update-rules` (no network; rules stay at the shipped release).
- **Raw records as JSON**: `evtx_dump -o jsonl Security.evtx > security.jsonl`, then filter with jq, e.g. logons by account:
  `jq -c 'select(.Event.System.EventID==4624) | {t:.Event.System.TimeCreated["#attributes"].SystemTime, user:.Event.EventData.TargetUserName, ip:.Event.EventData.IpAddress, type:.Event.EventData.LogonType}' security.jsonl`
- Useful IDs: 4624/4625 logon ok/fail, 4672 special privileges, 4688 process creation, 4698/4702 scheduled task created/updated, 4720 account created, 4732 added to group, 7045 service installed, 1102 audit log cleared; Sysmon 1 process, 3 network, 11 file create, 13 registry set.
- From Python: `from Evtx.Evtx import Evtx`.

## Disk images and file systems (Sleuth Kit, libewf)

- E01: `ewfinfo image.E01`, `ewfverify image.E01` (integrity), mount-free access works directly with Sleuth Kit on E01.
- Partitions: `mmls image.E01`. Files: `fls -r -o <sector-offset> image.E01`. Extract by inode: `icat -o <offset> image.E01 <inode> > file.bin`.
- Timeline: `fls -r -m / -o <offset> image.E01 > body.txt` then `mactime -b body.txt -d -z UTC > timeline.csv` (narrow with a date range: `mactime -b body.txt -d -z UTC 2026-11-01..2026-11-15`).

## Registry hives

- RegRipper: `regripper -r NTUSER.DAT -a` (all plugins for that hive) or `-p <plugin>`; `regripper -l` lists plugins.
- Python: `from regipy.registry import RegistryHive`; `regipy-dump SYSTEM` / `regipy-plugins-run SOFTWARE -o out.json` for persistence keys, services, run keys.

## Memory images (Volatility 3)

- `vol -f mem.raw windows.info`, `windows.pslist`, `windows.pstree`, `windows.cmdline`, `windows.netscan`, `windows.malfind`, `windows.svcscan`.
- Symbol packs are **not** bundled; without network, Windows plugins that need symbols fail. Say so in a fact and ask the operator (ask_case_question) for a symbol pack or a profile rather than guessing.

## Malware triage

- YARA: `yara -r -s rules.yar ./suspect/` (`-s` prints matching strings: quote them). Python: `import yara`.
- PE: `python3 -c 'import pefile,sys; p=pefile.PE(sys.argv[1]); print(p.FILE_HEADER.TimeDateStamp); [print(e.dll, [i.name for i in e.imports]) for e in p.DIRECTORY_ENTRY_IMPORT]' sample.exe`.
- Office documents: `olevba doc.docm` (macros and IOCs), `oleid doc.doc`, `mraptor doc.xlsm`, `msodde doc.docx`.
- Metadata and type: `exiftool file`, `file file`. Fuzzy hashes: `ssdeep -b file`. Archives: `7z l`, `7z x -p<password>`.
- Never execute a sample.

## Network captures

- `tshark -r capture.pcap -q -z conv,tcp` (conversations), `-z http,tree`, `-Y 'dns' -T fields -e frame.time -e ip.src -e dns.qry.name`, `-Y 'tls.handshake.extensions_server_name' -T fields -e tls.handshake.extensions_server_name`. Files only: live capture is not available.

## Microsoft 365 (insider exfiltration, BEC)

- Start with `list_accesses` to see which client accesses this task may use. Collect with `m365_collect` (only the custodians and dates the operator authorized; Entra sign-ins only go back 30 days, so collect them first), poll `m365_collection_status`, then work on the files at the returned `path`: one JSON record per line, `manifest.json` per source, `sha256sum -c SHA256SUMS` before and after you work. A source with status `forbidden` means the app lacks that permission or licence: say so, never conclude "nothing happened".
- Audit records: `jq -r 'select(.operation|test("FileDownloaded|FileSyncDownloadedFull|FileAccessed")) | [.createdDateTime,.operation,.objectId,.clientIp] | @tsv' audit.jsonl`. Workload detail (user agent, site URL, sharing target) is in `.auditData`.
- Exfiltration signals: daily volume of `FileDownloaded` / `FileSyncDownloadedFull` against the custodian's own baseline; `AnonymousLinkCreated`, `SharingInvitationCreated` or `SharingSet` towards external domains; mail sent to personal domains with large `size` (message_trace.jsonl, metadata only); `New-InboxRule` / `Set-InboxRule` / `UpdateInboxRules` or `Set-Mailbox` forwarding (cross-check inbox_rules.jsonl); sign-ins from unmanaged devices, new countries or personal IPs just before a download burst.
- Build one UTC timeline across sources (sign-in → download/sync → share/send) and count against a denominator (e.g. "1,240 of the 1,300 files of the Sales site downloaded in 2 days, against a 30-day median of 12 per day").
- Mail and file content are never collected. If content is needed, ask with `request_access` and say why.

## Register what you learn

- Hosts and accounts you identify → insert_assets (type host / account).
- Observations → record_fact with source tool_output and the output lines quoted verbatim.
- Confirmed malicious activity → report_finding with evidence_fact_ids.
