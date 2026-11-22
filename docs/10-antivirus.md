# Antivirus (ClamAV) scan - status as of 2026-11-02 (beta 8 work, no installer yet)

## Goal (user)
Scan evidence inside HFS and flag malware (red) so the examiner knows exporting/opening a file may cause problems.
Warn, never block (evidence must stay exportable). A "Clean" verdict is not proof of safety.

## Done in source
- `hfs-case/src/av.rs`: clamd client (PING, VERSION, INSTREAM over TCP, files streamed from the evidence, nothing written
  to disk so Defender has nothing to quarantine), engine launcher (uses a clamd already on 127.0.0.1:3310, else starts
  `clamd` from the `av` folder with a generated config on a free local port, stops it afterwards), job `scan_volumes`
  (cancellable, files > 100 MB recorded as Skipped), result storage.
- Case schema **v17** (`av_results`, `av_runs`, view `av_findings`) with the 16 -> 17 migration step in `lib.rs`
  (the step list there is hard-coded: remember to add one whenever the schema version goes up; the old-version tests
  also drop the newest tables by hand and count migrate log lines).
- GUI: Process > "Antivirus scan (ClamAV)" (current volume) (`Job::AvScan`); infected files are bold bright red with a
  `[MALWARE]` prefix in the File System lists, signature name on hover (`data::FileRow.av/av_sig`, const `MALWARE` in `app.rs`).
- Tests: protocol client against a stand-in clamd (EICAR over several chunks), verdict storage, migrations. Workspace tests pass.

## Where ClamAV must be
- `av\clamd.exe` beside HFS or in the tools folder (`HFS_AV` overrides); definitions in `%APPDATA%\hfs\av\db` (`HFS_AV_DB`).
- Not installed on the dev machine: **never run against the real clamd yet** (config keys follow its docs, untested).

## Export warning (done 2026-11-03, in source, not screenshot-checked)
- `hfs-case/src/export.rs`: `Flagged::{Include, LeaveOut}` in `ExportOptions`, `av_preview()` (read-only count of flagged and
  unscanned files under the chosen paths), manifest column "Antivirus" (`Infected: sig` / Clean / Skipped / Error / Not scanned),
  status "left out (malware)", audit log line counts copied/left-out flagged files. CLI: `hfs case export ... --leave-out-malware`.
- GUI: pressing Start in the Export dialog opens a "Malware warning" step when files are flagged, or when the volume was only
  partly scanned ("not scanned does not mean clean"): export anyway / leave out / Back. A selection with no verdicts at all
  starts without nagging. Test: `antivirus_verdicts_are_stored_listed_and_removed_with_the_files` covers `av_preview`.
- Still open here: password-protected "infected" archive option (needs an encrypting zip writer), and the same warning for
  "Send to" / open-with on a flagged file.

## Not done (next, in this order)
2. ~~Triage finding~~ done 2026-11-04 (`triage.rs`: High per infected file from `av_findings`, Info if the volume was never scanned; compiles, not run on a case with real hits, no dedicated test). Still open: "AV: infected" filter / list.
3. Scan a folder, selected files, carved files (volumes only for now); confirm before opening/"Send to" on a flagged file.
**2026-11-04 progress (steps 4+5 partly done):** `installer\stage-clamav.ps1` (official 1.5.4 zip, SHA-256 checked, no pdb/lib/manual, `certs` folder is required by freshclam) -> `stage\av` (72 MB), optional "Antivirus" component in `hfs.iss`, `build.ps1` stages it (installer NOT rebuilt yet). `av::update_definitions` (freshclam with a config HFS writes), `hfs av [status|update]`, File > "Update antivirus definitions" (`Job::AvUpdate`, GUI not screenshot-checked). **Real engine verified:** definitions downloaded, clamd starts from the staged folder, `cargo test -p hfs-case real_clamd -- --ignored` (needs `HFS_AV`) detects EICAR and passes clean data. Lesson: EICAR is anchored at offset 0, padding in front hides it. Still open in 4/5: stale-definitions warning and recording the definition version beyond clamd's version line, offline .cvd import, build + install-test the installer.

4. (original plan) "Update AV definitions" button + script (freshclam with a config HFS writes; offline import of main/daily/bytecode .cvd;
   warn on stale definitions; record the definition version).
5. Installer: bundle the ClamAV engine (GPL: ship license text + source pointer; run as separate process), fetch definitions
   post-install if online. Not bundling definitions (large, stale within days).
6. YARA scan as an optional lighter alternative.

## Other changes made the same session
- Artifacts tab: double-click / right-click "Go to file in File System" (and "Go to source file"); `artifacts_ui.rs`, `app.rs`.
- Signature check: `.rsrc` accepts any content; unrecognised content under `/WinSxS/` or `/Servicing/` is Unknown, not MISMATCH
  (`ScanItem.path` added so the classifier sees the path). Needs a signature rescan to take effect.
- Open question from the user, not reproduced: Tool Results `00-triage-summary.csv` shows no rows (parser proven fine on the
  same format; need what the user sees: headers only / blank / "Reading...").
- Defender quarantined `_work\laptop_carved\1299726336.dll` as a trojan: carved evidence, left quarantined. Avoid broad
  recursive greps over `msp\_work` (they read carved malware).
