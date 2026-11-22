# Discovery notes: Forensic Explorer clean-room project

Approach: clean-room, behavioral. REA/Ghidra are used to learn *what* the program does
(features, formats, script API surface). The Rust code is written from these specs, not from decompiled code.

## Toolchain
- Rust 1.99.1 stable (msvc), `%USERPROFILE%\.cargo\bin`; MSVC Build Tools present.
- Ghidra 12.1.4: `Z:\Users\rjpea\Downloads\ghidra_12.1.4_PUBLIC` (Java: Temurin 25 on PATH).
- Python 3.14.7.

## Target
`C:\Program Files\GetData\Forensic Explorer v5` (v5.2.2.9526), Delphi app.
- `ForensicExplorer.exe` 96 MB main app; `dtengine64.dll` 7.8 MB engine; `FEX Imager.exe` imager.
- Bundled libs: libaff4, 7z, libcaes (BitLocker), sqlite3, NuixFileSafe, ClamAV, LibAV, aplib, snappy, zlib, bzip2.
- Docs: User Guide PDF (12 MB), `Delphi Basics/` (Pascal reference).
- Resources zip: ~400 stock Pascal scripts, 185 filters, 314 report templates, startup layouts.
  Extracted (English scripts + startup) to `_work/resources/` (not for redistribution).

## Scripting language (Pascal, Delphi-flavoured)
346 `.pas` files. Header tags `{!NAME: ...}`, `{!AUTHOR: ...}`. Script = Pascal `unit` with
`interface/uses/implementation` and a main `begin ... end.`

Script folders (file counts): Artifacts 80, Quick_Reference 94, Common 61, File_System 57,
RamDisk 15, Bookmarks 10, Registry 5, Triage 5, Excel 4, Backup 3, Keyword_Search 3, Scripts 3,
Evidence 2, Reference_Library 2, Email 1, Live_Boot 1.

### Units imported (scripts using each)
DataStorage 272, SysUtils 261, GUI 239, Common 220, DataEntry 210, Classes 204, Graphics 177,
Math 145, Modules 130, RegEx 86, Columns 63, PropertyList 51, Clipbrd 50, DateUtils 45,
Variants 43, DataStreams 36, DIRegEx 28, Contnrs 19, NoteEntry 11, SQLite3 10, ByteStream 9,
Container 6, CasesDefs 4, RawRegistry 4, ESE 3.

FE-specific units to map to Python modules: `DataStorage`, `DataEntry`, `Modules`, `GUI`, `Common`,
`Columns`, `PropertyList`, `DataStreams`, `DIRegEx`, `NoteEntry`, `RawRegistry`, `ESE`, `SQLite3`, `CasesDefs`.
The rest are standard Delphi RTL.

### Most-used FE types (mentions across scripts)
- Evidence/data: `TEntry` 1136, `TEntryReader` 239, `TDatastore` 406, `TDataStoreField` 374,
  `TColumnDataStoreField` 88, `TFileTypeInformation` 101, `TArtifactItem` 48
- Plumbing: `TGDModule` 154, `TPropertyNode` 370, `TColumnViewer` 99, `TResultsForm` 332, `TGDToolBar` 69
- GUI: `TScriptForm` 1079, `TGUIControl` 1352, `TGUIButton`, `TGUICheckbox`, `TGUIPanel`, `TGUIGroupBox`,
  `TGUIEditBox`, `TGUIForm`, `TGUILabel`, `TGUIRadioButton`, `TGUITabControl`, `TGUIMemoBox`, `TGUIComboBox`
- Data: `TSQLite3Statement`, `TSQL_Table`, `TSQL_TABLE_ARRAY`, `TMyRegistry`, `TRegSearchResultKey/Value`, `TControlSetInfo`

### Most-used FE API calls (non-RTL)
`ConsoleLog`, `GetDataStore`, `GetTable`, `NewForm/NewButton/NewLabel/NewCheckBox/NewPanel/NewGroupBox/NewEditBox/NewRadioButton/NewMemoBox/NewTabEmpty`,
`AddDropMenu`, `AddButton`, `TestForDoProcess`, `DoProcess`, `StartingSummary`, `ProcessCol`,
`FindBookmarkByName`, `NewBookmark`, `ModuleByName`, `OnStartup`, `Opendata`, `AddMetaDataField`,
`GetFirstNodeByName`, `AddKey`, `RegexMatch`, `HASH`.

## Python scripting design (initial idea)
Expose the engine to Python (PyO3) with modules mirroring the units: `hfs.datastore`, `hfs.entry`,
`hfs.modules`, `hfs.gui`, `hfs.registry`, `hfs.sqlite`. A Pascal-to-Python shim layer is a later, optional step.

## Next
1. Read the User Guide to build the feature spec (evidence types, views, processing modules, reporting).
2. REA pass on `dtengine64.dll` / `ForensicExplorer.exe`: export surface, supported formats, module map.
3. Rust workspace skeleton (`engine` lib, `cli`, Python bridge) once the spec is agreed.

## REA pass 1: dtengine64.dll (2026-10-17)
Evidence: `ev_6c01cd5ed69b1dbb79e0f5b3dd273d0bcb53815a1940a17f06e21a1f435c9f38` (inspect_pe_resources). SHA-256 `1a3f3cf9...792089f`, PE32+ x86_64, 7,781,856 bytes.
- **Observed:** VERSION resource says `dten600.dll`, "dtSearch Text Retrieval Engine" 7.89.8517.1, (c) 1991-2017 dtSearch Corp.
  So `dtengine64.dll` is the **third-party dtSearch engine**, not GetData code. It backs the Index Search module (guide ch.14).
- **Observed:** a COM TYPELIB (`dtengine`) exposing IServer, IndexJob, SearchJob, SearchResults, SearchFilter, WordListBuilder, FileConverter, IndexCache, Options.
- **Decision:** do not reverse this DLL. Index Search will be re-implemented with Tantivy (Rust). Core FE logic lives in `ForensicExplorer.exe` (96 MB, Delphi).
- **Blocker:** REA's Ghidra provider is `not_configured` (`GHIDRA_INSTALL_DIR` is not set in the REA MCP server's environment). Deep analysis (procedures, strings, decompile) is unavailable until it is set and the client restarted. Ghidra dir is on Z:, `analyzeHeadless` was reported missing from the REA check because no dir was configured.
