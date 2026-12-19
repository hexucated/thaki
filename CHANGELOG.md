# Changelog

## 1.1.0 - 2026-12-19
- Disk and memory images are detected and refused with mounting instructions. Before this, a raw image could be reported as having no artifacts.
- Added packaging, automated tests and collector checks.

## 1.0.1 - 2026-12-18
- Fixed: on Windows, every SQLite database after the first one failed with `FileExistsError`. Reports made with 1.0.0 on Windows are incomplete: parse the evidence again.
- Windows paths over 260 characters are handled.
- Files whose names differ only in case no longer overwrite each other when an archive is unpacked.

## 1.0.0 - 2026-12-18
- First version: parser, artifact catalogue, KAPE targets and UAC artifacts.
