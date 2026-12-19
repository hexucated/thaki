# Thaki ذكي

**DFIR parser and collectors for AI coding assistants.**

Claude Code, Codex, Cursor, Copilot, Gemini CLI and similar tools run commands, edit files and call MCP servers on a user's machine. They also record much of it. Thaki collects those records with KAPE or UAC and turns them into one UTC timeline: what was asked, what the agent ran, what came back, and which MCP servers were involved.

*Thaki* (ذكي) is Arabic for "smart".

![Thaki report](docs/report.png)

- Reads evidence from **Windows, macOS and Linux**, and runs on all three
- One Python file, works offline, never writes to the evidence
- Secrets are replaced by hash tags in the output by default
- 141 artifact types documented with their forensic value in [ARTIFACTS.md](ARTIFACTS.md)

## Contents

[Installation](#installation) · [Quick start](#quick-start) · [Collect with UAC](#collect-with-uac-linux-and-macos) · [Collect with KAPE](#collect-with-kape-windows) · [Disk images](#disk-images) · [Output](#output) · [Reading the results](#reading-the-results) · [Supported tools](#supported-tools) · [Limits](#limits)

## Installation

You need Python 3.9 or later on the analysis machine. Nothing is installed on the suspect host.

**Linux and macOS**

```bash
git clone https://github.com/hexucated/thaki.git
cd thaki
python3 -m venv .venv
.venv/bin/pip install ".[full]"
.venv/bin/thaki --version
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/hexucated/thaki.git
cd thaki
py -m venv .venv
.venv\Scripts\pip install ".[full]"
.venv\Scripts\thaki --version
```

**Offline or without installing:** copy `thaki.py` and run `python3 thaki.py`. It needs only the standard library. Two optional packages add to it:

| Package | Without it |
|---|---|
| `zstandard` | Compressed Codex transcripts and large OpenClaw records are skipped and noted in `errors.csv`, unless a `zstd` program or Python 3.14 is available |
| `PyYAML` | YAML settings (Goose, Continue) are read by a simpler built-in reader |

The examples below use `python3 thaki.py`. If you installed it, use `thaki` instead.

## Quick start

```bash
# a UAC archive
python3 thaki.py parse -i uac-host-linux-20261218.tar.gz -o case01

# a KAPE output folder, from a machine on Riyadh time
python3 thaki.py parse -i D:\kape_out -o case02 --log-tz +03:00

# one user's profile on a live machine
python3 thaki.py parse -i /home/alice -o case03
```

Open `case01/report.html` first, then `case01/errors.csv`, which lists gaps in the evidence. Use a new output folder for each run.

| Input | Supported |
|---|---|
| UAC archive (`.tar.gz`) or folder | Yes |
| KAPE output folder or `.zip` | Yes |
| Mounted disk image, or any folder | Yes |
| Live user profile | Yes |
| Unmounted disk image (`.E01`, `.dd`, `.vhdx`, `.vmdk`...) | Mount it first: see [Disk images](#disk-images) |
| Memory image | No |

<details>
<summary><b>All options</b></summary>

| Option | Meaning |
|---|---|
| `-i`, `--input` | One or more inputs |
| `-o`, `--out` | Output folder |
| `--log-tz +03:00` | UTC offset of the **suspect** machine. Editor logs use local time |
| `--since`, `--until` | Keep only events in this UTC range |
| `--host`, `--user` | Set the host or user name on every record |
| `--no-redact` | Show secret values in full |
| `--no-leads` | Skip the pattern-based leads |
| `--no-hash` | Skip SHA-256 of source files |
| `--no-html` | Skip `report.html` |
| `--all-logs`, `--log-cap N` | Keep every log line; change the limit per log file |
| `--max-file MB` | Skip files larger than this |
| `--max-text N`, `--csv-text N` | Text kept per event, and per CSV cell |

`python3 thaki.py catalog --format md|csv|json` prints the artifact list.
</details>

## Collect with UAC (Linux and macOS)

Built for [UAC](https://github.com/tclahr/uac) 3.5.0.

```bash
# run from the folder that contains thaki/
git clone https://github.com/tclahr/uac.git
cp -r thaki/collectors/uac/* uac/
cd uac
./uac --validate-profile profiles/thaki.yaml
mkdir -p /mnt/usb/output
```

```bash
# AI artifacts only: fastest
sudo ./uac -a files/applications/ai_tools/thaki_ai_assistants.yaml,files/applications/ai_tools/thaki_ai_project_files.yaml /mnt/usb/output

# AI artifacts plus processes, network, shell history and SSH
sudo ./uac -p thaki /mnt/usb/output
```

- Run as root, or you miss other users' data.
- Run it from inside the `uac` folder with paths that start with `files/`. A `~` after the comma in `-a` is not expanded by the shell, and UAC then reports that the artifact does not exist.
- The `thaki` profile reads details of every process, which can take many minutes.
- Don't close the AI tools first. Closing them can change their databases.

| File | Collects |
|---|---|
| `thaki_ai_assistants.yaml` | Transcripts, databases with `-wal`, settings, MCP configuration and logs |
| `thaki_ai_project_files.yaml` | Files in source folders: `CLAUDE.md`, `.mcp.json`, Aider and Crush history |
| `thaki_ai_credentials.yaml` | Live tokens. Off by default: use only when authorised |

## Collect with KAPE (Windows)

Copy `collectors\kape\Targets\Thaki` into `KAPE\Targets\`, then run as administrator:

```
kape.exe --tsource C: --tdest D:\kape_out --target Thaki_AICodeAssistants
```

| Target | Collects |
|---|---|
| `Thaki_AICodeAssistants` | Main target. Needs no other targets |
| `Thaki_AIProjectFiles` | Files in source folders. Slow: walks whole profiles |
| `Thaki_AICredentials` | Live tokens. Use only when authorised |
| `Thaki_All` | All three |

> The KAPE targets have been tested by simulating the path matching, not yet with KAPE itself. Try them on a test machine before casework.

KAPE and UAC ship some AI targets of their own. These can run beside them.

## Disk images

Thaki reads files, not images. Mount the image **read-only** and give Thaki the mount point. If you pass it an image by mistake, it stops and says so.

**Raw image on Linux**

```bash
fdisk -l image.dd                                   # find the start sector of the partition, e.g. 2048
sudo mkdir -p /mnt/image
sudo mount -o ro,loop,noload,offset=$((2048*512)) image.dd /mnt/image
sudo python3 thaki.py parse -i /mnt/image -o case01 --host SUSPECT-PC
sudo umount /mnt/image
```

`noload` is for ext4 and stops the journal from being replayed. For XFS use `norecovery`; for NTFS leave it out.

**E01 on Linux** (SIFT includes `ewfmount`)

```bash
sudo mkdir -p /mnt/ewf
sudo ewfmount image.E01 /mnt/ewf                    # then mount /mnt/ewf/ewf1 as above
```

**Windows:** mount the image with Arsenal Image Mounter or FTK Imager, then use the drive letter:

```powershell
python thaki.py parse -i E:\ -o case01 --host SUSPECT-PC
```

For a large image it can be quicker to collect from the mount first: `./uac -p thaki -a \!live_response/\* -m /mnt/image -s linux output/`, or KAPE with `--tsource E:`.

Agents used inside **WSL** are in a separate disk file, `ext4.vhdx`, in the user's `AppData\Local`. Mount that as well. Encrypted volumes (BitLocker, LUKS, FileVault) must be unlocked first.

## Output

| File | Use it for |
|---|---|
| `report.html` | First look: tools found, leads, MCP servers, activity with a filter |
| `timeline.csv`, `timeline.jsonl` | Full timeline. The CSV has the `datetime`, `timestamp_desc` and `message` columns that Timesketch expects |
| `commands.csv` | Every command, whether the agent or the user ran it, exit code and output |
| `prompts.csv` | What was asked, and through which entry point |
| `mcp_servers.csv`, `mcp_activity.csv` | Configured MCP servers; calls, results and server logs |
| `sessions.csv`, `files_touched.csv` | One row per session; files read, written or snapshotted |
| `config.csv`, `credentials.csv` | Approval modes, hooks, endpoints, accounts; where tokens are stored, never the values |
| `leads.csv` | Pattern matches to start from, such as downloads piped to a shell, persistence, prompt injection or missing transcripts |
| `inventory.csv` | Every artifact with SHA-256, size, time and forensic value |
| `errors.csv` | Damaged files, missing `-wal` files and limits reached |
| `thaki.sqlite` | All of it, for SQL |

```bash
sqlite3 case01/thaki.sqlite "SELECT ts, tool, user, message FROM events WHERE event_type='command_exec' AND actor='agent' ORDER BY ts"
```

## Reading the results

- **Check `ts_quality` before trusting a time.** `record` is the tool's own timestamp, `file-mtime` means the record had none, and `session-start` means only the start of the conversation is known.
- **`actor=user` does not prove a person typed it.** Check `origin` for `sdk`, `exec`, `scheduled` or `subagent`.
- **A missing transcript is a lead, not proof of deletion.** Tools expire old sessions (Claude Code after 30 days by default), and collections miss files.
- **Leads are not verdicts.** Normal development work triggers some of them.
- **`corroborated_by`** lists other files that hold the same fact.
- CSV cells that start with `=`, `+`, `-` or `@` get a leading apostrophe, so evidence text cannot run as a spreadsheet formula. The JSONL keeps the stored text.

**Treat collections and output as sensitive.** They contain prompts, source code and command output. Some databases hold tokens even when the credential target is off, and redaction works by pattern, so it can miss a secret.

## Supported tools

As of December 2026:

| How it was checked | Tools |
|---|---|
| Files written by the real program | Claude Code 2.1.352, Codex 0.179.0, Gemini CLI 0.74.1, Qwen Code 0.30.6, Copilot CLI 1.0.128, OpenCode 1.19.6, Crush 1.1.0, OpenClaw 2026.12.15 |
| Vendor source code, with constructed test data | Warp, VS Code Copilot Chat |
| Public documentation, with constructed test data | Cursor, Cline, Claude Desktop MCP logs, Goose, Aider |
| Shared or generic reader, not tested on real files | Roo Code, Kilo Code, Continue, Amp, Kiro, Factory Droid, Kimi, Pi, Hermes, Zed, LM Studio, Ollama |
| Listed, not decoded | Windsurf / Devin Desktop conversations (encrypted), Antigravity protobuf, JetBrains AI, Trae chats |

Storage formats change often. Confirm key findings in the original record, using `source_file` and `source_record`.

## Limits

- Deleted SQLite rows are not carved. Use a WAL or freelist carver as well.
- No memory images and no network captures.
- Vendor-side logs (Claude, OpenAI, GitHub or Cursor admin audit exports) are out of scope, but worth requesting.
- Environment variables such as `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME` and `OPENCLAW_STATE_DIR` can move data out of the default folders that the collectors look in.

## Contributing and licence

See [CONTRIBUTING.md](CONTRIBUTING.md). Never attach real evidence to an issue.

[Apache License 2.0](LICENSE). Use Thaki only on systems you are authorised to examine.
