# Thaki ذكي

AI coding assistants now run commands on people's machines all day. Claude Code, Codex, Cursor, Copilot and the rest open shells, edit files and talk to MCP servers, and most of the time nobody is reading along.

So when something goes wrong on one of those machines, the question changes. It's no longer only "what did the user do?" It's also "what did the agent do, and who asked it to?"

The good news is that these tools keep a lot of notes. The bad news is that the notes are scattered across JSONL files, SQLite databases and log folders, and every tool does it its own way. Thaki collects them and puts them on one timeline.

*Thaki* (ذكي) means "smart" in Arabic.

![Thaki report](docs/report.png)

## What you get out of it

Point it at a triage collection and it gives you the prompts, the commands that followed, their output, the files that changed and the MCP servers that were involved, all in UTC. There's an HTML report for a first look, CSV files for digging, and a SQLite file if you'd rather write queries.

It's one Python file. It works offline, never writes to the evidence, and masks the secrets it recognises, because these transcripts are full of them.

## Things I learned building it

A few of these surprised me, and they're the reason Thaki has its own collectors:

- **The interesting data is often in the `-wal` file.** A fresh Codex database was 4 KB. The `-wal` beside it was 675 KB and held practically everything. Collect only the `.sqlite` and you get an empty shell.
- **OpenClaw no longer writes JSONL transcripts.** Everything moved into SQLite, so a collection that looks for `*.jsonl` comes back with nothing.
- **Claude Code's MCP logs aren't in `.claude`.** They're in the cache folder, which is easy to miss.
- **Warp records who ran each command**, the agent or the person. Very few tools make it that easy.
- **Deleted doesn't always mean gone.** Older OpenClaw builds only rename a deleted session, and Gemini keeps the turns you rewind.

The full list of 141 artifact types, with what each one is good for, is in [ARTIFACTS.md](ARTIFACTS.md).

## Getting it running

You need Python 3.9 or newer on your analysis machine. Nothing gets installed on the suspect one.

```bash
git clone https://github.com/hexucated/thaki.git
cd thaki
python3 -m venv .venv
.venv/bin/pip install ".[full]"
.venv/bin/thaki --version
```

On Windows it's the same idea:

```powershell
git clone https://github.com/hexucated/thaki.git
cd thaki
py -m venv .venv
.venv\Scripts\pip install ".[full]"
.venv\Scripts\thaki --version
```

No internet in the lab? Copy `thaki.py` across and run it with `python3 thaki.py`. It works without any packages. You'd only miss out on compressed transcripts (`zstandard`) and some of the finer YAML parsing (`PyYAML`).

## Using it

```bash
python3 thaki.py parse -i uac-host-linux-20261218.tar.gz -o case01
```

That's most of it. The input can be a UAC archive, a KAPE folder, a mounted image, or someone's home folder.

I start with `report.html`, then go straight to `errors.csv`. The second one matters more than it sounds: it tells you what Thaki *couldn't* read, and a gap you don't know about is worse than a gap you do.

If the suspect machine wasn't on UTC, pass its offset with `--log-tz +03:00`. Editors like VS Code and Cursor write their logs in local time.

<details>
<summary>The other options</summary>

| Option | What it does |
|---|---|
| `--since`, `--until` | Keeps only a UTC time range |
| `--host`, `--user` | Sets the host or user name on every record |
| `--no-redact` | Shows secrets in full |
| `--no-leads` | Turns off the pattern-based leads |
| `--no-hash`, `--no-html` | Skips SHA-256 hashing, or the HTML report |
| `--all-logs`, `--log-cap N` | Keeps every log line, or changes the limit per file |
| `--max-file MB` | Skips very large files |
| `--max-text N`, `--csv-text N` | How much text to keep per event, or per CSV cell |

`python3 thaki.py catalog --format md` prints the artifact list (`csv` and `json` work too).
</details>

## Collecting from Linux and macOS

Thaki comes with artifact files for [UAC](https://github.com/tclahr/uac), built against version 3.5.0. From the folder that holds `thaki/`:

```bash
git clone https://github.com/tclahr/uac.git
cp -r thaki/collectors/uac/* uac/
cd uac
mkdir -p /mnt/usb/output
sudo ./uac -a files/applications/ai_tools/thaki_ai_assistants.yaml,files/applications/ai_tools/thaki_ai_project_files.yaml /mnt/usb/output
```

That grabs just the AI data. For processes, network and shell history as well, there's a full profile:

```bash
sudo ./uac -p thaki /mnt/usb/output
```

The full profile is slower than it looks. On my SIFT box, reading the details of every process took 12 minutes on its own, so don't assume it has frozen.

Two habits worth keeping: run it as root, or you'll only see your own user's history, and leave the AI tools open, because closing them can change the databases you came for.

## Collecting from Windows

Drop `collectors\kape\Targets\Thaki` into KAPE's `Targets` folder and run:

```
kape.exe --tsource C: --tdest D:\kape_out --target Thaki_AICodeAssistants
```

`Thaki_AIProjectFiles` also searches source folders for things like `CLAUDE.md` and `.mcp.json`. It's slow, because it walks whole profiles. `Thaki_All` runs everything, including the credentials target described below.

To be upfront: I've checked these targets by simulating KAPE's path matching, not by running KAPE itself. Try them on a test machine first, and tell me if something doesn't land.

## About credentials

Files that exist only to hold tokens are kept in a separate target and a separate UAC file, and the normal collection skips them. Take them only if you're authorised to.

Even then, treat every collection as sensitive. Some of the main databases hold tokens too, and masking works by pattern, so one can slip through.

## Disk images

Thaki reads files rather than images, so mount the image read-only first:

```bash
fdisk -l image.dd      # find where the partition starts, 2048 here
sudo mkdir -p /mnt/image
sudo mount -o ro,loop,noload,offset=$((2048*512)) image.dd /mnt/image
sudo python3 thaki.py parse -i /mnt/image -o case01 --host SUSPECT-PC
```

`noload` is for ext4. Use `norecovery` on XFS and leave it out for NTFS. For an E01, run `ewfmount` first. On Windows, Arsenal Image Mounter or FTK Imager will give you a drive letter to point at.

Hand it an unmounted image by mistake and it will stop and say so. An early version answered "no artifacts found", which is a dangerous thing to tell an examiner.

If the user works in WSL, their agents live in a separate `ext4.vhdx` under `AppData\Local`. Mount that one too.

## What's in the output folder

| File | Why you'd open it |
|---|---|
| `report.html` | The overview |
| `timeline.csv`, `timeline.jsonl` | Everything in order, with the column names Timesketch expects |
| `commands.csv` | What ran, whether the agent or the user ran it, and what came back |
| `prompts.csv` | What was asked |
| `mcp_servers.csv`, `mcp_activity.csv` | Which MCP servers were set up, and what they were asked to do |
| `sessions.csv`, `files_touched.csv` | One line per conversation, and the files involved |
| `leads.csv` | Places to start looking |
| `config.csv`, `credentials.csv` | Approval settings, hooks and endpoints, and where tokens are stored |
| `inventory.csv` | Every file with its SHA-256 |
| `errors.csv` | What couldn't be read |
| `thaki.sqlite` | All of it, ready for SQL |

## Before you write it in a report

**"User" doesn't always mean a person.** A script can send a prompt as the user. The `origin` column shows when it came from an SDK, a scheduled job or a sub-agent.

**A missing transcript isn't proof that someone deleted it.** Claude Code clears out sessions after 30 days by default, and collections miss things.

**Not every time is equally good.** `ts_quality` says whether it came from the record itself or only from the file's modified date.

**Leads are only leads.** Plenty of normal development work looks suspicious out of context.

And go back to the original record before you rely on anything important. Every row says which file and which line or table it came from.

## How much of this is tested

These formats change constantly, so here's where things stood in December 2026:

| | |
|---|---|
| **Tested on files the real program wrote** | Claude Code 2.1.352, Codex 0.179.0, Gemini CLI 0.74.1, Qwen Code 0.30.6, Copilot CLI 1.0.128, OpenCode 1.19.6, Crush 1.1.0, OpenClaw 2026.12.15 |
| **Built from the vendor's source code, tested on made-up data** | Warp, VS Code Copilot Chat |
| **Built from public documentation, tested on made-up data** | Cursor, Cline, Claude Desktop MCP logs, Goose, Aider |
| **Should work, but not tried on real files** | Roo Code, Kilo Code, Continue, Amp, Kiro, Factory Droid, Kimi, Pi, Hermes, Zed, LM Studio, Ollama |
| **Found and listed, but not readable** | Windsurf / Devin Desktop chats (encrypted), Antigravity protobuf files, JetBrains AI, Trae chats |

## What it doesn't do

It doesn't recover deleted SQLite rows, read memory images or look at network captures. It also can't see the vendor's side, so ask for the Claude, OpenAI, GitHub or Cursor audit logs if you can get them.

People can also move these folders with settings like `CLAUDE_CONFIG_DIR` or `CODEX_HOME`. If a tool should be there and isn't, check that before deciding it was never used.

## Help out

If a tool you use is missing, or a new version broke something, open an issue. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add an artifact. Please don't attach real evidence. A small fake example is perfect.

Released under the [Apache License 2.0](LICENSE). Only use it on systems you're allowed to examine.

hexu ([@hexucated](https://x.com/hexucated))
