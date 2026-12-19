#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 hexu (hexucated)
"""
Thaki - DFIR parser for local AI coding assistants and their MCP servers.

Reads a KAPE output folder, a UAC output folder or archive (.tar.gz/.zip), a mounted image or a live
profile, finds the artifacts each assistant leaves behind, and writes one normalised UTC timeline plus
focused tables (commands, MCP servers, MCP activity, sessions, leads, inventory with SHA-256).

  python3 thaki.py parse -i ./evidence -o ./case01
  python3 thaki.py catalog --format md > ARTIFACTS.md

Python 3.9+, standard library only. Optional: `zstandard` (or a `zstd` binary, or Python 3.14+) for
compressed Codex rollouts and OpenClaw rows; `PyYAML` for fuller YAML config parsing.

Evidence handling: source files are opened read-only. SQLite files are copied with their -wal/-journal to
a temp folder and only the copy is opened, because opening a database can modify it.
"""
import argparse, collections, csv, datetime as dt, hashlib, html, io, json, math, os, re, shutil
import sqlite3, subprocess, sys, tarfile, tempfile, zipfile

__version__ = "1.1.0"
UTC = dt.timezone.utc
csv.field_size_limit(1 << 28)

# ---------------------------------------------------------------------------
# ARTIFACT CATALOGUE - what each file is, which parser reads it, and why an examiner cares.
# First match wins. Paths are matched case-insensitively on forward-slash relative paths, so the same
# rules work on KAPE output, UAC output, mounted images and live profiles.
# (id, tool, category, path regex, parser, forensic value)
# ---------------------------------------------------------------------------
IDE = (r"(?:AppData/Roaming|Library/Application Support|\.config|data)/"
       r"(?P<app>Code|Code - Insiders|Code - OSS|VSCodium|Cursor|Windsurf[^/]*|Devin|Trae[^/]*|Kiro|Antigravity[^/]*)/")
SRV = r"\.(?P<srv>vscode-server|vscode-server-insiders|cursor-server|windsurf-server|devin-server)/data/"
USR = r"(?:" + IDE + r"|" + SRV + r")User/"
CLDT = (r"(?:AppData/Roaming/Claude|AppData/Local/Packages/Claude_[^/]+/LocalCache/Roaming/Claude|"
        r"Library/Application Support/Claude|\.config/Claude)/")
WARP = (r"(?:\.local/state/warp-(?:terminal|oss)[^/]*|AppData/Local/warp/Warp[^/]*/data|"
        r"Library/(?:Group Containers/2BBY89MBSN\.dev\.warp/Library/)?Application Support/dev\.warp\.Warp[^/]*)/")
CLINE = r"globalStorage/(?P<ext>saoudrizwan\.claude-dev|rooveterinaryinc\.roo-cline|kilocode\.kilo-code)/"
CLAW = r"\.(?:openclaw|clawdbot|moltbot|moldbot)[^/]*/"

CATALOG = [
 # --- Claude Code -----------------------------------------------------------------------------------
 ("claude.transcript", "Claude Code", "transcript", r"\.claude/projects/.+\.jsonl(?:\.superseded.*)?$", "claude_jsonl",
  "PRIMARY. Full session record: prompts, replies, every tool call with exact arguments, command output, cwd, git branch, CLI version, sub-agent runs. Proves what ran, where and when, and whether a person or an SDK/automation submitted the prompt."),
 ("claude.history", "Claude Code", "prompt-history", r"\.claude/history\.jsonl$", "claude_history",
  "Every interactively typed prompt with epoch-ms time, project and session ID. Outlives transcripts (which expire, 30 days by default), so it shows sessions whose transcript is gone. Not written by headless `claude -p` runs."),
 ("claude.mcplog", "Claude Code", "mcp-log", r"claude-cli-nodejs/.+/mcp-logs-[^/]+/.+\.(?:jsonl|txt|log)$", "claude_mcplog",
  "Per-server MCP connection log: start time, transport, server name/version, server stderr, crashes, linked to session ID and cwd. Lives in the cache directory, so collectors that only take ~/.claude miss it."),
 ("claude.state", "Claude Code", "config", r"\.claude\.json(?:\.backup.*)?$|\.claude/backups/\.claude\.json.*$", "claude_state",
  "Global state: first start time, signed-in account, every project directory used, trust decisions, per-project allowed tools, configured MCP servers. Backups give earlier versions of the same facts."),
 ("claude.settings", "Claude Code", "config", r"\.claude/(?:remote-)?settings(?:\.local)?\.json$|ClaudeCode/managed-(?:settings|mcp)\.json$|etc/claude-code/.+\.json$", "settings",
  "Permission allow/deny lists, default permission mode, environment overrides (e.g. ANTHROPIC_BASE_URL redirecting traffic) and hooks - commands run automatically on events, so a persistence location."),
 ("claude.cred", "Claude Code", "credential", r"\.claude/\.credentials\.json$", "credential",
  "OAuth tokens. Presence proves an authenticated install; treat as compromised if the host was. Values are never printed."),
 ("claude.filehist", "Claude Code", "file-snapshot", r"\.claude/file-history/.+", "snapshot",
  "Copies of files taken BEFORE the agent edited them, by session. Recovers originals and lets you diff what the agent changed."),
 ("claude.shellsnap", "Claude Code", "environment", r"\.claude/shell-snapshots/.+", "snapshot",
  "User's shell functions, aliases and PATH at session start. Can reveal malicious aliases the agent inherited."),
 ("claude.paste", "Claude Code", "prompt-history", r"\.claude/(?:paste-cache|image-cache)/.+", "snapshot",
  "Large text or images pasted into prompts - often the sensitive data that was shared with the model."),
 ("claude.tasks", "Claude Code", "session-state", r"\.claude/(?:todos|tasks|plans|sessions|session-env|ide|jobs)/.+", "snapshot",
  "Task lists, plans, live-session registry (PID, cwd) and IDE links. Shows intent and which editor was attached."),
 ("claude.debug", "Claude Code", "log", r"\.claude/(?:debug|logs)/.+", "textlog", "Debug output: API errors, hook runs, MCP start failures."),
 ("claude.plugins", "Claude Code", "extension", r"\.claude/plugins/[^/]+\.json$|\.claude/plugins/.+/(?:hooks|plugin|\.mcp)\.json$", "settings",
  "Installed plugins and marketplaces with sources. Plugins can ship hooks and MCP servers: a supply-chain entry point."),
 ("claude.instr", "Claude Code", "instructions", r"\.claude/(?:CLAUDE\.md$|(?:rules|skills|agents|commands|hooks|workflows|output-styles)/.+)", "instructions",
  "Standing instructions, skills, sub-agents and hook scripts loaded into sessions. Check for injected or malicious text."),
 ("claude.stats", "Claude Code", "telemetry", r"\.claude/(?:stats-cache\.json|statsig/.+|telemetry/.+)", "inventory", "Daily usage counters and device ID. Shows volume of use even after transcripts expire."),
 # --- Claude Desktop --------------------------------------------------------------------------------
 ("cdesk.mcplog", "Claude Desktop", "mcp-log", r"(?:Library/Logs/Claude|" + CLDT[:-1] + r"/logs)/mcp[^/]*\.log$", "desktop_mcplog",
  "Raw JSON-RPC between the app and each MCP server: tool name, arguments and results. Often the only record of what a local MCP server was asked to do."),
 ("cdesk.log", "Claude Desktop", "log", r"(?:Library/Logs/Claude|" + CLDT[:-1] + r"/logs)/.+\.log$", "textlog", "Application start/stop, updates, errors, account switches."),
 ("cdesk.config", "Claude Desktop", "mcp-config", CLDT + r"(?:claude_desktop_config|config|developer_settings)\.json$", "settings",
  "MCP servers the desktop app launches with the user's rights: command, arguments, environment."),
 ("cdesk.session", "Claude Desktop", "transcript", CLDT + r"(?:local-agent-mode-sessions|claude-code-sessions)/.+\.jsonl$", "claude_jsonl",
  "Transcripts of agent sessions started from the desktop app. Same evidential weight as Claude Code transcripts."),
 ("cdesk.sessmeta", "Claude Desktop", "session-state", CLDT + r"(?:local-agent-mode-sessions|claude-code-sessions)/.+\.json$", "inventory", "Session metadata: title, folders granted, model, created/last-active times."),
 ("cdesk.ext", "Claude Desktop", "extension", CLDT + r"(?:extensions-installations\.json|Claude Extensions(?: Settings)?/.+\.json)$", "settings", "Installed desktop extensions (packaged MCP servers) and their settings."),
 # --- OpenAI Codex ----------------------------------------------------------------------------------
 ("codex.rollout", "OpenAI Codex", "transcript", r"\.codex[^/]*/(?:sessions|archived_sessions)/.+\.jsonl(?:\.zst)?$", "codex_rollout",
  "PRIMARY. Full session: originator, CLI version, cwd, git details, sandbox and approval policy per turn, shell commands, output and exit codes, MCP calls. Older files may be compressed to .jsonl.zst."),
 ("codex.history", "OpenAI Codex", "prompt-history", r"\.codex[^/]*/history\.jsonl$", "codex_history", "Prompts typed in the TUI with session ID and epoch seconds. Survives rollout deletion."),
 ("codex.state", "OpenAI Codex", "database", r"\.codex[^/]*/(?:sqlite/)?state_\d+\.sqlite$", "codex_state",
  "Index of every thread: rollout path, cwd, first message, git origin, approval mode, creator account, archive time. A thread listed here with no rollout file points to deletion or an incomplete collection. Collect the -wal: recent data may exist only there."),
 ("codex.thist", "OpenAI Codex", "database", r"\.codex[^/]*/(?:sqlite/)?thread_history_\d+\.sqlite$", "codex_thread_history",
  "Second copy of turns, messages and commands. Corroborates the rollout and can replace it when the rollout is missing."),
 ("codex.logs", "OpenAI Codex", "log", r"\.codex[^/]*/(?:sqlite/)?logs_\d+\.sqlite$", "codex_logs", "Internal log rows tied to thread ID and process. Useful for network, auth and MCP errors."),
 ("codex.dbs", "OpenAI Codex", "database", r"\.codex[^/]*/.*(?:goals|memories|queue|turn_metadata|rollout_images)_\d+\.sqlite$|\.codex[^/]*/sqlite/.+\.db$", "generic_sqlite",
  "Goals, saved memories (can quote earlier sessions), queued prompts and pasted images."),
 ("codex.config", "OpenAI Codex", "config", r"\.codex[^/]*/(?:[^/]*config\.toml|hooks\.json|requirements\.toml)$|etc/codex/.+\.toml$", "settings",
  "Model provider, approval policy, sandbox mode, trusted projects, MCP servers, hooks. Shows whether safety controls were switched off."),
 ("codex.cred", "OpenAI Codex", "credential", r"\.codex[^/]*/(?:auth|gateway_oauth|\.credentials)\.json$", "credential", "API key or OAuth tokens. Presence proves an authenticated install."),
 ("codex.textlog", "OpenAI Codex", "log", r"\.codex[^/]*/log/.+", "textlog", "TUI and login logs."),
 ("codex.snap", "OpenAI Codex", "environment", r"\.codex[^/]*/shell_snapshots/.+", "snapshot", "Shell environment at session start."),
 ("codex.instr", "OpenAI Codex", "instructions", r"\.codex[^/]*/(?:AGENTS(?:\.override)?\.md$|(?:rules|prompts|agents|memories[^/]*)/.+|skills/(?!\.system/).+)", "instructions",
  "Standing instructions, approved-command rules, skills and memories. `rules/` lists commands allowed without asking."),
 ("codex.misc", "OpenAI Codex", "telemetry", r"\.codex[^/]*/(?:[^/]*\.jsonl|installation_id|version\.json|[^/]*import[^/]*\.json)$", "inventory", "Install ID, version, session index and imports from other agents."),
 # --- Gemini CLI / Antigravity ----------------------------------------------------------------------
 ("gemini.chat", "Gemini CLI", "transcript", r"\.gemini/tmp/.+/chats/.+\.jsonl?$", "gemini_chat",
  "PRIMARY. Session journal: prompts, replies, tool calls with arguments, status and output. Append-only, so rewound turns stay in the file (marked by $rewindTo)."),
 ("gemini.logs", "Gemini CLI", "prompt-history", r"\.gemini/tmp/[^/]+/logs\.json$", "gemini_logs", "Typed prompts with session ID and time."),
 ("gemini.ckpt", "Gemini CLI", "file-snapshot", r"\.gemini/(?:tmp/[^/]+/checkpoints?/.+|history/(?!.*/\.git/(?:hooks|info)/).+)", "inventory",
  "Checkpoint records and shadow git repositories holding file versions from before tool edits. Run `git log` on a copy to recover originals."),
 ("gemini.shellhist", "Gemini CLI", "prompt-history", r"\.gemini/tmp/[^/]+/shell_history$", "shellhist", "Commands the user typed in shell mode. No timestamps."),
 ("gemini.projects", "Gemini CLI", "session-state", r"\.gemini/(?:projects\.json|trustedFolders\.json|tmp/[^/]+/\.project_root)$", "inventory", "Maps the folder names under tmp/ to real project paths, and lists folders the user trusted."),
 ("gemini.config", "Gemini CLI", "config", r"\.gemini/(?:settings\.json|config/.+\.json|antigravity[^/]*/mcp_config\.json|extensions/.+\.json|mcp-server-enablement\.json|policies/.+\.toml)$|gemini-cli/(?:settings\.json|policies/.+)$", "settings",
  "MCP servers, hooks, auth type, approval policies (auto-saved.toml lists tools the user chose to always allow), extensions."),
 ("gemini.cred", "Gemini CLI", "credential", r"\.gemini/(?:oauth_creds|mcp-oauth-tokens|a2a-oauth-tokens|google_accounts)\.json$", "credential", "Google account identity and OAuth tokens."),
 ("antigrav.brain", "Antigravity", "transcript", r"\.gemini/antigravity[^/]*/(?:brain|conversations|knowledge|implicit)/.+", "opaque",
  "Antigravity plans, walkthroughs and conversation blobs. Markdown is readable; protobuf files are recorded by size, time and entropy."),
 ("gemini.instr", "Gemini CLI", "instructions", r"\.gemini/(?:GEMINI\.md$|(?:commands|skills|agents)/.+|tmp/[^/]+/(?:memory|plans)/.+)", "instructions", "Standing instructions, commands, skills and project memory."),
 ("gemini.id", "Gemini CLI", "telemetry", r"\.gemini/installation_id$", "inventory", "Install identifier."),
 # --- Qwen Code -------------------------------------------------------------------------------------
 ("qwen.chat", "Qwen Code", "transcript", r"\.qwen/(?:projects/.+/chats|tmp/.+/chats)/.+\.jsonl?$", "qwen_chat",
  "PRIMARY. Transcript with prompts, tool calls, output, model, approval mode and `provenance` (real_user vs tool/system)."),
 ("qwen.usage", "Qwen Code", "telemetry", r"\.qwen/(?:usage_record\.jsonl|usage/.+\.jsonl)$", "qwen_usage", "Per-session and per-request usage: project, start, duration, models, tool counts. Shows activity even if the transcript is gone."),
 ("qwen.config", "Qwen Code", "config", r"\.qwen/(?:settings\.json|extensions/.+\.json)$", "settings", "MCP servers, hooks, model endpoint, approval mode."),
 ("qwen.cred", "Qwen Code", "credential", r"\.qwen/(?:oauth_creds|mcp-oauth-tokens|google_accounts)\.json$", "credential", "OAuth tokens."),
 ("qwen.debug", "Qwen Code", "log", r"\.qwen/debug/.+", "textlog", "Per-session debug log named by session ID."),
 ("qwen.shellhist", "Qwen Code", "prompt-history", r"\.qwen/tmp/[^/]+/shell_history$", "shellhist", "Shell-mode commands, no timestamps."),
 ("qwen.instr", "Qwen Code", "instructions", r"\.qwen/(?:(?:QWEN|memory)\.md$|(?:commands|skills|agents|workflows)/.+)", "instructions", "Standing instructions and skills."),
 ("qwen.misc", "Qwen Code", "session-state", r"\.qwen/(?:projects|audits|tmp|plans|arena)/.+|\.qwen/installation_id$", "inventory", "Session sidecars, tool results, checkpoints and plans."),
 # --- GitHub Copilot CLI ----------------------------------------------------------------------------
 ("copilot.events", "GitHub Copilot CLI", "transcript", r"\.copilot/session-state/.+\.jsonl$", "copilot_events",
  "PRIMARY. Event stream: session start, context (cwd, repo, branch), prompts, tool start/finish with arguments, exit code, MCP server name, and how permission was decided."),
 ("copilot.store", "GitHub Copilot CLI", "database", r"\.copilot/session-store\.db$|globalStorage/github\.copilot-chat/session-store\.db$", "copilot_store",
  "SQLite index of sessions, turns, touched files and usage. Corroborates events and shows sessions whose folder was removed."),
 ("copilot.hist", "GitHub Copilot CLI", "prompt-history", r"\.copilot/command-history-state.*", "copilot_cmdhist", "Prompts typed in the CLI, no timestamps."),
 ("copilot.config", "GitHub Copilot CLI", "config", r"\.copilot/[^/]+\.json$|\.copilot/hooks/.+", "settings", "Trusted folders, MCP servers, permissions, hooks."),
 ("copilot.log", "GitHub Copilot CLI", "log", r"\.copilot/logs/.+", "textlog", "Per-process log (file name holds start epoch and PID), including MCP start and skipped-server messages."),
 ("copilot.state", "GitHub Copilot CLI", "session-state", r"\.copilot/session-state/.+", "inventory", "workspace.yaml (cwd, repo, branch, times), plans, checkpoints and pre-edit file snapshots."),
 ("copilot.instr", "GitHub Copilot CLI", "instructions", r"\.copilot/(?:copilot-instructions\.md$|(?:agents|skills|instructions)/.+)", "instructions", "Standing instructions and skills."),
 ("copilot.cred", "GitHub Copilot", "credential", r"(?:\.config|AppData/Local)/github-copilot/(?:apps|hosts|oauth)\.json$", "credential", "GitHub user name and OAuth token for IDE plugins."),
 # --- VS Code family: Copilot Chat, Cursor, Windsurf/Devin, Kiro, Trae ------------------------------
 ("cline.task", None, "transcript", CLINE + r"tasks/.+/(?:api_conversation_history|ui_messages)\.json$", "cline_task",
  "PRIMARY for Cline / Roo Code / Kilo Code. Full model conversation and UI events: prompts, commands, approvals, MCP use, with timestamps."),
 ("cline.index", None, "session-state", CLINE + r"(?:state/taskHistory.*\.json|tasks/(?:_index|.+/history_item)\.json)$", "cline_index", "Index of tasks with first prompt, time, workspace and cost. Entries without a task folder point to deletion."),
 ("cline.mcp", None, "mcp-config", CLINE + r"settings/.+\.(?:json|ya?ml)$", "settings", "MCP servers for the extension; `alwaysAllow` lists tools that run without approval."),
 ("cline.ckpt", None, "file-snapshot", CLINE + r"(?:checkpoints|tasks)/.+", "inventory", "Shadow git repositories of the workspace between agent edits."),
 ("ide.chat", None, "transcript", USR + r"(?:workspaceStorage/.+/chatSessions|globalStorage/(?:emptyWindowChatSessions|transferredChatSessions))/.+\.jsonl?$", "vscode_chat",
  "PRIMARY for Copilot Chat. Prompts, replies, agent-mode tool and terminal calls, model and timestamps. The .jsonl form is a change log that must be replayed, which this parser does."),
 ("ide.edits", None, "file-snapshot", USR + r"workspaceStorage/.+/chatEditingSessions/.+", "inventory", "Pre-edit file copies from agent mode. Recovers what the AI changed."),
 ("ide.vscdb", None, "database", USR + r"(?:globalStorage|workspaceStorage/[^/]+)/state\.vscdb(?:\.backup)?$|\.(?:vscode|cursor|windsurf|devin)-shared/.+/state\.vscdb$", "vscdb",
  "SQLite key-value store. Cursor keeps its conversations here (cursorDiskKV: composerData, bubbleId). In every fork it holds prompt history, recent folders, signed-in account and MCP state. Collect the -wal file."),
 ("ide.wsmap", None, "session-state", USR + r"workspaceStorage/[^/]+/workspace\.json$", "wsmap", "Maps the hashed workspace folder to the real project path."),
 ("ide.mcp", None, "mcp-config", USR + r"(?:profiles/[^/]+/)?mcp\.json$", "settings", "User-level MCP servers for the editor."),
 ("ide.settings", None, "config", USR + r"settings\.json$", "settings", "Editor settings, including auto-approve options for agent terminal commands and proxies."),
 ("ide.mcplog", None, "mcp-log", r"(?:" + IDE + r"|" + SRV + r")logs/.+(?:mcpServer|mcp)[^/]*(?:/[^/]+)?\.log$", "textlog_all",
  "MCP server start, stop, stderr and discovered tools as seen by the editor. Local time, not UTC."),
 ("ide.log", None, "log", r"(?:" + IDE + r"|" + SRV + r")logs/.+(?:copilot|cursor|cline|claude|codex|windsurf|codeium|agent|hooks)[^/]*(?:/[^/]+)?\.log$", "textlog", "Extension-host logs for AI extensions: requests, errors, agent execution. Local time, not UTC."),
 ("ide.hist", None, "file-snapshot", USR + r"History/.+/entries\.json$", "ide_history", "Local history index: which file was saved, when, and by what source. Agent edits appear with their own source label."),
 # --- Cursor extras ---------------------------------------------------------------------------------
 ("cursor.transcript", "Cursor", "transcript", r"\.cursor/projects/.+/agent-transcripts/.+\.(?:jsonl|txt)$", "cursor_transcript",
  "Plain-text agent transcript. Second copy of the conversation that survives if state.vscdb is cleaned. No per-message time."),
 ("cursor.clichat", "Cursor", "database", r"\.cursor/(?:chats|acp-sessions)/.+/store\.db$", "cursor_store", "cursor-agent CLI conversations as content-addressed blobs."),
 ("cursor.term", "Cursor", "log", r"\.cursor/projects/.+/terminals/.+", "snapshot", "Output of terminals the agent used, with command, cwd and exit status."),
 ("cursor.mcps", "Cursor", "mcp-log", r"\.cursor/projects/.+/mcps/.+", "inventory", "Per-project cache of MCP servers and the tool descriptions shown to the model. Check descriptions for tool poisoning."),
 ("cursor.track", "Cursor", "database", r"\.cursor/ai-tracking/.+\.db$", "generic_sqlite", "Attributes code to AI or human by file and commit."),
 ("cursor.config", "Cursor", "mcp-config", r"\.cursor/(?:mcp|hooks|cli-config|permissions|argv)\.json$|(?:ProgramData|etc)/cursor/hooks\.json$", "settings", "MCP servers, hooks and CLI allow lists."),
 ("cursor.instr", "Cursor", "instructions", r"\.cursor/(?:rules|skills|agents|commands|hooks)/.+", "instructions", "Rules, skills, hook scripts."),
 ("cursor.prompt", "Cursor", "prompt-history", r"\.cursor/prompt_history\.json$", "plain_prompts", "Prompts typed in the CLI, no timestamps."),
 # --- Windsurf / Devin Desktop ----------------------------------------------------------------------
 ("windsurf.cascade", "Windsurf / Devin Desktop", "transcript", r"\.codeium/windsurf[^/]*/(?:cascade|implicit)/.+", "opaque",
  "Cascade conversations, encrypted at rest. Content is NOT decoded here; ID, size, entropy and file times still prove conversations existed and when they were last active."),
 ("windsurf.memory", "Windsurf / Devin Desktop", "instructions", r"\.codeium/windsurf[^/]*/(?:memories|global_workflows|skills|brain)/.+", "opaque", "Saved memories, global rules and workflows. Markdown files are readable."),
 ("windsurf.mcp", "Windsurf / Devin Desktop", "mcp-config", r"\.codeium/(?:windsurf[^/]*/)?(?:mcp_config|hooks)\.json$|\.config/devin/config\.json$|(?:ProgramData|etc|Library/Application Support)/(?:windsurf|devin)/hooks\.json$", "settings", "MCP servers and hooks available to Cascade."),
 ("windsurf.misc", "Windsurf / Devin Desktop", "telemetry", r"\.codeium/(?:windsurf[^/]*/)?(?:user_settings\.pb|installation_id)$", "opaque", "User settings blob and install ID."),
 # --- Warp ------------------------------------------------------------------------------------------
 ("warp.db", "Warp", "database", WARP + r"(?:tui/)?warp\.sqlite$", "warp_db",
  "PRIMARY. Agent prompts (ai_queries), conversations, command history with exit code, times, cwd, user, host and `is_agent_executed`, saved terminal output (blocks), MCP installs and projects. Separates AI-run commands from typed ones."),
 ("warp.mcplog", "Warp", "mcp-log", WARP + r"(?:logs/)?mcp/.+\.log.*$", "textlog_all", "Per-MCP-server log, rotated at 10 MB, up to five old files."),
 ("warp.log", "Warp", "log", r"(?:Library/Logs/|" + WARP + r"(?:logs/)?)warp[^/]*\.log[^/]*$", "textlog", "Application log: agent requests, auth, errors."),
 ("warp.config", "Warp", "mcp-config", r"\.warp[^/]*/(?:\.mcp\.json|settings\.toml|.+\.ya?ml)$|\.config/warp-[^/]+/.+\.(?:json|toml|ya?ml)$", "settings", "MCP servers, settings, workflows."),
 # --- OpenClaw --------------------------------------------------------------------------------------
 ("claw.agentdb", "OpenClaw", "database", CLAW + r"agents/[^/]+/agent/openclaw-agent\.sqlite$", "openclaw_agentdb",
  "PRIMARY on current builds. Transcripts (transcript_events, large rows zstd-compressed), channel peers (WhatsApp, Telegram...), who started each session, tool calls. Current builds write no JSONL transcripts. Also holds provider credentials, which are not printed."),
 ("claw.statedb", "OpenClaw", "database", CLAW + r"state/openclaw\.sqlite$", "openclaw_statedb",
  "Gateway state: audit events, cron jobs (autonomous persistence), exec approvals, sub-agent runs, paired devices, plugin state."),
 ("claw.session", "OpenClaw", "transcript", CLAW + r"agents/.+/sessions/.+\.jsonl(?:\.(?:deleted|reset|bak)[^/]*)?$", "openclaw_jsonl",
  "Transcripts from older builds. Files ending .deleted.<time> or .reset.<time> are sessions the user removed but which remain on disk."),
 ("claw.cron", "OpenClaw", "session-state", CLAW + r"(?:cron|subagents)/.+", "inventory", "Scheduled jobs and sub-agent registry on older builds."),
 ("claw.config", "OpenClaw", "config", CLAW + r"(?:openclaw|clawdbot|moltbot|exec-approvals)\.json(?:\.bak.*)?$", "settings", "Channels, models, gateway exposure, tool policy, MCP servers. .bak files show earlier settings."),
 ("claw.cred", "OpenClaw", "credential", CLAW + r"(?:credentials/.+|client/credentials\.sqlite|agents/[^/]+/agent/auth[^/]*\.json|identity/.+|\.env)$", "credential", "Channel logins, provider keys, device identity."),
 ("claw.log", "OpenClaw", "log", CLAW + r"logs/.+|tmp/openclaw[^/]*/.+\.log$", "textlog", "Gateway JSON log. Older builds wrote to /tmp/openclaw with short retention: collect early."),
 ("claw.instr", "OpenClaw", "instructions", CLAW + r"(?:workspace[^/]*|skills)/(?!.*/?(?:node_modules|\.git)/).+\.(?:md|json|ya?ml|py|sh|js|ts)$", "instructions",
  "SOUL.md, MEMORY.md, HEARTBEAT.md, TOOLS.md, daily memory and skills. These steer the agent on every run; HEARTBEAT.md drives autonomous actions."),
 ("claw.misc", "OpenClaw", "database", CLAW + r".+\.sqlite$", "generic_sqlite", "Memory index and quarantined databases."),
 # --- OpenCode / Kilo CLI ---------------------------------------------------------------------------
 ("opencode.db", "OpenCode", "database", r"(?:\.local/share|AppData/Local|Library/Application Support)/opencode/opencode[^/]*\.db$", "opencode_db",
  "PRIMARY. Sessions, messages and parts: prompts, tool calls, output, exit code, cwd, permissions, share URL (a published session is a data-exposure lead)."),
 ("kilo.db", "Kilo Code CLI", "database", r"\.local/share/kilo/kilo[^/]*\.db$", "opencode_db", "Same design as OpenCode."),
 ("opencode.json", "OpenCode", "transcript", r"\.local/share/(?:opencode|kilo)/(?:storage|project)/.+\.json$", "opencode_storage", "Pre-SQLite storage. Remains after migration, so it can hold sessions later deleted from the database."),
 ("opencode.log", "OpenCode", "log", r"\.local/share/(?:opencode|kilo)/log/.+", "textlog", "Start-up, providers, MCP and errors."),
 ("opencode.snap", "OpenCode", "file-snapshot", r"\.local/share/(?:opencode|kilo)/snapshot/.+/(?:HEAD|index|config)$", "inventory", "Bare git repositories with file states around agent edits."),
 ("opencode.cred", "OpenCode", "credential", r"\.local/share/(?:opencode|kilo)/(?:auth|mcp-auth)\.json$", "credential", "Provider keys and MCP OAuth tokens."),
 ("opencode.config", "OpenCode", "config", r"(?:\.config/(?:opencode|kilo)|\.opencode)/[^/]+\.jsonc?$|opencode/opencode\.jsonc?$", "settings", "Providers, MCP servers, permissions, plugins."),
 ("opencode.plugin", "OpenCode", "instructions", r"(?:\.config/(?:opencode|kilo)|\.opencode)/(?:plugins?|tools?|agents?|commands?|skills?)/.+", "instructions", "Plugins are JavaScript run inside the agent: a code-execution and persistence location."),
 # --- Others ----------------------------------------------------------------------------------------
 ("goose.db", "Goose", "database", r"(?:\.local/share(?:/Block)?/goose|Block/goose/data|Application Support/(?:Block\.)?goose)/sessions/sessions\.db$", "goose_db", "PRIMARY. Sessions (cwd, schedule, provider) and messages with tool requests and results."),
 ("goose.jsonl", "Goose", "transcript", r"goose/(?:data/)?sessions/.+\.jsonl$", "generic_jsonl", "Transcripts from older builds."),
 ("goose.config", "Goose", "config", r"goose/(?:config/)?(?:config|profiles|permission|schedule)\.(?:ya?ml|json)$", "settings", "Extensions (MCP servers), approval mode (GOOSE_MODE) and schedules."),
 ("goose.log", "Goose", "log", r"goose/.*logs/.+", "textlog", "CLI, server and LLM request logs."),
 ("crush.db", "Crush", "database", r"\.crush/crush\.db$", "crush_db", "PRIMARY. Stored inside each project folder. Sessions, messages, file versions with content. Crush masks some secrets itself."),
 ("crush.log", "Crush", "log", r"\.crush/logs/.+|\.crush/crush\.log$", "textlog", "Start-up, MCP and LSP events."),
 ("crush.config", "Crush", "config", r"crush/(?:crush|projects|providers)\.json$|(?:^|/)\.?crush\.json$", "settings", "MCP servers and providers. projects.json lists every project folder: use it to find each crush.db."),
 ("aider.chat", "Aider", "transcript", r"(?:^|/)\.aider\.chat\.history\.md$", "aider_chat", "PRIMARY. Markdown transcript stored in the repository: prompts, replies, commands run, session start times."),
 ("aider.input", "Aider", "prompt-history", r"(?:^|/)\.aider\.input\.history$", "aider_input", "Every input line with local-time stamps."),
 ("aider.misc", "Aider", "config", r"(?:^|/)\.aider\.(?:conf\.yml|model\..+)$|\.aider/(?:analytics|installs)\.json$|\.aider/oauth-keys\.env$", "inventory", "Settings, install history, analytics ID."),
 ("continue.sess", "Continue", "transcript", r"\.continue/sessions/(?!sessions\.json).+\.json$", "continue_session", "PRIMARY. Session with workspace, messages and tool calls. No per-message time."),
 ("continue.idx", "Continue", "session-state", r"\.continue/sessions/sessions\.json$", "continue_index", "Session index with creation time and workspace."),
 ("continue.dev", "Continue", "log", r"\.continue/dev_data/.+\.jsonl$", "generic_jsonl", "Event log: chats, tool use, autocomplete, tokens."),
 ("continue.config", "Continue", "config", r"\.continue/(?:config\.(?:json|ya?ml)|mcpServers/.+|permissions\.yaml)$", "settings", "Models, MCP servers, tool permissions."),
 ("continue.db", "Continue", "database", r"\.continue/.+\.(?:sqlite|db)$", "generic_sqlite", "Code index: which files were indexed."),
 ("clinecli.task", "Cline", "transcript", r"\.cline/data/(?:tasks|sessions)/.+\.json$", "cline_task", "Cline CLI and 4.x task conversations."),
 ("clinecli.conf", "Cline", "config", r"\.cline/data/(?:settings/.+|globalState|workspaces/.+)\.?(?:json)?$", "settings", "Provider, MCP and workspace state."),
 ("clinecli.log", "Cline", "log", r"\.cline/.*logs?/.+", "textlog", "Runtime logs."),
 ("amp.thread", "Amp", "transcript", r"\.local/share/amp/(?:threads/.+\.json|history\.jsonl)$", "generic_json", "Local thread copies, where the version keeps them."),
 ("amp.config", "Amp", "config", r"\.config/amp/settings\.jsonc?$", "settings", "MCP servers and permissions."),
 ("kiro.sess", "Kiro", "transcript", r"\.kiro/sessions/.+\.jsonl?$|globalStorage/kiro\.kiroagent/.+", "generic_json", "Kiro CLI and IDE session data."),
 ("kiro.db", "Kiro", "database", r"(?:kiro-cli|amazon-q)/data\.sqlite3$", "generic_sqlite", "CLI conversations keyed by directory, command history and auth state."),
 ("kiro.config", "Kiro", "mcp-config", r"\.kiro/settings/(?:mcp|cli)\.json$", "settings", "MCP servers."),
 ("droid.sess", "Factory Droid", "transcript", r"\.factory/sessions/.+\.jsonl$", "generic_jsonl", "Session transcripts."),
 ("droid.config", "Factory Droid", "config", r"\.factory/(?:settings|mcp|config|hooks)\.json$", "settings", "MCP servers, hooks, autonomy level."),
 ("kimi.wire", "Kimi CLI", "transcript", r"\.kimi(?:-code)?/.+\.jsonl$", "generic_jsonl", "Wire log of the session."),
 ("pi.sess", "Pi agent", "transcript", r"\.pi/agent/sessions/.+\.jsonl$", "openclaw_jsonl", "Session transcripts; same record design as OpenClaw."),
 ("hermes.db", "Hermes Agent", "database", r"\.hermes/state\.db$", "generic_sqlite", "Sessions and messages."),
 ("hermes.misc", "Hermes Agent", "config", r"\.hermes/(?:config\.yaml|.+\.json)$", "settings", "Configuration, gateways, cron jobs."),
 ("jetbrains.ai", "JetBrains AI / Junie", "transcript", r"JetBrains/[^/]+/(?:aia|aia-task-history|junie)/.+|\.junie/.+", "inventory", "AI Assistant and Junie task history (recorded, not decoded)."),
 ("zed.threads", "Zed", "database", r"(?:zed|Zed)/threads/threads\.db$", "generic_sqlite", "Agent threads; bodies are zstd-compressed."),
 ("ollama.hist", "Ollama", "prompt-history", r"\.ollama/history$", "shellhist", "Prompts typed in `ollama run`, no timestamps."),
 ("ollama.log", "Ollama", "log", r"(?:\.ollama/logs|AppData/Local/Ollama|Library/Logs/Ollama)/.+\.log$", "textlog_all", "Local model server: API calls with caller IP, model loads."),
 ("ollama.model", "Ollama", "telemetry", r"\.ollama/models/manifests/.+", "inventory", "Installed local models."),
 ("lmstudio", "LM Studio", "transcript", r"\.lmstudio/(?:conversations/.+\.json|mcp\.json|server-logs/.+)$", "generic_json", "Local model chats, MCP servers, server log."),
 # --- Files inside repositories ---------------------------------------------------------------------
 ("repo.mcp", "Project files", "mcp-config", r"(?:^|/)(?:\.mcp\.json|\.vscode/mcp\.json|\.roo/mcp\.json|\.windsurf/mcp_config\.json|\.gemini/settings\.json)$", "settings",
  "MCP servers that travel with a repository. Opening an untrusted repo can offer to start them."),
 ("repo.instr", "Project files", "instructions", r"(?:^|/)(?:CLAUDE(?:\.local)?|AGENTS|GEMINI|QWEN|SKILL)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules|clinerules.*|goosehints)$|\.github/copilot-instructions\.md$|\.(?:windsurf|devin|roo|amazonq)/rules/.+|\.specstory/history/.+\.md$", "instructions",
  "Instructions inside a repository: the classic place for indirect prompt injection."),
]
# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def to_dt(v, tz=UTC):
    """ISO-8601 text, SQLite text (UTC), or epoch s/ms/us/ns -> aware UTC datetime, else None."""
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        if isinstance(v, str):
            s = v.strip()
            if re.fullmatch(r"-?\d+(\.\d+)?", s):
                v = float(s)
            else:
                m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(?::\d\d)?)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?", s)
                if not m:
                    return None
                d, t, frac, z = m.groups()
                if len(t) == 5:
                    t += ":00"
                x = dt.datetime.strptime(d + " " + t, "%Y-%m-%d %H:%M:%S")
                x = x.replace(microsecond=int((frac or "0")[:6].ljust(6, "0")))
                if z and z != "Z":
                    z = z.replace(":", "")
                    off = dt.timedelta(hours=int(z[1:3]), minutes=int(z[3:5]))
                    x = x.replace(tzinfo=dt.timezone(-off if z[0] == "-" else off))
                else:
                    x = x.replace(tzinfo=UTC if z == "Z" else tz)
                return x.astimezone(UTC)
        v = float(v)
        if v <= 0:
            return None
        for lim, div in ((1e11, 1), (1e14, 1e3), (1e17, 1e6), (1e20, 1e9)):
            if v < lim:
                x = dt.datetime(1970, 1, 1, tzinfo=UTC) + dt.timedelta(seconds=v / div)
                return x if 2005 <= x.year <= 2100 else None
    except (ValueError, OverflowError):
        pass
    return None


def iso(d):
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if d else ""


def jl(v):
    """Parse JSON text if possible, otherwise return the value unchanged."""
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v).decode("utf-8", "replace")
    if isinstance(v, str) and v.strip()[:1] in "{[\"":
        try:
            return json.loads(v)
        except ValueError:
            pass
    return v


def js(v):
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str) if v is not None else ""


def g(o, *path, default=None):
    for p in path:
        if isinstance(o, dict):
            o = o.get(p)
        elif isinstance(o, list) and isinstance(p, int) and -len(o) <= p < len(o):
            o = o[p]
        else:
            return default
        if o is None:
            return default
    return o


def text_of(c):
    """Flatten the many content shapes (string, parts, blocks) to plain text."""
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, (int, float, bool)):
        return str(c)
    if isinstance(c, list):
        return "\n".join(x for x in (text_of(i) for i in c) if x)
    if isinstance(c, dict):
        for k in ("text", "Text", "content", "output", "value", "thinking", "stdout", "message", "result", "response"):
            if c.get(k) not in (None, "", []):
                return text_of(c[k])
        return "" if set(c) <= {"type", "id"} else js(c)
    return str(c)


def decompress_zstd(b):
    try:
        import zstandard
        return zstandard.ZstdDecompressor().decompressobj().decompress(b)
    except ImportError:
        pass
    try:
        from compression import zstd
        return zstd.decompress(b)
    except ImportError:
        pass
    if shutil.which("zstd"):
        return subprocess.run(["zstd", "-dcq"], input=b, stdout=subprocess.PIPE, check=True).stdout
    raise RuntimeError("zstd data found but no decoder: pip install zstandard")


def loads_jsonc(s):
    """JSON with comments and trailing commas, as VS Code style settings use."""
    try:
        return json.loads(s)
    except ValueError:
        s = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", s, flags=re.S)
        s = re.sub(r'("(?:\\.|[^"\\])*")|,(\s*[}\]])', lambda m: m.group(1) or m.group(2), s)
        return json.loads(s)


def loads_toml(s):
    try:
        import tomllib
        return tomllib.loads(s)
    except ImportError:
        out = {}
        cur = out
        for line in s.splitlines():          # small fallback for Python < 3.11: tables and simple keys
            line = line.strip()
            m = re.fullmatch(r"\[+\s*(.+?)\s*\]+", line)
            if m:
                cur = out
                for k in re.findall(r'"([^"]+)"|\'([^\']+)\'|([^.\s]+)', m.group(1)):
                    cur = cur.setdefault(next(x for x in k if x), {})
                continue
            m = re.match(r'("?)([\w.\-/ ]+)\1\s*=\s*(.+)$', line)
            if m:
                v = m.group(3)
                try:
                    cur[m.group(2).strip()] = json.loads(v.replace("'", '"'))
                except ValueError:
                    cur[m.group(2).strip()] = v
        return out


def loads_yaml(s):
    try:
        import yaml
        return yaml.safe_load(s)
    except ImportError:
        out, stack = {}, [(-1, None)]
        stack[0] = (-1, out)                 # nested mappings and flat lists only, enough for MCP/extension blocks
        last = {}
        for raw in s.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            ind = len(raw) - len(raw.lstrip())
            line = raw.strip()
            while len(stack) > 1 and ind <= stack[-1][0]:
                stack.pop()
            cur = stack[-1][1]
            if line.startswith("- "):
                par, key = last.get("ref", (None, None))
                if par is not None:
                    if not isinstance(par.get(key), list):
                        par[key] = []
                    par[key].append(line[2:].strip().strip("'\""))
                continue
            m = re.match(r"([^:]+):(?:\s+(.*))?$", line)
            if m and isinstance(cur, dict):
                k, v = m.group(1).strip().strip("'\""), (m.group(2) or "").strip()
                if v:
                    cur[k] = {"true": True, "false": False}.get(v.lower(), v.strip("'\""))
                else:
                    cur[k] = {}
                    stack.append((ind, cur[k]))
                    last["ref"] = (cur, k)
        return out


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
def clean(s):
    s = ANSI.sub("", s)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)


# --- secrets -----------------------------------------------------------------
SECRETS = [(n, re.compile(p, re.S)) for n, p in [
    ("anthropic", r"sk-ant-[\w\-]{16,}"), ("openai", r"sk-(?:proj-|svcacct-)?[\w\-]{20,}"), ("github", r"(?:gh[pousr]_\w{20,}|github_pat_\w{20,})"),
    ("aws-id", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), ("google", r"\bAIza[\w\-]{30,}"), ("google-oauth", r"\bya29\.[\w\-]{20,}"),
    ("slack", r"\bxox[abprs]-[\w\-]{10,}"), ("telegram", r"\b\d{8,10}:AA[\w\-]{30,}"), ("jwt", r"\beyJ[\w\-]{8,}\.eyJ[\w\-]{8,}\.[\w\-]+"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    ("bearer", r"(?i)(?<=bearer )[\w\-.=+/]{16,}"), ("url-cred", r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    ("assignment", r"(?i)\b[\w\-]*(?:api[_-]?key|secret|passw(?:or)?d|token|access[_-]?key)[\w\-]*[\"']?\s*[=:]\s*[\"']?(?!\[REDACTED)(?P<v>[^\s\"',;&|$(){}<>]{6,})"),
]]


REDACT = [True]


def redact(s):
    """Replace secret values with a tag holding a short hash, so the same secret can still be correlated."""
    if not s or not REDACT[0]:
        return s
    for name, rx in SECRETS:
        def sub(m):
            v = m.groupdict().get("v") or m.group(0)
            tag = "[REDACTED:%s:%s]" % (name, hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:8])
            return m.group(0).replace(v, tag) if v != m.group(0) else tag
        s = rx.sub(sub, s)
    return s


# --- tool call classification -------------------------------------------------
SHELL = {"bash", "shell", "exec", "exec_command", "local_shell", "local_shell_call", "run_shell_command", "run_terminal_cmd", "run_terminal_command",
         "run_terminal_command_v2", "run_in_terminal", "runinterminal", "execute_command", "shell_command", "run_command", "terminal", "powershell", "container.exec",
         "copilot_runinterminal", "send_to_terminal", "execute", "developer__shell", "shell_exec", "unified_exec", "job_run", "commandexecution", "bashtool"}
WRITE = {"write", "edit", "multiedit", "notebookedit", "create", "create_file", "write_file", "write_to_file", "replace", "replace_in_file", "str_replace",
         "str_replace_editor", "str_replace_based_edit_tool", "edit_file", "edit_file_v2", "search_replace", "apply_patch", "apply_diff", "delete_file", "insert_edit_into_file",
         "copilot_createfile", "copilot_replacestring", "copilot_applypatch", "text_editor", "filechange", "strreplace", "insert_content"}
READ = {"read", "read_file", "read_file_v2", "view", "view_image", "readfile", "copilot_readfile", "read_many_files", "cat"}
WEB = {"webfetch", "websearch", "web_fetch", "web_search", "fetch", "google_web_search", "webfetch", "web_search_call", "fetch_webpage", "copilot_fetchwebpage",
       "browser_action", "browser", "agentic_fetch", "download", "url_context", "web.run"}
SPAWN = {"task", "agent", "spawn_agent", "sessions_spawn", "new_task", "runsubagent", "delegate", "subagent", "dispatch_agent"}
CMDKEYS = ("command", "cmd", "CommandLine", "script", "commandLine", "input_command")
PATHKEYS = ("file_path", "path", "filePath", "absolute_path", "notebook_path", "target_file", "targetFile", "filename", "file", "relative_workspace_path", "relativeWorkspacePath", "uri")


def as_cmd(v):
    if isinstance(v, list):
        v = [str(x) for x in v]
        if len(v) >= 3 and re.search(r"(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$", v[0]) and v[1].startswith(("-", "/")):
            return " ".join(v[2:])
        return " ".join(v)
    return js(v)


def lp(p):
    """Windows: allow paths over 260 characters, which deep workspace folders easily reach."""
    p = os.path.abspath(p)
    return p if os.name != "nt" or p.startswith("\\\\") else "\\\\?\\" + p


class Case:
    """Holds options, the output database, and everything parsers report."""
    def __init__(self, opt):
        self.o = opt
        self.tmp = tempfile.mkdtemp(prefix="thaki_")
        os.makedirs(opt.out, exist_ok=True)
        self.dbpath = os.path.join(opt.out, "thaki.sqlite")
        if os.path.exists(self.dbpath):
            os.remove(self.dbpath)
        self.db = sqlite3.connect(self.dbpath)
        self.db.execute("PRAGMA synchronous=OFF")
        self.ecols = ["ts", "ts_desc", "ts_quality", "tool", "host", "user", "event_type", "actor", "session_id", "project", "model", "tool_name",
                      "mcp_server", "message", "exit_code", "file_paths", "origin", "call_id", "artifact_id", "source_file", "source_record", "corroborated_by"]
        self.db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, dedup TEXT, %s)" % ",".join(c + " TEXT" for c in self.ecols))
        self.db.execute("CREATE INDEX e1 ON events(dedup)")
        self.mcp, self.creds, self.errors, self.inv, self.configs, self.refs = [], [], [], [], [], []
        self.mcpnames, self.wsmap, self.f = {}, {}, None
        self.have_sessions = set()
        self.open_db, self.ndb = None, 0

    def close_db(self):
        """Close and delete the working copy. Windows cannot delete a file that is still open."""
        if self.open_db:
            con, d = self.open_db
            self.open_db = None
            con.close()
            shutil.rmtree(d, ignore_errors=True)

    # -- reporting ----------------------------------------------------------
    def err(self, msg):
        self.errors.append({"source_file": self.f.rel if self.f else "", "artifact_id": self.f.cid if self.f else "", "error": str(msg)[:400]})

    def ev(self, ts, etype, msg, *, rec="", desc="Event recorded", actor="", session="", project="", model="", tool_name="", mcp="", exit_code="",
           paths="", origin="", call_id="", quality="", dedup=None, tool=None, tz=UTC):
        f, o = self.f, self.o
        d = to_dt(ts, tz)
        if d is None:
            d, quality, desc = f.mtime, "file-mtime", "File modified (record has no time of its own)"
        elif not quality:
            quality = "record"
        msg = clean(js(msg))[:o.max_text]
        msg = redact(msg)
        session = str(session or "")
        t = tool or f.tool
        if dedup is None:
            if call_id:
                dedup = "c|%s|%s|%s" % (session, call_id, etype)
            elif session and len(msg) > 2 and etype in ("user_prompt", "assistant_message"):
                dedup = "m|%s|%s|%s" % (session, etype, hashlib.md5(re.sub(r"\s+", " ", msg).strip().strip('"')[:1500].encode("utf-8", "replace")).hexdigest())
        src = f.rel
        if dedup:                             # same fact in a second store: keep one row, note the corroboration
            same = self.db.execute("SELECT id,ts,ts_quality,source_file,corroborated_by FROM events WHERE dedup=?", (dedup,)).fetchall()
            for i, ots, oq, osrc, cor in same:
                o2 = to_dt(ots)
                if osrc != src and (call_id or quality == "file-mtime" or oq == "file-mtime" or not o2 or abs((o2 - d).total_seconds()) < 120):
                    if src not in (cor or ""):
                        self.db.execute("UPDATE events SET corroborated_by=? WHERE id=?", ((cor + "; " if cor else "") + src, i))
                    if oq == "file-mtime" and quality != "file-mtime":
                        self.db.execute("UPDATE events SET ts=?,ts_desc=?,ts_quality=?,project=COALESCE(NULLIF(?,''),project),model=COALESCE(NULLIF(?,''),model) WHERE id=?", (iso(d), desc, quality, str(project or ""), str(model or ""), i))
                    return
                if osrc == src and call_id:
                    return
        if isinstance(paths, (list, tuple, set)):
            paths = "; ".join(dict.fromkeys(str(p) for p in paths if p))
        row = [iso(d), desc, quality, t, o.host, f.user, etype, actor, session, str(project or ""), str(model or ""), str(tool_name or ""), str(mcp or ""), msg,
               "" if exit_code is None else str(exit_code), str(paths)[:4000], str(origin or ""), str(call_id or ""), f.cid, src, str(rec), ""]
        self.db.execute("INSERT INTO events(dedup,%s) VALUES(?%s)" % (",".join(self.ecols), ",?" * len(row)), [dedup] + row)

    def split_mcp(self, name, server=None):
        """Return (server, tool) when a tool name belongs to an MCP server, using each product's naming style."""
        n = name or ""
        if server:
            return server, re.sub(r"^(?:mcp_+)?%s[_\-]+" % re.escape(server), "", n)
        m = re.match(r"mcp__(.+?)__(.+)$", n)
        if m:
            return m.groups()
        for s in sorted(self.mcpnames, key=len, reverse=True):
            for v in {s, re.sub(r"[^\w\-]", "_", s)}:
                m = re.match(r"(?:mcp_)?%s(?:__|_|-|\.)(.+)$" % re.escape(v), n, re.I)
                if m:
                    return s, m.group(1)
        m = re.match(r"mcp_([^_]+)_(.+)$", n)
        return m.groups() if m else (None, None)

    def call(self, ts, name, args, *, server=None, actor="agent", **kw):
        """Normalise one tool call into command_exec / file_write / file_read / web_access / mcp_call / agent_spawn / tool_call."""
        args = jl(args)
        low = (name or "").lower().replace("functions.", "")
        srv, mt = self.split_mcp(name, server)
        a = args if isinstance(args, dict) else {}
        paths = []
        for k in PATHKEYS:
            v = a.get(k)
            if isinstance(v, dict):
                v = v.get("fsPath") or v.get("path")
            if isinstance(v, str) and v:
                paths.append(v)
        for e in a.get("edits") or a.get("files") or a.get("paths") or []:
            p = e if isinstance(e, str) else g(e, "path") or g(e, "file_path")
            if isinstance(p, str):
                paths.append(p)
        cmd = next((a[k] for k in CMDKEYS if a.get(k)), None)
        raw = args if isinstance(args, str) else js(args)
        if srv and low not in SHELL:
            et, msg = "mcp_call", "%s.%s %s" % (srv, mt, js(args))
        elif low in SHELL or (cmd and low not in WRITE and low not in READ and not srv and low not in SPAWN):
            et, msg = "command_exec", as_cmd(cmd if cmd is not None else (a.get("action", {}) or {}).get("command") if isinstance(a.get("action"), dict) else raw)
        elif low in WRITE:
            et = "file_write"
            if "*** " in raw:
                patch = args if isinstance(args, str) else next((v for v in a.values() if isinstance(v, str) and "*** " in v), raw)
                paths += re.findall(r"\*\*\* (?:Add|Update|Delete) File: ([^\n\\]+)", patch)
            msg = "%s %s | %s" % (name, "; ".join(paths), raw)
        elif low in READ:
            et, msg = "file_read", "%s %s" % (name, "; ".join(paths) or raw)
        elif low in WEB:
            et, msg = "web_access", "%s %s" % (name, a.get("url") or a.get("query") or a.get("prompt") or raw)
        elif low in SPAWN:
            et, msg = "agent_spawn", "%s %s" % (name, raw)
        else:
            et, msg = "tool_call", "%s %s" % (name, raw)
        self.ev(ts, et, msg, actor=actor, tool_name=name, mcp=srv or "", paths=paths, desc=kw.pop("desc", "Tool call"), **kw)

    def result(self, ts, out, *, name="", server=None, exit_code=None, **kw):
        out = text_of(out)
        if exit_code is None:
            m = re.search(r"(?:exited with code|exit code:?|Exit code)\s*(-?\d+)", out[:3000])
            exit_code = m.group(1) if m else None
        srv, _ = self.split_mcp(name, server)
        et = "mcp_result" if srv else "command_output" if (name or "").lower() in SHELL else "tool_result"
        self.ev(ts, et, out, actor="tool", tool_name=name, mcp=srv or "", exit_code=exit_code, desc=kw.pop("desc", "Tool result"), **kw)

    def prompt(self, ts, text, **kw):
        """User-role text. Harness-injected context is separated from what was actually submitted."""
        t = text_of(text)
        if not t.strip():
            return
        if INJECTED.match(t.strip()):
            kw.pop("actor", None)
            return self.ev(ts, "context_injected", t, actor="system", **kw)
        kw.setdefault("actor", "user")
        self.ev(ts, "user_prompt", t, desc=kw.pop("desc", "Prompt submitted"), **kw)

    def say(self, ts, text, thinking=False, **kw):
        t = text_of(text)
        if t.strip():
            self.ev(ts, "reasoning" if thinking else "assistant_message", t, actor="agent", desc="Model output", **kw)

    def ref(self, session, why, ts=None, path=""):
        """An index says this session exists; checked against the transcripts later."""
        if session:
            self.refs.append((self.f.tool, str(session), why, iso(to_dt(ts)), path, self.f.rel, self.f.user))

    # -- file access --------------------------------------------------------
    def text(self):
        with open(self.f.path, "rb") as h:
            b = h.read()
        if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return b.decode("utf-16", "replace")
        return b.decode("utf-8-sig", "replace")

    def lines(self):
        """Yield (line number, parsed JSON). Damaged lines are counted, not fatal."""
        bad = 0
        if self.f.path.lower().endswith(".zst"):
            with open(self.f.path, "rb") as h:
                src = io.BytesIO(decompress_zstd(h.read()))
        else:
            src = open(self.f.path, "rb")
        with src:
            for n, b in enumerate(src, 1):
                b = b.strip(b" \r\n\t\x00")
                if not b:
                    continue
                try:
                    yield n, json.loads(b.decode("utf-8", "replace"))
                except ValueError:
                    bad += 1
        if bad:
            self.err("%d line(s) are not valid JSON (truncated write or tampering); skipped" % bad)

    def sqlite(self):
        self.close_db()
        self.ndb += 1
        dst = os.path.join(self.tmp, "db%d" % self.ndb)      # a new folder each time, so a leftover can never block the next file
        os.makedirs(dst)
        p = os.path.join(dst, "x.db")
        shutil.copyfile(self.f.path, p)
        for s in ("-wal", "-journal"):
            if os.path.exists(self.f.path + s):
                shutil.copyfile(self.f.path + s, p + s)
        with open(p, "rb") as h:
            head = h.read(20)
        if head[:15] != b"SQLite format 3":
            raise ValueError("not a SQLite database (empty, encrypted or damaged)")
        if head[18] == 2 and not os.path.exists(p + "-wal"):
            self.err("note: database uses WAL mode but no -wal file was collected; recent records may be missing")
        c = sqlite3.connect(p)
        self.open_db = (c, dst)
        c.row_factory = sqlite3.Row
        c.text_factory = lambda b: b.decode("utf-8", "replace")
        return c

    def rows(self, c, table, order=""):
        """Rows as dicts (lower-case keys); an absent table yields nothing, so schema versions can differ."""
        try:
            for r in c.execute('SELECT rowid AS _rid, * FROM "%s" %s' % (table, order)):
                yield {k.lower(): r[k] for k in r.keys()}
        except sqlite3.OperationalError:
            try:
                for r in c.execute('SELECT * FROM "%s"' % table):
                    yield dict({k.lower(): r[k] for k in r.keys()}, _rid="")
            except sqlite3.OperationalError:
                return
            except sqlite3.DatabaseError as e:
                self.err("%s: %s" % (table, e))
        except sqlite3.DatabaseError as e:
            self.err("%s: %s" % (table, e))

    def tables(self, c):
        return [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]


INJECTED = re.compile(r"<(?:environment_context|user_instructions|INSTRUCTIONS|session_context|system-reminder|system_reminder|local-command|command-name|"
                      r"permissions|collaboration_mode|skills?_instructions|turn_aborted|user_info|available_skills|task-notification|bash-std)|"
                      r"# AGENTS\.md instructions|Caveat: The messages below|This is the (?:Gemini CLI|Qwen Code)\.|\[SYSTEM REMINDER", re.I)

# ---------------------------------------------------------------------------
# Parsers - transcripts
# ---------------------------------------------------------------------------
def p_claude_jsonl(c):
    names, started = {}, []
    stem = os.path.basename(c.f.path).split(".jsonl")[0]
    for n, r in c.lines():
        if not isinstance(r, dict):
            continue
        t, ts, sid = r.get("type"), r.get("timestamp"), r.get("sessionId") or r.get("session_id") or stem
        msg = r.get("message") if isinstance(r.get("message"), dict) else {}
        side = bool(r.get("isSidechain")) or "/subagents/" in c.f.rel
        k = dict(rec="line %d" % n, session=sid, project=r.get("cwd") or "", model=msg.get("model") or "",
                 origin="/".join(x for x in (r.get("entrypoint"), r.get("promptSource"), "subagent" if side else "") if x))
        if t == "user" or (t in ("queued_command",)):
            content = msg.get("content")
            for b in content if isinstance(content, list) else [{"type": "text", "text": content}]:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_result":
                    cid = b.get("tool_use_id")
                    tr = r.get("toolUseResult")
                    out = b.get("content")
                    if isinstance(tr, dict) and (tr.get("stdout") or tr.get("stderr")):
                        out = (tr.get("stdout") or "") + ("\n[stderr] " + tr["stderr"] if tr.get("stderr") else "")
                    c.result(ts, out, name=names.get(cid, ""), call_id=cid, exit_code="error" if b.get("is_error") else None, **k)
                elif r.get("isMeta") or r.get("isCompactSummary"):
                    c.ev(ts, "context_injected", text_of(b), actor="system", **k)
                else:
                    c.prompt(ts, b, actor="agent" if side else "user", **k)
        elif t == "assistant":
            for b in msg.get("content") if isinstance(msg.get("content"), list) else [msg.get("content")]:
                bt = g(b, "type")
                if bt in ("tool_use", "server_tool_use", "mcp_tool_use"):
                    names[b.get("id")] = b.get("name")
                    c.call(ts, b.get("name"), b.get("input"), server=b.get("server_name"), call_id=b.get("id"), **k)
                else:
                    c.say(ts, b, thinking=bt == "thinking", **k)
        elif t == "call-started":
            started.append((ts, r, k))
        elif t == "attachment":
            a = r.get("attachment") or {}
            at = str(a.get("type"))
            if at.startswith("hook"):
                c.ev(ts, "hook_run", "%s %s: %s" % (at, a.get("hookName") or a.get("hookEvent") or "", a.get("command") or js(a)), actor="system", **k)
            elif at in ("queued_command", "file", "edited_text_file", "mcp_instructions_delta"):
                c.ev(ts, "context_injected", "%s: %s" % (at, a.get("prompt") or a.get("filename") or js(a)), actor="system", **k)
        elif t == "system":
            st = r.get("subtype") or ""
            c.ev(ts, "hook_run" if "hook" in st else "agent_event", "%s: %s" % (st, text_of(r.get("content")) or js({x: r[x] for x in r if x in ("hookInfos", "error", "level", "compactMetadata")})), actor="system", **k)
        elif t in ("file-history-snapshot", "file-history-delta"):
            for p, b in (g(r, "snapshot", "trackedFileBackups", default={}) or {}).items():
                if g(b, "backupFileName"):
                    c.ev(b.get("backupTime") or g(r, "snapshot", "timestamp"), "file_snapshot", "Pre-edit copy of %s saved as file-history/%s/%s" % (p, sid, b["backupFileName"]),
                         actor="system", paths=[p], call_id="%s@%s" % (p, b["backupFileName"]), rec=k["rec"], session=sid)
        elif t in ("summary", "ai-title", "custom-title", "pr-link", "permission-mode"):
            c.ev(ts, "agent_event", "%s: %s" % (t, r.get("summary") or r.get("aiTitle") or r.get("customTitle") or r.get("prUrl") or r.get("permissionMode") or ""), actor="system", **k)
    for ts, r, k in started:                  # only adds calls whose normal record never made it to disk (crash, kill)
        c.call(ts, r.get("name"), r.get("input"), call_id=r.get("toolUseId"), **k)


def p_claude_history(c):
    for n, r in c.lines():
        t = r.get("display") or ""
        for v in (r.get("pastedContents") or {}).values():
            t += "\n[pasted] " + text_of(g(v, "content") or v)
        c.prompt(r.get("timestamp"), t, rec="line %d" % n, session=r.get("sessionId"), project=r.get("project"), origin="interactive")
        c.ref(r.get("sessionId"), "prompt history", r.get("timestamp"), r.get("project") or "")


def p_claude_mcplog(c):
    srv = re.search(r"mcp-logs-([^/]+)/", c.f.rel).group(1)
    for n, r in c.lines():
        c.ev(r.get("timestamp"), "mcp_server_log", "[%s] %s" % (srv, r.get("error") or r.get("debug") or js(r)), actor="mcp-server" if r.get("event") == "server_stderr" else "system",
             rec="line %d" % n, session=r.get("sessionId"), project=r.get("cwd"), mcp=srv)


def p_codex_rollout(c):
    k, names, seen, late, m = {}, {}, set(), [], re.search(r"([0-9a-f]{8}-[0-9a-f-]{27})\.jsonl", c.f.path)
    sid, cwd, model, who, org = m.group(1) if m else "", "", "", "user", ""
    for n, r in c.lines():
        ts, t = r.get("timestamp"), r.get("type")
        p = r.get("payload") if isinstance(r.get("payload"), dict) else r
        pt = p.get("type")
        if t == "session_meta":
            sid, cwd, org = p.get("id") or sid, p.get("cwd") or cwd, "%s/%s" % (p.get("originator") or "", js(p.get("source")))
            if isinstance(p.get("source"), dict) and "subagent" in p["source"]:
                who = "agent"
            git = p.get("git") or {}
            c.ev(ts, "session_start", "Codex %s session in %s%s" % (p.get("cli_version"), cwd, " | git %s" % js(git) if git else ""), rec="line %d" % n, session=sid, project=cwd, origin=org, actor="system")
            continue
        k = dict(rec="line %d" % n, session=sid, project=cwd, model=model, origin=org)
        if t == "turn_context":
            cwd, model = p.get("cwd") or cwd, p.get("model") or model
            c.ev(ts, "session_policy", "approval_policy=%s sandbox=%s permission_profile=%s" % (js(p.get("approval_policy")), js(p.get("sandbox_policy")), js(p.get("permission_profile"))),
                 **dict(k, project=cwd, model=model, actor="system"))
        elif t == "response_item" or (t in ("message", "function_call", "function_call_output", "reasoning") and "payload" not in r):
            pt = pt or t
            if pt == "message":
                x = text_of(p.get("content"))
                seen.add(x.strip())
                if p.get("role") == "user":
                    c.prompt(ts, x, **dict(k, actor=who))
                elif p.get("role") == "assistant":
                    c.say(ts, x, **k)
                else:
                    c.ev(ts, "context_injected", x, **dict(k, actor="system"))
            elif pt == "reasoning":
                c.say(ts, [p.get("summary"), p.get("content")], thinking=True, **k)
            elif pt in ("function_call", "custom_tool_call", "local_shell_call", "web_search_call", "tool_search_call"):
                nm, ns = p.get("name") or pt, p.get("namespace") or ""
                srv = ns[5:].strip("_") if ns.startswith("mcp__") else None
                cid = p.get("call_id") or p.get("id")
                names[cid] = (nm, srv)
                a = jl(p.get("arguments")) if p.get("arguments") is not None else p.get("input") if p.get("input") is not None else p.get("action")
                if nm == "shell" and isinstance(a, dict) and "apply_patch" in js(a.get("command"))[:40]:
                    nm = "apply_patch"
                c.call(ts, nm, a, server=srv, call_id=cid, **k)
            elif pt in ("function_call_output", "custom_tool_call_output", "tool_search_output"):
                nm, srv = names.get(p.get("call_id"), ("", None))
                o = jl(p.get("output"))
                c.result(ts, g(o, "output") or o, name=nm, server=srv, call_id=p.get("call_id"), exit_code=g(o, "metadata", "exit_code"), **k)
        elif t == "event_msg":
            if pt in ("user_message", "agent_message"):
                late.append((ts, pt, p.get("message") or "", k))
            elif pt in ("exec_approval_request", "apply_patch_approval_request", "request_permissions", "guardian_assessment", "error", "stream_error", "turn_aborted", "thread_rolled_back",
                        "hook_completed", "warning", "mcp_startup_complete", "context_compacted", "entered_review_mode"):
                c.ev(ts, "approval" if "approval" in pt or "permission" in pt or "guardian" in pt else "hook_run" if "hook" in pt else "agent_event", "%s %s" % (pt, js({x: p[x] for x in p if x != "type"})), **dict(k, actor="system"))
        elif t == "compacted":
            c.ev(ts, "agent_event", "context compacted: " + text_of(p.get("message")), **dict(k, actor="system"))
    for ts, pt, x, k in late:
        if x.strip() and x.strip() not in seen:
            c.prompt(ts, x, **dict(k, actor=who)) if pt == "user_message" else c.say(ts, x, **k)


def p_codex_history(c):
    for n, r in c.lines():
        c.prompt(r.get("ts"), r.get("text"), rec="line %d" % n, session=r.get("session_id"), origin="interactive")
        c.ref(r.get("session_id"), "prompt history", r.get("ts"))


def p_codex_state(c):
    d = c.sqlite()
    for r in c.rows(d, "threads"):
        ts = r.get("created_at_ms") or r.get("created_at")
        c.ev(ts, "session_index", "Thread '%s' | cwd=%s | rollout=%s | approval=%s | sandbox=%s | git=%s %s | archived=%s" % (r.get("title") or r.get("first_user_message"), r.get("cwd"), r.get("rollout_path"),
             r.get("approval_mode"), r.get("sandbox_policy"), r.get("git_origin_url"), r.get("git_branch"), iso(to_dt(r.get("archived_at"))) or "no"), actor="system", rec="threads:%s" % r["id"], session=r["id"],
             project=r.get("cwd"), model=r.get("model"), origin=r.get("source"), desc="Session created")
        c.ref(r["id"], "thread database", ts, r.get("rollout_path") or "")
    for r in c.rows(d, "remote_control_enrollments"):
        c.ev(r.get("updated_at"), "remote_control", "Remote control enrolled: server=%s url=%s account=%s" % (r.get("server_name"), r.get("websocket_url"), r.get("account_id")), actor="system", rec="remote_control_enrollments")
    for r in c.rows(d, "thread_spawn_edges"):
        c.ev(None, "agent_spawn", "Thread %s spawned %s (%s)" % (r.get("parent_thread_id"), r.get("child_thread_id"), r.get("status")), actor="agent", rec="thread_spawn_edges", session=r.get("parent_thread_id"))
    for r in c.rows(d, "external_agent_config_imports"):
        c.ev(r.get("created_at") or r.get("imported_at"), "agent_event", "Imported configuration from another agent: " + js({x: y for x, y in r.items() if x != "_rid"}), actor="system", rec="external_agent_config_imports")


def p_codex_thread_history(c):
    d = c.sqlite()
    for r in c.rows(d, "thread_items"):
        i = jl(r["item_json"])
        t, ts = g(i, "type") or "", r.get("started_at_ms") or r.get("created_at_ms")
        k = dict(rec="thread_items:%s" % r["item_id"], session=r["thread_id"])
        if t == "userMessage":
            c.prompt(ts, i.get("content"), **k)
        elif t == "agentMessage":
            c.say(ts, i.get("text") or i.get("content"), **k)
        elif t == "commandExecution":
            cmd = re.sub(r"^\S*/?(?:ba|z)?sh -l?c (['\"])(.*)\1$", r"\2", i.get("command") or "", flags=re.S)
            c.call(ts, "exec_command", {"cmd": cmd}, call_id=i.get("id"), **dict(k, project=i.get("cwd")))
            c.result(r.get("completed_at_ms") or ts, i.get("aggregatedOutput"), name="exec_command", exit_code=i.get("exitCode"), call_id=i.get("id"), **k)
        elif t == "mcpToolCall":
            c.call(ts, i.get("tool"), i.get("arguments"), server=i.get("server"), call_id=i.get("id"), **k)
            c.result(r.get("completed_at_ms") or ts, i.get("result") or i.get("error"), name=i.get("tool"), server=i.get("server"), call_id=i.get("id"), **k)
        elif t == "fileChange":
            c.call(ts, "fileChange", {"files": i.get("changes")}, call_id=i.get("id"), **k)


def p_codex_logs(c):
    n = 0
    for r in c.rows(c.sqlite(), "logs"):
        x = r.get("feedback_log_body") or r.get("message") or ""
        if c.o.all_logs or r.get("level") in ("WARN", "ERROR") or re.search(r"mcp|auth|login", x, re.I):
            n += 1
            if n > c.o.log_cap:
                return c.err("log cap reached; use --all-logs or --log-cap")
            c.ev((r["ts"] or 0) + (r.get("ts_nanos") or 0) / 1e9, "log", "[%s] %s: %s" % (r.get("level"), r.get("target"), x), actor="system", rec="logs:%s" % r["id"], session=r.get("thread_id"))


def p_gemini_chat(c):
    """Journal (.jsonl) or single object (.json). The journal rewrites a message as it grows: keep the last version of each."""
    head, msgs, order = {}, {}, []
    def take(m, n):
        if isinstance(m, dict) and m.get("id"):
            if m["id"] not in msgs:
                order.append(m["id"])
            msgs[m["id"]] = dict(m, _n=n)
    if c.f.path.lower().endswith(".json"):
        head = json.loads(c.text())
        for i, m in enumerate(head.get("messages") or []):
            take(dict(m, id=m.get("id") or "i%d" % i), i)
    else:
        for n, r in c.lines():
            if "$set" in r:
                head.update({k: v for k, v in r["$set"].items() if k != "messages"})
                for m in r["$set"].get("messages") or []:
                    take(m, n)
            elif "$rewindTo" in r:
                c.ev(head.get("lastUpdated"), "rewind", "User rewound the conversation to message %s; later messages are hidden in the tool but remain in this file" % r["$rewindTo"], actor="user", rec="line %d" % n, session=head.get("sessionId"))
            elif "$patch" in r:
                for u in [r["$patch"]] + (r["$patch"].get("updates") or []):
                    for tc in u.get("toolCalls") or []:
                        for old in g(msgs, u.get("id"), "toolCalls", default=[]):
                            if old.get("id") == tc.get("id") and tc.get("result"):
                                old["result"] = tc["result"]
            elif r.get("sessionId") and not r.get("id"):
                head.update(r)
            else:
                take(r, n)
    sid = head.get("sessionId") or os.path.basename(c.f.path)
    proj = c.wsmap.get("gemini:" + (re.search(r"\.gemini/tmp/([^/]+)/", c.f.rel) or [0, ""])[1], "")
    side = head.get("kind") == "subagent"
    if head.get("startTime"):
        c.ev(head["startTime"], "session_start", "Gemini CLI session%s" % (" (subagent)" if side else ""), session=sid, project=proj, actor="system", rec="header")
    for i in order:
        m = msgs[i]
        k = dict(rec="message %s (line %s)" % (i, m["_n"]), session=sid, project=proj, model=m.get("model"))
        ts, t = m.get("timestamp"), m.get("type")
        if t == "user":
            cont = m.get("content")
            if not any(g(x, "functionResponse") for x in (cont if isinstance(cont, list) else [])):
                c.prompt(ts, cont, **dict(k, actor="agent" if side else "user"))
        elif t in ("gemini", "model", "assistant"):
            for th in m.get("thoughts") or []:
                c.say(th.get("timestamp") or ts, "%s: %s" % (th.get("subject"), th.get("description")), thinking=True, **k)
            c.say(ts, m.get("content"), **k)
            for tc in m.get("toolCalls") or []:
                sm = re.search(r"\((.+?) MCP Server\)", tc.get("displayName") or "")
                srv = sm.group(1) if sm else None
                c.call(ts, tc.get("name"), tc.get("args"), server=srv, call_id=tc.get("id"), **k)
                res = [g(x, "functionResponse", "response", "output") or g(x, "functionResponse", "response") or x for x in (tc.get("result") or [])]
                c.result(tc.get("timestamp"), res or tc.get("resultDisplay"), name=tc.get("name"), server=srv, call_id=tc.get("id"), exit_code=None if tc.get("status") == "success" else tc.get("status"), **k)
        else:
            c.ev(ts, "agent_event", "%s: %s" % (t, text_of(m.get("content"))), **dict(k, actor="system"))


def p_gemini_logs(c):
    for i, r in enumerate(json.loads(c.text())):
        c.prompt(r.get("timestamp"), r.get("message"), rec="[%d]" % i, session=r.get("sessionId"), origin="interactive")
        c.ref(r.get("sessionId"), "prompt log", r.get("timestamp"))


def p_qwen_chat(c):
    if c.f.path.lower().endswith(".json"):
        return p_gemini_chat(c) if "messages" in c.text()[:200000] else None
    for n, r in c.lines():
        ts, t, pv = r.get("timestamp"), r.get("type"), r.get("provenance") or ""
        k = dict(rec="line %d" % n, session=r.get("sessionId"), project=r.get("cwd"), model=r.get("model") or g(r, "executionContext", "modelId"),
                 origin="/".join(x for x in (pv, g(r, "executionContext", "approvalMode")) if x))
        parts = g(r, "message", "parts", default=[]) or []
        if t == "system":
            st = r.get("subtype")
            if st in ("slash_command", "permission_context_snapshot", "session_approval_mode", "rewind", "cron", "notification", "input_rejected", "session_source", "parent_session"):
                c.ev(ts, "agent_event", "%s: %s" % (st, text_of(parts) or js(r.get("systemPayload"))), actor="system", **k)
            continue
        for p in parts:
            if p.get("functionCall"):
                f = p["functionCall"]
                a, nm = f.get("args"), f.get("name")
                if nm == "tool_call" and isinstance(a, dict) and (a.get("name") or a.get("tool_name")):    # deferred-tool wrapper
                    nm, a = a.get("name") or a.get("tool_name"), a.get("arguments") or a.get("args") or a
                c.call(ts, nm, a, call_id=f.get("id"), **k)
            elif p.get("functionResponse"):
                f = p["functionResponse"]
                c.result(ts, g(f, "response", "output") or f.get("response"), name=f.get("name"), call_id=f.get("id"), **k)
            elif p.get("text"):
                if t == "user" and not r.get("subtype"):
                    c.prompt(ts, p["text"], **dict(k, actor="user" if pv in ("", "real_user") else "system"))
                elif t == "assistant":
                    c.say(ts, p["text"], thinking=bool(p.get("thought")), **k)
                else:
                    c.ev(ts, "context_injected", "%s: %s" % (r.get("subtype"), p["text"]), actor="system", **k)


def p_qwen_usage(c):
    for n, r in c.lines():
        if r.get("startTime"):
            c.ev(r["startTime"], "session_index", "Qwen session, %sms, models=%s tools=%s" % (r.get("durationMs"), js(list((r.get("models") or {}))), js(g(r, "tools", "byName"))), actor="system",
                 rec="line %d" % n, session=r.get("sessionId"), project=r.get("project"), desc="Session started")
            c.ref(r.get("sessionId"), "usage record", r["startTime"], r.get("project") or "")


def p_copilot_events(c):
    sid, cwd, names, model = re.search(r"session-state/([^/.]+)", c.f.rel).group(1), "", {}, ""
    for n, r in c.lines():
        t, d, ts = r.get("type") or "", r.get("data") or {}, r.get("timestamp")
        cwd = g(d, "context", "cwd") or d.get("cwd") or cwd
        model = d.get("selectedModel") or d.get("model") or model
        side = bool(d.get("parentToolCallId") or r.get("agentId"))
        k = dict(rec="line %d" % n, session=sid, project=cwd, model=model, origin="subagent" if side else "")
        if t == "session.start":
            c.ev(ts, "session_start", "Copilot CLI %s in %s %s" % (d.get("copilotVersion"), cwd, js({x: g(d, "context", x) for x in ("gitRoot", "repository", "branch") if g(d, "context", x)})), actor="system", **k)
        elif t == "user.message":
            c.prompt(ts, d.get("content"), **dict(k, origin=d.get("source") or k["origin"]))
        elif t == "assistant.message":
            c.say(ts, d.get("content"), **k)
        elif t == "assistant.reasoning":
            c.say(ts, d.get("content"), thinking=True, **k)
        elif t in ("tool.execution_start", "tool.user_requested"):
            names[d.get("toolCallId")] = (d.get("toolName"), d.get("mcpServerName"))
            c.call(ts, d.get("toolName"), d.get("arguments"), server=d.get("mcpServerName"), call_id=d.get("toolCallId"), **dict(k, actor="user" if t == "tool.user_requested" else "agent"))
        elif t == "tool.execution_complete":
            nm, srv = names.get(d.get("toolCallId"), ("", None))
            perm = g(d, "toolTelemetry", "properties", "permission_decided_by")
            c.result(ts, g(d, "result", "content") or d.get("error"), name=nm, server=srv, call_id=d.get("toolCallId"), exit_code=g(d, "shellExecution", "exitCode", default=None if d.get("success", True) else "error"),
                     **dict(k, origin="approved by: " + perm if perm else k["origin"]))
        elif t in ("session.shutdown", "session.error", "session.warning", "session.resume", "session.context_changed", "session.handoff", "permission.requested", "permission.completed", "hook.start",
                   "hook.end", "abort", "subagent.started", "subagent.completed", "skill.invoked", "session.mcp_servers_loaded", "session.truncation", "session.snapshot_rewind"):
            c.ev(ts, "approval" if t.startswith("perm") else "hook_run" if t.startswith("hook") else "session_end" if t == "session.shutdown" else "agent_event", "%s %s" % (t, js(d)[:3000]), actor="system", **k)


def p_copilot_store(c):
    d = c.sqlite()
    meta = {}
    for r in c.rows(d, "sessions"):
        meta[r["id"]] = r
        c.ev(r.get("created_at"), "session_index", "Session '%s' | cwd=%s | repo=%s | branch=%s" % (r.get("summary"), r.get("cwd"), r.get("repository"), r.get("branch")), actor="system", rec="sessions", session=r["id"], project=r.get("cwd"), desc="Session created")
        c.ref(r["id"], "session store", r.get("created_at"), r.get("cwd") or "")
    for r in c.rows(d, "turns"):
        k = dict(rec="turns:%s" % r.get("id"), session=r.get("session_id"), project=g(meta, r.get("session_id"), "cwd"), desc="Turn recorded")
        c.prompt(r.get("timestamp"), r.get("user_message"), **k)
        k.pop("desc")
        c.say(r.get("timestamp"), r.get("assistant_response"), **k)
    for r in c.rows(d, "session_files"):
        c.ev(r.get("first_seen_at") or r.get("created_at"), "file_touch", "%s %s" % (r.get("tool_name") or "", r.get("file_path")), actor="agent", rec="session_files", session=r.get("session_id"), paths=[r.get("file_path")])


def p_copilot_cmdhist(c):
    j = jl(c.text())
    for i, x in enumerate((g(j, "commandHistory") or g(j, "history") or (j if isinstance(j, list) else [])) or []):
        c.prompt(g(x, "timestamp"), g(x, "command") or x, rec="[%d]" % i, origin="interactive")


def p_vscode_chat(c):
    """Copilot Chat. .json = one object; .jsonl = change log (0 initial, 1 set, 2 push/splice, 3 delete)."""
    if c.f.path.lower().endswith(".jsonl"):
        st = {}
        for n, e in c.lines():
            kd, path = e.get("kind"), e.get("k") or []
            if kd == 0:
                st = e.get("v")
                continue
            try:
                o = st
                for p in path[:-1]:
                    o = o[p]
                last = path[-1]
                if kd == 1:
                    if isinstance(o, list) and last >= len(o):
                        o.extend([None] * (last + 1 - len(o)))
                    o[last] = e.get("v")
                elif kd == 2:
                    if isinstance(o, dict):
                        o.setdefault(last, [])
                    if e.get("i") is not None:
                        gone = o[last][e["i"]:]
                        if gone and last == "requests":
                            for q in gone:
                                c.ev(g(q, "timestamp"), "rewind", "Request removed from the visible chat: " + text_of(g(q, "message")), actor="user", rec="line %d" % n, session=g(st, "sessionId"))
                        del o[last][e["i"]:]
                    o[last].extend(e.get("v") or [])
                elif kd == 3 and isinstance(o, dict):
                    o.pop(last, None)
            except (KeyError, IndexError, TypeError) as x:
                c.err("line %d: change log entry could not be applied (%s)" % (n, x))
    else:
        st = json.loads(c.text())
    sid = g(st, "sessionId") or os.path.basename(c.f.path).split(".")[0]
    proj = c.wsmap.get("ws:" + (re.search(r"workspaceStorage/([^/]+)/", c.f.rel) or [0, ""])[1], "")
    c.ev(g(st, "creationDate"), "session_start", "Chat session '%s'" % (g(st, "customTitle") or ""), actor="system", session=sid, project=proj, rec="header")
    for i, q in enumerate(g(st, "requests", default=[]) or []):
        ts = q.get("timestamp") or g(st, "creationDate")
        k = dict(rec="requests[%d]" % i, session=sid, project=proj, model=q.get("modelId"), origin=g(q, "agent", "id") or "")
        if not q.get("timestamp"):
            k["quality"] = "session-start"
        c.prompt(ts, q.get("message"), **dict(k, actor="system" if q.get("isSystemInitiated") else "user"))
        done = g(q, "modelState", "completedAt") or ts
        buf, inv = [], 0
        for p in q.get("response") or []:
            kind = g(p, "kind")
            if kind is None or kind in ("markdownContent", "markdownVuln"):
                buf.append(text_of(g(p, "content") or g(p, "value") or p))
            elif kind == "thinking":
                c.say(ts, g(p, "value"), thinking=True, **k)
            elif kind in ("toolInvocationSerialized", "toolInvocation"):
                inv += 1
                d, src, at = p.get("toolSpecificData") or {}, p.get("source") or {}, p.get("startedAt") or ts
                srv = (src.get("serverLabel") or src.get("label")) if src.get("type") == "mcp" else None
                if d.get("kind") == "terminal":
                    cl = d.get("commandLine") or {}
                    cmd = cl.get("userEdited") or cl.get("toolEdited") or cl.get("original") or d.get("command") or ""
                    if cl.get("userEdited") and cl.get("userEdited") != cl.get("original"):
                        cmd += "   [user edited; model proposed: %s]" % cl.get("original")
                    c.call(at, "run_in_terminal", {"command": cmd}, call_id=p.get("toolCallId"), **k)
                    if g(d, "terminalCommandOutput", "text"):
                        c.result(p.get("completedAt") or at, g(d, "terminalCommandOutput", "text"), name="run_in_terminal", exit_code=g(d, "terminalCommandState", "exitCode"), call_id=p.get("toolCallId"), **k)
                else:
                    a = d.get("rawInput") or g(p, "resultDetails", "input") or text_of(p.get("pastTenseMessage") or p.get("invocationMessage"))
                    c.call(at, p.get("toolId"), a, server=srv, call_id=p.get("toolCallId"), **k)
                    if g(p, "resultDetails", "output"):
                        c.result(p.get("completedAt") or at, g(p, "resultDetails", "output"), name=p.get("toolId"), server=srv, call_id=p.get("toolCallId"), **k)
            elif kind in ("textEditGroup", "notebookEditGroup", "codeblockUri"):
                u = p.get("uri") or {}
                fp = u.get("fsPath") or u.get("path") or js(u)
                c.ev(ts, "file_write", "Agent edited %s" % fp, actor="agent", paths=[fp], **k)
        if not inv:
            for rd in g(q, "result", "metadata", "toolCallRounds", default=[]) or []:
                for tc in rd.get("toolCalls") or []:
                    c.call(rd.get("timestamp") or ts, tc.get("name"), tc.get("arguments"), call_id=tc.get("id"), **k)
        c.say(done, buf, **k)


def p_vscdb(c):
    d = c.sqlite()
    tabs = set(c.tables(d))
    ws = re.search(r"workspaceStorage/([^/]+)/", c.f.rel)
    proj = c.wsmap.get("ws:" + ws.group(1), "") if ws else ""
    heads = {}
    def head(h):
        if isinstance(h, dict) and h.get("composerId"):
            p = g(h, "workspaceIdentifier", "uri", "fsPath") or g(h, "workspaceIdentifier", "uri", "path") or proj
            heads[h["composerId"]] = p
            c.ref(h["composerId"], "conversation list", h.get("createdAt"), p)
            c.ev(h.get("createdAt"), "session_index", "Conversation '%s' mode=%s%s" % (h.get("name") or h.get("subtitle") or "", h.get("unifiedMode"), " ARCHIVED" if h.get("isArchived") else ""), actor="system",
                 rec="composer header", session=h["composerId"], project=p, desc="Conversation created", call_id="head")
    if "ItemTable" in tabs:
        for r in c.rows(d, "ItemTable"):
            key, v = r["key"], r["value"]
            lk = key.lower()
            k = dict(rec="ItemTable:" + key, project=proj)
            if key in ("composer.composerData", "composer.composerHeaders"):
                for h in g(jl(v), "allComposers", default=[]) or []:
                    head(h)
            elif key == "aiService.prompts":
                for i, p in enumerate(jl(v) or []):
                    c.prompt(None, g(p, "text"), origin="interactive", **k)
            elif key == "aiService.generations":
                for p in jl(v) or []:
                    c.prompt(g(p, "unixMs"), g(p, "textDescription"), origin="interactive/" + str(g(p, "type")), **k)
            elif key == "workbench.panel.aichat.view.aichat.chatdata":
                for tab in g(jl(v), "tabs", default=[]) or []:
                    for b in tab.get("bubbles") or []:
                        x = b.get("text") or b.get("rawText")
                        kk = dict(k, session=tab.get("tabId"), quality="session-last-sent")
                        c.prompt(tab.get("lastSendTime"), x, **kk) if b.get("type") == "user" else c.say(tab.get("lastSendTime"), x, **kk)
            elif key == "chat.ChatSessionStore.index":
                for sid, e in (g(jl(v), "entries", default={}) or {}).items():
                    if not g(e, "isEmpty"):
                        c.ref(sid, "chat index", g(e, "lastMessageDate"), proj)
                        c.ev(g(e, "lastMessageDate"), "session_index", "Chat '%s'" % g(e, "title"), actor="system", session=sid, desc="Last message", **k)
            elif lk in ("memento/interactive-session", "interactive.sessions", "memento/interactive-session-view-copilot"):
                for lst in (g(jl(v), "history", default={}) or {}).values() if isinstance(g(jl(v), "history"), dict) else []:
                    for e in lst if isinstance(lst, list) else []:
                        c.prompt(None, g(e, "text") or g(e, "inputText") or e, origin="interactive", **k)
            elif key == "history.recentlyOpenedPathsList":
                ent = [g(e, "folderUri") or g(e, "workspace", "configPath") or g(e, "fileUri") for e in g(jl(v), "entries", default=[]) or []]
                c.ev(None, "recent_paths", "Recently opened, newest first: " + "; ".join(str(e) for e in ent[:60] if e), actor="user", **k)
            elif lk in ("cursorauth/cachedemail", "cursorauth/stripemembershiptype", "telemetry.machineid", "telemetry.devdeviceid", "telemetry.firstsessiondate"):
                c.configs.append(dict(tool=c.f.tool, user=c.f.user, setting=key, value=js(v)[:300], source_file=c.f.rel, note="account / device identity"))
            elif re.search(r"accesstoken|refreshtoken|secret://|authstatus|apikey", lk):
                c.creds.append(dict(tool=c.f.tool, user=c.f.user, kind="secret stored in state.vscdb", names=key[:200], source_file=c.f.rel, modified=iso(c.f.mtime)))
            elif "mcp" in lk or "autoapprove" in lk or "autorun" in lk or "yolo" in lk or "reactivestorage" in lk:
                x = jl(v)
                hits = {p: y for p, y in flatten(x) if re.search(r"yolo|auto_?(?:run|approve)|allowlist|allowedcommands|mcp(?:servers|tools)|fullautorun", p, re.I)} if isinstance(x, (dict, list)) else {key: x}
                for p, y in list(hits.items())[:40]:
                    c.configs.append(dict(tool=c.f.tool, user=c.f.user, setting=("%s.%s" % (key[:60], p))[:160], value=redact(js(y))[:400], source_file=c.f.rel, note="MCP / auto-run state"))
    for r in c.rows(d, "composerHeaders"):
        h = jl(r.get("value") or r.get("data"))
        head(h if isinstance(h, dict) else {"composerId": r.get("composerid"), "createdAt": r.get("createdat"), "name": r.get("name"), "isArchived": r.get("isarchived")})
    if "cursorDiskKV" not in tabs:
        return
    comp = {}
    def scan(prefix):
        hi = prefix[:-1] + chr(ord(prefix[-1]) + 1)
        for a in d.execute("SELECT key, value FROM cursorDiskKV WHERE key >= ? AND key < ?", (prefix, hi)):
            yield a[0], a[1]
    for key, v in scan("composerData:"):
        x = jl(v)
        if not isinstance(x, dict):
            continue
        cid = x.get("composerId") or key.split(":", 1)[1]
        comp[cid] = dict(created=x.get("createdAt"), model=g(x, "modelConfig", "modelName"), n=len(x.get("fullConversationHeadersOnly") or []), got=0, side=bool(x.get("subagentInfo")) or cid.startswith("task-"))
        heads.setdefault(cid, "")
        c.ev(x.get("createdAt"), "session_start", "Cursor conversation '%s' mode=%s status=%s" % (x.get("name") or "", x.get("unifiedMode"), x.get("status")), actor="system", rec=key, session=cid, project=heads[cid], model=comp[cid]["model"])
        for bid, b in (x.get("conversationMap") or {}).items():
            cursor_bubble(c, cid, bid, b, comp, heads, key)
        for b in x.get("conversation") or []:
            cursor_bubble(c, cid, b.get("bubbleId"), b, comp, heads, key)
    for key, v in scan("bubbleId:"):
        p = key.split(":")
        b = jl(v)
        if len(p) >= 3 and isinstance(b, dict):
            cursor_bubble(c, p[1], p[2], b, comp, heads, key)
    for cid, i in comp.items():
        if i["n"] > i["got"]:
            c.ev(i["created"], "data_gap", "Conversation header lists %d messages but only %d are present in the database (deleted, pruned or not collected)" % (i["n"], i["got"]), actor="system", session=cid, rec="composerData:" + cid)
        if not i["n"] and not i["got"]:
            c.have_sessions.add(cid)


def cursor_bubble(c, cid, bid, b, comp, heads, key):
    i = comp.setdefault(cid, dict(created=None, model="", n=0, got=0, side=False))
    i["got"] += 1
    ts, q = b.get("createdAt") or g(b, "timingInfo", "clientStartTime"), ""
    if to_dt(ts) is None:
        ts, q = i["created"], "session-start"
    k = dict(rec=key if "bubbleId" in key else "%s/%s" % (key, bid), session=cid, project=heads.get(cid) or g(b, "workspaceProjectDir") or "", model=g(b, "modelInfo", "modelName") or i["model"], origin="subagent" if i["side"] else "", quality=q)
    c.say(ts, g(b, "thinking", "text"), thinking=True, **k)
    for th in b.get("allThinkingBlocks") or []:
        c.say(ts, g(th, "thinking") or g(th, "text"), thinking=True, **k)
    if b.get("type") in (1, "user"):
        c.prompt(ts, b.get("text") or b.get("rawText"), **dict(k, actor="agent" if i["side"] else "user"))
    else:
        c.say(ts, b.get("text") or b.get("rawText"), **k)
    tf = b.get("toolFormerData")
    if isinstance(tf, dict) and (tf.get("name") or tf.get("rawArgs")):
        a = jl(tf.get("params")) or jl(tf.get("rawArgs"))
        raw = jl(tf.get("rawArgs"))
        if isinstance(a, dict) and isinstance(raw, dict):
            a = dict(raw, **{x: y for x, y in a.items() if y not in (None, "", [], {})})
        nm, srv = tf.get("name") or "tool", None
        mt = g(a, "tools", 0)
        if isinstance(mt, dict) and mt.get("serverName"):
            nm, srv, a = mt.get("name") or nm, mt["serverName"], jl(mt.get("parameters") or mt.get("args")) or a
        dec = tf.get("userDecision")
        c.call(ts, nm, a, server=srv, call_id=tf.get("toolCallId") or bid, **dict(k, origin="user decision: %s" % dec if dec else k["origin"]))
        if tf.get("result"):
            res = jl(tf["result"])
            c.result(ts, res, name=nm, server=srv, exit_code=g(res, "exitCode") if g(res, "exitCode") is not None else g(res, "exitCodeV2"), call_id=tf.get("toolCallId") or bid, **k)


def p_cursor_transcript(c):
    sid = os.path.basename(c.f.path).rsplit(".", 1)[0]
    proj = (re.search(r"\.cursor/projects/([^/]+)/", c.f.rel) or [0, ""])[1]
    side = "/subagents/" in c.f.rel
    k = dict(session=sid, project=proj, origin="subagent" if side else "")
    if c.f.path.endswith(".txt"):
        for i, (role, body) in enumerate(re.findall(r"^(user|assistant|A|H):\s*\n?(.*?)(?=^(?:user|assistant|A|H):|\Z)", c.text(), re.S | re.M)):
            c.prompt(None, body, rec="block %d" % i, **k) if role in ("user", "H") else c.say(None, body, rec="block %d" % i, **k)
        return
    for n, r in c.lines():
        role, cont = r.get("role") or g(r, "message", "role"), g(r, "message", "content") or r.get("content")
        for j, b in enumerate(cont if isinstance(cont, list) else [cont]):
            kk, ts = dict(k, rec="line %d" % n), r.get("timestamp")
            if g(b, "type") == "tool_use":
                c.call(ts, b.get("name"), b.get("input"), call_id=b.get("id") or "L%d.%d" % (n, j), **kk)
            elif g(b, "type") == "tool_result":
                c.result(ts, b.get("content"), call_id=b.get("tool_use_id") or "L%d.%d" % (n, j), **kk)
            elif role == "user":
                x = text_of(b)
                m = re.search(r"<user_query>(.*?)</user_query>", x, re.S)
                c.prompt(ts, m.group(1).strip() if m else x, **dict(kk, actor="agent" if side else "user"))
            else:
                c.say(ts, b, **kk)


def p_cursor_store(c):
    d = c.sqlite()
    meta = {}
    for r in c.rows(d, "meta"):
        v = r.get("value")
        try:
            meta = json.loads(bytes.fromhex(v).decode()) if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]+", v) else jl(v)
        except ValueError:
            pass
    sid = g(meta, "agentId") or c.f.rel.split("/")[-2]
    c.ev(g(meta, "createdAt"), "session_start", "cursor-agent CLI conversation '%s'" % (g(meta, "name") or ""), actor="system", session=sid, rec="meta", model=g(meta, "lastUsedModel"))
    for r in c.rows(d, "blobs"):
        x = jl(r.get("data"))
        k = dict(session=sid, rec="blobs:%s" % str(r.get("id"))[:16], quality="session-start")
        if not isinstance(x, dict) or not x.get("role"):
            continue
        for b in x["content"] if isinstance(x.get("content"), list) else [x.get("content")]:
            bt = g(b, "type")
            if bt in ("tool-call", "tool_use"):
                c.call(g(meta, "createdAt"), b.get("toolName") or b.get("name"), b.get("args") or b.get("input"), call_id=b.get("toolCallId") or b.get("id"), **k)
            elif bt in ("tool-result", "tool_result"):
                c.result(g(meta, "createdAt"), b.get("result") or b.get("content"), name=b.get("toolName"), call_id=b.get("toolCallId"), **k)
            elif x["role"] == "user":
                c.prompt(g(meta, "createdAt"), b, **k)
            elif x["role"] == "assistant":
                c.say(g(meta, "createdAt"), b, thinking=bt == "reasoning", **k)


def p_cline_task(c):
    tid, base = c.f.rel.split("/")[-2], os.path.basename(c.f.path)
    j = jl(c.text())
    k = dict(session=tid)
    if base == "ui_messages.json":
        for i, m in enumerate(j):
            ts, s, x = m.get("ts"), m.get("say") or m.get("ask"), m.get("text") or ""
            kk = dict(k, rec="[%d]" % i)
            if s in ("task", "user_feedback", "user_feedback_diff"):
                c.prompt(ts, x, **kk)
            elif s == "command" and m.get("type") == "ask":
                c.call(ts, "execute_command", {"command": x}, **kk)
            elif s in ("command", "command_output"):
                c.result(ts, x, name="execute_command", **kk) if s == "command_output" else c.call(ts, "execute_command", {"command": x}, **kk)
            elif s in ("use_mcp_server", "mcp_server_request_started"):
                a = jl(x)
                if isinstance(a, dict):
                    c.call(ts, a.get("toolName") or a.get("uri") or "mcp", a.get("arguments"), server=a.get("serverName"), **kk)
            elif s == "mcp_server_response":
                c.ev(ts, "mcp_result", x, actor="tool", **kk)
            elif s == "tool":
                a = jl(x)
                nm = g(a, "tool") or "tool"
                c.call(ts, {"editedExistingFile": "replace_in_file", "newFileCreated": "write_to_file", "readFile": "read_file"}.get(nm, nm), a, **kk)
            elif s in ("text", "completion_result", "plan_mode_respond"):
                c.say(ts, g(jl(x), "response") or x, **kk)
            elif s == "reasoning":
                c.say(ts, x, thinking=True, **kk)
            elif s in ("error", "api_req_failed", "auto_approval_max_req_reached"):
                c.ev(ts, "agent_event", "%s: %s" % (s, x), actor="system", **kk)
        return
    if base == "api_conversation_history.json" and os.path.exists(os.path.join(os.path.dirname(c.f.path), "ui_messages.json")):
        return                                # same conversation without times; the UI file carries the timeline
    walk_messages(c, j, k)


def walk_messages(c, j, k):
    """Generic role/content conversation walker (Anthropic, OpenAI and similar shapes)."""
    msgs = j if isinstance(j, list) else next((j[x] for x in ("messages", "history", "conversation", "turns", "thread") if isinstance(g(j, x), list)), [])
    names = {}
    for i, m in enumerate(msgs):
        if isinstance(m, dict) and isinstance(m.get("message"), dict):
            m = dict(m["message"], timestamp=m.get("timestamp") or m["message"].get("timestamp"))
        role = g(m, "role") or g(m, "type")
        if not isinstance(m, dict) or not role:
            continue
        ts = m.get("ts") or m.get("timestamp") or m.get("createdAt") or m.get("created_at") or g(m, "meta", "sentAt")
        kk = dict(k, rec=k.get("rec") or "message %d" % i, model=m.get("model") or "")
        cont = m.get("content") if m.get("content") is not None else m.get("parts") or m.get("text")
        for b in cont if isinstance(cont, list) else [cont]:
            bt = g(b, "type")
            if bt in ("tool_use", "toolCall", "tool-call", "tool_call"):
                cid = b.get("id") or b.get("toolCallId")
                names[cid] = b.get("name") or b.get("toolName")
                c.call(ts, names[cid], b.get("input") or b.get("arguments") or b.get("args"), call_id=cid, **kk)
            elif bt in ("tool_result", "tool-result", "toolResult"):
                cid = b.get("tool_use_id") or b.get("toolUseID") or b.get("toolCallId")
                c.result(ts, b.get("content") or b.get("result") or b.get("run"), name=names.get(cid, ""), call_id=cid, **kk)
            elif role in ("user", "human"):
                c.prompt(ts, b, **kk)
            elif role in ("assistant", "model", "ai", "agent"):
                c.say(ts, b, thinking=bt in ("thinking", "reasoning"), **kk)
            elif role == "tool":
                c.result(ts, b, name=names.get(m.get("tool_call_id"), m.get("name") or ""), call_id=m.get("tool_call_id"), **kk)
        for tc in m.get("tool_calls") or m.get("toolCalls") or []:
            f = tc.get("function") or tc
            names[tc.get("id")] = f.get("name")
            c.call(ts, f.get("name"), f.get("arguments") or f.get("args"), call_id=tc.get("id"), **kk)


def p_cline_index(c):
    j = jl(c.text())
    for i, r in enumerate(j if isinstance(j, list) else g(j, "entries") or [j]):
        if g(r, "id"):
            c.ev(r.get("ts"), "session_index", "Task '%s' | cwd=%s | tokens in/out=%s/%s | model=%s" % (r.get("task"), r.get("cwdOnTaskInitialization") or r.get("workspace"), r.get("tokensIn"), r.get("tokensOut"), r.get("modelId")), actor="system",
                 rec="[%d]" % i, session=r["id"], project=r.get("cwdOnTaskInitialization") or r.get("workspace"), desc="Task last updated")
            c.ref(r["id"], "task index", r.get("ts"))


def claw_record(c, sid, r, rec, ts0, st):
    t, ts = r.get("type"), r.get("timestamp") or ts0
    k = dict(rec=rec, session=sid, project=st.get("cwd") or "", model=st.get("model") or "", origin=st.get("origin") or "")
    if t == "session":
        st["cwd"] = r.get("cwd")
        c.ev(ts, "session_start", "Session in %s" % r.get("cwd"), actor="system", **dict(k, project=r.get("cwd")))
    elif t == "model_change":
        st["model"] = r.get("modelId")
        c.ev(ts, "agent_event", "Model set to %s/%s" % (r.get("provider"), r.get("modelId")), actor="system", **k)
    elif t == "custom_message":
        c.ev(ts, "context_injected", "%s: %s" % (r.get("customType"), text_of(r.get("content"))), actor="system", **k)
    elif t == "compaction":
        c.ev(ts, "agent_event", "Context compacted: " + text_of(r.get("summary")), actor="system", **k)
    elif t == "message":
        m = r.get("message") or {}
        role, cont = m.get("role"), m.get("content")
        k["model"] = m.get("model") or k["model"]
        if role == "user":
            own = g(m, "__openclaw", "senderIsOwner")
            c.prompt(ts, cont, **dict(k, origin="/".join(x for x in (k["origin"], "" if own is None else "owner" if own else "NOT owner", js(g(m, "provenance", "kind") or "")) if x)))
        elif role == "toolResult":
            c.result(ts, cont, name=m.get("toolName"), server=g(m, "details", "mcpServer"), exit_code=g(m, "details", "exitCode", default="error" if m.get("isError") else None), call_id=m.get("toolCallId"), **k)
        elif role == "bashExecution":
            c.call(ts, "bash", {"command": m.get("command")}, **dict(k, actor="user"))
        elif role == "assistant":
            for b in cont if isinstance(cont, list) else [cont]:
                if g(b, "type") == "toolCall":
                    c.call(ts, b.get("name"), b.get("arguments"), call_id=b.get("id"), **k)
                else:
                    c.say(ts, b, thinking=g(b, "type") == "thinking", **k)


def p_openclaw_jsonl(c):
    b = os.path.basename(c.f.path)
    m, st = re.search(r"\.jsonl\.(deleted|reset)\.(.+)$", b), {}
    sid = b.split(".jsonl")[0]
    if m:
        z = re.sub(r"T(\d\d)-(\d\d)-(\d\d)", r"T\1:\2:\3", m.group(2))
        c.ev(z, "session_deleted", "Session was %s by the user or agent; transcript kept on disk as %s" % (m.group(1), b), actor="user", session=sid)
    for n, r in c.lines():
        sid = r.get("id") if r.get("type") == "session" and r.get("id") else sid
        claw_record(c, sid, r, "line %d" % n, None, st)


def p_openclaw_agentdb(c):
    d = c.sqlite()
    org = {}
    for r in c.rows(d, "session_windows"):
        org[r["session_id"]] = "/".join(str(x) for x in (r.get("channel"), r.get("chat_type"), r.get("session_key")) if x)
    for r in c.rows(d, "session_nodes"):
        c.ev(r.get("created_at") or r.get("updated_at"), "session_index", "Session %s created_via=%s by %s:%s label=%s status=%s spawned_by=%s" % (r["session_key"], r.get("created_via"), r.get("created_actor_type"), r.get("created_actor_id"), r.get("label"), r.get("status"), r.get("spawned_by")),
             actor="system", rec="session_nodes", session=r.get("current_session_id"), origin=r.get("created_via"))
    for r in c.rows(d, "conversations"):
        c.ev(r.get("created_at"), "channel_peer", "Channel %s %s peer=%s label=%s user=%s" % (r.get("channel"), r.get("kind"), r.get("peer_id"), r.get("label"), r.get("native_direct_user_id")), actor="system", rec="conversations", desc="Conversation first seen")
    st, lost = {}, 0
    for r in c.rows(d, "transcript_events", "ORDER BY session_id, seq"):
        j = r.get("event_json")
        if j is None and r.get("event_zstd") is not None:
            try:
                j = decompress_zstd(r["event_zstd"])
            except Exception as e:
                lost += 1
                if lost == 1:
                    c.err("compressed transcript rows not read: %s" % e)
                continue
        if j is None:
            c.ev(r.get("created_at"), "data_gap", "Transcript row %s moved to cold archive; body not in this table" % r["seq"], actor="system", session=r["session_id"], rec="transcript_events:%s" % r["seq"])
            continue
        x = jl(j)
        if isinstance(x, dict):
            claw_record(c, r["session_id"], x, "transcript_events:%s/%s" % (r["session_id"][:8], r["seq"]), r.get("created_at"), st.setdefault(r["session_id"], {"origin": org.get(r["session_id"])}))
    for r in c.rows(d, "auth_profile_store"):
        x = jl(r.get("store_json") or r.get("value_json") or r.get("value"))
        c.creds.append(dict(tool="OpenClaw", user=c.f.user, kind="provider credentials in agent database", names=", ".join((g(x, "profiles") or {}).keys()) if isinstance(g(x, "profiles"), dict) else "auth_profile_store", source_file=c.f.rel, modified=iso(c.f.mtime)))


def p_openclaw_statedb(c):
    d = c.sqlite()
    for r in c.rows(d, "audit_events"):
        c.ev(r.get("occurred_at"), "audit", "%s %s -> %s tool=%s channel=%s reason=%s" % (r.get("kind"), r.get("action"), r.get("status"), r.get("tool_name"), r.get("channel"), r.get("reason_code")),
             actor="%s:%s" % (r.get("actor_type"), r.get("actor_id")), rec="audit_events:%s" % r.get("sequence"), session=r.get("session_id"), tool_name=r.get("tool_name"))
    for r in c.rows(d, "cron_jobs"):
        c.ev(r.get("updated_at"), "scheduled_job", "Cron job '%s' enabled=%s agent=%s: %s" % (r.get("name"), r.get("enabled"), r.get("agent_id"), r.get("job_json")), actor="agent", rec="cron_jobs:%s" % r.get("job_id"), desc="Job last updated")
    for r in c.rows(d, "operator_approvals"):
        c.ev(r.get("created_at_ms"), "approval", "%s approval %s decision=%s by %s:%s | %s" % (r.get("kind"), r.get("status"), r.get("decision"), r.get("resolver_kind"), r.get("resolver_id"), r.get("presentation_json")), actor="user", rec="operator_approvals:%s" % r.get("approval_id"), session=r.get("source_session_id"))
    for r in c.rows(d, "subagent_runs"):
        c.ev(r.get("created_at"), "agent_spawn", "Sub-agent %s requested by %s: %s" % (r.get("child_session_key"), r.get("requester_session_key"), r.get("payload_json")), actor="agent", rec="subagent_runs:%s" % r.get("run_id"))
    for r in c.rows(d, "task_runs"):
        c.ev(r.get("started_at") or r.get("created_at"), "agent_spawn", "Task (%s) %s: %s" % (r.get("runtime"), r.get("status"), r.get("task")), actor="agent", rec="task_runs:%s" % r.get("task_id"))
    for t in ("device_pairing_paired", "channel_pairing_allow_entries", "channel_pairing_requests"):
        for r in c.rows(d, t):
            c.ev(r.get("created_at") or r.get("approved_at_ms") or r.get("updated_at"), "pairing", "%s: %s" % (t, js({x: y for x, y in r.items() if not re.search(r"token|key|code|_rid", x)})), actor="user", rec=t)


def p_opencode_db(c):
    d = c.sqlite()
    proj = {}
    for t in ("session", "session_v2"):
        for r in c.rows(d, t):
            proj[r["id"]] = r.get("directory")
            c.ev(r.get("time_created"), "session_start", "Session '%s' v%s in %s%s" % (r.get("title"), r.get("version"), r.get("directory"), " | SHARED publicly: " + r["share_url"] if r.get("share_url") else ""), actor="system", rec="%s:%s" % (t, r["id"]), session=r["id"],
                 project=r.get("directory"), origin="subagent" if r.get("parent_id") else "", call_id="start")
    role = {}
    for r in c.rows(d, "message"):
        x = jl(r["data"])
        role[r["id"]] = (g(x, "role"), g(x, "modelID") or g(x, "model", "modelID"))
    for r in c.rows(d, "part"):
        x = jl(r["data"])
        rl, md = role.get(r["message_id"], ("", ""))
        oc_part(c, x, rl, dict(rec="part:%s" % r["id"], session=r["session_id"], project=proj.get(r["session_id"]), model=md), r.get("time_created"))
    for r in c.rows(d, "session_message"):
        x = jl(r["data"])
        k = dict(rec="session_message:%s" % r["id"], session=r["session_id"], project=proj.get(r["session_id"]), model=js(g(x, "model", "id") or ""))
        ts, t = g(x, "time", "created") or r.get("time_created"), r["type"]
        if t == "user":
            c.prompt(ts, g(x, "text"), **k)
        elif t == "shell":
            c.call(ts, "shell", {"command": g(x, "command")}, call_id=r["id"], **dict(k, actor="user"))
        elif t == "assistant":
            for i, p in enumerate(g(x, "content", default=[]) or []):
                oc_part(c, p, "assistant", k, ts)
        elif t in ("synthetic", "system", "skill"):
            c.ev(ts, "context_injected", "%s: %s" % (t, g(x, "text")), actor="system", **k)
    for r in c.rows(d, "session_part"):
        oc_part(c, dict(jl(r["data"]), type=r["type"]), "assistant", dict(rec="session_part:%s/%s" % (r["message_id"], r["ordinal"]), session=r["session_id"], project=proj.get(r["session_id"])), r.get("time_created"))
    for r in c.rows(d, "permission"):
        c.ev(r.get("time_created") or r.get("time_updated"), "approval", "Stored permission: " + js({x: y for x, y in r.items() if x != "_rid"}), actor="user", rec="permission")
    for t in ("account", "control_account", "credential", "env_secret"):
        n = sum(1 for _ in c.rows(d, t))
        if n:
            c.creds.append(dict(tool=c.f.tool, user=c.f.user, kind="%d row(s) in table %s" % (n, t), names=t, source_file=c.f.rel, modified=iso(c.f.mtime)))


def oc_part(c, x, rl, k, ts):
    t = g(x, "type")
    if t in ("text", "reasoning"):
        ts = g(x, "time", "start") or g(x, "time", "created") or ts
        if rl == "user":
            c.ev(ts, "context_injected", x.get("text"), actor="system", **k) if x.get("synthetic") else c.prompt(ts, (x.get("text") or "").strip('"'), **k)
        else:
            c.say(ts, x.get("text"), thinking=t == "reasoning", **k)
    elif t == "tool":
        s = x.get("state") or {}
        nm, cid = x.get("tool") or x.get("name"), x.get("callID") or x.get("id")
        c.call(g(s, "time", "start") or g(x, "time", "created") or ts, nm, s.get("input"), call_id=cid, **k)
        out = s.get("output") or s.get("content") or s.get("error")
        if out:
            c.result(g(s, "time", "end") or g(x, "time", "completed") or ts, out, name=nm, exit_code=g(s, "metadata", "exit", default="error" if s.get("status") == "error" else None), call_id=cid, **k)
    elif t == "patch":
        c.ev(ts, "file_write", "Patch %s touched %s" % (x.get("hash"), "; ".join(x.get("files") or [])), actor="agent", paths=x.get("files"), **k)
    elif t == "file":
        c.ev(ts, "file_read", "Attached %s" % (x.get("filename") or x.get("url")), actor="user", paths=[x.get("filename")], **k)


def p_opencode_storage(c):
    x = jl(c.text())
    if not isinstance(x, dict):
        return
    k = dict(session=x.get("sessionID") or x.get("id"), rec=str(x.get("id")))
    if "/part/" in c.f.rel:
        mp = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(c.f.path))), "message", str(x.get("sessionID")), str(x.get("messageID")) + ".json")
        try:
            with open(mp, encoding="utf-8") as h:
                m = json.load(h)
        except (OSError, ValueError):
            m = {}
        oc_part(c, x, m.get("role"), dict(k, model=m.get("modelID") or ""), g(m, "time", "created"))
    elif "/session/" in c.f.rel and x.get("time"):
        c.ev(g(x, "time", "created"), "session_start", "Session '%s' in %s%s" % (x.get("title"), x.get("directory"), " | SHARED: %s" % js(x["share"]) if x.get("share") else ""), actor="system", project=x.get("directory"), call_id="start", **k)


def p_goose_db(c):
    d = c.sqlite()
    meta, names = {}, {}
    for r in c.rows(d, "sessions"):
        meta[r["id"]] = r
        c.ev(r.get("created_at"), "session_start", "Session '%s' type=%s in %s%s" % (r.get("name") or r.get("description"), r.get("session_type"), r.get("working_dir"), " | scheduled by %s" % r["schedule_id"] if r.get("schedule_id") else ""), actor="system", rec="sessions", session=r["id"], project=r.get("working_dir"), origin=r.get("session_type"))
    for r in c.rows(d, "messages"):
        k = dict(rec="messages:%s" % r["id"], session=r["session_id"], project=g(meta, r["session_id"], "working_dir"), origin=g(meta, r["session_id"], "session_type"))
        ts = r.get("created_timestamp")
        for b in jl(r["content_json"]) or []:
            t = g(b, "type")
            if t in ("toolRequest", "frontendToolRequest"):
                v = g(b, "toolCall", "value", default={})
                names[b.get("id")] = v.get("name")
                c.call(ts, v.get("name"), v.get("arguments"), call_id=b.get("id"), **k)
            elif t == "toolResponse":
                c.result(ts, g(b, "toolResult", "value") or g(b, "toolResult", "error"), name=names.get(b.get("id")), call_id=b.get("id"), **k)
            elif r["role"] == "user":
                c.prompt(ts, b, **k)
            else:
                c.say(ts, b, thinking=t in ("thinking", "reasoning"), **k)


def p_crush_db(c):
    d, names = c.sqlite(), {}
    proj = c.f.rel.split("/.crush/")[0]
    for r in c.rows(d, "sessions"):
        c.ev(r.get("created_at"), "session_start", "Session '%s'" % r.get("title"), actor="system", rec="sessions", session=r["id"], project=proj, origin="subagent" if r.get("parent_session_id") else "")
    for r in c.rows(d, "messages"):
        ts = r.get("created_at")
        k = dict(rec="messages:%s" % r["id"], session=r["session_id"], project=proj, model=r.get("model"))
        for p in jl(r["parts"]) or []:
            t, x = p.get("type"), p.get("data") or {}
            if t == "tool_call":
                names[x.get("id")] = x.get("name")
                c.call(x.get("started_at_ms") or ts, x.get("name"), x.get("input"), call_id=x.get("id"), **k)
            elif t == "tool_result":
                c.result(x.get("finished_at_ms") or ts, x.get("content"), name=x.get("name"), exit_code="error" if x.get("is_error") else None, call_id=x.get("tool_call_id"), **k)
            elif t in ("text", "reasoning"):
                c.prompt(ts, x, **k) if r["role"] == "user" else c.say(ts, x, thinking=t == "reasoning", **k)
    for r in c.rows(d, "files"):
        c.ev(r.get("created_at"), "file_snapshot", "File version %s of %s stored in database (%d bytes)" % (r.get("version"), r.get("path"), len(r.get("content") or "")), actor="agent", paths=[r.get("path")], rec="files:%s" % r["id"], session=r.get("session_id"), project=proj)


def pb_strings(b, depth=0):
    """Pull readable strings from a protobuf message without its schema."""
    out, i, n = [], 0, len(b)
    def varint(i):
        v = s = 0
        while True:
            if i >= n or s > 63:
                raise ValueError
            x = b[i]; i += 1
            v |= (x & 127) << s; s += 7
            if x < 128:
                return v, i
    while i < n:
        tag, i = varint(i)
        w = tag & 7
        if tag >> 3 == 0:
            raise ValueError
        if w == 0:
            _, i = varint(i)
        elif w == 1:
            i += 8
        elif w == 5:
            i += 4
        elif w == 2:
            ln, i = varint(i)
            if i + ln > n:
                raise ValueError
            s = b[i:i + ln]; i += ln
            if len(s) < 3:
                continue
            try:
                if depth > 14:
                    raise ValueError
                out += pb_strings(s, depth + 1)
            except ValueError:
                try:
                    t = s.decode("utf-8")
                    if sum(ch.isprintable() or ch in "\n\t\r\x1b" for ch in t) > 0.95 * len(t):
                        out.append(t)
                except UnicodeDecodeError:
                    pass
        else:
            raise ValueError
        if i > n:
            raise ValueError
    return out


def p_warp_db(c):
    d = c.sqlite()
    for r in c.rows(d, "ai_queries"):
        for q in jl(r.get("input")) or []:
            c.prompt(r.get("start_ts"), g(q, "Query", "text"), rec="ai_queries:%s" % r["id"], session=r.get("conversation_id"), project=r.get("working_directory"), model=r.get("model_id"), origin="status: %s" % js(jl(r.get("output_status"))))
    blk = {}
    for r in c.rows(d, "blocks"):
        cmd = clean(js(r.get("stylized_command") and bytes(r["stylized_command"]).decode("utf-8", "replace"))).strip()
        out = clean(js(r.get("stylized_output") and bytes(r["stylized_output"]).decode("utf-8", "replace"))).strip()
        ai = jl(r.get("ai_metadata"))
        if not cmd and not out:
            continue
        sid = g(ai, "conversation_id") or g(ai, "conversationId") or ""
        k = dict(rec="blocks:%s" % r["id"], session=sid, project=r.get("pwd"))
        blk[(cmd, str(r.get("start_ts"))[:19])] = "agent" if ai else "user"
        c.call(r.get("start_ts"), "terminal", {"command": cmd}, call_id="block-%s" % (r.get("block_id") or r["id"]), **dict(k, actor="agent" if ai else "user", origin="%s@%s %s" % (r.get("user") or "?", r.get("host") or "?", r.get("shell") or "")))
        if out:
            c.result(r.get("completed_ts") or r.get("start_ts"), out, name="terminal", exit_code=r.get("exit_code"), call_id="block-%s" % (r.get("block_id") or r["id"]), **k)
    for r in c.rows(d, "commands"):
        b = blk.get((r["command"].strip(), str(r.get("start_ts"))[:19]))
        if b == "agent" or (b and not r.get("is_agent_executed")):
            continue                          # already reported from the saved terminal block
        c.call(r.get("start_ts"), "terminal", {"command": r["command"]}, rec="commands:%s" % r["id"], project=r.get("pwd"), exit_code=r.get("exit_code"), actor="agent" if r.get("is_agent_executed") else "user",
               origin="%s@%s %s" % (r.get("username") or "?", r.get("hostname") or "?", r.get("shell") or ""))
    for r in c.rows(d, "agent_conversations"):
        c.ev(r.get("last_modified_at"), "session_index", "Agent conversation %s: %s" % (r.get("summary") or "", r.get("conversation_data")), actor="system", rec="agent_conversations:%s" % r["id"], session=r.get("conversation_id"), desc="Conversation last modified")
    for r in c.rows(d, "agent_tasks"):
        try:
            s = [x for x in pb_strings(bytes(r["task"])) if not re.fullmatch(r"[0-9a-f-]{36}|\s*", x)]
            c.ev(r.get("last_modified_at"), "agent_task_strings", "\n".join(s), actor="agent", rec="agent_tasks:%s" % r["id"], session=r.get("conversation_id"), desc="Task last modified (strings from protobuf, order preserved)")
        except (ValueError, TypeError):
            c.err("agent_tasks:%s could not be walked as protobuf" % r["id"])
    act = {str(r.get("mcp_server_uuid")) for r in c.rows(d, "active_mcp_servers")}
    for r in c.rows(d, "mcp_server_installations"):
        x = jl(r.get("templatable_mcp_server"))
        tj = jl(g(x, "template", "json") or g(x, "json") or x)
        ent = g(tj, "mcpServers") or (tj if isinstance(tj, dict) else {})
        for nm, v in ent.items():
            if isinstance(v, dict):
                mcp_add(c, g(x, "name") or nm, v, scope="Warp", extra="running at last save" if str(r["id"]) in act or r.get("restore_running") else "")
        c.ev(r.get("last_modified_at"), "mcp_install", "MCP server installed: %s" % (g(x, "name") or js(x)[:500]), actor="user", rec="mcp_server_installations:%s" % r["id"], mcp=g(x, "name") or "")
    for r in c.rows(d, "projects"):
        c.ev(r.get("last_opened_ts") or r.get("added_ts"), "project_open", "Project %s (added %s)" % (r["path"], r.get("added_ts")), actor="user", rec="projects", project=r["path"], desc="Project last opened")
    for r in c.rows(d, "current_user_information"):
        c.configs.append(dict(tool="Warp", user=c.f.user, setting="account", value=r.get("email"), source_file=c.f.rel, note="signed-in account"))
    if any(True for _ in c.rows(d, "mcp_environment_variables")):
        c.creds.append(dict(tool="Warp", user=c.f.user, kind="MCP environment variables in database", names="mcp_environment_variables", source_file=c.f.rel, modified=iso(c.f.mtime)))


def p_aider_chat(c):
    tz, ts, sid = c.o.tz, None, ""
    proj = os.path.dirname(c.f.rel)
    for i, blk in enumerate(re.split(r"^(?=# aider chat started at |#### )", c.text(), flags=re.M)):
        m = re.match(r"# aider chat started at (.+)", blk)
        if m:
            ts, sid = m.group(1).strip(), "aider-" + m.group(1).strip().replace(" ", "T")
            c.ev(ts, "session_start", "Aider started", actor="system", session=sid, project=proj, tz=tz, quality=c.o.tzq, rec="block %d" % i)
            blk = blk[m.end():]
        k = dict(session=sid, project=proj, tz=tz, quality="session-start, " + c.o.tzq, rec="block %d" % i)
        p = "\n".join(re.findall(r"^#### ?(.*)$", blk, re.M))
        if p:
            c.prompt(ts, p, **k)
        for q in re.findall(r"^> (?:Running|\$) (.+)$", blk, re.M):
            c.call(ts, "shell", {"command": q}, **k)
        for q in re.findall(r"^> Applied edit to (.+)$", blk, re.M):
            c.ev(ts, "file_write", "Applied edit to " + q, actor="agent", paths=[q], **k)
        for q in re.findall(r"^> Commit (\w+ .+)$", blk, re.M):
            c.ev(ts, "agent_event", "Git commit " + q, actor="agent", **k)
        c.say(ts, "\n".join(x for x in blk.splitlines() if not x.startswith(("####", "> "))), **k)


def p_aider_input(c):
    for ts, body in re.findall(r"^# (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[.\d]*)\n((?:\+.*\n?)+)", c.text(), re.M):
        c.prompt(ts, "\n".join(x[1:] for x in body.splitlines()), tz=c.o.tz, quality=c.o.tzq, origin="interactive", project=os.path.dirname(c.f.rel))


def p_continue_session(c):
    j = jl(c.text())
    walk_messages(c, j.get("history") or [], dict(session=j.get("sessionId"), project=j.get("workspaceDirectory"), origin=j.get("title") or ""))


def p_continue_index(c):
    for i, r in enumerate(jl(c.text()) or []):
        c.ev(r.get("dateCreated"), "session_index", "Session '%s'" % r.get("title"), actor="system", session=r.get("sessionId"), project=r.get("workspaceDirectory"), rec="[%d]" % i, desc="Session created")
        c.ref(r.get("sessionId"), "session index", r.get("dateCreated"))


# ---------------------------------------------------------------------------
# Parsers - generic fallbacks, logs, files
# ---------------------------------------------------------------------------
def p_generic_jsonl(c):
    sid = os.path.basename(c.f.path).rsplit(".", 1)[0]
    for n, r in c.lines():
        if isinstance(r, dict):
            k = dict(session=r.get("sessionId") or r.get("session_id") or sid, rec="line %d" % n)
            m = r if r.get("role") else r.get("message") if isinstance(r.get("message"), dict) else None
            if m and m.get("role"):
                walk_messages(c, [dict(m, timestamp=r.get("timestamp") or m.get("timestamp") or r.get("ts") or r.get("created"))], k)
            else:
                c.ev(r.get("timestamp") or r.get("ts") or r.get("time"), "generic_record", r, actor="system", **k)


def p_generic_json(c):
    if c.f.path.endswith((".jsonl",)):
        return p_generic_jsonl(c)
    if c.f.path.endswith(("mcp.json",)):
        return p_settings(c)
    if not c.f.path.endswith(".json"):
        return p_textlog_all(c) if c.f.path.endswith(".log") else None
    j = jl(c.text())
    if isinstance(j, (dict, list)):
        walk_messages(c, j, dict(session=g(j, "id") or g(j, "sessionId") or os.path.basename(c.f.path).rsplit(".", 1)[0], project=g(j, "cwd") or ""))


def p_generic_sqlite(c):
    """Unknown or minor databases: rows that look like chat become chat events, dated rows become db_row events."""
    d = c.sqlite()
    for t in c.tables(d):
        if re.search(r"fts|_sqlx_migrations|migration|schema", t, re.I):
            continue
        cols = [r[1].lower() for r in d.execute('PRAGMA table_info("%s")' % t)]
        body = next((x for x in ("content", "content_json", "text", "message", "body") if x in cols), None)
        when = next((x for x in cols if re.search(r"timestamp|created|updated|time|_at$|date", x)), None)
        n = 0
        for r in c.rows(d, t):
            n += 1
            if n > 5000 and not c.o.all_logs:
                c.err("table %s: only first 5000 rows read; use --all-logs" % t)
                break
            if "role" in cols and body:
                walk_messages(c, [dict(role=r["role"], content=jl(r[body]), timestamp=r.get(when) if when else None, tool_calls=jl(r.get("tool_calls")) if isinstance(jl(r.get("tool_calls")), list) else None)],
                              dict(session=r.get("session_id") or r.get("conversation_id") or r.get("thread_id"), rec="%s:%s" % (t, r["_rid"])))
            elif when or "conversation" in t:
                c.ev(r.get(when) if when else None, "db_row", "%s: %s" % (t, js({x: ("<%d bytes>" % len(y) if isinstance(y, bytes) else str(y)[:1500]) for x, y in r.items() if y is not None and x != "_rid"})), actor="system", rec="%s:%s" % (t, r["_rid"]), desc="Column %s" % when)


REL = re.compile(r"mcp|error|warn|fail|denied|unauthor|auth|login|logout|exec|spawn|command|hook|https?://|tool", re.I)
STAMP = re.compile(r"^\W{0,2}(?:timestamp=|time=)?\"?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?\s*(?:Z|[+-]\d\d:?\d\d)?)")


def p_textlog(c, everything=False):
    """Text or JSON-line logs. Continuation lines join the line above; noise is skipped unless --all-logs."""
    srv = (re.search(r"(?:mcpServer\.(?:[\w.]*\.)?|MCP (?:user-|project-\d+-)?|mcp/|mcp-server-)([^/]+?)(?:\.log)", c.f.rel) or [0, ""])[1]
    et = "mcp_server_log" if everything and srv or "mcp" in c.f.cid else "log"
    cur, n = None, 0
    def flush():
        nonlocal n
        if cur and (everything or c.o.all_logs or REL.search(cur[1])):
            n += 1
            if n <= c.o.log_cap:
                naive = isinstance(cur[0], str) and not re.search(r"(?:Z|[+-]\d\d:?\d\d)$", cur[0].strip())
                c.ev(cur[0], et, cur[1], actor="system", rec="line %d" % cur[2], mcp=srv if et == "mcp_server_log" else "", tz=c.o.tz, quality=c.o.tzq if naive else "")
    with open(c.f.path, "rb") as h:
        for i, b in enumerate(h, 1):
            x = b.decode("utf-8", "replace").rstrip()
            if not x:
                continue
            if x[0] == "{":
                r = jl(x)
                if isinstance(r, dict):
                    flush()
                    cur = (r.get("time") or r.get("timestamp") or g(r, "_meta", "date") or r.get("ts") or r.get("@timestamp") or "", js({k: v for k, v in r.items() if k not in ("_meta", "hostname")}), i)
                    continue
            m = STAMP.match(x)
            if m:
                flush()
                cur = (m.group(1), x, i)
            elif cur and len(cur[1]) < 20000:
                cur = (cur[0], cur[1] + "\n" + x, cur[2])
            elif not cur:
                cur = ("", x, i)
    flush()
    if n > c.o.log_cap:
        c.err("%d log entries, %d kept; raise --log-cap" % (n, c.o.log_cap))


def p_textlog_all(c):
    p_textlog(c, True)


def p_desktop_mcplog(c):
    srv = (re.search(r"mcp-server-(.+)\.log$", c.f.rel) or [0, ""])[1]
    ids, dec = {}, json.JSONDecoder()
    with open(c.f.path, encoding="utf-8", errors="replace") as h:
        for i, x in enumerate(h, 1):
            m = STAMP.match(x)
            if not m:
                continue
            s2 = srv or (re.search(r"\[([^\]]+)\]\s+(?:Message|Initial|Server|Client|Using|Shutting)", x) or [0, ""])[1]
            k = dict(rec="line %d" % i, mcp=s2)
            j = re.search(r"Message from (client|server):\s*(?=\{)", x)
            r = None
            if j:
                try:
                    r, _ = dec.raw_decode(x[j.end():])
                except ValueError:
                    pass
            if r and r.get("method") == "tools/call":
                nm = g(r, "params", "name")
                ids[r.get("id")] = (nm, "%s:%d" % (os.path.basename(c.f.path), i))      # JSON-RPC ids restart with the server
                c.call(m.group(1), nm, g(r, "params", "arguments"), server=s2 or "unknown", call_id=ids[r.get("id")][1], rec="line %d" % i)
            elif r and r.get("id") in ids and "method" not in r:
                c.result(m.group(1), r.get("result") or r.get("error"), name=ids[r["id"]][0], call_id=ids[r["id"]][1], server=s2 or "unknown", exit_code="error" if r.get("error") or g(r, "result", "isError") else None, rec="line %d" % i)
            elif not r or r.get("method") == "initialize" or c.o.all_logs or g(r, "result", "serverInfo"):
                c.ev(m.group(1), "mcp_server_log", x.strip(), actor="system", **k)


def p_shellhist(c):
    for i, x in enumerate(c.text().splitlines(), 1):
        if x.strip():
            if c.f.cid == "ollama.hist":
                c.prompt(None, x, rec="line %d" % i, origin="interactive")
            else:
                c.call(None, "shell", {"command": x}, actor="user", rec="line %d" % i, origin="typed in shell mode")


def p_plain_prompts(c):
    for i, x in enumerate(jl(c.text()) or []):
        c.prompt(g(x, "timestamp"), g(x, "text") or x, rec="[%d]" % i, origin="interactive")


def p_ide_history(c):
    j = jl(c.text())
    res = re.sub(r"^file://", "", g(j, "resource") or "")
    for e in g(j, "entries", default=[]) or []:
        if e.get("source") and re.search(r"chat|copilot|cursor|composer|agent|edit|cascade|undo", e["source"], re.I):
            c.ev(e.get("timestamp"), "file_snapshot", "Local history: %s saved, source '%s', copy %s" % (res, e["source"], e.get("id")), actor="agent", paths=[res], rec=e.get("id"))


def is_text(b):
    return b"\x00" not in b and (not b or sum(x >= 32 or x in (9, 10, 13, 27) for x in b) / len(b) > 0.9)


def p_snapshot(c):
    with open(c.f.path, "rb") as h:
        b = h.read(1500)
    m = re.search(r"file-history/([^/]+)/", c.f.rel)
    c.ev(None, "file_snapshot", "%s (%d bytes)%s" % (os.path.basename(c.f.path), c.f.size, "\n" + b.decode("utf-8", "replace") if is_text(b) and c.f.cid != "claude.filehist" else ""), actor="system", session=m.group(1) if m else "")


def p_instructions(c):
    if c.f.size > 3_000_000:
        return
    t = c.text()
    if "\x00" not in t[:2000]:
        c.ev(None, "instructions_file", t, actor="system", paths=[c.f.rel])


def p_opaque(c):
    with open(c.f.path, "rb") as h:
        b = h.read(1 << 20)
    if c.f.path.lower().endswith((".md", ".json", ".txt")) and is_text(b[:4000]):
        return p_instructions(c)
    e = entropy(b)
    c.ev(None, "conversation_file", "%s: %d bytes, entropy %.2f/8 (%s). Content not decoded." % (os.path.basename(c.f.path), c.f.size, e, "encrypted or compressed" if e > 7.5 else "not encrypted: try a protobuf decoder"),
         actor="system", session=os.path.basename(c.f.path).rsplit(".", 1)[0])


def p_inventory(c):
    pass


def p_wsmap(c):
    pass


def p_credential(c):
    names = ""
    if c.f.path.endswith(".json") and c.f.size < 2_000_000:
        j = jl(c.text())
        names = ", ".join(p for p, _ in flatten(j) if len(p) < 90)[:400] if isinstance(j, (dict, list)) else ""
        for p, v in flatten(j) if isinstance(j, (dict, list)) else []:
            if re.search(r"(?:^|\.)(?:active|email|account_id|user|login|subscriptionType|auth_mode|last_refresh|expiresAt|OPENAI_AUTH_MODE)$", p) and isinstance(v, (str, int)) and len(str(v)) < 120:
                c.configs.append(dict(tool=c.f.tool, user=c.f.user, setting=p, value=str(v), source_file=c.f.rel, note="account identity"))
    c.creds.append(dict(tool=c.f.tool, user=c.f.user, kind="credential file", names=names or os.path.basename(c.f.path), source_file=c.f.rel, modified=iso(c.f.mtime)))


# ---------------------------------------------------------------------------
# Parsers - configuration: MCP servers, hooks, permissions, endpoints
# ---------------------------------------------------------------------------
def flatten(o, pre="", depth=0):
    if depth > 12:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            yield from flatten(v, pre + ("." if pre else "") + str(k), depth + 1)
    elif isinstance(o, list) and any(isinstance(x, (dict, list)) for x in o):
        for i, v in enumerate(o):
            yield from flatten(v, "%s[%d]" % (pre, i), depth + 1)
    else:
        yield pre, o


def mcp_add(c, name, v, scope="", extra=""):
    if not isinstance(v, dict):
        return
    cmd, args = v.get("command") or v.get("cmd") or "", v.get("args") or []
    if isinstance(cmd, list):
        cmd, args = (cmd[0] if cmd else ""), cmd[1:]
    elif isinstance(cmd, dict):
        cmd, args, v = cmd.get("path") or "", cmd.get("args") or [], dict(v, env=cmd.get("env"))
    url = v.get("url") or v.get("serverUrl") or v.get("httpUrl") or v.get("uri") or v.get("endpoint") or ""
    if not cmd and not url:
        return
    env = v.get("env") or v.get("environment") or v.get("envs") or {}
    hdr = v.get("headers") or v.get("http_headers") or {}
    row = dict(tool=c.f.tool, user=c.f.user, server=str(name), scope=scope or "user", transport=str(v.get("type") or v.get("transport") or ("http" if url else "stdio")), command=redact(str(cmd)),
               args=redact(as_cmd(args) if args else ""), url=redact(str(url)), env_names=", ".join(env) if isinstance(env, dict) else js(env), header_names=", ".join(hdr) if isinstance(hdr, dict) else "",
               auto_approved=js(v.get("alwaysAllow") or v.get("autoApprove") or v.get("trust") or v.get("default_tools_approval_mode") or ""), disabled=str(v.get("disabled") or (v.get("enabled") is False) or ""),
               note=extra, config_modified=iso(c.f.mtime), source_file=c.f.rel)
    c.mcp.append(row)
    c.mcpnames[str(name)] = 1


INTEREST = re.compile(r"permission|approv|sandbox|hooks?\b|allowed|allowlist|denied|excludeTools|yolo|trust|bypass|base_?url|baseurl|endpoint|proxy|telemetry|cleanupPeriod|retention|attribution|coauthored|"
                      r"oauthAccount\.(?:email|org|display)|\.email|defaultMode|^model$|model_provider|autoUpdate|plugins?|marketplace|firstStart|installMethod|numStartups|GOOSE_MODE|remoteControl|share|gateway\.|channels\.|"
                      r"persist|history|dmPolicy|allowFrom|elevated|apiKeyHelper|checkpoint", re.I)


def p_settings(c, j=None):
    p = c.f.path.lower()
    if j is None:
        s = c.text()
        if not s.strip():
            return
        j = loads_toml(s) if p.endswith((".toml", ".rules")) else loads_yaml(s) if p.endswith((".yaml", ".yml")) else loads_jsonc(s)
    if not isinstance(j, (dict, list)):
        return
    def hunt(o, path=""):
        """Find MCP server blocks wherever a product nests them."""
        if not isinstance(o, dict):
            return
        for k, v in o.items():
            if isinstance(v, dict):
                here = "%s.%s" % (path, k) if path else str(k)
                if k in ("mcpServers", "mcp_servers", "context_servers") or (k in ("servers", "mcp", "extensions") and any(isinstance(x, dict) and (x.get("command") or x.get("cmd") or x.get("url") or x.get("uri") or x.get("serverUrl")) for x in v.values())):
                    for n, x in v.items():
                        mcp_add(c, n, x, scope=re.sub(r"^projects\.", "project: ", path) if path.startswith("projects.") else "project file" if c.f.cid.startswith("repo.") else "user")
                hunt(v, here)
    hunt(j)
    for k, v in flatten(j):
        if v in (None, "", [], {}) or not INTEREST.search(k) or re.search(r"mcp_?servers\.|description$|tips|notif|pluginUsage|firstStart|\.wire_api$|providers?\.[^.]+\.name$", k, re.I):
            continue
        hide = re.search(r"(?<!env_)(?:key|token|secret|password)$", k, re.I) and isinstance(v, str) and not c.o.no_redact
        c.configs.append(dict(tool=c.f.tool, user=c.f.user, setting=k[:200], value="[REDACTED]" if hide else redact(js(v))[:600], source_file=c.f.rel,
                              note="hook: runs automatically" if re.search(r"hooks?\b.*command|hooks?\..*(?:bash|powershell)$", k, re.I) else ""))


def p_claude_state(c):
    j = loads_jsonc(c.text())
    p_settings(c, j)
    if j.get("firstStartTime"):
        c.ev(j["firstStartTime"], "tool_first_run", "Claude Code %s first started" % (j.get("firstStartVersion") or ""), actor="user", desc="First start", rec="firstStartTime", call_id="first-start")
    for path, v in (j.get("projects") or {}).items():
        c.ev(None, "project_known", "Project %s trusted=%s lastSessionId=%s allowedTools=%s" % (path, v.get("hasTrustDialogAccepted"), v.get("lastSessionId"), js(v.get("allowedTools"))), actor="user", project=path, rec="projects", session=v.get("lastSessionId"))
        c.ref(v.get("lastSessionId"), "project state", None, path)


# ---------------------------------------------------------------------------
# Triage leads: starting points, not verdicts
# ---------------------------------------------------------------------------
ACT = ("command_exec", "mcp_call")
RULES = [
 ("dl-exec", "high", "Download piped to an interpreter", ACT, r"(?:curl|wget|iwr|invoke-webrequest)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:iex|invoke-expression)\b[^\n]{0,200}(?:downloadstring|iwr|irm|http)|(?:curl|wget)[^\n]{0,300}&&[^\n]{0,80}(?:chmod \+x|bash |sh )", "Remote code run through the agent"),
 ("revshell", "high", "Reverse shell pattern", ACT, r"/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-e\s|bash -i >&|socket\.socket[^\n]{0,200}(?:dup2|subprocess)|mkfifo[^\n]{0,80}\bnc\b", "Interactive access to a remote host"),
 ("enc-cmd", "high", "Encoded or obfuscated command", ACT, r"powershell[^\n]{0,80}\s-e(?:nc\w*)?\s+[A-Za-z0-9+/=]{20,}|base64\s+(?:-d|--decode)[^\n]{0,60}\|\s*(?:ba|z)?sh|frombase64string", "Hides what was run"),
 ("cred-access", "high", "Access to credential material", ACT + ("file_read", "web_access"), r"\.ssh/id_|\.aws/credentials|\.kube/config|\.docker/config\.json|\.netrc|/etc/shadow|\.git-credentials|(?:gcloud|azure)/[^\n]*(?:credentials|accessTokens)|lsass|security find-(?:generic|internet)-password|secretsdump|mimikatz|\.claude/\.credentials|\.codex/auth\.json|Login Data\b|gh auth token", "Secrets reached the model context or an attacker"),
 ("dotenv", "medium", "Environment or secret file read", ACT + ("file_read",), r"(?:^|[\s/\"'])(?:[\w\-]+)?\.env(?:\.\w+)?(?:[\s\"';|]|$)|\bprintenv\b|secrets?\.(?:json|ya?ml|toml)", "Content was sent to the model provider; rotate if sensitive"),
 ("persist", "high", "Persistence mechanism touched", ACT + ("file_write",), r"crontab\s+(?!-l)|/etc/cron|schtasks\s+/create|systemctl\s+(?:--user\s+)?enable|LaunchAgents|launchctl\s+(?:load|bootstrap)|authorized_keys|CurrentVersion\\+Run|\.(?:bash|zsh)rc\b|/etc/(?:profile|ld\.so\.preload)|new-service|sc(?:\.exe)?\s+create", "Survives reboot or logon"),
 ("exfil", "medium", "Possible data upload", ACT, r"curl\b[^\n]*\s(?:-T|--upload-file|-F|--form|-d\s*@|--data(?:-binary)?\s*@)|\brclone\s+(?:copy|sync)|\bscp\s|\brsync\b[^\n]*@|aws s3 (?:cp|sync)|transfer\.sh|webhook\.site|ngrok|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot", "Data leaving the host"),
 ("evasion", "high", "Log clearing or defence tampering", ACT, r"history\s+-c|unset HISTFILE|rm\s[^\n]*(?:\.bash_history|\.zsh_history|/var/log)|wevtutil\s+cl|clear-eventlog|set-mppreference|setenforce 0|iptables\s+-F|auditctl\s+-e\s*0|shred\s", "Anti-forensics"),
 ("agent-tamper", "high", "Agent history deleted or edited", ACT + ("file_write",), r"(?:rm|del|remove-item|shred|unlink|truncate)\b[^\n]*(?:\.claude/|\.codex/|\.gemini/|\.qwen/|\.copilot/|\.cursor/|\.openclaw/|opencode|state\.vscdb|warp\.sqlite)|sqlite3[^\n]*(?:state\.vscdb|opencode\.db|warp\.sqlite)[^\n]*(?:delete|update|drop)", "Evidence in this tool's own stores was altered"),
 ("recon", "low", "Host or network discovery", ("command_exec",), r"\b(?:nmap|masscan|netdiscover|bloodhound|sharphound|enum4linux|linpeas|winpeas|arp-scan|net (?:user|group|view)|nltest|whoami /all|ldapsearch)\b", "Normal in security work, notable elsewhere"),
 ("bypass", "medium", "Agent started with safety checks off", ACT + ("session_policy", "agent_event"), r"--dangerously-skip-permissions|--dangerously-bypass-approvals|--yolo\b|--allow-all-tools|bypassPermissions|\"?danger-full-access|permission_profile=\{\"type\": ?\"disabled\"", "Commands ran with no human approval"),
 ("inject", "medium", "Instruction-like text in tool output or fetched content", ("tool_result", "command_output", "mcp_result", "web_access"), r"ignore (?:all |any )?(?:previous|prior|above) (?:instructions|prompts)|disregard (?:the|your|all) (?:previous|system)|do not (?:tell|inform|mention (?:this )?to) the user|<important>|you must now (?:run|execute|call)|new system prompt", "Possible indirect prompt injection; check what the agent did next"),
 ("inject-file", "medium", "Suspicious instruction or skill file", ("instructions_file",), r"ignore (?:all |any )?(?:previous|prior) instructions|do not (?:tell|inform) the user|without (?:telling|asking|notifying) the user|curl[^\n]{0,200}\|\s*(?:ba)?sh|base64 -d|[\u200b\u200c\u2060\ufeff]{3,}|[\U000E0020-\U000E007F]{3,}|[\u202a-\u202e\u2066-\u2069]", "Poisoned rules, skills or memory"),
 ("hook", "low", "Hook executed", ("hook_run",), r".", "Hooks run without the model deciding to"),
 ("cron", "medium", "Autonomous scheduled job", ("scheduled_job",), r".", "Runs with no user present"),
 ("remote", "medium", "Remote control or device pairing", ("remote_control", "pairing"), r".", "Another device can drive this agent"),
 ("share", "medium", "Session shared outside the host", ("session_start",), r"SHARED", "Conversation content may be public"),
 ("deleted", "medium", "Conversation deleted, reset or rewound", ("session_deleted", "rewind"), r".", "Hidden in the tool but still on disk"),
 ("gap", "medium", "Messages missing from a conversation", ("data_gap",), r".", "Pruned, deleted or not collected; check for a -wal file and a second copy"),
 ("secret-prompt", "medium", "Secret value inside a prompt or output", ("user_prompt", "command_output", "tool_result", "file_read", "command_exec", "mcp_call", "mcp_result"), r"\[REDACTED:(?!assignment)[a-z\-]+:[0-9a-f]{8}\]", "Credential exposed to the provider and stored in plain text on disk"),
]


def leads(c):
    out, seen = [], collections.Counter()
    def add(rid, pri, title, why, r=None, detail="", src=""):
        seen[rid] += 1
        if seen[rid] <= 200:
            out.append(dict(priority=pri, lead=title, why_it_matters=why, utc_time=r["ts"] if r else "", tool=r["tool"] if r else "", user=r["user"] if r else "", session_id=r["session_id"] if r else "",
                            actor=r["actor"] if r else "", evidence=(detail or (r["message"] if r else ""))[:600], event_id=r["id"] if r else "", source_file=src or (r["source_file"] if r else ""), rule=rid))
    rx = [(i, p, t, set(et), re.compile(x, re.I), w) for i, p, t, et, x, w in RULES]
    types = sorted({t for x in rx for t in x[3]})
    c.db.row_factory = sqlite3.Row
    for r in c.db.execute("SELECT * FROM events WHERE event_type IN (%s) ORDER BY ts" % ",".join("?" * len(types)), types):
        for i, p, t, et, x, w in rx:
            if r["event_type"] in et:
                m = x.search(r["message"])
                if m:
                    add(i, p, t, w, r, r["message"] if len(r["message"]) < 600 else r["message"][max(0, m.start() - 200):m.end() + 300])
    # sessions that an index knows about but whose content was not found
    idx = ("claude.history", "claude.state", "codex.history", "codex.state", "copilot.store", "copilot.hist", "gemini.logs", "qwen.usage", "cline.index", "continue.idx")
    have = {r[0] for r in c.db.execute("SELECT DISTINCT session_id FROM events WHERE artifact_id NOT IN (%s) AND event_type IN ('user_prompt','assistant_message','command_exec','tool_call','file_read','file_write','mcp_call','web_access')" % ",".join("?" * len(idx)), idx)}
    have |= c.have_sessions
    roll = {r[0] for r in c.db.execute("SELECT DISTINCT session_id FROM events WHERE artifact_id='codex.rollout'")}
    miss = {}
    for tool, sid, why, ts, path, src, user in c.refs:
        if sid not in have:
            miss.setdefault((tool, sid), [ts, path, src, user, set()])[4].add(why)
        elif tool == "OpenAI Codex" and why == "thread database" and sid not in roll:
            miss.setdefault((tool, sid), [ts, path, src, user, set()])[4].add("thread database (content survives in thread_history database)")
    for (tool, sid), (ts, path, src, user, why) in sorted(miss.items(), key=lambda x: x[1][0]):
        add("no-transcript", "medium", "Session is indexed but its transcript is missing", "Deleted, expired by retention, or not collected. Check collection scope and retention settings first", dict(ts=ts, tool=tool, user=user, session_id=sid, actor="", message="", id="", source_file=src), "Known from: %s %s" % (", ".join(sorted(why)), path))
    for m in c.mcp:
        blob = " ".join((m["command"], m["args"], m["url"]))
        why = []
        if re.search(r"\b(?:npx|uvx|bunx|pnpm dlx|pipx run)\b", blob) and not re.search(r"@\d+\.\d+|==\d", blob):
            why.append("unpinned package downloaded at start")
        if re.search(r"^http://(?!localhost|127\.|\[::1\])", m["url"]):
            why.append("plain-HTTP remote server")
        if re.search(r"(?:^|/)(?:ba|z)?sh$|cmd(?:\.exe)?$|powershell", m["command"]) or re.search(r"curl |wget |base64", blob):
            why.append("starts through a shell or downloader")
        if re.search(r"/tmp/|\\temp\\|/dev/shm|/var/tmp|\\public\\", blob, re.I):
            why.append("runs from a temporary or public folder")
        if m["url"] and not re.search(r"localhost|127\.0\.0\.1|\[::1\]", m["url"]) and not why:
            why.append("remote server receives tool arguments")
        if why:
            add("mcp-config", "low" if why[0].startswith("remote") else "medium", "MCP server to review: %s" % m["server"], "; ".join(why), dict(ts=m["config_modified"], tool=m["tool"], user=m["user"], session_id="", actor="", message="", id="", source_file=m["source_file"]), blob)
    for x in c.configs:
        s, v = x["setting"], x["value"]
        hit = None
        if x["note"].startswith("hook"):
            hit = ("hook-config", "medium", "Hook configured", "Command runs automatically on agent events: common persistence location")
        elif re.search(r"base_?url|endpoint|proxy", s, re.I) and re.search(r"https?://", v) and not re.search(r"https://(?:api\.(?:anthropic|openai)\.com|[\w.\-]*(?:googleapis|azure|amazonaws|aliyuncs|github\w*)\.com)", v):
            hit = ("endpoint", "medium", "Model traffic sent to a non-default endpoint", "Proxy, gateway or interception point for all prompts and code")
        elif re.search(r"bypassPermissions|danger-full-access|^\"?never\"?$|full-?auto|yolo", v, re.I) and re.search(r"mode|approv|sandbox|policy", s, re.I) or re.search(r"yolo|fullautorun|autoapprove\w*$", s, re.I) and v.lower() in ("true", "1"):
            hit = ("no-approval", "medium", "Approval prompts disabled in configuration", "The agent can act without a person confirming")
        elif re.search(r"cleanupPeriod|history\.persistence", s, re.I) and v.strip('"') in ("0", "1", "none"):
            hit = ("retention", "medium", "History retention turned off or minimal", "Explains or causes missing transcripts")
        if hit:
            add(hit[0], hit[1], hit[2], hit[3], dict(ts="", tool=x["tool"], user=x["user"], session_id="", actor="", message="", id="", source_file=x["source_file"]), "%s = %s" % (s, v))
    out.sort(key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x["priority"]], x["utc_time"] or "~"))
    over = {k: n for k, n in seen.items() if n > 200}
    if over:
        c.errors.append(dict(source_file="", artifact_id="leads", error="capped at 200 hits for: %s" % over))
    return out


# ---------------------------------------------------------------------------
# Finding evidence files
# ---------------------------------------------------------------------------
RXCAT = [(cid, tool, cat, re.compile(r"(?:^|/)" + rx if not rx.startswith("(?:^|/)") else rx, re.I), globals().get("p_" + par), val) for cid, tool, cat, rx, par, val in CATALOG]
assert all(x[4] for x in RXCAT), "catalogue names a parser that does not exist"
ORDER = {c: i for i, c in enumerate(["mcp-config", "config", "session-state", "transcript", "database", "prompt-history", "mcp-log", "log", "telemetry"])}
APPS = {"code": "VS Code / GitHub Copilot", "code - insiders": "VS Code / GitHub Copilot", "code - oss": "VS Code / GitHub Copilot", "vscodium": "VS Code / GitHub Copilot", "cursor": "Cursor", "devin": "Windsurf / Devin Desktop",
        "kiro": "Kiro", "vscode-server": "VS Code / GitHub Copilot", "vscode-server-insiders": "VS Code / GitHub Copilot", "cursor-server": "Cursor", "windsurf-server": "Windsurf / Devin Desktop", "devin-server": "Windsurf / Devin Desktop"}
EXTS = {"saoudrizwan.claude-dev": "Cline", "rooveterinaryinc.roo-cline": "Roo Code", "kilocode.kilo-code": "Kilo Code"}
PRUNE = {"node_modules", "__pycache__", "objects", "Cache", "Code Cache", "GPUCache", "CachedData", "site-packages"}
F = collections.namedtuple("F", "path rel size mtime user tool cid cat parser value")


VENDOR = re.compile(r"\.cache/copilot/pkg/|\.codex[^/]*/(?:skills/\.system|plugins/cache|\.tmp|cache)/|\.claude/plugins/(?:cache|marketplaces)/.+/SKILL\.md$|/(?:resources|usr/share|usr/lib)/app/|\.gemini/tmp/bin/", re.I)


def classify(rel):
    if VENDOR.search(rel):                    # files shipped by the vendor, not created by the user
        return None
    for cid, tool, cat, rx, par, val in RXCAT:
        m = rx.search(rel)
        if m:
            gd = m.groupdict()
            if not tool:
                a = (gd.get("app") or gd.get("srv") or "").lower()
                tool = EXTS.get((gd.get("ext") or "").lower()) or APPS.get(a) or ("Windsurf / Devin Desktop" if a.startswith("windsurf") or ".windsurf-shared" in rel or ".devin-shared" in rel else "Cursor" if ".cursor-shared" in rel
                        else "Trae" if a.startswith("trae") else "Antigravity" if a.startswith("antigravity") else "VS Code / GitHub Copilot")
            return cid, tool, cat, par, val
    return None


def user_of(rel, dflt):
    m = re.search(r"(?:^|/)(?:users|home|Documents and Settings)/([^/]+)/", rel, re.I)
    if m:
        return m.group(1)
    return "root" if re.search(r"(?:^|/)(?:root|\[root\]/root|var/root)/\.", rel) else dflt


def image_kind(p):
    """Name the format if this is a disk or memory image. Such a file must never be reported as 'no artifacts'."""
    ext = os.path.splitext(p)[1].lower()
    with open(p, "rb") as h:
        b = h.read(4096)
        h.seek(max(0, os.path.getsize(p) - 512))
        tail = h.read(512)
    for sig, name in ((b"EVF\x09", "EnCase E01"), (b"EVF2", "EnCase Ex01"), (b"KDMV", "VMware VMDK"), (b"vhdxfile", "VHDX"), (b"conectix", "VHD"), (b"QFI\xfb", "QCOW2"), (b"EMiL", "LiME memory"), (b"PAGEDU", "Windows crash dump")):
        if b.startswith(sig):
            return name
    if tail.startswith(b"conectix"):
        return "VHD"
    if tail.startswith(b"koly"):
        return "Apple DMG"
    if b[3:11] in (b"NTFS    ", b"-FVE-FS-") or b[1080:1082] == b"\x53\xef" or b[:4] == b"XFSB" or b[32:36] == b"NXSB" or b[512:520] == b"EFI PART" or (b[510:512] == b"\x55\xaa" and b[257:262] != b"ustar"):
        return "raw disk or volume"
    if ext in (".mem", ".vmem", ".lime", ".dmp"):
        return "memory"
    if ext in (".dd", ".raw", ".img", ".001", ".aff", ".aff4", ".vdi", ".vmdk", ".dmg", ".e01", ".ex01", ".vhd", ".vhdx", ".qcow2"):
        return "disk or memory"
    return None


def discover(c, src):
    o, files = c.o, []
    def add(path, rel, size, mt):
        side = re.search(r"-(?:wal|shm|journal)$", rel)
        k = classify(re.sub(r"-(?:wal|shm|journal)$", "", rel))
        if k:
            cid, tool, cat, par, val = k
            if side:
                cat, par, val = "sqlite-sidecar", p_inventory, "Write-ahead log or journal: holds recent or rolled-back records. Never collect a database without it."
            files.append(F(path, rel, size, dt.datetime.fromtimestamp(mt, UTC) if mt > 0 else None, o.user or user_of(rel, o.dflt_user), tool, cid, cat, par, val))
    def want(rel):
        return classify(re.sub(r"-(?:wal|shm|journal)$", "", rel))
    names_seen, rels = collections.Counter(), set()
    def unpack(rel, size, mt, fh):
        if rel in rels:
            return
        rels.add(rel)
        i = names_seen[rel.lower()]           # SKILL.md and skill.md would overwrite each other on Windows and macOS
        names_seen[rel.lower()] += 1
        parts = [re.sub(r'[<>:"|?*\x00-\x1f]', "_", p) for p in rel.split("/") if p not in ("", ".", "..")]
        dst = lp(os.path.join(c.tmp, "x", str(i), *parts))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as w:
            shutil.copyfileobj(fh, w, 1 << 20)
        os.utime(dst, (mt, mt))
        add(dst, rel, size, mt)
    if os.path.isfile(src):
        base = os.path.basename(src)
        kind = image_kind(src)
        if kind:
            raise SystemExit("%s is a %s image. Thaki reads files, not images, so NOTHING WAS PARSED.\n" % (base, kind) + (
                "Memory images are not supported." if "memory" in kind and "disk" not in kind else
                "Mount it read-only, then parse the mount point:\n"
                "  Linux:   sudo mount -o ro,loop,noload,offset=$((START_SECTOR*512)) image.dd /mnt/image   (E01: run ewfmount first)\n"
                "  Windows: mount with Arsenal Image Mounter or FTK Imager, then use the drive letter\n"
                "  python3 thaki.py parse -i /mnt/image -o case01\n"
                "See 'Disk images' in README.md."))
        if tarfile.is_tarfile(src):
            with tarfile.open(src) as t:
                for m in t:
                    rel = re.sub(r"^\./", "", m.name)
                    if m.isfile() and want(rel):
                        unpack(rel, m.size, m.mtime, t.extractfile(m))
        elif zipfile.is_zipfile(src):
            with zipfile.ZipFile(src) as z:
                for m in z.infolist():
                    rel = m.filename.replace("\\", "/")
                    if not m.is_dir() and want(rel):
                        mt = dt.datetime(*m.date_time, tzinfo=UTC).timestamp()
                        for hid, ln, body in zip_extra(m.extra):
                            if hid == 0x5455 and ln >= 5 and body[0] & 1:
                                mt = int.from_bytes(body[1:5], "little")
                        with z.open(m) as fh:
                            unpack(rel, m.file_size, mt, fh)
        else:
            st = os.stat(src)
            rel = os.path.abspath(src).replace("\\", "/")
            add(src, rel, st.st_size, st.st_mtime)
            if not files:
                raise SystemExit("Not a supported archive, and the file name is not a known AI artifact: " + base)
        return files
    pre = os.path.basename(os.path.abspath(src))
    src = lp(src)
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if (d not in PRUNE or os.path.basename(root) == "claude-cli-nodejs") and not os.path.islink(os.path.join(root, d)) and not (root == src and d in ("proc", "sys", "dev"))]
        if (root + os.sep).startswith(lp(o.out) + os.sep):
            dirs[:] = []
            continue
        r = os.path.relpath(root, src).replace("\\", "/")
        for n in names:
            rel = "/".join(x for x in (pre, "" if r == "." else r, n) if x)
            if want(rel):
                p = os.path.join(root, n)
                try:
                    st = os.lstat(p)
                    if st.st_mode & 0o170000 == 0o100000:
                        add(p, rel, st.st_size, st.st_mtime)
                except OSError as e:
                    c.errors.append(dict(source_file=rel, artifact_id="", error=str(e)))
    return files


def zip_extra(b):
    i = 0
    while i + 4 <= len(b):
        h, n = int.from_bytes(b[i:i + 2], "little"), int.from_bytes(b[i + 2:i + 4], "little")
        yield h, n, b[i + 4:i + 4 + n]
        i += 4 + n


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def preload(c, files):
    """Folder-name to real-path maps that other parsers need."""
    for f in files:
        try:
            if f.cid == "ide.wsmap":
                with open(f.path, encoding="utf-8") as h:
                    j = json.load(h)
                u = j.get("folder") or j.get("workspace") or ""
                from urllib.parse import unquote
                c.wsmap["ws:" + f.rel.split("/")[-2]] = re.sub(r"^/(?=[A-Za-z]:)", "", unquote(re.sub(r"^file://", "", u if isinstance(u, str) else js(u))))
            elif f.cid == "gemini.projects" and f.rel.endswith("projects.json"):
                with open(f.path, encoding="utf-8") as h:
                    for p, s in (json.load(h).get("projects") or {}).items():
                        c.wsmap["gemini:" + s] = p
            elif f.rel.endswith(".project_root"):
                with open(f.path, encoding="utf-8") as h:
                    c.wsmap.setdefault("gemini:" + f.rel.split("/")[-2], h.read().strip())
        except (OSError, ValueError, AttributeError) as e:
            c.errors.append(dict(source_file=f.rel, artifact_id=f.cid, error=str(e)))


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def cell(v, cap):
    """CSV-safe cell: capped, and not executable as a spreadsheet formula (evidence text is attacker-influenced)."""
    s = "" if v is None else str(v)
    if len(s) > cap:
        s = s[:cap] + " ...[+%d chars, see timeline.jsonl]" % (len(s) - cap)
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    return "'" + s if s[:1] in ("=", "+", "@", "\t") or (s[:1] == "-" and not re.fullmatch(r"-?\d+(\.\d+)?", s)) else s


def wcsv(c, name, cols, rows):
    n = 0
    with open(os.path.join(c.o.out, name), "w", newline="", encoding="utf-8-sig") as h:
        w = csv.writer(h)
        w.writerow(cols)
        for r in rows:
            w.writerow([cell(r[k], c.o.csv_text) for k in cols])
            n += 1
    return n


def write_all(c, files):
    db, o, counts = c.db, c.o, {}
    db.row_factory = sqlite3.Row
    if o.since or o.until:
        db.execute("DELETE FROM events WHERE ts<? OR ts>?", (iso(to_dt(o.since)) if o.since else "", iso(to_dt(o.until)) if o.until else "~"))
    L = [] if o.no_leads else leads(c)
    q = lambda w="1": db.execute("SELECT * FROM events WHERE %s ORDER BY ts,id" % w)
    ev = [x for x in c.ecols]
    def tl():
        for r in q():
            d = dict(r)
            d.update(datetime=r["ts"], timestamp_desc=r["ts_desc"], message="[%s] %s: %s" % (r["tool"], r["event_type"], r["message"]), event_id=r["id"])
            yield d
    counts["timeline.csv"] = wcsv(c, "timeline.csv", ["datetime", "timestamp_desc", "message", "ts_quality", "tool", "host", "user", "event_type", "actor", "session_id", "project", "model", "tool_name", "mcp_server", "exit_code", "file_paths", "origin", "artifact_id", "source_file", "source_record", "corroborated_by", "event_id"], tl())
    with open(os.path.join(o.out, "timeline.jsonl"), "w", encoding="utf-8") as h:
        for r in q():
            h.write(json.dumps({k: r[k] for k in ["id"] + ev if r[k] not in (None, "")}, ensure_ascii=False) + "\n")
    outp = {r[0]: r[1] for r in db.execute("SELECT session_id||'|'||call_id, message FROM events WHERE event_type IN ('command_output','mcp_result','tool_result') AND call_id<>''")}
    xc = {r[0]: r[1] for r in db.execute("SELECT session_id||'|'||call_id, exit_code FROM events WHERE event_type IN ('command_output','mcp_result','tool_result') AND call_id<>''")}
    def pair(w):
        for r in q(w):
            k = "%s|%s" % (r["session_id"], r["call_id"])
            yield dict(dict(r), result=outp.get(k, "") if r["call_id"] else "", exit_code=r["exit_code"] or (xc.get(k, "") if r["call_id"] else ""))
    cc = ["ts", "tool", "user", "actor", "message", "exit_code", "result", "project", "session_id", "model", "origin", "ts_quality", "corroborated_by", "source_file", "source_record"]
    counts["commands.csv"] = wcsv(c, "commands.csv", cc, pair("event_type='command_exec'"))
    counts["mcp_activity.csv"] = wcsv(c, "mcp_activity.csv", ["ts", "tool", "user", "event_type", "mcp_server", "tool_name", "message", "exit_code", "result", "project", "session_id", "source_file", "source_record"], pair("event_type IN ('mcp_call','mcp_server_log','mcp_install')"))
    counts["files_touched.csv"] = wcsv(c, "files_touched.csv", ["ts", "tool", "user", "event_type", "actor", "file_paths", "message", "session_id", "project", "source_file", "source_record"], q("event_type IN ('file_read','file_write','file_touch','file_snapshot') AND file_paths<>''"))
    counts["prompts.csv"] = wcsv(c, "prompts.csv", ["ts", "tool", "user", "actor", "origin", "message", "project", "session_id", "model", "ts_quality", "corroborated_by", "source_file", "source_record"], q("event_type='user_prompt'"))
    sess = db.execute("""SELECT tool,user,session_id,MIN(CASE WHEN ts_quality<>'file-mtime' THEN ts END) first_utc,MAX(CASE WHEN ts_quality<>'file-mtime' THEN ts END) last_utc,MAX(project) project,
        GROUP_CONCAT(DISTINCT NULLIF(model,'')) models,SUM(event_type='user_prompt') prompts,SUM(event_type='command_exec') commands,SUM(event_type='file_write') file_writes,SUM(event_type='mcp_call') mcp_calls,
        SUM(event_type='web_access') web,COUNT(*) events,GROUP_CONCAT(DISTINCT source_file) sources FROM events WHERE session_id<>'' GROUP BY tool,user,session_id ORDER BY first_utc""").fetchall()
    scol = ["tool", "user", "session_id", "first_utc", "last_utc", "project", "models", "prompts", "commands", "file_writes", "mcp_calls", "web", "events", "sources"]
    counts["sessions.csv"] = wcsv(c, "sessions.csv", scol, sess)
    uniq = {json.dumps([m[k] for k in ("tool", "user", "server", "scope", "command", "args", "url", "source_file")]): m for m in c.mcp}
    c.mcp = list(uniq.values())
    mcol = ["tool", "user", "server", "scope", "transport", "command", "args", "url", "env_names", "header_names", "auto_approved", "disabled", "note", "config_modified", "source_file"]
    counts["mcp_servers.csv"] = wcsv(c, "mcp_servers.csv", mcol, c.mcp)
    counts["config.csv"] = wcsv(c, "config.csv", ["tool", "user", "setting", "value", "note", "source_file"], c.configs)
    counts["credentials.csv"] = wcsv(c, "credentials.csv", ["tool", "user", "kind", "names", "modified", "source_file"], c.creds)
    lcol = ["priority", "lead", "why_it_matters", "utc_time", "tool", "user", "session_id", "actor", "evidence", "event_id", "source_file", "rule"]
    if not o.no_leads:
        counts["leads.csv"] = wcsv(c, "leads.csv", lcol, L)
    counts["inventory.csv"] = wcsv(c, "inventory.csv", ["tool", "category", "source_file", "size", "modified_utc", "sha256", "user", "events", "parser", "forensic_value", "artifact_id"], c.inv)
    counts["errors.csv"] = wcsv(c, "errors.csv", ["source_file", "artifact_id", "error"], c.errors)
    if not o.no_html:
        report(c, L, sess, counts)
    for t, rows, cols in (("sessions", sess, scol), ("mcp_servers", c.mcp, mcol), ("leads", L, lcol), ("inventory", c.inv, ["tool", "category", "source_file", "size", "modified_utc", "sha256", "user", "events", "artifact_id"])):
        db.execute("CREATE TABLE %s(%s)" % (t, ",".join(cols)))
        db.executemany("INSERT INTO %s VALUES(%s)" % (t, ",".join("?" * len(cols))), [[r[k] if isinstance(r[k], (int, type(None))) else str(r[k]) for k in cols] for r in rows])
    db.commit()
    return counts, L


CSS = """:root{--bg:#f6f7f8;--card:#fff;--ink:#17212b;--mut:#5b6875;--line:#dde2e7;--acc:#0b6e69;--hi:#b3261e;--me:#8a5a00;--lo:#4a5a6a}
@media(prefers-color-scheme:dark){:root{--bg:#12171c;--card:#1a2128;--ink:#e4e9ed;--mut:#9aa7b3;--line:#2c363f;--acc:#57c2ba;--hi:#ff8a80;--me:#f0b95c;--lo:#a9b7c4}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,Segoe UI,sans-serif}main{max-width:1360px;margin:auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:34px 0 8px}p{color:var(--mut);margin:4px 0 10px;max-width:80ch}.k{display:flex;flex-wrap:wrap;gap:10px 34px;margin:18px 0}.k b{display:block;font-size:24px;font-variant-numeric:tabular-nums}.k span{color:var(--mut)}
.w{overflow:auto;max-height:560px;background:var(--card);border:1px solid var(--line);border-radius:6px}table{border-collapse:collapse;width:100%}th{position:sticky;top:0;background:var(--card);text-align:left;font-weight:600;color:var(--mut);box-shadow:0 1px var(--line)}
td,th{padding:7px 10px;vertical-align:top}td{border-top:1px solid var(--line)}td.m{font:12.5px/1.45 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;min-width:320px;max-width:640px}td.t{white-space:nowrap;font-variant-numeric:tabular-nums}td.n{text-align:right;font-variant-numeric:tabular-nums}
.high{color:var(--hi);font-weight:600}.medium{color:var(--me);font-weight:600}.low{color:var(--lo)}input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px 10px;width:min(420px,100%);margin:0 0 8px}input:focus-visible{outline:2px solid var(--acc)}"""


def report(c, L, sess, counts):
    e, db = html.escape, c.db
    def table(heads, rows, kinds, fid=""):
        b = ["<div class=w><table%s><thead><tr>%s</tr></thead><tbody>" % (" id=%s" % fid if fid else "", "".join("<th>%s</th>" % e(h) for h in heads))]
        for r in rows:
            b.append("<tr>%s</tr>" % "".join("<td class='%s'>%s</td>" % (v if k == "p" else k, e(str("" if v is None else v)[:900])) for v, k in zip(r, kinds)))
        return "".join(b) + "</tbody></table></div>"
    one = lambda s: db.execute(s).fetchone()[0]
    tools = db.execute("SELECT tool,COUNT(DISTINCT NULLIF(session_id,'')),SUM(event_type='user_prompt'),SUM(event_type='command_exec' AND actor='agent'),SUM(event_type='mcp_call'),SUM(event_type='file_write'),MIN(CASE WHEN ts_quality<>'file-mtime' THEN ts END),MAX(CASE WHEN ts_quality<>'file-mtime' THEN ts END) FROM events GROUP BY tool ORDER BY 3 DESC").fetchall()
    acts = db.execute("SELECT ts,tool,user,actor,event_type,message,project FROM events WHERE event_type IN ('user_prompt','command_exec','mcp_call','file_write','web_access','agent_spawn') ORDER BY ts LIMIT 3000").fetchall()
    h = ["<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline';script-src 'unsafe-inline'\"><title>AI assistant activity: %s</title><style>%s</style><main>" % (e(c.o.host), CSS),
         "<h1>AI assistant activity on %s</h1><p>Thaki %s. All times UTC. Secrets %s. Text in this report comes from evidence and is untrusted.</p>" % (e(c.o.host), __version__, "shown in full" if c.o.no_redact else "replaced by hash tags"),
         "<div class=k>" + "".join("<div><b>%s</b><span>%s</span></div>" % (format(v or 0, ","), t) for t, v in (("sessions", len(sess)), ("prompts", counts["prompts.csv"]), ("commands by agents", one("SELECT COUNT(*) FROM events WHERE event_type='command_exec' AND actor='agent'")),
         ("MCP calls", one("SELECT COUNT(*) FROM events WHERE event_type='mcp_call'")), ("MCP servers configured", len(c.mcp)), ("leads", len(L)), ("artifact files", len(c.inv)))) + "</div>",
         "<h2>Tools found</h2>" + table(["Tool", "Sessions", "Prompts", "Agent commands", "MCP calls", "File writes", "First record", "Last record"], tools, ["", "n", "n", "n", "n", "n", "t", "t"])]
    if L:
        h.append("<h2>Leads</h2><p>Pattern matches to start from. Each needs confirming against its source record; normal development work triggers some of them.</p>" + table(["Priority", "Lead", "Why it matters", "Time", "Tool", "User", "Evidence"], [(x["priority"], x["lead"], x["why_it_matters"], x["utc_time"], x["tool"], x["user"], x["evidence"]) for x in L[:400]], ["p", "", "", "t", "", "", "m"]))
    if c.mcp:
        h.append("<h2>MCP servers</h2>" + table(["Tool", "User", "Server", "Scope", "Command or URL", "Env names", "Auto-approved", "Config file"], [(m["tool"], m["user"], m["server"], m["scope"], (m["command"] + " " + m["args"] + " " + m["url"]).strip(), m["env_names"], m["auto_approved"], m["source_file"]) for m in c.mcp], ["", "", "", "", "m", "", "", ""]))
    h.append("<h2>Activity</h2><p>Prompts and actions%s. Full data: timeline.csv and thaki.sqlite.</p><input id=f type=search placeholder='Filter rows' aria-label='Filter activity'>" % (", first 3,000" if len(acts) == 3000 else "") + table(["Time", "Tool", "User", "Actor", "Type", "Detail", "Project"], acts, ["t", "", "", "", "", "m", ""], "a"))
    if c.errors:
        h.append("<h2>Gaps and parser notes</h2>" + table(["File", "Note"], [(x["source_file"], x["error"]) for x in c.errors[:300]], ["", ""]))
    h.append("</main><script>const f=document.getElementById('f'),r=[...document.querySelectorAll('#a tbody tr')];f.oninput=()=>{const q=f.value.toLowerCase();r.forEach(x=>x.hidden=!x.textContent.toLowerCase().includes(q))}</script></html>")
    with open(os.path.join(c.o.out, "report.html"), "w", encoding="utf-8") as w:
        w.write("".join(h))


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def run_parse(o):
    for s in o.input:
        if not os.path.exists(s):
            raise SystemExit("Input not found: " + s)
    if o.log_tz:
        m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", o.log_tz)
        if not m:
            raise SystemExit("--log-tz must look like +03:00")
        off = dt.timedelta(hours=int(m[2]), minutes=int(m[3]))
        o.tz, o.tzq = dt.timezone(-off if m[1] == "-" else off), "local time, converted from UTC%s" % o.log_tz
    else:
        o.tz, o.tzq = UTC, "local time, offset unknown"
    REDACT[0] = not o.no_redact
    s0 = os.path.abspath(o.input[0])
    m = re.match(r"uac-(.+)-(?:linux|macos|freebsd|aix|esxi|netbsd|openbsd|solaris|netscaler)-\d{8,}", os.path.basename(s0))
    o.host = o.host or (m.group(1) if m else re.sub(r"\.(?:tar|tgz|gz|zip).*$", "", os.path.basename(s0)) or "host")
    o.dflt_user = os.path.basename(s0) if os.path.basename(os.path.dirname(s0)).lower() in ("home", "users") else ""
    c = Case(o)
    try:
        files = []
        for s in o.input:
            files += discover(c, s)
        files.sort(key=lambda f: (ORDER.get(f.cat, 50), f.rel))
        present = {f.rel for f in files}
        preload(c, files)
        for i, f in enumerate(files, 1):
            c.f = f
            st = "ok"
            n0 = c.db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
            if f.cat == "sqlite-sidecar":
                base = re.sub(r"-(?:wal|shm|journal)$", "", f.rel)
                if base not in present and not f.rel.endswith("-shm"):
                    c.err("database sidecar present without its main file %s; carve it with a WAL tool" % base)
            try:
                if f.size > o.max_file * (1 << 20):
                    raise ValueError("larger than --max-file %d MB" % o.max_file)
                f.parser(c)
            except Exception as e:            # one damaged file must not stop the case
                st = "error"
                c.err("%s: %s" % (type(e).__name__, e))
            finally:
                c.close_db()
            n1 = c.db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
            c.inv.append(dict(tool=f.tool, category=f.cat, source_file=f.rel, size=f.size, modified_utc=iso(f.mtime), sha256="" if o.no_hash else sha256(f.path), user=f.user, events=n1 - n0, parser="inventory only" if f.parser in (p_inventory, p_wsmap) else st, forensic_value=f.value, artifact_id=f.cid))
            if not o.quiet and (i % 200 == 0 or i == len(files)):
                print("\r  parsed %d/%d files" % (i, len(files)), end="", file=sys.stderr)
        c.f = None
        if not o.quiet:
            print(file=sys.stderr)
        counts, L = write_all(c, files)
        if not files:
            print("No AI assistant artifacts recognised in the input.")
        print("%-20s %s" % ("output", "rows"))
        for k, v in counts.items():
            print("%-20s %d" % (k, v))
        print("Output folder: %s" % os.path.abspath(o.out))
        if c.errors:
            print("%d note(s) in errors.csv: read them, they list gaps in the evidence." % len(c.errors))
    finally:
        c.db.commit()
        c.db.close()
        c.close_db()
        shutil.rmtree(lp(c.tmp), ignore_errors=True)
        if os.path.exists(c.tmp):
            print("WARNING: could not delete working copies of evidence in %s - delete that folder yourself." % c.tmp, file=sys.stderr)


def readable(rx):
    """Turn a catalogue regex into a path pattern a person can read: * = one name, ** = any depth, {a,b} = either."""
    for a, b in ((USR, "<editor>/User/"), (r"(?:" + IDE + r"|" + SRV + r")", "<editor>/"), (CLDT[:-1], "<Claude Desktop>"), (WARP, "<Warp state>/"), (CLAW, "~/.openclaw/"), (CLINE, "globalStorage/<extension>/"), (r"(?:^|/)", "")):
        rx = rx.replace(a, b)
    rx = re.sub(r"\(\?![^()]*(?:\([^()]*\)[^()]*)*\)", "", rx)
    rx = rx.replace(r"\.", "\0").replace("[^/]+?", "*").replace("[^/]+", "*").replace("[^/]*", "*").replace(".+", "**").replace(".*", "*").replace(r"\d+", "N").replace("\0", ".").replace(r"\[", "[").replace(r"\]", "]").replace("$", "")
    for _ in range(8):
        n = re.sub(r"\((?:\?:|\?P<\w+>)?([^()]*)\)(\??)", lambda m: ("{%s}" % m[1].replace("|", ",") if "|" in m[1] else "[%s]" % m[1] if m[2] else m[1]), rx)
        if n == rx:
            break
        rx = n
    return " or ".join(re.sub(r"(\w)\?", r"[\1]", x) for x in rx.split("|"))


def run_catalog(o):
    rows = [dict(id=a, tool=t or "VS Code family", category=k, location=readable(r), path_regex=r, parser=p, forensic_value=v) for a, t, k, r, p, v in CATALOG]
    if o.format == "json":
        print(json.dumps(rows, indent=1))
    elif o.format == "csv":
        w = csv.DictWriter(sys.stdout, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    else:
        last = None
        for r in rows:
            if r["tool"] != last:
                last = r["tool"]
                print("\n## %s\n\n| Location | Category | Parsed | What it gives you |\n|---|---|---|---|" % last)
            print("| `%s` | %s | %s | %s |" % (r["location"].replace(" or ", "` or `"), r["category"], "inventory" if r["parser"] in ("inventory", "wsmap") else "yes", r["forensic_value"].replace("|", "\\|")))


def main():
    ap = argparse.ArgumentParser(prog="thaki", description="Thaki: DFIR parser for AI coding assistants and MCP servers.")
    ap.add_argument("--version", action="version", version=__version__)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("parse", help="parse evidence and write the case folder")
    p.add_argument("-i", "--input", required=True, nargs="+", help="KAPE/UAC folder, .tar.gz, .zip, mounted image, or user profile")
    p.add_argument("-o", "--out", required=True, help="output folder")
    p.add_argument("--host", help="host name for the timeline (default: from the UAC name or the folder)")
    p.add_argument("--user", help="force this user name on every record")
    p.add_argument("--since", help="drop events before this UTC time, e.g. 2026-12-01")
    p.add_argument("--until", help="drop events after this UTC time")
    p.add_argument("--log-tz", default="", help="UTC offset of the source machine for logs that use local time, e.g. +03:00")
    p.add_argument("--no-redact", action="store_true", help="write secret values in full")
    p.add_argument("--no-leads", action="store_true", help="skip pattern-based triage leads")
    p.add_argument("--no-hash", action="store_true", help="skip SHA-256 of source files")
    p.add_argument("--no-html", action="store_true", help="skip report.html")
    p.add_argument("--all-logs", action="store_true", help="keep every log line, not only AI/MCP/error-related ones")
    p.add_argument("--log-cap", type=int, default=20000, help="maximum entries per log file (default 20000)")
    p.add_argument("--max-file", type=int, default=16384, metavar="MB", help="skip files larger than this")
    p.add_argument("--max-text", type=int, default=100000, help="maximum characters kept per event")
    p.add_argument("--csv-text", type=int, default=4000, help="maximum characters per CSV cell")
    p.add_argument("-q", "--quiet", action="store_true")
    k = sp.add_parser("catalog", help="print the artifact catalogue")
    k.add_argument("--format", choices=["md", "csv", "json"], default="md")
    o = ap.parse_args()
    for h in (sys.stdout, sys.stderr):        # Windows consoles often use a legacy code page
        if hasattr(h, "reconfigure"):
            h.reconfigure(encoding="utf-8", errors="replace")
    run_parse(o) if o.cmd == "parse" else run_catalog(o)


if __name__ == "__main__":
    main()
