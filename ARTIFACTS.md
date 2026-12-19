# AI assistant artifacts and their forensic value

Made with `thaki.py catalog`. In locations, `*` is one name, `**` is any depth, `{a,b}` is either one, `[x]` is optional. Paths that start with a dot sit in the user's home folder unless they are project files.

| Placeholder | Windows | macOS | Linux |
|---|---|---|---|
| `<editor>` | `%APPDATA%\{Code,Cursor,Windsurf,Devin,Kiro,Trae...}` | `~/Library/Application Support/{...}` | `~/.config/{...}` |
| `<Claude Desktop>` | `%APPDATA%\Claude` or `%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude` | `~/Library/Application Support/Claude` | `~/.config/Claude` |
| `<Warp state>` | `%LOCALAPPDATA%\warp\Warp\data` | `~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Stable` | `~/.local/state/warp-terminal` |
| `claude-cli-nodejs` | `%LOCALAPPDATA%\claude-cli-nodejs\Cache` | `~/Library/Caches/claude-cli-nodejs` | `~/.cache/claude-cli-nodejs` |

"Inventory" means the file is hashed and listed, but its content is not turned into events.
Always collect SQLite files together with `-wal` and `-journal`: in testing, a fresh Codex `state_5.sqlite` was 4 KB while its `-wal` held all 675 KB of data.

## Claude Code

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.claude/projects/**.jsonl[.superseded*]` | transcript | yes | PRIMARY. Full session record: prompts, replies, every tool call with exact arguments, command output, cwd, git branch, CLI version, sub-agent runs. Proves what ran, where and when, and whether a person or an SDK/automation submitted the prompt. |
| `.claude/history.jsonl` | prompt-history | yes | Every interactively typed prompt with epoch-ms time, project and session ID. Outlives transcripts (which expire, 30 days by default), so it shows sessions whose transcript is gone. Not written by headless `claude -p` runs. |
| `claude-cli-nodejs/**/mcp-logs-*/**.{jsonl,txt,log}` | mcp-log | yes | Per-server MCP connection log: start time, transport, server name/version, server stderr, crashes, linked to session ID and cwd. Lives in the cache directory, so collectors that only take ~/.claude miss it. |
| `.claude.json[.backup*]` or `.claude/backups/.claude.json*` | config | yes | Global state: first start time, signed-in account, every project directory used, trust decisions, per-project allowed tools, configured MCP servers. Backups give earlier versions of the same facts. |
| `.claude/[remote-]settings[.local].json` or `ClaudeCode/managed-{settings,mcp}.json` or `etc/claude-code/**.json` | config | yes | Permission allow/deny lists, default permission mode, environment overrides (e.g. ANTHROPIC_BASE_URL redirecting traffic) and hooks - commands run automatically on events, so a persistence location. |
| `.claude/.credentials.json` | credential | yes | OAuth tokens. Presence proves an authenticated install; treat as compromised if the host was. Values are never printed. |
| `.claude/file-history/**` | file-snapshot | yes | Copies of files taken BEFORE the agent edited them, by session. Recovers originals and lets you diff what the agent changed. |
| `.claude/shell-snapshots/**` | environment | yes | User's shell functions, aliases and PATH at session start. Can reveal malicious aliases the agent inherited. |
| `.claude/{paste-cache,image-cache}/**` | prompt-history | yes | Large text or images pasted into prompts - often the sensitive data that was shared with the model. |
| `.claude/{todos,tasks,plans,sessions,session-env,ide,jobs}/**` | session-state | yes | Task lists, plans, live-session registry (PID, cwd) and IDE links. Shows intent and which editor was attached. |
| `.claude/{debug,logs}/**` | log | yes | Debug output: API errors, hook runs, MCP start failures. |
| `.claude/plugins/*.json` or `.claude/plugins/**/{hooks,plugin,.mcp}.json` | extension | yes | Installed plugins and marketplaces with sources. Plugins can ship hooks and MCP servers: a supply-chain entry point. |
| `.claude/{CLAUDE.md,{rules,skills,agents,commands,hooks,workflows,output-styles}/**}` | instructions | yes | Standing instructions, skills, sub-agents and hook scripts loaded into sessions. Check for injected or malicious text. |
| `.claude/{stats-cache.json,statsig/**,telemetry/**}` | telemetry | inventory | Daily usage counters and device ID. Shows volume of use even after transcripts expire. |

## Claude Desktop

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{Library/Logs/Claude,<Claude Desktop>/logs}/mcp*.log` | mcp-log | yes | Raw JSON-RPC between the app and each MCP server: tool name, arguments and results. Often the only record of what a local MCP server was asked to do. |
| `{Library/Logs/Claude,<Claude Desktop>/logs}/**.log` | log | yes | Application start/stop, updates, errors, account switches. |
| `<Claude Desktop>/{claude_desktop_config,config,developer_settings}.json` | mcp-config | yes | MCP servers the desktop app launches with the user's rights: command, arguments, environment. |
| `<Claude Desktop>/{local-agent-mode-sessions,claude-code-sessions}/**.jsonl` | transcript | yes | Transcripts of agent sessions started from the desktop app. Same evidential weight as Claude Code transcripts. |
| `<Claude Desktop>/{local-agent-mode-sessions,claude-code-sessions}/**.json` | session-state | inventory | Session metadata: title, folders granted, model, created/last-active times. |
| `<Claude Desktop>/{extensions-installations.json,Claude Extensions[ Settings]/**.json}` | extension | yes | Installed desktop extensions (packaged MCP servers) and their settings. |

## OpenAI Codex

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.codex*/{sessions,archived_sessions}/**.jsonl[.zst]` | transcript | yes | PRIMARY. Full session: originator, CLI version, cwd, git details, sandbox and approval policy per turn, shell commands, output and exit codes, MCP calls. Older files may be compressed to .jsonl.zst. |
| `.codex*/history.jsonl` | prompt-history | yes | Prompts typed in the TUI with session ID and epoch seconds. Survives rollout deletion. |
| `.codex*/[sqlite/]state_N.sqlite` | database | yes | Index of every thread: rollout path, cwd, first message, git origin, approval mode, creator account, archive time. A thread listed here with no rollout file points to deletion or an incomplete collection. Collect the -wal: recent data may exist only there. |
| `.codex*/[sqlite/]thread_history_N.sqlite` | database | yes | Second copy of turns, messages and commands. Corroborates the rollout and can replace it when the rollout is missing. |
| `.codex*/[sqlite/]logs_N.sqlite` | log | yes | Internal log rows tied to thread ID and process. Useful for network, auth and MCP errors. |
| `.codex*/*{goals,memories,queue,turn_metadata,rollout_images}_N.sqlite` or `.codex*/sqlite/**.db` | database | yes | Goals, saved memories (can quote earlier sessions), queued prompts and pasted images. |
| `.codex*/{*config.toml,hooks.json,requirements.toml}` or `etc/codex/**.toml` | config | yes | Model provider, approval policy, sandbox mode, trusted projects, MCP servers, hooks. Shows whether safety controls were switched off. |
| `.codex*/{auth,gateway_oauth,.credentials}.json` | credential | yes | API key or OAuth tokens. Presence proves an authenticated install. |
| `.codex*/log/**` | log | yes | TUI and login logs. |
| `.codex*/shell_snapshots/**` | environment | yes | Shell environment at session start. |
| `.codex*/{AGENTS[.override].md,{rules,prompts,agents,memories*}/**,skills/**}` | instructions | yes | Standing instructions, approved-command rules, skills and memories. `rules/` lists commands allowed without asking. |
| `.codex*/{*.jsonl,installation_id,version.json,*import*.json}` | telemetry | inventory | Install ID, version, session index and imports from other agents. |

## Gemini CLI

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.gemini/tmp/**/chats/**.json[l]` | transcript | yes | PRIMARY. Session journal: prompts, replies, tool calls with arguments, status and output. Append-only, so rewound turns stay in the file (marked by $rewindTo). |
| `.gemini/tmp/*/logs.json` | prompt-history | yes | Typed prompts with session ID and time. |
| `.gemini/{tmp/*/checkpoint[s]/**,history/**}` | file-snapshot | inventory | Checkpoint records and shadow git repositories holding file versions from before tool edits. Run `git log` on a copy to recover originals. |
| `.gemini/tmp/*/shell_history` | prompt-history | yes | Commands the user typed in shell mode. No timestamps. |
| `.gemini/{projects.json,trustedFolders.json,tmp/*/.project_root}` | session-state | inventory | Maps the folder names under tmp/ to real project paths, and lists folders the user trusted. |
| `.gemini/{settings.json,config/**.json,antigravity*/mcp_config.json,extensions/**.json,mcp-server-enablement.json,policies/**.toml}` or `gemini-cli/{settings.json,policies/**}` | config | yes | MCP servers, hooks, auth type, approval policies (auto-saved.toml lists tools the user chose to always allow), extensions. |
| `.gemini/{oauth_creds,mcp-oauth-tokens,a2a-oauth-tokens,google_accounts}.json` | credential | yes | Google account identity and OAuth tokens. |

## Antigravity

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.gemini/antigravity*/{brain,conversations,knowledge,implicit}/**` | transcript | yes | Antigravity plans, walkthroughs and conversation blobs. Markdown is readable; protobuf files are recorded by size, time and entropy. |

## Gemini CLI

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.gemini/{GEMINI.md,{commands,skills,agents}/**,tmp/*/{memory,plans}/**}` | instructions | yes | Standing instructions, commands, skills and project memory. |
| `.gemini/installation_id` | telemetry | inventory | Install identifier. |

## Qwen Code

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.qwen/{projects/**/chats,tmp/**/chats}/**.json[l]` | transcript | yes | PRIMARY. Transcript with prompts, tool calls, output, model, approval mode and `provenance` (real_user vs tool/system). |
| `.qwen/{usage_record.jsonl,usage/**.jsonl}` | telemetry | yes | Per-session and per-request usage: project, start, duration, models, tool counts. Shows activity even if the transcript is gone. |
| `.qwen/{settings.json,extensions/**.json}` | config | yes | MCP servers, hooks, model endpoint, approval mode. |
| `.qwen/{oauth_creds,mcp-oauth-tokens,google_accounts}.json` | credential | yes | OAuth tokens. |
| `.qwen/debug/**` | log | yes | Per-session debug log named by session ID. |
| `.qwen/tmp/*/shell_history` | prompt-history | yes | Shell-mode commands, no timestamps. |
| `.qwen/{{QWEN,memory}.md,{commands,skills,agents,workflows}/**}` | instructions | yes | Standing instructions and skills. |
| `.qwen/{projects,audits,tmp,plans,arena}/**` or `.qwen/installation_id` | session-state | inventory | Session sidecars, tool results, checkpoints and plans. |

## GitHub Copilot CLI

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.copilot/session-state/**.jsonl` | transcript | yes | PRIMARY. Event stream: session start, context (cwd, repo, branch), prompts, tool start/finish with arguments, exit code, MCP server name, and how permission was decided. |
| `.copilot/session-store.db` or `globalStorage/github.copilot-chat/session-store.db` | database | yes | SQLite index of sessions, turns, touched files and usage. Corroborates events and shows sessions whose folder was removed. |
| `.copilot/command-history-state*` | prompt-history | yes | Prompts typed in the CLI, no timestamps. |
| `.copilot/*.json` or `.copilot/hooks/**` | config | yes | Trusted folders, MCP servers, permissions, hooks. |
| `.copilot/logs/**` | log | yes | Per-process log (file name holds start epoch and PID), including MCP start and skipped-server messages. |
| `.copilot/session-state/**` | session-state | inventory | workspace.yaml (cwd, repo, branch, times), plans, checkpoints and pre-edit file snapshots. |
| `.copilot/{copilot-instructions.md,{agents,skills,instructions}/**}` | instructions | yes | Standing instructions and skills. |

## GitHub Copilot

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{.config,AppData/Local}/github-copilot/{apps,hosts,oauth}.json` | credential | yes | GitHub user name and OAuth token for IDE plugins. |

## VS Code family

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `globalStorage/<extension>/tasks/**/{api_conversation_history,ui_messages}.json` | transcript | yes | PRIMARY for Cline / Roo Code / Kilo Code. Full model conversation and UI events: prompts, commands, approvals, MCP use, with timestamps. |
| `globalStorage/<extension>/{state/taskHistory*.json,tasks/{_index,**/history_item}.json}` | session-state | yes | Index of tasks with first prompt, time, workspace and cost. Entries without a task folder point to deletion. |
| `globalStorage/<extension>/settings/**.{json,y[a]ml}` | mcp-config | yes | MCP servers for the extension; `alwaysAllow` lists tools that run without approval. |
| `globalStorage/<extension>/{checkpoints,tasks}/**` | file-snapshot | inventory | Shadow git repositories of the workspace between agent edits. |
| `<editor>/User/{workspaceStorage/**/chatSessions,globalStorage/{emptyWindowChatSessions,transferredChatSessions}}/**.json[l]` | transcript | yes | PRIMARY for Copilot Chat. Prompts, replies, agent-mode tool and terminal calls, model and timestamps. The .jsonl form is a change log that must be replayed, which this parser does. |
| `<editor>/User/workspaceStorage/**/chatEditingSessions/**` | file-snapshot | inventory | Pre-edit file copies from agent mode. Recovers what the AI changed. |
| `<editor>/User/{globalStorage,workspaceStorage/*}/state.vscdb[.backup]` or `.{vscode,cursor,windsurf,devin}-shared/**/state.vscdb` | database | yes | SQLite key-value store. Cursor keeps its conversations here (cursorDiskKV: composerData, bubbleId). In every fork it holds prompt history, recent folders, signed-in account and MCP state. Collect the -wal file. |
| `<editor>/User/workspaceStorage/*/workspace.json` | session-state | inventory | Maps the hashed workspace folder to the real project path. |
| `<editor>/User/[profiles/*/]mcp.json` | mcp-config | yes | User-level MCP servers for the editor. |
| `<editor>/User/settings.json` | config | yes | Editor settings, including auto-approve options for agent terminal commands and proxies. |
| `<editor>/logs/**{mcpServer,mcp}*[/*].log` | mcp-log | yes | MCP server start, stop, stderr and discovered tools as seen by the editor. Local time, not UTC. |
| `<editor>/logs/**{copilot,cursor,cline,claude,codex,windsurf,codeium,agent,hooks}*[/*].log` | log | yes | Extension-host logs for AI extensions: requests, errors, agent execution. Local time, not UTC. |
| `<editor>/User/History/**/entries.json` | file-snapshot | yes | Local history index: which file was saved, when, and by what source. Agent edits appear with their own source label. |

## Cursor

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.cursor/projects/**/agent-transcripts/**.{jsonl,txt}` | transcript | yes | Plain-text agent transcript. Second copy of the conversation that survives if state.vscdb is cleaned. No per-message time. |
| `.cursor/{chats,acp-sessions}/**/store.db` | database | yes | cursor-agent CLI conversations as content-addressed blobs. |
| `.cursor/projects/**/terminals/**` | log | yes | Output of terminals the agent used, with command, cwd and exit status. |
| `.cursor/projects/**/mcps/**` | mcp-log | inventory | Per-project cache of MCP servers and the tool descriptions shown to the model. Check descriptions for tool poisoning. |
| `.cursor/ai-tracking/**.db` | database | yes | Attributes code to AI or human by file and commit. |
| `.cursor/{mcp,hooks,cli-config,permissions,argv}.json` or `{ProgramData,etc}/cursor/hooks.json` | mcp-config | yes | MCP servers, hooks and CLI allow lists. |
| `.cursor/{rules,skills,agents,commands,hooks}/**` | instructions | yes | Rules, skills, hook scripts. |
| `.cursor/prompt_history.json` | prompt-history | yes | Prompts typed in the CLI, no timestamps. |

## Windsurf / Devin Desktop

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.codeium/windsurf*/{cascade,implicit}/**` | transcript | yes | Cascade conversations, encrypted at rest. Content is NOT decoded here; ID, size, entropy and file times still prove conversations existed and when they were last active. |
| `.codeium/windsurf*/{memories,global_workflows,skills,brain}/**` | instructions | yes | Saved memories, global rules and workflows. Markdown files are readable. |
| `.codeium/[windsurf*/]{mcp_config,hooks}.json` or `.config/devin/config.json` or `{ProgramData,etc,Library/Application Support}/{windsurf,devin}/hooks.json` | mcp-config | yes | MCP servers and hooks available to Cascade. |
| `.codeium/[windsurf*/]{user_settings.pb,installation_id}` | telemetry | yes | User settings blob and install ID. |

## Warp

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `<Warp state>/[tui/]warp.sqlite` | database | yes | PRIMARY. Agent prompts (ai_queries), conversations, command history with exit code, times, cwd, user, host and `is_agent_executed`, saved terminal output (blocks), MCP installs and projects. Separates AI-run commands from typed ones. |
| `<Warp state>/[logs/]mcp/**.log*` | mcp-log | yes | Per-MCP-server log, rotated at 10 MB, up to five old files. |
| `{Library/Logs/,<Warp state>/[logs/]}warp*.log*` | log | yes | Application log: agent requests, auth, errors. |
| `.warp*/{.mcp.json,settings.toml,**.y[a]ml}` or `.config/warp-*/**.{json,toml,y[a]ml}` | mcp-config | yes | MCP servers, settings, workflows. |

## OpenClaw

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `~/.openclaw/agents/*/agent/openclaw-agent.sqlite` | database | yes | PRIMARY on current builds. Transcripts (transcript_events, large rows zstd-compressed), channel peers (WhatsApp, Telegram...), who started each session, tool calls. Current builds write no JSONL transcripts. Also holds provider credentials, which are not printed. |
| `~/.openclaw/state/openclaw.sqlite` | database | yes | Gateway state: audit events, cron jobs (autonomous persistence), exec approvals, sub-agent runs, paired devices, plugin state. |
| `~/.openclaw/agents/**/sessions/**.jsonl[.{deleted,reset,bak}*]` | transcript | yes | Transcripts from older builds. Files ending .deleted.<time> or .reset.<time> are sessions the user removed but which remain on disk. |
| `~/.openclaw/{cron,subagents}/**` | session-state | inventory | Scheduled jobs and sub-agent registry on older builds. |
| `~/.openclaw/{openclaw,clawdbot,moltbot,exec-approvals}.json[.bak*]` | config | yes | Channels, models, gateway exposure, tool policy, MCP servers. .bak files show earlier settings. |
| `~/.openclaw/{credentials/**,client/credentials.sqlite,agents/*/agent/auth*.json,identity/**,.env}` | credential | yes | Channel logins, provider keys, device identity. |
| `~/.openclaw/logs/**` or `tmp/openclaw*/**.log` | log | yes | Gateway JSON log. Older builds wrote to /tmp/openclaw with short retention: collect early. |
| `~/.openclaw/{workspace*,skills}/**.{md,json,y[a]ml,py,sh,js,ts}` | instructions | yes | SOUL.md, MEMORY.md, HEARTBEAT.md, TOOLS.md, daily memory and skills. These steer the agent on every run; HEARTBEAT.md drives autonomous actions. |
| `~/.openclaw/**.sqlite` | database | yes | Memory index and quarantined databases. |

## OpenCode

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{.local/share,AppData/Local,Library/Application Support}/opencode/opencode*.db` | database | yes | PRIMARY. Sessions, messages and parts: prompts, tool calls, output, exit code, cwd, permissions, share URL (a published session is a data-exposure lead). |

## Kilo Code CLI

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.local/share/kilo/kilo*.db` | database | yes | Same design as OpenCode. |

## OpenCode

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.local/share/{opencode,kilo}/{storage,project}/**.json` | transcript | yes | Pre-SQLite storage. Remains after migration, so it can hold sessions later deleted from the database. |
| `.local/share/{opencode,kilo}/log/**` | log | yes | Start-up, providers, MCP and errors. |
| `.local/share/{opencode,kilo}/snapshot/**/{HEAD,index,config}` | file-snapshot | inventory | Bare git repositories with file states around agent edits. |
| `.local/share/{opencode,kilo}/{auth,mcp-auth}.json` | credential | yes | Provider keys and MCP OAuth tokens. |
| `{.config/{opencode,kilo},.opencode}/*.json[c]` or `opencode/opencode.json[c]` | config | yes | Providers, MCP servers, permissions, plugins. |
| `{.config/{opencode,kilo},.opencode}/{plugin[s],tool[s],agent[s],command[s],skill[s]}/**` | instructions | yes | Plugins are JavaScript run inside the agent: a code-execution and persistence location. |

## Goose

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{.local/share[/Block]/goose,Block/goose/data,Application Support/[Block.]goose}/sessions/sessions.db` | database | yes | PRIMARY. Sessions (cwd, schedule, provider) and messages with tool requests and results. |
| `goose/[data/]sessions/**.jsonl` | transcript | yes | Transcripts from older builds. |
| `goose/[config/]{config,profiles,permission,schedule}.{y[a]ml,json}` | config | yes | Extensions (MCP servers), approval mode (GOOSE_MODE) and schedules. |
| `goose/*logs/**` | log | yes | CLI, server and LLM request logs. |

## Crush

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.crush/crush.db` | database | yes | PRIMARY. Stored inside each project folder. Sessions, messages, file versions with content. Crush masks some secrets itself. |
| `.crush/logs/**` or `.crush/crush.log` | log | yes | Start-up, MCP and LSP events. |
| `crush/{crush,projects,providers}.json` or `.?crush.json` | config | yes | MCP servers and providers. projects.json lists every project folder: use it to find each crush.db. |

## Aider

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.aider.chat.history.md` | transcript | yes | PRIMARY. Markdown transcript stored in the repository: prompts, replies, commands run, session start times. |
| `.aider.input.history` | prompt-history | yes | Every input line with local-time stamps. |
| `.aider.{conf.yml,model.**}` or `.aider/{analytics,installs}.json` or `.aider/oauth-keys.env` | config | inventory | Settings, install history, analytics ID. |

## Continue

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.continue/sessions/**.json` | transcript | yes | PRIMARY. Session with workspace, messages and tool calls. No per-message time. |
| `.continue/sessions/sessions.json` | session-state | yes | Session index with creation time and workspace. |
| `.continue/dev_data/**.jsonl` | log | yes | Event log: chats, tool use, autocomplete, tokens. |
| `.continue/{config.{json,y[a]ml},mcpServers/**,permissions.yaml}` | config | yes | Models, MCP servers, tool permissions. |
| `.continue/**.{sqlite,db}` | database | yes | Code index: which files were indexed. |

## Cline

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.cline/data/{tasks,sessions}/**.json` | transcript | yes | Cline CLI and 4.x task conversations. |
| `.cline/data/{settings/**,globalState,workspaces/**}.?[json]` | config | yes | Provider, MCP and workspace state. |
| `.cline/*log[s]/**` | log | yes | Runtime logs. |

## Amp

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.local/share/amp/{threads/**.json,history.jsonl}` | transcript | yes | Local thread copies, where the version keeps them. |
| `.config/amp/settings.json[c]` | config | yes | MCP servers and permissions. |

## Kiro

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.kiro/sessions/**.json[l]` or `globalStorage/kiro.kiroagent/**` | transcript | yes | Kiro CLI and IDE session data. |
| `{kiro-cli,amazon-q}/data.sqlite3` | database | yes | CLI conversations keyed by directory, command history and auth state. |
| `.kiro/settings/{mcp,cli}.json` | mcp-config | yes | MCP servers. |

## Factory Droid

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.factory/sessions/**.jsonl` | transcript | yes | Session transcripts. |
| `.factory/{settings,mcp,config,hooks}.json` | config | yes | MCP servers, hooks, autonomy level. |

## Kimi CLI

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.kimi[-code]/**.jsonl` | transcript | yes | Wire log of the session. |

## Pi agent

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.pi/agent/sessions/**.jsonl` | transcript | yes | Session transcripts; same record design as OpenClaw. |

## Hermes Agent

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.hermes/state.db` | database | yes | Sessions and messages. |
| `.hermes/{config.yaml,**.json}` | config | yes | Configuration, gateways, cron jobs. |

## JetBrains AI / Junie

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `JetBrains/*/{aia,aia-task-history,junie}/**` or `.junie/**` | transcript | inventory | AI Assistant and Junie task history (recorded, not decoded). |

## Zed

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{zed,Zed}/threads/threads.db` | database | yes | Agent threads; bodies are zstd-compressed. |

## Ollama

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.ollama/history` | prompt-history | yes | Prompts typed in `ollama run`, no timestamps. |
| `{.ollama/logs,AppData/Local/Ollama,Library/Logs/Ollama}/**.log` | log | yes | Local model server: API calls with caller IP, model loads. |
| `.ollama/models/manifests/**` | telemetry | inventory | Installed local models. |

## LM Studio

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `.lmstudio/{conversations/**.json,mcp.json,server-logs/**}` | transcript | yes | Local model chats, MCP servers, server log. |

## Project files

| Location | Category | Parsed | What it gives you |
|---|---|---|---|
| `{.mcp.json,.vscode/mcp.json,.roo/mcp.json,.windsurf/mcp_config.json,.gemini/settings.json}` | mcp-config | yes | MCP servers that travel with a repository. Opening an untrusted repo can offer to start them. |
| `{CLAUDE[.local],AGENTS,GEMINI,QWEN,SKILL}.md` or `.{cursorrules,windsurfrules,clinerules*,goosehints}` or `.github/copilot-instructions.md` or `.{windsurf,devin,roo,amazonq}/rules/**` or `.specstory/history/**.md` | instructions | yes | Instructions inside a repository: the classic place for indirect prompt injection. |
