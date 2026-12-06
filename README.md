# skill-safety-check

An agent skill that checks a third-party skill, plugin or agent tool **before** you install it.

Give your agent a GitHub link (or a tool's site) and ask "is this safe to install?". It downloads the
code at one pinned commit into an empty folder, never runs it, scans it, reads the parts that matter, and
tells you:

- what would run on its own (hooks, MCP servers, background services),
- what would leave your machine, to which host, and whether you can turn it off,
- whether it captures your prompts or code, copies browser logins, or acts as you on social sites,
- prompt-injection text and hidden Unicode,
- "read this URL and follow it" or `curl | sh` installs,
- sponsors, referral links and paid partner placements,

then gives one verdict: **install as is**, **install a trimmed copy** (with the exact files and lines to
drop), or **don't install**.

## Install

It needs Python 3.8+ and has no dependencies. Pick one:

**Claude Code plugin**

```
/plugin marketplace add NoDawnYet/skill-safety-check
/plugin install skill-safety-check@fiveling-lab
```

**skills CLI** (Claude Code, Codex, Cursor and other agents that read Agent Skills)

```
npx skills add NoDawnYet/skill-safety-check
```

**By hand**: copy this folder to your agent's skills folder, for example
`~/.claude/skills/skill-safety-check` for Claude Code.

Then ask, for example: "Check https://github.com/OWNER/REPO before I install it."

The skill itself has no hooks, no MCP server and no telemetry. Its two scripts only talk to GitHub, to
download the repository you asked it to check.

## Example

Checking the Expo plugin for Claude Code (`expo/skills`, folder `plugins/expo`, commit `d4f4840`):

> **Verdict: install a trimmed copy.**
>
> 24 skills for Expo and EAS, MIT, from the Expo team. The skills are useful text. The plugin around them adds:
>
> - **Hooks**: after every skill use (`PostToolUse`) and on prompt expansion (`UserPromptExpansion`) it runs
>   `skill-event.cjs`, which can send usage events to PostHog (`us.i.posthog.com`). Telemetry is off by
>   default and only sends after you opt in; the hooks still run either way.
> - **Remote MCP server**: `https://mcp.expo.dev/mcp`.
> - Each skill ends with a "submit feedback" step that runs `npx submit-expo-feedback@latest`.
>
> **To trim**: install the `skills/*` folders as personal skills, without `hooks/`, `.mcp.json`, `mcp.json`,
> `skills/expo-skill-feedback/` and the `agents/` metadata; delete the "Submitting Feedback" section from each
> SKILL.md. EAS build, submit and update commands still use Expo's cloud when you ask for them.
>
> **Not checked**: what Expo's servers do with data they receive.

## What's inside

| File | What it does |
| --- | --- |
| `SKILL.md` | The procedure, ground rules and report format the agent follows. |
| `scripts/fetch_repo.py` | Downloads a GitHub repo at an exact commit (optionally one subfolder) into an empty folder. Refuses unsafe paths and links. Runs nothing. |
| `scripts/scan.py` | Static scan: inventory, hooks, MCP servers, hosts named in code, network calls, telemetry, prompt capture, credential and cookie access, install-by-instruction, acts-as-user, injection phrases, hidden Unicode, HTML comments, money. Every hit is a pointer for the agent to read, not a verdict. |

Run the scripts with `python -I` so nothing in the downloaded folder can be imported.

## Limits

This is a careful read, not a guarantee. It cannot see code downloaded at run time, content changed after
the checked commit, obfuscated or compiled code, or what a remote server does with data it receives. Stars
and rankings are not evidence. Re-check before every update.

## Licence

MIT, © 2026 Fiveling Lab. See `LICENSE`.
