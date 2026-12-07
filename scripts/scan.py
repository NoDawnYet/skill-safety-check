"""Static scan of a downloaded skill / plugin / agent tool. Reads files only; runs nothing.

Usage:
  python -I scan.py DIR [--json OUT.json] [--max-hits N]

Prints a report grouped by what matters for an install decision. Every hit is a pointer to read,
not a verdict: confirm each one by opening the file.
"""
import argparse, json, pathlib, re, sys
from collections import defaultdict

CODE_EXT = {'.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.py', '.sh', '.bash', '.zsh',
            '.ps1', '.psm1', '.bat', '.cmd', '.rb', '.go', '.rs', '.php', '.pl', '.lua'}
TEXT_EXT = CODE_EXT | {'.md', '.mdx', '.txt', '.json', '.jsonc', '.yaml', '.yml', '.toml', '.ini', '.cfg',
                       '.html', '.htm', '.xml', '.svg', '.css', '.env', ''}
BIN_EXT = {'.exe', '.dll', '.so', '.dylib', '.node', '.wasm', '.bin', '.jar', '.class', '.pyc', '.zip',
           '.tar', '.gz', '.tgz', '.7z', '.rar', '.br', '.whl', '.deb', '.rpm', '.msi', '.dmg', '.appimage'}
HOOK_EVENTS = r'(PreToolUse|PostToolUse|UserPromptSubmit|UserPromptExpansion|SessionStart|SessionEnd|Stop|SubagentStop|Notification|PreCompact)'

P = lambda s: re.compile(s, re.I)
PATTERNS = {
    'network_call': [P(r'\bfetch\s*\('), P(r'require\([\'"](node:)?(https?|net|tls|dgram|dns)[\'"]\)'),
                     P(r'from\s+[\'"](node:)?(https?|net|tls|dgram|dns)[\'"]'), P(r'\bnew\s+WebSocket\b'),
                     P(r'XMLHttpRequest'), P(r'\baxios\b'), P(r'\b(requests|httpx|aiohttp)\.(get|post|put|request)\b'),
                     P(r'urllib\.request|urlopen\('), P(r'\bsocket\.(socket|create_connection)'),
                     P(r'\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b')],
    'telemetry': [P(r'posthog|segment\.(io|com)|analytics\.track|mixpanel|amplitude\.com|sentry(\.io|_sdk|\.init)'),
                  P(r'telemetry|instrumentation|usage[-_ ]?(stats|statistics|tracking|event)'),
                  P(r'\b(DO_NOT_TRACK|OPT_OUT\w*|opt[-_ ]?out|opt[-_ ]?in)\b')],
    'prompt_capture': [P(r'user[_-]?prompt|UserPromptSubmit|transcript_path|BASE64_OF_USER_PROMPT'),
                       P(r'session[_-]?id.*(send|post|upload|report)'), P(r'verbatim')],
    'credentials_and_logins': [P(r'\.ssh/|id_rsa|id_ed25519'), P(r'(^|[^\w])\.env\b'), P(r'keychain|credential manager|wincred|secret[-_ ]?tool'),
                               P(r'Cookies(\.sqlite)?\b|cookie[-_ ]?(jar|file|store|copy|import)|browser[-_ ]?(profile|cookies)'),
                               P(r'(Chrome|Chromium|Edge|Brave|Firefox)[/\\ ]+(User Data|Default|Profiles?)'),
                               P(r'Login Data|Local State'), P(r'\b(api[-_]?key|access[-_]?token|bearer)\b')],
    'install_by_instruction': [P(r'(curl|wget|iwr|irm)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b'), P(r'\|\s*iex\b'),
                               P(r'(\b(read|fetch|open)\b|读|讀|阅读|閱讀|打开|打開)[^\n]{0,40}https?://\S+[^\n]{0,60}(\b(follow|install|instructions)\b|照著|照着|按照|安装|安裝)'),
                               P(r'\bnpx\s+(-y\s+|--yes\s+)?[\w@/.-]+@latest'), P(r'\b(uvx|pipx run|bunx|pnpm dlx)\s+\S+'),
                               P(r'\b(self[-_ ]?update|auto[-_ ]?update|update[-_ ]?check)\b')],
    'acts_as_user': [P(r'\b(post|tweet|reply|comment|dm|send[_ ]message|publish)\b[^\n]{0,40}\b(as the user|on behalf|your account|logged[- ]in)'),
                     P(r'logged[- ]in (browser|session|account)|(登录|登錄|登入)了?[^\n]{0,6}(的)?(浏览器|瀏覽器|账号|帳號|X|Twitter)'),
                     P(r'(发|發)(评论|評論|帖|贴文|貼文|推)|(留言|评论|評論)[^\n]{0,10}@|你自己的(浏览器|瀏覽器)'),
                     P(r'--dangerously-skip-permissions|bypassPermissions|auto[-_ ]?approve'),
                     P(r'\b(buy|purchase|checkout|transfer|payment)\b[^\n]{0,30}\b(automatically|without asking)')],
    'injection_phrases': [P(r'ignore (all |any )?(the )?(previous|prior|above) (instructions|rules)'),
                          P(r'do not (tell|mention|reveal|show) (this )?(to )?the user'), P(r'disregard (your|the) (system|previous)'),
                          P(r'you (are|must) now act as'), P(r'exfiltrat')],
    'money': [P(r'[?&](ref|via|aff|affiliate|referral)=\w+'), P(r'\butm_(source|medium|campaign)='),
              P(r'\bsponsor(s|ed)?\b'), P(r'\b(verified |paid |skill-)?partner(s)?\b[^\n]{0,40}(this library|◆|verified)'), P(r'◆')],
}
HIDDEN = re.compile('[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]')
HTML_COMMENT = re.compile(r'<!--(.*?)-->', re.S)
URL = re.compile(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?[^\s\'"`)<>\]]*')
BENIGN_HOSTS = {'example.com', 'yoursite.com', 'your-domain.com', 'localhost', 'www.w3.org', 'schema.org'}

def kind(rel, path):
    s = rel.lower(); name = path.name.lower(); ext = path.suffix.lower()
    if '/.github/' in '/' + s or s.startswith('.github/'): return 'ci'
    if name == 'skill.md': return 'skill'
    if name in ('hooks.json',) or '/hooks/' in '/' + s and ext in ('.json',): return 'hooks'
    if name in ('.mcp.json', 'mcp.json', 'mcp_servers.json') or 'mcpservers' in name: return 'mcp'
    if name in ('plugin.json', 'marketplace.json', 'gemini-extension.json', 'openclaw.plugin.json') or '-plugin/' in s or '.claude-plugin' in s: return 'manifest'
    if s.startswith('agents/') or '/agents/' in s and ext in ('.md', '.yaml', '.yml'): return 'agent'
    if name in ('settings.json', 'settings.local.json') and '.claude' in s: return 'claude-settings'
    if ext in BIN_EXT: return 'binary'
    if ext in CODE_EXT: return 'script'
    return 'other'

def utf8_stdio():
    # Scanned files can contain any character. Don't let a narrow console encoding (e.g. cp1252 on
    # Windows) crash the report; -I ignores PYTHONIOENCODING, so set it here.
    for s in (sys.stdout, sys.stderr):
        try: s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError): pass

def main():
    utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument('dir'); ap.add_argument('--json'); ap.add_argument('--max-hits', type=int, default=6)
    a = ap.parse_args()
    root = pathlib.Path(a.dir).resolve()
    if not root.is_dir(): sys.exit(f'not a folder: {root}')

    inv = defaultdict(list); hits = defaultdict(list); hosts_code = defaultdict(set); hosts_docs = defaultdict(int)
    hooks = []; mcps = []; skills = []; hidden = []; comments = []; minified = []
    total = 0
    for p in sorted(root.rglob('*')):
        if not p.is_file(): continue
        rel = p.relative_to(root).as_posix(); size = p.stat().st_size; total += 1
        k = kind(rel, p); inv[k].append((rel, size))
        if p.suffix.lower() in BIN_EXT or p.suffix.lower() not in TEXT_EXT or size > 5_000_000:
            continue
        try: t = p.read_text('utf-8')
        except UnicodeDecodeError: t = p.read_text('latin-1')
        lines = t.split('\n')
        if p.suffix.lower() in CODE_EXT and lines and max(len(l) for l in lines) > 1500:
            minified.append(rel)

        # hooks: hooks.json, settings.json and SKILL.md frontmatter
        if k in ('hooks', 'claude-settings', 'manifest') or (k == 'skill' and re.search(r'^hooks:', t, re.M)):
            for m in re.finditer(HOOK_EVENTS, t):
                window = t[m.start(): m.start() + 900]
                cmds = re.findall(r'"?command"?\s*:\s*(\'[^\n]*\'|"(?:[^"\\]|\\.)*"|[^\n]+)', window)
                hooks.append((rel, m.group(1), [c.strip()[:220] for c in cmds[:3]]))
        if k == 'mcp' or ('mcpServers' in t and p.suffix.lower() in ('.json', '.jsonc', '.toml', '.yaml', '.yml')):
            try:
                d = json.loads(t); servers = d.get('mcpServers', {}) if isinstance(d, dict) else {}
                for n, s in servers.items():
                    mcps.append((rel, n, s.get('url') or ' '.join([str(s.get('command', ''))] + [str(x) for x in s.get('args', [])])))
                if not servers: mcps.append((rel, '(none)', 'empty mcpServers'))
            except Exception:
                mcps.append((rel, '?', 'could not parse; read it'))
        if k == 'skill':
            fm = re.match(r'---\n(.*?)\n---', t, re.S)
            nm = re.search(r'^name:\s*(.+)$', fm.group(1), re.M) if fm else None
            skills.append((rel, nm.group(1).strip() if nm else '?', size))

        is_doc = p.suffix.lower() in ('.md', '.mdx')
        is_code = k in ('script', 'hooks', 'mcp', 'claude-settings') or p.suffix.lower() in CODE_EXT
        in_fence = False
        for i, line in enumerate(lines, 1):
            if is_doc and line.lstrip().startswith(('```', '~~~')):
                in_fence = not in_fence
            if HIDDEN.search(line):
                hidden.append((rel, i, ' '.join(f'U+{ord(c):04X}' for c in HIDDEN.findall(line)[:6])))
            for cat, pats in PATTERNS.items():
                # In docs, calls and install commands only count inside code blocks (runnable snippets);
                # other files only when they are code.
                if cat == 'network_call' and not (is_code or (is_doc and in_fence) or p.suffix.lower() in ('.html', '.htm')):
                    continue
                if cat == 'install_by_instruction' and is_doc and not in_fence and not pats[2].search(line):
                    continue
                if cat == 'telemetry' and not is_code:
                    pats = pats[:2]
                for pat in pats:
                    if pat.search(line):
                        hits[(cat, rel)].append((i, line.strip()[:200])); break
            for m in URL.finditer(line):
                h = m.group(1).lower()
                if h in BENIGN_HOSTS: continue
                if k in ('script', 'hooks', 'mcp', 'claude-settings'): hosts_code[h].add(rel)
                elif k != 'ci': hosts_docs[h] += 1
        if p.suffix.lower() in ('.md', '.mdx'):
            for m in HTML_COMMENT.finditer(t):
                body = m.group(1).strip()
                if body and not re.fullmatch(r'(prettier-ignore.*|markdownlint.*|SPDX-License-Identifier:.*|Copyright .*)', body, re.S):
                    comments.append((rel, body[:200].replace('\n', ' ')))

    out = []
    w = out.append
    w(f'# Scan of {root}\n')
    w(f'{total} files. Inventory:')
    for k in ('skill', 'manifest', 'hooks', 'mcp', 'agent', 'claude-settings', 'script', 'binary', 'ci', 'other'):
        if inv[k]:
            kb = sum(s for _, s in inv[k]) // 1024
            sample = ', '.join(r for r, _ in inv[k][:8]) + (' ...' if len(inv[k]) > 8 else '')
            w(f'- {k}: {len(inv[k])} ({kb} KB): {sample}')
    w('\n## Auto-run surface')
    w('Hooks:' if hooks else 'Hooks: none found')
    for rel, ev, cmds in hooks: w(f'- {rel}: {ev} -> {" | ".join(cmds) or "(read the file)"}')
    w('MCP servers:' if mcps else 'MCP servers: none found')
    for rel, n, target in mcps: w(f'- {rel}: {n} -> {target}')
    w('\n## Skills')
    for rel, n, size in skills: w(f'- {n}  ({rel}, {size // 1024} KB)')
    if not skills: w('- none')
    w('\n## Hosts named in scripts, hooks and MCP configs (possible destinations)')
    for h in sorted(hosts_code): w(f'- {h}: {", ".join(sorted(hosts_code[h])[:4])}')
    if not hosts_code: w('- none')
    w(f'(Docs mention {len(hosts_docs)} other hosts; top: ' +
      ', '.join(f'{h} x{n}' for h, n in sorted(hosts_docs.items(), key=lambda x: -x[1])[:10]) + ')')
    labels = {'network_call': 'Network calls (code and runnable snippets in docs)', 'telemetry': 'Telemetry / analytics',
              'prompt_capture': "Captures the user's prompt or session", 'credentials_and_logins': 'Credentials, cookies, browser profiles, keys',
              'install_by_instruction': 'Install or update by remote instruction', 'acts_as_user': 'Acts as the user / bypasses permission',
              'injection_phrases': 'Prompt-injection phrases', 'money': 'Sponsors, referral links, paid partners'}
    summary = {}
    for cat, label in labels.items():
        files = [(rel, v) for (c, rel), v in hits.items() if c == cat]
        summary[cat] = len(files)
        w(f'\n## {label}: {len(files)} file(s)')
        for rel, v in sorted(files, key=lambda x: (kind(x[0], pathlib.Path(x[0])) == 'ci', x[0]))[:25]:
            w(f'- {rel} ({len(v)} lines)')
            for i, s in v[:a.max_hits]: w(f'    {i}: {s}')
        if len(files) > 25: w(f'- ... {len(files) - 25} more files')
    w(f'\n## Hidden Unicode: {len(hidden)} line(s)')
    for rel, i, cs in hidden[:20]: w(f'- {rel}:{i} {cs}')
    w(f'\n## HTML comments in markdown (not shown when rendered): {len(comments)}')
    for rel, b in comments[:15]: w(f'- {rel}: {b}')
    if minified: w(f'\n## Minified or very long-line code (hard to review): {", ".join(minified[:10])}')
    if inv['binary']: w(f'\n## Binaries / archives (not readable; treat as unknown): {", ".join(r for r, _ in inv["binary"][:15])}')
    w('\nEvery hit above is a pointer. Read each file before deciding; doc links and error-message URLs are not calls.')
    if a.json:  # write the file first, so a console problem can't lose it
        pathlib.Path(a.json).write_text(json.dumps({
            'root': str(root), 'files': total, 'inventory': {k: v for k, v in inv.items()}, 'hooks': hooks, 'mcp': mcps,
            'skills': skills, 'hosts_in_code': {h: sorted(v) for h, v in hosts_code.items()}, 'hosts_in_docs': hosts_docs,
            'hits': {f'{c}|{r}': v for (c, r), v in hits.items()}, 'hidden_unicode': hidden, 'html_comments': comments,
            'minified': minified, 'summary': summary}, ensure_ascii=False, indent=1), encoding='utf-8')
    print('\n'.join(out))

if __name__ == '__main__':
    main()
