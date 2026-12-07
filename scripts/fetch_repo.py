"""Download a GitHub repository at one exact commit into an empty folder, without running anything.

Usage:
  python -I fetch_repo.py OWNER/REPO DEST_DIR [--ref REF] [--subdir PATH]

- REF can be a branch, tag or commit SHA (default: the default branch, HEAD).
- The ref is resolved to a commit SHA first, so what you check is exactly what you report.
- Extraction refuses absolute paths, '..' and links. Nothing is executed or imported.
- --subdir keeps only that folder of the repository (for plugins inside a monorepo).
Prints the commit SHA and a file count. Exit 1 on any error.
"""
import argparse, io, json, pathlib, re, shutil, subprocess, sys, tarfile, urllib.request

UA = {'User-Agent': 'skill-safety-check'}

def http(url, timeout=120):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()

def resolve(repo, ref):
    if re.fullmatch(r'[0-9a-f]{40}', ref):
        return ref
    git = shutil.which('git')
    if git:
        try:
            out = subprocess.run([git, 'ls-remote', f'https://github.com/{repo}.git', ref,
                                  f'refs/heads/{ref}', f'refs/tags/{ref}', f'refs/tags/{ref}^{{}}'],
                                 capture_output=True, text=True, timeout=60).stdout.split('\n')
            rows = [l.split('\t') for l in out if '\t' in l]
            peeled = [r[0] for r in rows if r[1].endswith('^{}')]
            if peeled: return peeled[0]
            if rows: return rows[0][0]
        except Exception:
            pass
    d = json.loads(http(f'https://api.github.com/repos/{repo}/commits/{ref}'))
    return d['sha']

def utf8_stdio():
    # Paths in a repo can contain any character; don't crash on a narrow console encoding (e.g. cp1252).
    for s in (sys.stdout, sys.stderr):
        try: s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError): pass

def main():
    utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument('repo', help='OWNER/REPO')
    ap.add_argument('dest')
    ap.add_argument('--ref', default='HEAD')
    ap.add_argument('--subdir', default='')
    a = ap.parse_args()
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', a.repo):
        sys.exit('repo must look like OWNER/REPO')
    dest = pathlib.Path(a.dest).resolve()
    if dest.exists() and any(dest.iterdir()):
        sys.exit(f'{dest} is not empty; use a fresh folder')
    dest.mkdir(parents=True, exist_ok=True)

    sha = resolve(a.repo, a.ref)
    data = http(f'https://codeload.github.com/{a.repo}/tar.gz/{sha}')
    sub = a.subdir.strip('/').replace('\\', '/')
    n = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tf:
        for m in tf.getmembers():
            parts = m.name.split('/', 1)
            if len(parts) < 2 or not parts[1]:
                continue
            rel = parts[1]
            if sub:
                if not (rel == sub or rel.startswith(sub + '/')):
                    continue
                rel = rel[len(sub):].lstrip('/')
                if not rel:
                    continue
            p = pathlib.PurePosixPath(rel)
            if p.is_absolute() or '..' in p.parts:
                print('SKIPPED unsafe path:', m.name); continue
            if m.issym() or m.islnk():
                print('SKIPPED link:', m.name, '->', m.linkname); continue
            out = dest.joinpath(*p.parts)
            if m.isdir():
                out.mkdir(parents=True, exist_ok=True); continue
            if not m.isfile():
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(tf.extractfile(m).read()); n += 1
    print(f'repo: {a.repo}  ref: {a.ref}  commit: {sha}  subdir: {sub or "-"}  files: {n}')
    print(f'saved to: {dest}')
    if n == 0:
        sys.exit('no files extracted (check --subdir)')

if __name__ == '__main__':
    main()
