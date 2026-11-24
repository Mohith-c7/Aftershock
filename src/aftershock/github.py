"""GitHub: download a fix commit's .patch and the before/after content of each changed file.

Uses github.com/.../commit/{sha}.patch and raw.githubusercontent.com (no API quota). The REST API
is only used as a fallback, and only when a token is given. Everything is cached on disk.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import httpx

from aftershock.config import language_for
from aftershock.models import CommitDiff, FileChange, FixCommit
from aftershock.sources import client_scope, get

PATCH_URL = "https://github.com/{owner}/{repo}/commit/{sha}.patch"
RAW_URL = "https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"
API_COMMIT_URL = "https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
API_CONTENTS_URL = "https://api.github.com/repos/{owner}/{repo}/contents/{path}"

_PATCH_PREFIX_RE = re.compile(r"^\[PATCH[^\]]*\]\s*")
_MBOX_FROM_RE = re.compile(r"^From [0-9a-f]{40} ")
# format-patch signature "-- \n2.39.0" (a version line can never be a diff line, so this is safe)
_TRAILER_RE = re.compile(r"\n-- ?\n[0-9][\w.\-]*\n*\Z")
_UNSAFE_CHARS_RE = re.compile(r'[<>:"|?*\\\x00-\x1f]')


# --- .patch parsing ------------------------------------------------------------------------


@dataclass
class _FileMeta:
    path: str  # new path
    old_path: str
    added: bool
    deleted: bool
    binary: bool
    has_hunks: bool


def _commit_message(lines: list[str]) -> str:
    """Subject (minus '[PATCH]') + body from a format-patch header."""
    subject: list[str] = []
    body: list[str] = []
    state = "headers"
    for line in lines:
        if state == "headers":
            if line.startswith("Subject: "):
                subject.append(line[len("Subject: "):])
                state = "subject"
        elif state == "subject":
            if line.startswith((" ", "\t")):
                subject.append(line.strip())
            elif line == "":
                state = "body"
            # other headers between Subject and the blank line are ignored
        elif state == "body":
            if line == "---" or line.startswith("diff --git "):
                break
            body.append(line)
    title = _PATCH_PREFIX_RE.sub("", " ".join(subject).strip())
    text = "\n".join(body).strip()
    return f"{title}\n\n{text}" if text else title


def _file_meta(block: str) -> _FileMeta:
    """Paths and status of one 'diff --git' block (only header lines before the first hunk)."""
    header_line = block.split("\n", 1)[0]
    m = re.match(r"diff --git a/(.*) b/(.*)$", header_line)
    a_path, b_path = (m.group(1), m.group(2)) if m else ("", "")
    minus = plus = rename_from = rename_to = None
    added = deleted = binary = has_hunks = False
    for line in block.split("\n")[1:]:
        if line.startswith("@@"):
            has_hunks = True
            break
        if line.startswith("new file mode"):
            added = True
        elif line.startswith("deleted file mode"):
            deleted = True
        elif line.startswith("rename from "):
            rename_from = line[len("rename from "):]
        elif line.startswith("rename to "):
            rename_to = line[len("rename to "):]
        elif line.startswith("--- "):
            minus = line[4:].strip()
        elif line.startswith("+++ "):
            plus = line[4:].strip()
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            binary = True
    if minus == "/dev/null":
        added = True
    if plus == "/dev/null":
        deleted = True
    new = rename_to or (plus[2:] if plus and plus.startswith("b/") else None) or b_path
    old = rename_from or (minus[2:] if minus and minus.startswith("a/") else None) or a_path
    if deleted and minus and minus.startswith("a/"):
        new = minus[2:]
    return _FileMeta(new, old or new, added, deleted, binary, has_hunks)


def _split_blocks(patch_text: str) -> tuple[list[str], list[str]]:
    """(header lines of the first patch, list of 'diff --git' blocks across all patches)."""
    header: list[str] = []
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in patch_text.replace("\r\n", "\n").split("\n"):
        if line.startswith("diff --git "):
            current = [line]
            blocks.append(current)
        elif _MBOX_FROM_RE.match(line):
            current = None  # next patch in a multi-patch file; its header is ignored
        elif current is not None:
            current.append(line)
        elif not blocks:
            header.append(line)
    texts = [_TRAILER_RE.sub("\n", "\n".join(b).rstrip("\n") + "\n") for b in blocks]
    return header, texts


def _parse(patch_text: str) -> tuple[str, list[tuple[_FileMeta, str]]]:
    header, blocks = _split_blocks(patch_text)
    files = []
    for block in blocks:
        meta = _file_meta(block)
        if not meta.binary and meta.has_hunks:
            files.append((meta, block))
    return _commit_message(header), files


def parse_patch(patch_text: str) -> tuple[str, dict[str, str]]:
    """Split a format-patch file into (commit message, {new path: unified diff for that file}).

    Renamed files are keyed by their new path; binary files and hunk-less changes are skipped.
    """
    message, files = _parse(patch_text)
    diffs: dict[str, str] = {}
    for meta, block in files:
        diffs[meta.path] = diffs.get(meta.path, "") + block
    return message, diffs


# --- downloads -----------------------------------------------------------------------------


def _safe_rel(*parts: str) -> Path:
    """A relative cache path built from untrusted parts (no '..', no Windows-illegal chars)."""
    out: list[str] = []
    for part in parts:
        for comp in part.replace("\\", "/").split("/"):
            comp = _UNSAFE_CHARS_RE.sub("_", comp)
            if comp in ("", ".", ".."):
                comp = comp.replace(".", "_") or "_"
            if comp.endswith((".", " ")):
                comp += "_"
            out.append(comp)
    return Path(*out)


def _auth_headers(token: str, accept: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Accept": accept}


def fetch_file(
    owner: str,
    repo: str,
    ref: str,
    path: str,
    cache_dir: Path,
    client: httpx.Client | None = None,
    token: str | None = None,
) -> str | None:
    """Content of `path` at `ref` (e.g. a sha or 'sha~1'), or None if it does not exist there."""
    rel = _safe_rel(owner, repo, ref, path)
    hit = Path(cache_dir) / "github" / "raw" / rel
    miss = Path(cache_dir) / "github" / "missing" / rel
    if hit.exists():
        return hit.read_bytes().decode("utf-8", errors="replace")
    if miss.exists():
        return None
    with client_scope(client) as c:
        resp = get(c, RAW_URL.format(owner=owner, repo=repo, ref=ref, path=quote(path, safe="/")))
        if resp.status_code not in (200, 404) and token:
            url = API_CONTENTS_URL.format(owner=owner, repo=repo, path=path)
            resp = get(
                c, url, params={"ref": ref},
                headers=_auth_headers(token, "application/vnd.github.raw+json"),
            )
    if resp.status_code == 404:
        miss.parent.mkdir(parents=True, exist_ok=True)
        miss.touch()
        return None
    resp.raise_for_status()
    hit.parent.mkdir(parents=True, exist_ok=True)
    hit.write_bytes(resp.content)
    return resp.content.decode("utf-8", errors="replace")


def fetch_patch(
    commit: FixCommit, cache_dir: Path, client: httpx.Client | None = None, token: str | None = None
) -> str:
    """The commit's format-patch text (cached at cache_dir/github/{owner}__{repo}__{sha}.patch)."""
    path = Path(cache_dir) / "github" / _safe_rel(f"{commit.owner}__{commit.repo}__{commit.sha}.patch")
    if path.exists():
        return path.read_bytes().decode("utf-8", errors="replace")
    with client_scope(client) as c:
        resp = get(c, PATCH_URL.format(owner=commit.owner, repo=commit.repo, sha=commit.sha))
        ok = resp.status_code == 200 and resp.content.startswith(b"From ")
        if not ok and token:
            url = API_COMMIT_URL.format(owner=commit.owner, repo=commit.repo, sha=commit.sha)
            resp = get(c, url, headers=_auth_headers(token, "application/vnd.github.patch"))
            ok = resp.status_code == 200
    if not ok:
        resp.raise_for_status()
        raise ValueError(f"{commit.url}.patch did not return a patch")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(resp.content)
    return resp.content.decode("utf-8", errors="replace")


def fetch_commit_diff(
    commit: FixCommit, cache_dir: Path, client: httpx.Client | None = None, token: str | None = None
) -> CommitDiff:
    """Download a fix commit and the before/after content of each changed supported-language file."""
    with client_scope(client) as c:
        message, files = _parse(fetch_patch(commit, cache_dir, c, token))
        changes: list[FileChange] = []
        for meta, block in files:
            language = language_for(meta.path)
            if language is None:
                continue
            args = (commit.owner, commit.repo)
            before = None if meta.added else fetch_file(
                *args, f"{commit.sha}~1", meta.old_path, cache_dir, c, token
            )
            after = None if meta.deleted else fetch_file(
                *args, commit.sha, meta.path, cache_dir, c, token
            )
            changes.append(FileChange(meta.path, language, before, after, block))
    return CommitDiff(commit=commit, message=message, files=changes)
