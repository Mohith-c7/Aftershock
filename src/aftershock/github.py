"""Download a fix commit's .patch and the before/after content of each changed file.

GitHub: github.com/.../commit/{sha}.patch and raw.githubusercontent.com (no API quota); the REST
API is only a fallback, and only when a token is given. GitLab (gitlab.com) and Bitbucket
(bitbucket.org): their public endpoints, never with a token. Everything is cached on disk.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from email.header import decode_header, make_header
from pathlib import Path
from urllib.parse import quote

import httpx

from aftershock.config import language_for
from aftershock.models import FORGE_HOSTS, CommitDiff, FileChange, FixCommit
from aftershock.sources import client_scope, get

PATCH_URL = "https://github.com/{owner}/{repo}/commit/{sha}.patch"
RAW_URL = "https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"
API_COMMIT_URL = "https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
API_CONTENTS_URL = "https://api.github.com/repos/{owner}/{repo}/contents/{path}"
# GitLab's raw URL does not accept "sha~1", its files API does. {project} is "group/name", URL-encoded.
GITLAB_PATCH_URL = "https://gitlab.com/{owner}/{repo}/-/commit/{sha}.patch"
GITLAB_FILE_URL = "https://gitlab.com/api/v4/projects/{project}/repository/files/{path}/raw"
# Bitbucket's website endpoints, not api.bitbucket.org: the API allows anonymous clients only about
# 60 requests an hour, which one advisory's files can use up.
BITBUCKET_PATCH_URL = "https://bitbucket.org/{owner}/{repo}/commits/{sha}/raw"
BITBUCKET_FILE_URL = "https://bitbucket.org/{owner}/{repo}/raw/{ref}/{path}"

log = logging.getLogger(__name__)

MAX_PATCH_BYTES = 10_000_000  # a fix commit's .patch; anything bigger is a vendoring/refactor dump
MAX_FILE_BYTES = 2_000_000    # one source file (minified bundles and generated code are skipped)
MAX_FILES = 40                # supported-language files fetched per commit


class TooLarge(ValueError):
    """A download exceeded Aftershock's size limits."""


def _check_size(resp: httpx.Response, limit: int, what: str) -> None:
    declared = resp.headers.get("content-length", "")
    size = int(declared) if declared.isdigit() else len(resp.content)
    if size > limit:
        raise TooLarge(f"{what} is {size} bytes (limit {limit})")


_PATCH_PREFIX_RE = re.compile(r"^\[PATCH[^\]]*\]\s*")
_MBOX_FROM_RE = re.compile(r"^From [0-9a-f]{40} ")
# format-patch signature "-- \n2.39.0" (a version line can never be a diff line, so this is safe)
_TRAILER_RE = re.compile(r"\n-- ?\n[0-9][\w.\-]*\n*\Z")
_UNSAFE_CHARS_RE = re.compile(r'[<>:"|?*\\\x00-\x1f]')


# --- .patch parsing ------------------------------------------------------------------------


_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
_OCTAL_RE = re.compile(r"[0-7]{3}")


def _take_cquoted(s: str) -> tuple[str, str] | None:
    """Parse a git C-quoted string at the start of `s`: (unquoted value, rest after the quote).

    Octal escapes are raw bytes (UTF-8 for non-ASCII paths). None if `s` does not start with a
    valid quoted string. Paths are attacker-controlled: cache paths still go through `_safe_rel`.
    """
    if not s.startswith('"'):
        return None
    out = bytearray()
    i = 1
    while i < len(s):
        ch = s[i]
        if ch == '"':
            return out.decode("utf-8", errors="replace"), s[i + 1:]
        if ch != "\\":
            out += ch.encode("utf-8")
            i += 1
        elif s[i + 1:i + 2] in _C_ESCAPES:
            out.append(_C_ESCAPES[s[i + 1]])
            i += 2
        elif _OCTAL_RE.fullmatch(s[i + 1:i + 4]):
            out.append(int(s[i + 1:i + 4], 8) & 0xFF)
            i += 4
        else:
            return None  # unknown escape or dangling backslash
    return None  # no closing quote


def _unquote_path(s: str) -> str:
    """A path as git prints it, C-quoted ("a/caf\\303\\251.py") or plain; returns the real path."""
    parsed = _take_cquoted(s)
    return parsed[0] if parsed is not None and parsed[1] == "" else s


def _header_paths(header_line: str) -> tuple[str, str]:
    """(a-path, b-path) of 'diff --git a/x b/y'; either side may be C-quoted. "" if unparsable."""
    rest = header_line[len("diff --git "):]
    first = _take_cquoted(rest)
    if first is not None:  # "a/..." then a quoted or plain b-path
        a, b = first[0], _unquote_path(first[1].lstrip(" "))
    elif rest.endswith('"') and rest.rfind(' "b/') >= 0:  # plain a-path, quoted b-path
        idx = rest.rfind(' "b/')
        a, b = rest[:idx], _unquote_path(rest[idx + 1:])
    else:
        m = re.match(r"(a/.*) (b/.*)$", rest)
        a, b = (m.group(1), m.group(2)) if m else ("", "")
    return (a[2:] if a.startswith("a/") else ""), (b[2:] if b.startswith("b/") else "")


def _decode_subject(subject: str) -> str:
    """Decode RFC 2047 encoded-words (=?UTF-8?q?...?=) that format-patch uses for non-ASCII."""
    if "=?" not in subject:
        return subject
    try:
        return str(make_header(decode_header(subject)))
    except (ValueError, LookupError, UnicodeError):
        return subject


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
    title = _PATCH_PREFIX_RE.sub("", _decode_subject(" ".join(subject).strip()).strip())
    text = "\n".join(body).strip()
    return f"{title}\n\n{text}" if text else title


def _file_meta(block: str) -> _FileMeta:
    """Paths and status of one 'diff --git' block (only header lines before the first hunk)."""
    a_path, b_path = _header_paths(block.split("\n", 1)[0])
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
            rename_from = _unquote_path(line[len("rename from "):])
        elif line.startswith("rename to "):
            rename_to = _unquote_path(line[len("rename to "):])
        elif line.startswith("--- "):
            minus = _unquote_path(line[4:].strip())
        elif line.startswith("+++ "):
            plus = _unquote_path(line[4:].strip())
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


_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
MAX_GITLAB_DEPTH = 6  # group/subgroup/... levels in a GitLab namespace


def _check_repo(owner: str, repo: str, host: str = "github.com") -> None:
    """Owner/repo come from advisory data (attacker-influenced). They are put into URLs that may
    carry the GitHub token, so allow only real names: no '/', no '.' / '..', no '%'. A GitLab
    namespace may be a nested group path ("group/subgroup"), each part checked the same way."""
    if host not in FORGE_HOSTS:
        raise ValueError(f"unsupported code host: {host!r}")
    owners = owner.split("/") if host == "gitlab.com" and owner else [owner]
    if len(owners) > MAX_GITLAB_DEPTH:
        raise ValueError(f"GitLab namespace nested too deeply: {owner!r}")
    for part in (*owners, repo):
        if not _NAME.match(part or "") or set(part) == {"."}:
            raise ValueError(f"not a valid owner/repository name: {part!r}")


def _cache_root(cache_dir: Path, host: str) -> Path:
    """GitHub keeps its original cache layout; other hosts get their own directory."""
    return Path(cache_dir) / "github" if host == "github.com" else Path(cache_dir) / "forges" / host


def _owner_key(owner: str) -> str:
    # "~" cannot occur in a name, so "a/b" + "c" and "a" + "b/c" never share a cache path.
    return owner.replace("/", "~")


def _left_host(resp: httpx.Response, host: str) -> bool:
    """True if redirects took the request away from the code host (or its API)."""
    final = (resp.url.host or "").lower()
    return final not in (host, f"api.{host}", f"www.{host}")


def _file_url(host: str, owner: str, repo: str, ref: str, path: str) -> tuple[str, dict]:
    """URL (and query parameters) of `path` at `ref` on a non-GitHub host."""
    if host == "gitlab.com":
        project = quote(f"{owner}/{repo}", safe="")
        return GITLAB_FILE_URL.format(project=project, path=quote(path, safe="")), {"ref": ref}
    return BITBUCKET_FILE_URL.format(owner=owner, repo=repo, ref=quote(ref, safe="~"),
                                     path=quote(path, safe="/")), {}


def fetch_file(
    owner: str,
    repo: str,
    ref: str,
    path: str,
    cache_dir: Path,
    client: httpx.Client | None = None,
    token: str | None = None,
    host: str = "github.com",
) -> str | None:
    """Content of `path` at `ref` (e.g. a sha or 'sha~1'), or None if it does not exist there.
    `token` is a GitHub token and is only ever sent to api.github.com."""
    _check_repo(owner, repo, host)
    rel = _safe_rel(_owner_key(owner), repo, ref, path)
    hit = _cache_root(cache_dir, host) / "raw" / rel
    miss = _cache_root(cache_dir, host) / "missing" / rel
    if hit.exists():
        return hit.read_bytes().decode("utf-8", errors="replace")
    if miss.exists():
        return None
    with client_scope(client) as c:
        if host != "github.com":
            url, params = _file_url(host, owner, repo, ref, path)
            resp = get(c, url, params=params)
        else:
            resp = get(c, RAW_URL.format(owner=owner, repo=repo, ref=ref, path=quote(path, safe="/")))
            if resp.status_code not in (200, 404) and token:
                url = API_CONTENTS_URL.format(owner=owner, repo=repo, path=quote(path, safe="/"))
                resp = get(
                    c, url, params={"ref": ref},
                    headers=_auth_headers(token, "application/vnd.github.raw+json"),
                )
    if resp.status_code == 404:
        miss.parent.mkdir(parents=True, exist_ok=True)
        miss.touch()
        return None
    resp.raise_for_status()
    if host != "github.com" and (_left_host(resp, host) or "text/html" in resp.headers.get("content-type", "")):
        # e.g. a private repository answered with a redirect to a sign-in page: never take (or
        # cache) a web page for source code
        raise ValueError(f"{host} did not return the file {path!r} at {ref} (sign-in page or redirect)")
    _check_size(resp, MAX_FILE_BYTES, f"{owner}/{repo}@{ref}:{path}")
    hit.parent.mkdir(parents=True, exist_ok=True)
    hit.write_bytes(resp.content)
    return resp.content.decode("utf-8", errors="replace")


def fetch_patch(
    commit: FixCommit, cache_dir: Path, client: httpx.Client | None = None, token: str | None = None
) -> str:
    """The commit's format-patch text (cached at cache_dir/github/{owner}__{repo}__{sha}.patch, or
    under cache_dir/forges/{host}/ for GitLab and Bitbucket)."""
    host = commit.host
    _check_repo(commit.owner, commit.repo, host)
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit.sha):
        raise ValueError(f"not a commit id: {commit.sha!r}")
    if host == "github.com":
        path = Path(cache_dir) / "github" / _safe_rel(f"{commit.owner}__{commit.repo}__{commit.sha}.patch")
        url = PATCH_URL.format(owner=commit.owner, repo=commit.repo, sha=commit.sha)
    else:
        path = _cache_root(cache_dir, host) / "patch" / _safe_rel(_owner_key(commit.owner), commit.repo,
                                                                  f"{commit.sha}.patch")
        template = GITLAB_PATCH_URL if host == "gitlab.com" else BITBUCKET_PATCH_URL
        url = template.format(owner=commit.owner, repo=commit.repo, sha=commit.sha)
    if path.exists():
        return path.read_bytes().decode("utf-8", errors="replace")
    with client_scope(client) as c:
        resp = get(c, url)
        ok = resp.status_code == 200 and resp.content.startswith(b"From ")
        if not ok and token and host == "github.com":
            api = API_COMMIT_URL.format(owner=commit.owner, repo=commit.repo, sha=commit.sha)
            resp = get(c, api, headers=_auth_headers(token, "application/vnd.github.patch"))
            ok = resp.status_code == 200
    if not ok:
        resp.raise_for_status()
        raise ValueError(f"{url} did not return a patch")
    _check_size(resp, MAX_PATCH_BYTES, f"the patch of {commit.url}")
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
            if len(changes) >= MAX_FILES:
                log.warning("%s: more than %d source files changed; ignoring the rest",
                            commit.url, MAX_FILES)
                break
            args = (commit.owner, commit.repo)
            gh_token = token if commit.host == "github.com" else None
            try:
                before = None if meta.added else fetch_file(
                    *args, f"{commit.sha}~1", meta.old_path, cache_dir, c, gh_token, commit.host
                )
                after = None if meta.deleted else fetch_file(
                    *args, commit.sha, meta.path, cache_dir, c, gh_token, commit.host
                )
            except TooLarge as e:
                log.warning("skipping %s: %s", meta.path, e)
                continue
            changes.append(FileChange(meta.path, language, before, after, block))
    return CommitDiff(commit=commit, message=message, files=changes)
