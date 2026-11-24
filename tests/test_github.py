from pathlib import Path

import httpx
import pytest

from aftershock import github
from aftershock.models import FixCommit

FIX = Path(__file__).parent / "fixtures"
FLASK = FixCommit("corydolphin", "flask-cors", "67c4b2cc98ae87cf1fa7df4f97fd81b40c79b895")
FLASK_PATCH = (FIX / "flask-cors_67c4b2cc.patch").read_text(encoding="utf-8")

SYNTHETIC = """\
From 1111111111111111111111111111111111111111 Mon Sep 17 00:00:00 2001
From: A <a@example.com>
Date: Mon, 1 Jan 2024 00:00:00 +0000
Subject: [PATCH] Fix a very long subject line that git folded
 onto a second line

Body text.
---
 old.py => new.py | 2 +-
 2 files changed

diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
index 1..2 100644
--- a/old.py
+++ b/new.py
@@ -1 +1 @@
-x = 1
+x = 2
diff --git a/logo.png b/logo.png
index 1..2 100644
Binary files a/logo.png and b/logo.png differ
diff --git a/added.js b/added.js
new file mode 100644
index 0000000..2
--- /dev/null
+++ b/added.js
@@ -0,0 +1 @@
+let a = 1;
diff --git a/same.py b/moved.py
similarity index 100%
rename from same.py
rename to moved.py
diff --git a/gone.py b/gone.py
deleted file mode 100644
index 2..0000000
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-y = 1
-- 
2.43.0

"""


def test_parse_flask_cors_patch():
    message, diffs = github.parse_patch(FLASK_PATCH)
    assert message.startswith("Fix request path normalization (#272)")
    assert "Normalize path before evaluating resource rules" in message
    assert "[PATCH]" not in message
    assert list(diffs) == [
        ".travis.yml", "examples/app_based_example.py", "flask_cors/extension.py", "setup.py",
        "tests/decorator/test_exception_interception.py", "tests/extension/test_app_extension.py",
    ]
    ext = diffs["flask_cors/extension.py"]
    assert ext.startswith("diff --git a/flask_cors/extension.py")
    assert "+        normalized_path = unquote_plus(request.path)" in ext
    assert "setup.py" not in ext


def test_parse_synthetic_patch():
    message, diffs = github.parse_patch(SYNTHETIC)
    assert message == "Fix a very long subject line that git folded onto a second line\n\nBody text."
    assert set(diffs) == {"new.py", "added.js", "gone.py"}  # binary + pure rename skipped
    assert not diffs["gone.py"].rstrip().endswith("2.43.0")  # signature trailer stripped
    metas = {m.path: m for m, _ in github._parse(SYNTHETIC)[1]}
    assert metas["new.py"].old_path == "old.py"
    assert metas["added.js"].added and metas["gone.py"].deleted


def test_safe_rel_blocks_traversal():
    rel = github._safe_rel("o", "r", "abc~1", "../../etc/pa:ss")
    assert ".." not in rel.parts and rel.parts[-1] == "pa_ss"


def test_fetch_commit_diff_offline(tmp_path):
    """Patch + raw files served by a mock transport; checks caching and before/after mapping."""
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        url = str(req.url)
        if url.endswith(".patch"):
            return httpx.Response(200, text=SYNTHETIC)
        if url.endswith("~1/old.py"):
            return httpx.Response(200, text="x = 1\n")
        if url.endswith("/1111111111111111111111111111111111111111/new.py"):
            return httpx.Response(200, text="x = 2\n")
        if url.endswith("~1/gone.py"):
            return httpx.Response(200, text="y = 1\n")
        if url.endswith("/added.js"):
            return httpx.Response(200, text="let a = 1;\n")
        return httpx.Response(404)

    commit = FixCommit("o", "r", "1" * 40)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    cd = github.fetch_commit_diff(commit, tmp_path, client)
    files = {f.path: f for f in cd.files}
    assert set(files) == {"new.py", "added.js", "gone.py"}
    assert (files["new.py"].before, files["new.py"].after) == ("x = 1\n", "x = 2\n")
    assert files["new.py"].language == "python"
    assert files["added.js"].before is None and files["added.js"].language == "javascript"
    assert files["gone.py"].after is None
    assert [f.path for f in cd.code_files] == ["new.py"]
    assert (tmp_path / "github" / "o__r__" f"{'1' * 40}.patch").exists()

    n = len(calls)
    again = github.fetch_commit_diff(commit, tmp_path, client)
    assert len(calls) == n  # everything served from cache
    assert again.files == cd.files


def test_fetch_file_404_is_cached(tmp_path):
    calls = []

    def handler(req):
        calls.append(req.url)
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert github.fetch_file("o", "r", "abc", "a.py", tmp_path, client) is None
    assert github.fetch_file("o", "r", "abc", "a.py", tmp_path, client) is None
    assert len(calls) == 1


@pytest.mark.network
def test_live_fetch_commit_diff(tmp_path):
    cd = github.fetch_commit_diff(FLASK, tmp_path)
    assert cd.message.startswith("Fix request path normalization")
    py = [f for f in cd.files if f.path.endswith(".py")]
    assert py and all(f.language == "python" for f in py)
    ext = next(f for f in py if f.path == "flask_cors/extension.py")
    assert ext.before and ext.after and ext.before != ext.after
    assert "unquote_plus" in ext.after and "unquote_plus" not in ext.before
    assert not any(f.path == ".travis.yml" for f in cd.files)
