#!/usr/bin/env python3
"""Provenance check: no traces of automated writing or coding tools.

Scans what a pull request adds to the record for attribution trailers,
generator notices and tool names: every commit message, the PR title and
body, the added lines of changed documents, and the paths of added files.
A hit fails the check and names the exact line.

The rule patterns are stored encoded, so this file and the corpus never
spell the names they look for, and the check cannot match its own source.

Usage:
  provenance.py selftest CORPUS
  provenance.py pr --base SHA --head SHA     (PR_TITLE and PR_BODY in the env)
  provenance.py text FILE...
  provenance.py history --since DATE [--ref REF] [--releases OWNER/REPO] REPO_DIR
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys

_RULES = (
    "eyJsaW5lcyI6IFt7ImlkIjogImF0dHJpYnV0aW9uLXRyYWlsZXIiLCAiZmxhZ3MiOiAiaSIsICJw"
    "YXR0ZXJuIjogIl5cXHMqY28tYXV0aG9yZWQtYnk6LiooXFxiY2xhdWRlXFxifGFudGhyb3BpY3xj"
    "aGF0Z3B0fG9wZW5haXxcXGJjb3BpbG90XFxifFxcYmdlbWluaVxcYnxcXGJjdXJzb3IoYWdlbnQp"
    "P1xcYnxjb2RlaXVtfHRhYm5pbmV8Y29kZXdoaXNwZXJlcnx3aW5kc3VyZnxcXGJkZXZpblxcYnxc"
    "XGJhaWRlclxcYnxcXGJncHQtP1xcZCkifSwgeyJpZCI6ICJnZW5lcmF0b3ItdHJhaWxlciIsICJm"
    "bGFncyI6ICJpIiwgInBhdHRlcm4iOiAiXlxccyooZ2VuZXJhdGVkfGFzc2lzdGVkfGNyZWF0ZWR8"
    "d3JpdHRlbnxjby13cml0dGVuKS1ieTpcXHMqXFxTIn0sIHsiaWQiOiAiZ2VuZXJhdG9yLW5vdGlj"
    "ZSIsICJmbGFncyI6ICJpIiwgInBhdHRlcm4iOiAiXFxiKGdlbmVyYXRlZHxjcmVhdGVkfHdyaXR0"
    "ZW58YXV0aG9yZWR8cHJvZHVjZWR8YXNzaXN0ZWR8ZHJhZnRlZHxjb2RlZClcXHMrKHdpdGh8Ynl8"
    "dXNpbmd8dmlhKVxccysodGhlXFxzKyk/W1xcWyhgJ1xcXCIqX10qKGNsYXVkZXxjaGF0Z3B0fGdw"
    "dC0/XFxkW1xcdy5dKnxvcGVuYWl8Y29waWxvdHxnZW1pbml8Y3Vyc29yfGNvZGVpdW18dGFibmlu"
    "ZXxjb2Rld2hpc3BlcmVyfHdpbmRzdXJmfGRldmlufGFpZGVyfGFuP1xccysoYWl8bGxtfGxhbmd1"
    "YWdlIG1vZGVsKVxcYnxhaVxcYnxsbG1zP1xcYikifSwgeyJpZCI6ICJ0b29sLW5hbWUiLCAiZmxh"
    "Z3MiOiAiaSIsICJwYXR0ZXJuIjogIlxcYihjbGF1ZGUoXFxzK2NvZGUpP3xhbnRocm9waWN8Y2hh"
    "dGdwdHxvcGVuYWl8Y29kZXdoaXNwZXJlcnx0YWJuaW5lfGNvZGVpdW18KGdpdGh1YlxccyspP2Nv"
    "cGlsb3QpXFxiIn0sIHsiaWQiOiAibW9kZWwtbmFtZSIsICJmbGFncyI6ICJpIiwgInBhdHRlcm4i"
    "OiAiXFxiZ3B0LT8oM1xcLjV8NChcXC4xfG8pP3w1KVxcYiJ9LCB7ImlkIjogIm1vZGVsLXRlcm0i"
    "LCAiZmxhZ3MiOiAiIiwgInBhdHRlcm4iOiAiXFxiTExNcz9cXGJ8XFxiQUlbLSBdKGdlbmVyYXRl"
    "ZHxhc3Npc3RlZHxhc3Npc3RhbnR8YWdlbnR8d3JpdHRlbnxhdXRob3JlZHx0b29sfG1vZGVsfHBh"
    "aXIpIn0sIHsiaWQiOiAibW9kZWwtdGVybS1waHJhc2UiLCAiZmxhZ3MiOiAiaSIsICJwYXR0ZXJu"
    "IjogIlxcYmxhcmdlIGxhbmd1YWdlIG1vZGVscz9cXGIifSwgeyJpZCI6ICJ0b29sLXVybCIsICJm"
    "bGFncyI6ICJpIiwgInBhdHRlcm4iOiAiXFxiKGNsYXVkZVxcLihhaXxjb20pfGNoYXRncHRcXC5j"
    "b218b3BlbmFpXFwuY29tfGFudGhyb3BpY1xcLmNvbSlcXGIifV0sICJwYXRocyI6IFt7ImlkIjog"
    "InRvb2wtY29uZmlnLWZpbGUiLCAiZmxhZ3MiOiAiIiwgInBhdHRlcm4iOiAiKF58LykoQ0xBVURF"
    "fEFHRU5UUylcXC5tZCR8KF58LylcXC5jbGF1ZGUoL3wkKXwoXnwvKVxcLmN1cnNvcigvfHJ1bGVz"
    "JCl8KF58LylcXC5naXRodWIvY29waWxvdC1pbnN0cnVjdGlvbnNcXC5tZCR8KF58LylcXC5haWRl"
    "ciJ9XX0="
)

DOC_SUFFIXES = (".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc")
DOC_NAMES = ("README", "CHANGELOG", "NOTICE", "SECURITY", "CONTRIBUTING", "BREAKING-CHANGES")
OWN_DIR = ".github/provenance/"
EXCERPT = 160


def _compile(entries):
    rules = []
    for entry in entries:
        flags = re.IGNORECASE if "i" in entry["flags"] else 0
        rules.append((entry["id"], re.compile(entry["pattern"], flags)))
    return rules


_DECODED = json.loads(base64.b64decode("".join(_RULES)))
LINE_RULES = _compile(_DECODED["lines"])
PATH_RULES = _compile(_DECODED["paths"])


class Hit:
    def __init__(self, where, line, rule, text):
        self.where, self.line, self.rule, self.text = where, line, rule, text

    def __str__(self):
        excerpt = self.text.strip()
        if len(excerpt) > EXCERPT:
            excerpt = excerpt[:EXCERPT] + "..."
        location = self.where if self.line is None else "%s:%d" % (self.where, self.line)
        return "%s: %s: %s" % (location, self.rule, excerpt)


def scan_text(where, text, first_line=1):
    hits = []
    for offset, line in enumerate((text or "").splitlines()):
        for rule, pattern in LINE_RULES:
            if pattern.search(line):
                hits.append(Hit(where, first_line + offset, rule, line))
                break
    return hits


def scan_path(path):
    for rule, pattern in PATH_RULES:
        if pattern.search(path):
            return [Hit(path, None, rule, "added file")]
    return []


def is_document(path):
    name = path.rsplit("/", 1)[-1]
    return (path.lower().endswith(DOC_SUFFIXES) or path.startswith("docs/")
            or name.split(".", 1)[0].upper() in DOC_NAMES)


def git(*args):
    return subprocess.run(("git",) + args, check=True, capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout


def scan_commits(revisions):
    hits = []
    log = git("log", "--format=%H%x1f%B%x1e", revisions)
    for record in log.split("\x1e"):
        if "\x1f" not in record:
            continue
        sha, message = record.split("\x1f", 1)
        hits += scan_text("commit " + sha.strip()[:12], message)
    return hits


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_added_lines(base, head):
    hits = []
    changed = git("diff", "--name-only", "--diff-filter=AMR", base + "..." + head).split("\n")
    documents = [p for p in changed if p and is_document(p) and not p.startswith(OWN_DIR)]
    if documents:
        diff = git("diff", "--no-color", "--unified=0", base + "..." + head, "--", *documents)
        path, line = None, 0
        for raw in diff.split("\n"):
            if raw.startswith("+++ "):
                path = raw[6:] if raw.startswith("+++ b/") else None
            elif raw.startswith("@@"):
                match = _HUNK.match(raw)
                line = int(match.group(1)) if match else 0
            elif raw.startswith("+") and path:
                hits += scan_text(path, raw[1:], line)
                line += 1
    for added in git("diff", "--name-only", "--diff-filter=AR", base + "..." + head).split("\n"):
        if added:
            hits += scan_path(added)
    return hits


def selftest(corpus):
    failures, cases = [], 0
    with open(corpus, encoding="utf-8") as handle:
        for number, raw in enumerate(handle, 1):
            entry = raw.rstrip("\n")
            if not entry or entry.startswith("#"):
                continue
            kind, _, value = entry.partition(" ")
            cases += 1
            if kind == "P":
                text = base64.b64decode(value).decode("utf-8")
                if not scan_text("case", text):
                    failures.append("%s:%d: expected a hit, got none" % (corpus, number))
            elif kind == "F":
                path = base64.b64decode(value).decode("utf-8")
                if not scan_path(path):
                    failures.append("%s:%d: expected the added path to be refused" % (corpus, number))
            elif kind == "N":
                found = scan_text("case", value) + scan_path(value)
                if found:
                    failures.append("%s:%d: unexpected %s hit on: %s" % (corpus, number, found[0].rule, value))
            else:
                failures.append("%s:%d: unknown case kind %r" % (corpus, number, kind))
    for failure in failures:
        print(failure)
    print("provenance selftest: %d cases, %d failures" % (cases, len(failures)))
    return 1 if failures or cases == 0 else 0


def report(hits, scope):
    for hit in hits:
        print("provenance: " + str(hit))
    if hits:
        print("provenance: %d trace(s) of automated writing or coding tools in %s" % (len(hits), scope))
        return 1
    print("provenance: no traces in %s" % scope)
    return 0


def pull_request(base, head):
    hits = scan_text("PR title", os.environ.get("PR_TITLE", ""))
    hits += scan_text("PR body", os.environ.get("PR_BODY", ""))
    hits += scan_commits(base + ".." + head)
    hits += scan_added_lines(base, head)
    return report(hits, "the commits, PR text and changed documents")


def history(repo, since, ref, releases):
    os.chdir(repo)
    name = os.path.basename(os.path.abspath(repo))
    hits = [Hit(name + " " + h.where, h.line, h.rule, h.text)
            for h in scan_commits_since(ref, since)]
    tags = git("for-each-ref", "refs/tags", "--format=%(refname:short)%1f%(taggerdate:iso-strict)%1f%(contents)%1e")
    for record in tags.split("\x1e"):
        parts = record.strip("\n").split("\x1f")
        if len(parts) == 3 and parts[1] and parts[1][:10] >= since:
            hits += scan_text(name + " tag " + parts[0], parts[2])
    if releases:
        listing = subprocess.run(["gh", "api", "repos/%s/releases?per_page=100" % releases],
                                 check=True, capture_output=True, text=True).stdout
        for release in json.loads(listing):
            if (release.get("published_at") or release.get("created_at") or "")[:10] >= since:
                where = "%s release %s" % (name, release.get("tag_name"))
                hits += scan_text(where + " name", release.get("name") or "")
                hits += scan_text(where + " notes", release.get("body") or "")
    return report(hits, "%s since %s" % (name, since))


def scan_commits_since(ref, since):
    revisions = git("rev-list", "--since=" + since + "T00:00:00Z", ref).split()
    hits = []
    for sha in revisions:
        hits += scan_text("commit " + sha[:12], git("log", "-1", "--format=%B", sha))
    return hits


def main(argv):
    parser = argparse.ArgumentParser(description="Refuse traces of automated writing or coding tools.")
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("selftest").add_argument("corpus")
    pr = sub.add_parser("pr")
    pr.add_argument("--base", required=True)
    pr.add_argument("--head", required=True)
    sub.add_parser("text").add_argument("files", nargs="+")
    hist = sub.add_parser("history")
    hist.add_argument("--since", required=True)
    hist.add_argument("--ref", default="origin/main")
    hist.add_argument("--releases")
    hist.add_argument("repo")
    args = parser.parse_args(argv)
    if args.mode == "selftest":
        return selftest(args.corpus)
    if args.mode == "pr":
        return pull_request(args.base, args.head)
    if args.mode == "text":
        hits = []
        for name in args.files:
            with open(name, encoding="utf-8", errors="replace") as handle:
                hits += scan_text(name, handle.read())
        return report(hits, ", ".join(args.files))
    return history(args.repo, args.since, args.ref, args.releases)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
