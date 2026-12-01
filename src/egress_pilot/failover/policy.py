"""Pure decision logic for GitHub target matching, failure classification, and retry safety."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

_GITHUB_SUFFIXES = (
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "ghcr.io",
)


def host_is_github(host: str | None) -> bool:
    """Return True only when host is github.com or an official GitHub subdomain."""
    if not host:
        return False
    name = host.strip().lower().rstrip(".")
    if not name or name.startswith("["):
        return False
    if "://" in name:
        name = name.split("://", 1)[1]
    if "@" in name:
        name = name.rsplit("@", 1)[1]
    name = name.split("/")[0]
    if name.count(":") == 1:
        name = name.split(":", 1)[0]
    if not name or any(ch.isspace() for ch in name):
        return False
    for suffix in _GITHUB_SUFFIXES:
        if name == suffix or name.endswith("." + suffix):
            return True
    return False


_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SCP_RE = re.compile(r"^[^/\s:@]+@[^/\s:]+:\S+$")


def looks_like_git_url(value: str) -> bool:
    text = value.strip()
    if not text or text.startswith("-"):
        return False
    if _URL_RE.match(text):
        return True
    return _SCP_RE.match(text) is not None


def extract_host(value: str) -> str | None:
    text = value.strip()
    if not text:
        return None
    if _URL_RE.match(text):
        rest = text.split("://", 1)[1]
        if "@" in rest:
            rest = rest.rsplit("@", 1)[1]
        hostport = rest.split("/", 1)[0]
        if hostport.startswith("["):
            end = hostport.find("]")
            if end != -1:
                return hostport[1:end]
        return hostport.split(":", 1)[0] or None
    if _SCP_RE.match(text):
        return text.split("@", 1)[1].split(":", 1)[0]
    return None


def match_instead_of(url: str, rules: list[tuple[str, str]]) -> str | None:
    """Apply longest-prefix git url.<base>.insteadOf rewrite."""
    best: tuple[str, str] | None = None
    for base, prefix in rules:
        if prefix and url.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, base)
    if best is None:
        return None
    prefix, base = best
    return base + url[len(prefix) :]


def apply_instead_of(url: str, rules: list[tuple[str, str]]) -> str:
    return match_instead_of(url, rules) or url


_AUTH_RES = (
    re.compile(r"bad credentials", re.I),
    re.compile(r"authentication (failed|required|timed out)", re.I),
    re.compile(r"could not read username", re.I),
    re.compile(r"terminal prompts disabled", re.I),
    re.compile(r"permission denied \(publickey\)", re.I),
    re.compile(r"support for password authentication was removed", re.I),
    re.compile(r"invalid username or (token|password)", re.I),
    re.compile(r"must authenticate", re.I),
    re.compile(r"\bHTTP 401\b", re.I),
    re.compile(r"returned error:\s*401\b", re.I),
    re.compile(r"the key you are authenticating with has been marked as read only", re.I),
)

_RATE_RES = (
    re.compile(r"secondary rate limit", re.I),
    re.compile(r"rate limit", re.I),
    re.compile(r"too many requests", re.I),
    re.compile(r"\bHTTP 429\b", re.I),
    re.compile(r"returned error:\s*429\b", re.I),
)

_CLIENT_RES = (
    re.compile(r"\bHTTP 4\d\d\b", re.I),
    re.compile(r"returned error:\s*4\d\d\b", re.I),
    re.compile(r"\bstatus code 4\d\d\b", re.I),
)

_TRANSFER_RES = (
    re.compile(r"early EOF", re.I),
    re.compile(r"\bRPC failed\b", re.I),
    re.compile(r"recv failure", re.I),
    re.compile(r"connection reset", re.I),
    re.compile(r"connection was reset", re.I),
    re.compile(r"transfer closed", re.I),
    re.compile(r"bytes received", re.I),
    re.compile(r"\bSSL_read\b", re.I),
    re.compile(r"gnutls recv", re.I),
    re.compile(r"\bbroken pipe\b", re.I),
    re.compile(r"fetch-pack", re.I),
    re.compile(r"index-pack", re.I),
    re.compile(r"remote end hung up", re.I),
    re.compile(r"unexpected disconnect", re.I),
    re.compile(r"\bHTTP 5\d\d\b", re.I),
    re.compile(r"returned error:\s*5\d\d\b", re.I),
    re.compile(r"\bcurl (?:18|55|56)\b", re.I),
    re.compile(r"error connecting to api\.github\.com", re.I),
    re.compile(r"http/2 stream", re.I),
)

_PRECONNECT_RES = (
    re.compile(r"could not resolve host", re.I),
    re.compile(r"could not resolve hostname", re.I),
    re.compile(r"temporary failure in name resolution", re.I),
    re.compile(r"name or service not known", re.I),
    re.compile(r"nodename nor servname", re.I),
    re.compile(r"connection refused", re.I),
    re.compile(r"failed to connect", re.I),
    re.compile(r"couldn't connect to server", re.I),
    re.compile(r"could not connect to server", re.I),
    re.compile(r"network is unreachable", re.I),
    re.compile(r"no route to host", re.I),
    re.compile(r"connection timed out", re.I),
    re.compile(r"proxyconnect", re.I),
    re.compile(r"connect tunnel", re.I),
    re.compile(r"kex_exchange_identification", re.I),
    re.compile(r"ssh: connect to host", re.I),
    re.compile(r"\bdial tcp\b", re.I),
    re.compile(r"\bi/o timeout\b", re.I),
    re.compile(r"tls handshake", re.I),
    re.compile(r"\bSSL_connect\b", re.I),
    re.compile(r"handshake failure", re.I),
)


def classify_failure(text: str | None) -> str:
    """Classify stderr into auth, ratelimit, client_error, network_preconnect, network_transfer, or other."""
    body = text or ""
    if any(p.search(body) for p in _RATE_RES):
        return "ratelimit"
    if any(p.search(body) for p in _AUTH_RES):
        return "auth"
    if any(p.search(body) for p in _CLIENT_RES):
        return "client_error"
    if any(p.search(body) for p in _TRANSFER_RES):
        return "network_transfer"
    if any(p.search(body) for p in _PRECONNECT_RES):
        return "network_preconnect"
    return "other"


def is_network_class(kind: str) -> bool:
    return kind in ("network_preconnect", "network_transfer")


@dataclass(frozen=True)
class Decision:
    action: str
    mode: str = "-"
    dest: str = "-"
    reason: str = "-"

    def lines(self) -> str:
        dest = self.dest.replace("\n", "").replace("\r", "")
        if not dest:
            dest = "-"
        return (
            f"action={self.action}\n"
            f"mode={self.mode}\n"
            f"dest={dest}\n"
            f"reason={self.reason}\n"
        )


def passthrough(reason: str) -> Decision:
    return Decision("passthrough", "-", "-", reason)


def retry(mode: str, reason: str, dest: str = "-") -> Decision:
    return Decision("retry", mode, dest, reason)


_LOCAL_GIT = {
    "add", "am", "apply", "bisect", "blame", "branch", "checkout", "cherry",
    "cherry-pick", "clean", "commit", "config", "describe", "diff", "difftool",
    "gc", "grep", "init", "log", "merge", "mergetool", "mv", "notes", "rebase",
    "reflog", "reset", "restore", "rev-parse", "rm", "shortlog", "show", "stash",
    "status", "switch", "tag", "version", "help", "sparse-checkout", "worktree",
    "revert", "format-patch", "rev-list", "cat-file", "hash-object", "fsck",
    "count-objects", "update-index", "update-ref", "commit-tree", "check-ignore",
    "check-attr", "check-mailmap", "check-ref-format", "for-each-ref", "ls-files",
    "ls-tree", "name-rev", "pack-refs", "prune", "repack", "show-branch",
    "show-ref", "symbolic-ref", "verify-commit", "verify-tag", "whatchanged",
    "range-diff", "replace", "rerere", "stripspace", "var", "bugreport",
    "diagnose", "interpret-trailers", "mailinfo", "mailsplit", "merge-file",
    "merge-tree", "column", "diff-files", "diff-index", "diff-tree",
}

_GLOBAL_WITH_ARG = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace",
    "--super-prefix", "--config-env", "--exec-path",
}

_REMOTE_WITH_ARG = {
    "--depth", "--deepen", "--shallow-since", "--shallow-exclude", "-j", "--jobs",
    "--filter", "--negotiation-tip", "--server-option", "-o", "--upload-pack",
    "--receive-pack", "--exec", "--push-option", "--refmap", "--submodule-prefix",
    "-s", "--strategy", "-X", "--strategy-option", "--bundle-uri",
}

_CLONE_WITH_ARG = {
    "-b", "--branch", "-o", "--origin", "--reference", "--reference-if-able",
    "--template", "-c", "--config", "--depth", "--shallow-since", "--shallow-exclude",
    "-j", "--jobs", "--filter", "--server-option", "--recurse-submodules", "-u",
    "--upload-pack", "--bundle-uri", "--separate-git-dir",
}


def split_git_invocation(argv: list[str]) -> tuple[str, list[str], list[str]]:
    """Split git argv into (subcommand, subcommand_args, preserved_global_prefix)."""
    prefix: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg in _GLOBAL_WITH_ARG:
            if i + 1 >= len(argv):
                break
            prefix.extend([arg, argv[i + 1]])
            i += 2
            continue
        if arg.startswith((
            "--git-dir=", "--work-tree=", "--config-env=",
            "--namespace=", "--super-prefix=", "--exec-path=",
        )):
            prefix.append(arg)
            i += 1
            continue
        if arg.startswith("-C") and arg != "-C":
            prefix.extend(["-C", arg[2:]])
            i += 1
            continue
        if arg.startswith("-c") and arg != "-c":
            prefix.append(arg)
            i += 1
            continue
        if arg.startswith("-"):
            prefix.append(arg)
            i += 1
            continue
        break
    if i >= len(argv):
        return "", [], prefix
    return argv[i], argv[i + 1 :], prefix


def _skip_remote_options(rest: list[str]) -> tuple[list[str], bool, list[str]]:
    tokens: list[str] = []
    multiple: list[str] = []
    all_flag = False
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--":
            tokens.extend(rest[i + 1 :])
            break
        if arg == "--all":
            all_flag = True
            i += 1
            continue
        if arg == "--multiple":
            i += 1
            while i < len(rest) and not rest[i].startswith("-"):
                multiple.append(rest[i])
                i += 1
            continue
        if arg in _REMOTE_WITH_ARG:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        tokens.append(arg)
        i += 1
    return tokens, all_flag, multiple


class RemoteProbe:
    """Interface for querying git remote metadata without mutating repositories."""

    def remotes(self) -> list[str] | None:
        raise NotImplementedError

    def fetch_url(self, name: str) -> str | None:
        raise NotImplementedError

    def push_url(self, name: str) -> str | None:
        raise NotImplementedError

    def default_remote(self) -> str | None:
        raise NotImplementedError

    def default_push_remote(self) -> str | None:
        return self.default_remote()

    def effective_urls(self, name: str, kind: str) -> list[str] | None:
        raw = self.push_url(name) if kind == "push" else self.fetch_url(name)
        return [_rewrite(raw, self, kind)] if raw else None

    def instead_of(self, kind: str) -> list[tuple[str, str]]:
        raise NotImplementedError

    def submodule_urls(self) -> list[str] | None:
        raise NotImplementedError


def _rewrite(url: str, probe: RemoteProbe, kind: str) -> str:
    try:
        if kind == "push":
            pushed = match_instead_of(url, probe.instead_of("push") or [])
            if pushed is not None:
                return pushed
        return apply_instead_of(url, probe.instead_of("fetch") or [])
    except Exception:  # noqa: BLE001
        return url


def _urls_for_names(names: list[str], probe: RemoteProbe, kind: str) -> list[str] | None:
    urls: list[str] = []
    for name in names:
        effective = probe.effective_urls(name, kind)
        if not effective:
            return None
        urls.extend(effective)
    return urls


def _target_urls(rest: list[str], probe: RemoteProbe, kind: str) -> list[str] | None:
    try:
        remotes = probe.remotes()
    except Exception:  # noqa: BLE001
        remotes = None
    tokens, all_flag, multiple = _skip_remote_options(rest)
    url_tokens = [item for item in tokens if looks_like_git_url(item)]
    if url_tokens:
        style = "push" if kind == "push" else "fetch"
        return [_rewrite(item, probe, style) for item in url_tokens]
    if remotes is None:
        return None
    if all_flag:
        return _urls_for_names(remotes, probe, kind)
    if multiple:
        if any(name not in remotes for name in multiple):
            return None
        return _urls_for_names(multiple, probe, kind)
    if tokens and tokens[0] in remotes:
        return _urls_for_names([tokens[0]], probe, kind)
    try:
        default = probe.default_push_remote() if kind == "push" else probe.default_remote()
    except Exception:  # noqa: BLE001
        default = None
    if not default or default not in remotes:
        return [] if not tokens else None
    return _urls_for_names([default], probe, kind)


def _all_github(urls: list[str]) -> bool:
    if not urls:
        return False
    return all(host_is_github(extract_host(url)) for url in urls)


def parse_clone(rest: list[str]) -> tuple[str | None, str | None]:
    positional: list[str] = []
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--":
            positional.extend(rest[i + 1 :])
            break
        if arg in _CLONE_WITH_ARG:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        positional.append(arg)
        i += 1
    if not positional:
        return None, None
    url = positional[0]
    if len(positional) >= 2:
        return url, positional[1]
    name = url.rstrip("/").split("/")[-1]
    if ":" in name and "://" not in url:
        name = name.split(":")[-1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    return url, name or None


def clone_destination(prefix: list[str], dest: str | None) -> str | None:
    """Resolve clone destination honoring sequential `-C` directory flags."""
    if not dest or any(character in dest for character in ("\n", "\r", "\0")):
        return None
    try:
        cwd = os.getcwd()
        index = 0
        while index < len(prefix):
            arg = prefix[index]
            if arg in _GLOBAL_WITH_ARG:
                value = prefix[index + 1]
                if arg == "-C" and value:
                    cwd = os.path.realpath(os.path.join(cwd, value))
                    if not os.path.isdir(cwd):
                        return None
                index += 2
            else:
                index += 1
        return dest if os.path.isabs(dest) else os.path.join(cwd, dest)
    except (OSError, IndexError, ValueError):
        return None


def decide_git(argv: list[str], probe: RemoteProbe) -> Decision:
    """Decide whether a git invocation targets GitHub and what retry safety mode applies."""
    command, rest, prefix = split_git_invocation(argv)
    if not command:
        return passthrough("no-command")
    if command in _LOCAL_GIT:
        return passthrough("local")
    if command == "archive":
        if "--remote" not in rest and not any(item.startswith("--remote=") for item in rest):
            return passthrough("local-archive")
        remote = None
        for idx, item in enumerate(rest):
            if item == "--remote" and idx + 1 < len(rest):
                remote = rest[idx + 1]
            elif item.startswith("--remote="):
                remote = item.split("=", 1)[1]
        if not remote:
            return passthrough("archive-no-remote")
        url = remote if looks_like_git_url(remote) else None
        if url is None:
            fetched = probe.fetch_url(remote)
            if not fetched:
                return passthrough("unknown-target")
            url = fetched
        url = _rewrite(url, probe, "fetch")
        if not host_is_github(extract_host(url)):
            return passthrough("not-github")
        return retry("idempotent", "github-archive")
    if command == "clone":
        url, dest = parse_clone(rest)
        if not url:
            return passthrough("clone-no-url")
        url = _rewrite(url, probe, "fetch")
        if not host_is_github(extract_host(url)):
            return passthrough("not-github")
        absolute_dest = clone_destination(prefix, dest)
        if absolute_dest is None:
            return passthrough("unknown-clone-destination")
        return retry("clone", "github-clone", absolute_dest)
    if command in ("fetch", "ls-remote"):
        urls = _target_urls(rest, probe, "fetch")
        if urls is None:
            return passthrough("unknown-target")
        if not _all_github(urls):
            return passthrough("not-github")
        return retry("idempotent", f"github-{command}")
    if command in ("pull", "push"):
        kind = "push" if command == "push" else "fetch"
        urls = _target_urls(rest, probe, kind)
        if urls is None:
            return passthrough("unknown-target")
        if not _all_github(urls):
            return passthrough("not-github")
        return retry("preconnect", f"github-{command}")
    if command == "remote":
        action = rest[0] if rest else ""
        if action not in ("update", "prune"):
            return passthrough("local-remote")
        urls = _target_urls(["--all"] if action == "update" else (rest[1:] or ["--all"]), probe, "fetch")
        if urls is None or not _all_github(urls):
            return passthrough("not-github")
        return retry("idempotent" if action == "update" else "preconnect", f"github-remote-{action}")
    if command == "submodule" and rest[:1] == ["update"]:
        try:
            urls = probe.submodule_urls()
        except Exception:  # noqa: BLE001
            urls = None
        if not urls or not _all_github([_rewrite(url, probe, "fetch") for url in urls]):
            return passthrough("submodule-not-only-github")
        return retry("preconnect", "github-submodule-update")
    return passthrough("unsupported-command")


_GH_READ = {
    ("pr", "view"), ("pr", "list"), ("pr", "status"), ("pr", "diff"), ("pr", "checks"),
    ("issue", "view"), ("issue", "list"), ("issue", "status"),
    ("repo", "view"), ("repo", "list"), ("repo", "clone"),
    ("release", "view"), ("release", "list"), ("release", "download"),
    ("run", "list"), ("run", "view"), ("run", "watch"),
    ("workflow", "list"), ("workflow", "view"),
    ("gist", "list"), ("gist", "view"),
    ("auth", "status"), ("auth", "token"),
    ("ssh-key", "list"), ("gpg-key", "list"), ("label", "list"),
    ("variable", "list"), ("secret", "list"), ("cache", "list"),
    ("extension", "list"), ("org", "list"),
    ("project", "list"), ("project", "view"),
    ("codespace", "list"), ("codespace", "view"), ("codespace", "logs"),
    ("search", "code"), ("search", "repos"), ("search", "issues"), ("search", "prs"),
    ("ruleset", "list"), ("ruleset", "view"),
    ("attestation", "verify"), ("attestation", "download"),
    ("browse", ""),
}

_GH_MANUAL = {
    ("auth", "login"), ("auth", "refresh"), ("auth", "setup-git"), ("auth", "logout"),
    ("codespace", "ssh"), ("codespace", "code"),
}

_GH_LOCAL = {"help", "version", "completion", "config", "alias"}


def _gh_words(argv: list[str]) -> list[str]:
    words: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            words.extend(argv[i + 1 :])
            break
        if arg in ("-R", "--repo", "--hostname", "-H", "--jq", "--template", "--cache"):
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        words.append(arg)
        i += 1
    return words


def _explicit_url_hosts(argv: list[str]) -> list[str]:
    hosts: list[str] = []
    for arg in argv:
        if arg.startswith(("https://", "http://")):
            host = extract_host(arg)
            if host:
                hosts.append(host)
    return hosts


def _gh_api_mode(argv: list[str]) -> str:
    method = None
    implies_post = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-X", "--method") and i + 1 < len(argv):
            method = argv[i + 1].upper()
            i += 2
            continue
        if arg.startswith("--method="):
            method = arg.split("=", 1)[1].upper()
            i += 1
            continue
        if arg.startswith("-X") and arg != "-X" and not arg.startswith("--"):
            method = arg[2:].upper()
            i += 1
            continue
        if arg in ("-f", "-F", "--field", "--raw-field", "--input") or arg.startswith(
            ("--field=", "--raw-field=", "--input=", "-f", "-F")
        ):
            implies_post = True
            if arg in ("-f", "-F", "--field", "--raw-field", "--input") and i + 1 < len(argv):
                i += 2
                continue
        i += 1
    if method is None:
        method = "POST" if implies_post else "GET"
    return "idempotent" if method in ("GET", "HEAD") else "preconnect"


def _gh_hostname_override(argv: list[str]) -> str | None:
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--hostname" and index + 1 < len(argv):
            return argv[index + 1]
        if arg.startswith("--hostname="):
            return arg.split("=", 1)[1]
        index += 1
    return None


def decide_gh(argv: list[str], env: dict[str, str] | None = None) -> Decision:
    """Decide whether a gh CLI invocation targets github.com and its idempotency class."""
    env = env or {}
    configured = (env.get("GH_HOST") or "").strip()
    override = (_gh_hostname_override(argv) or "").strip()
    chosen = override or configured
    if chosen and not host_is_github(chosen):
        return passthrough("enterprise-host")
    hosts = _explicit_url_hosts(argv)
    if any(not host_is_github(host) for host in hosts):
        return passthrough("not-github")
    words = _gh_words(argv)
    if not words:
        return passthrough("no-command")
    top = words[0]
    if top in _GH_LOCAL:
        return passthrough("local")
    second = words[1] if len(words) > 1 else ""
    pair = (top, second if top != "browse" else "")
    if top == "browse":
        return retry("idempotent", "github-browse")
    if (top, second) in _GH_MANUAL or (top, "") in _GH_MANUAL:
        return retry("manual", "github-interactive")
    if top == "api":
        return retry(_gh_api_mode(argv), "github-api")
    if pair in _GH_READ or (top, second) in _GH_READ:
        mode = "clone" if (top, second) == ("repo", "clone") else "idempotent"
        dest = "-"
        if mode == "clone":
            repo_and_dir = words[2:]
            if len(repo_and_dir) >= 2 and not repo_and_dir[1].startswith("-"):
                dest = repo_and_dir[1]
            elif repo_and_dir:
                dest = repo_and_dir[0].rstrip("/").split("/")[-1]
                if dest.endswith(".git"):
                    dest = dest[: -len(".git")]
        return retry(mode, "github-read", dest)
    return retry("preconnect", "github-write-unknown")


def failure_plan(
    *,
    mode: str,
    kind: str,
    attempt: int,
    max_tries: int,
    extra_left: int,
    clone_blocked: bool,
) -> dict[str, object]:
    """Compute switch + replay decision after an attempted command failure."""
    if not is_network_class(kind):
        return {"replay": False, "switch": False, "outcome": "non_network"}

    hard_cap = 8
    can_try_again = attempt < max_tries and attempt < hard_cap
    replay = False
    if can_try_again:
        if mode == "idempotent":
            replay = True
        elif mode == "clone":
            replay = not clone_blocked
        elif mode == "preconnect":
            replay = kind == "network_preconnect" and extra_left > 0
        elif mode == "manual":
            replay = False
    if replay:
        return {"replay": True, "switch": True, "outcome": "retry"}
    if attempt > 1:
        return {"replay": False, "switch": False, "outcome": "exhausted"}
    if mode in ("preconnect", "clone", "manual"):
        return {"replay": False, "switch": True, "outcome": "no_replay"}
    return {"replay": False, "switch": False, "outcome": "exhausted"}


def clamp_int(value: str | None, default: int, low: int, high: int) -> int:
    if value is None or not re.fullmatch(r"[0-9]+", value):
        return default
    number = int(value)
    return max(low, min(high, number))


_SKIP_NODE_NAMES = {"DIRECT", "REJECT", "PASS", "GLOBAL", "PROXY"}
_JUNK_NODE_SNIPPETS = (
    "Traffic Remaining",
    "Expired",
    "Expire",
    "剩余流量",
    "距离下次",
    "套餐到期",
    "导航页",
    "过期",
    "到期",
)
_DISALLOWED_GROUPS = {"GLOBAL", "DIRECT", "REJECT", "PROXY", "PASS", "COMPATIBLE"}


def usable_nodes(names: list[str], group: str) -> list[str]:
    """Filter out built-in targets, self-references, and metadata/billing placeholder rows."""
    usable: list[str] = []
    own = group.strip()
    for name in names:
        if not name or not name.strip():
            continue
        if name.strip().upper() in _SKIP_NODE_NAMES:
            continue
        if name == own:
            continue
        if any(snippet.lower() in name.lower() for snippet in _JUNK_NODE_SNIPPETS):
            continue
        usable.append(name)
    return usable


def group_is_switchable(name: str, group_type: str | None) -> str | None:
    """Return None if safe to switch, or a human-readable refusal reason."""
    if name.strip().upper() in _DISALLOWED_GROUPS:
        return f"Group '{name}' is a protected built-in policy and cannot be mutated."
    if (group_type or "").strip().lower() != "selector":
        return f"Group '{name}' is '{group_type or 'unknown'}', not manual Selector; refusing switch."
    return None


def next_node(names: list[str], current: str) -> str | None:
    """Standard circular rotation to the next node."""
    if not names:
        return None
    if current in names:
        return names[(names.index(current) + 1) % len(names)]
    return names[0]


def select_next_node(
    names: list[str],
    current: str,
    unhealthy: set[str] | None = None,
) -> str | None:
    """Rotate past current while preferring candidates not marked unhealthy by probe telemetry."""
    if not names:
        return None
    if current in names:
        start = names.index(current)
        ordered = names[start + 1 :] + names[:start]
    else:
        ordered = list(names)
    if not ordered:
        return None
    if unhealthy:
        for candidate in ordered:
            if candidate not in unhealthy:
                return candidate
    return ordered[0]
