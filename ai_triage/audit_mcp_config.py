#!/usr/bin/env python3
"""Static audit of MCP client config files against the MCP Security Best Practices guide (a heuristic linter for config text only; secret
values are NEVER printed). Usage: audit_mcp_config.py PATH [PATH ...] (files or folders, depth 3) | - (stdin) | --json | --fail-on high|medium|low|never
Checks: shell launchers, unpinned runners (npx -y pkg@latest), mutable/privileged containers, plain-HTTP or all-interface endpoints, credentials in
URLs/command lines/env/headers, auto-approval, disabled TLS verification, remote scripts, broad filesystem roots, name collisions, untrusted+sensitive mixes.
Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or read error."""
import argparse, ipaddress, json, os, re, shlex, stat, sys
from urllib.parse import parse_qsl, urlparse
SEVERITY = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", ".claude.json", "settings.json", "settings.local.json", "cline_mcp_settings.json", "mcp_settings.json", "mcp-config.json"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
TOPIC = {1: "Topic 1 (Principles and threat model)", 2: "Topic 2 (Identity and authorization)", 3: "Topic 3 (Tools and content security)",
         4: "Topic 4 (Transport and network)", 5: "Topic 5 (Secrets, data and privacy)", 6: "Topic 6 (Local servers and supply chain)",
         7: "Topic 7 (Deployment and runtime)"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "cmd", "powershell", "pwsh"}; RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpx"}
RUNNER_PAIRS = {("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("bun", "x"), ("uv", "tool")}
CONTAINERS, DOWNLOADERS = {"docker", "podman", "nerdctl"}, {"curl", "wget", "iwr", "invoke-webrequest"}; URL_KEYS = ("url", "serverUrl", "httpUrl", "endpoint")
SECRETISH_NAME = re.compile(r"(token|secret|passw(or)?d|api[_-]?key|apikey|private[_-]?key|credential)", re.I)
SECRET_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token"}
PLACEHOLDER = re.compile(r"^(\$\{?[A-Za-z_][\w:.-]*\}?|%[A-Za-z_]\w*%|<[^>]*>|\{\{.*\}\}|\$\{[^}]*\}|changeme|your[-_ ].*|xxx+|\.\.\.|\*+|)$", re.I)
STRONG_SECRET = [(re.compile(p, f), label) for p, f, label in (
    (r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I, "bearer token"), (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", 0, "JWT"),
    (r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}", 0, "GitHub token"), (r"\bgithub_pat_[A-Za-z0-9_]{20,}", 0, "GitHub token"),
    (r"\bsk-(ant-)?[A-Za-z0-9_-]{16,}", 0, "API key (sk-)"), (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", 0, "Slack token"),
    (r"\bAKIA[0-9A-Z]{16}\b", 0, "AWS access key ID"), (r"\bdt0[a-z]\d{2}\.[A-Za-z0-9]{6,}\.[A-Za-z0-9]{10,}", 0, "Dynatrace token"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", 0, "private key"), (r"\b[0-9a-fA-F]{40,}\b", 0, "long hex secret"))]
DIGEST, COMMIT_PIN = re.compile(r"\b(sha(?:256|384|512)):[0-9a-fA-F]{32,}"), re.compile(r"(?<=[@#])[0-9a-f]{40}\b")
VAR_REF = re.compile(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]{2,}|%[A-Za-z_][A-Za-z0-9_]*%")
BAD_FLAG = re.compile(r"(dangerous|unsafe|insecure|no-verify|skip-verify|disable-(tls|ssl|auth|verification)|allow-all|no-sandbox|disable-web-security)", re.I)
UNTRUSTED_HINT = re.compile(r"(fetch|browser|playwright|puppeteer|scrap|crawl|firecrawl|web[-_ ]?search|brave|http-client)", re.I)
SENSITIVE_HINT = re.compile(r"(github|gitlab|slack|postgres|mysql|sql|aws|gcp|azure|filesystem|drive|gmail|mail|notion|jira|atlassian|confluence|linear|stripe|vault|kube|salesforce|zendesk)", re.I)
VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--net", "--user", "-u", "--entrypoint", "-w", "--workdir",
               "--mount", "--cap-add", "--cap-drop", "--security-opt", "--memory", "-m", "--cpus", "--pids-limit", "--env-file", "--label", "-l",
               "--platform", "--tmpfs", "--add-host", "--restart", "--ulimit", "--device", "--group-add", "--hostname", "-h", "--pull",
               "--log-driver", "--memory-swap", "--shm-size"}
broad_root = lambda a, mid: a in ("/", "~", "$HOME", "%USERPROFILE%") or bool(re.match(r"^(/Users|/home)" + mid + "$", a)) or bool(re.match(r"^[A-Za-z]:[\\/]?$", a))

def redact(value):
    v = str(value)
    return f"{v[:4]}... (length {len(v)})" if len(v) > 8 else "(short value hidden)"

class Finding(dict):
    pass

def add(findings, ctx, severity, rule, topic, message, fix):
    findings.append(Finding(file=ctx["file"], scope=ctx["scope"], server=ctx["server"], severity=severity, rule=rule, topic=TOPIC[topic], message=message, fix=fix))

def is_absolute(cmd): return cmd.startswith(("/", "\\", "~")) or bool(re.match(r"^[A-Za-z]:[\\/]", cmd))

def basename(cmd):
    b = re.split(r"[\\/]", cmd.strip())[-1].lower()
    return b[:-4] if b.endswith((".exe", ".cmd", ".bat")) else b

def split_command(server):
    """Return (command, args) even when the whole command line sits in the command field."""
    command, args = server.get("command"), server.get("args") or []; args = [str(a) for a in args] if isinstance(args, list) else [str(args)]
    if isinstance(command, str) and " " in command.strip() and not args and not is_absolute(command.split()[0] if command else ""):
        try:
            parts = shlex.split(command)
            return parts[0], parts[1:]
        except ValueError:
            pass
    return (str(command) if command else ""), args

# ---------------------------------------------------------------- individual rule groups
def check_launcher(findings, ctx, command, args):
    base, joined = basename(command), " ".join(args); A = lambda *a: add(findings, ctx, *a)
    if base in SHELLS:
        A("HIGH", "shell-launcher", 4, f"Server is launched through a shell ({base}). Shell strings invite injection and hide what really runs.", "Run a fixed, absolute executable with an argument array and no shell.")
        if any(a in ("-c", "/c", "-Command", "-command") for a in args):
            A("HIGH", "shell-string", 3, "The shell receives a command string (-c or /c).", "Replace the string with separate, validated arguments.")
    if base in DOWNLOADERS or re.search(r"\b(curl|wget)\b.*\|\s*(sh|bash)", joined):
        A("HIGH", "remote-script", 6, "Launches or pipes a remotely downloaded script.", "Install a verified, pinned artifact first; never execute remote scripts at start-up.")
    if base in RUNNERS or (base, args[0] if args else "") in RUNNER_PAIRS:
        spec, skip = None, False
        for a in (args[1:] if base not in RUNNERS else args):
            if skip: skip = False
            elif a in ("-p", "--package", "--from", "-c", "--call"):
                skip = True
            elif not a.startswith("-"):
                spec = a
                break
        if spec is None: A("MEDIUM", "runner-unknown", 6, f"Package runner '{base}' with no recognisable package.", "Review the full command manually.")
        else:
            body = spec[1:] if spec.startswith("@") else spec          # drop the npm scope marker
            has_version = "@" in body or "==" in body; exact = bool(re.search(r"(@|==)\d+\.\d+\.\d+([-+][\w.]+)?$", spec))
            git_unpinned = spec.startswith(("git+", "github:")) and not re.search(r"[@#][0-9a-f]{40}$", spec)
            if exact and not git_unpinned:
                A("LOW", "runner-version-pin", 6, f"Package runner '{base}' pins {spec} by version. A version is not a digest and can be republished.", "Prefer a verified artifact digest or a lockfile with hashes; review before each update.")
            else:
                why = "no version" if not has_version else "a floating version or range"
                A("HIGH", "unpinned-runner", 6, f"Package runner '{base}' runs '{spec}' with {why}{' and auto-confirm (-y)' if any(a in ('-y', '--yes') for a in args) else ''}. "
                  "A later release can silently change what runs (supply chain).", "Pin an exact version, ideally an artifact digest; install from a reviewed, approved source.")
    elif base in CONTAINERS and "run" in args:
        check_container(findings, ctx, args)
    elif base not in SHELLS and base not in DOWNLOADERS and command and not is_absolute(command) and base not in CONTAINERS:
        A("LOW", "relative-executable", 4, f"Executable '{command}' is resolved through PATH.", "Launch only approved absolute executable paths.")
    if args and BAD_FLAG.search(joined):
        A("HIGH", "risky-flag", 7, f"Risky flag in arguments ('{BAD_FLAG.search(joined).group(0)}').", "Remove it or document a compensating control and an owner-approved exception.")

def check_container(findings, ctx, args):
    rest, image, n, publishes, mounts, flags = args[args.index("run") + 1:], None, 0, [], [], set(); A = lambda *a: add(findings, ctx, *a)
    while n < len(rest):
        tok = rest[n]
        if not tok.startswith("-"):
            image = tok
            break
        name, eq, val = tok.partition("="); flags.add(name)
        if name in VALUE_FLAGS and not eq and n + 1 < len(rest): val, n = rest[n + 1], n + 1
        publishes += [val] * (name in ("-p", "--publish")); mounts += [val] * (name in ("-v", "--volume", "--mount"))
        if name in ("--network", "--net") and val == "host": flags.add("--net=host")
        if name == "--security-opt" and "no-new-privileges" in val: flags.add("no-new-privileges")
        if name == "--cap-drop" and val.upper() == "ALL": flags.add("cap-drop-all")
        if name == "--cap-add":
            A("HIGH" if val.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE") else "MEDIUM", "container-cap-add", 7, f"Container adds capability {val}.", "Drop all capabilities and add back only what is proven necessary.")
        n += 1
    if image and "@sha256:" not in image:
        if ":" in image.split("/")[-1] and not image.split("/")[-1].endswith(":latest"):
            A("MEDIUM", "image-tag-pin", 6, f"Image '{image}' is pinned by tag, not digest. Tags are mutable.", "Pin by digest (image@sha256:...) and verify signature and provenance.")
        else:
            A("HIGH", "image-mutable-tag", 6, f"Image '{image}' uses a mutable tag (:latest or no tag).", "Pin the image by digest (image@sha256:...) after verifying the publisher.")
    if "--privileged" in flags: A("HIGH", "container-privileged", 7, "Container runs with --privileged.", "Remove it; use non-root, dropped capabilities and no host devices.")
    if "--net=host" in flags: A("HIGH", "container-host-network", 7, "Container uses the host network.", "Use a private network with explicit, default-deny egress.")
    for m in mounts:
        if any(s in m.lower() for s in ("docker.sock", "containerd.sock", "podman.sock")):
            A("HIGH", "container-runtime-socket", 7, "Container runtime socket is mounted.", "Never mount a container runtime socket.")
        host = re.split(r":(?![\\/])", m)[0] if ":" in m else m
        if broad_root(host, "(/[^/]+)?/?"): A("HIGH", "container-broad-mount", 7, f"Broad host path mounted ({host}).", "Mount only exact, approved, preferably read-only roots.")
    for p in publishes:
        parts = p.split(":")
        if (parts[0] if len(parts) == 3 else "") in ("", "0.0.0.0", "[::]", "::"):
            A("HIGH", "container-port-all-interfaces", 4, f"Published port '{p}' binds all interfaces.", "Bind to loopback (127.0.0.1:HOST:CONTAINER) and require authentication.")
    missing = [label for label, ok in (("--read-only", "--read-only" in flags), ("--cap-drop ALL", "cap-drop-all" in flags), ("--security-opt no-new-privileges", "no-new-privileges" in flags),
                                       ("--user (non-root)", bool({"--user", "-u"} & flags)), ("a memory limit", bool({"--memory", "-m"} & flags)), ("--pids-limit", "--pids-limit" in flags)) if not ok]
    if missing:
        A("LOW", "container-hardening", 7, "Hardening not visible in the command: " + ", ".join(missing) + ".", "Add them (read-only filesystem, dropped capabilities, no-new-privileges, non-root user, resource limits).")

def host_kind(host):
    if host in ("localhost", "ip6-localhost"): return "loopback"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return "name"
    return ("unspecified" if ip.is_unspecified else "loopback" if ip.is_loopback else "metadata" if ip.is_link_local or str(ip) == "169.254.169.254" else "private" if ip.is_private else "public-ip")

def check_url(findings, ctx, url):
    p, A = urlparse(url), (lambda *a: add(findings, ctx, *a)); host, kind = p.hostname or "", host_kind(p.hostname or "")
    if p.scheme == "http" and kind == "loopback":
        A("LOW", "http-loopback", 4, "Loopback HTTP endpoint.", "Keep it on loopback, require an authentication secret, and enforce exact Origin and Host checks (DNS rebinding).")
    elif p.scheme == "http":
        A("HIGH", "http-plaintext", 4, f"Plain HTTP to a non-loopback host ({host}).", "Use TLS 1.2+ with normal certificate validation.")
    elif p.scheme not in ("https", ""):
        A("MEDIUM", "url-scheme", 4, f"Unusual URL scheme '{p.scheme}'.", "Allow only https (or defined loopback development URLs).")
    if kind == "unspecified": A("HIGH", "bind-all", 4, "Endpoint uses 0.0.0.0 / all interfaces.", "Bind local servers to 127.0.0.1 or ::1 only.")
    if kind in ("metadata", "private"):
        A("MEDIUM", "private-destination", 4, f"Endpoint is a {kind} address ({host}).", "Confirm it is intended; keep it on an explicit allowlist and a separate network path (SSRF).")
    if p.username or p.password: A("HIGH", "url-userinfo", 5, "Credentials embedded in the URL (user:password@).", "Move credentials out of the URL into a brokered, short-lived credential.")
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if v and (SECRETISH_NAME.search(k) or k.lower() in ("key", "sig", "signature", "code")):
            A("HIGH", "url-query-secret", 5, f"Secret-looking query parameter '{k}' ({redact(v)}). URLs end up in logs and history.", "Send credentials in an Authorization header or the host's secret store, never in the URL.")
    for seg in [s for s in p.path.split("/") if s]:
        if len(seg) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", seg) and re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg) or re.match(r"(ghp_|sk-|fc-|xox)", seg):
            A("MEDIUM", "url-path-secret", 5, f"A URL path segment looks like a credential ({redact(seg)}).", "If it is a key, rotate it and move it out of the URL.")

def check_secrets(findings, ctx, server, args, env, headers):
    strong = 0

    def scan(where, name, value, in_cmdline=False):
        nonlocal strong
        if not isinstance(value, str): return
        value = COMMIT_PIN.sub("<commit>", DIGEST.sub(r"\1:<digest>", value))   # image digests and git commit pins are not secrets
        if PLACEHOLDER.match(re.sub(r"^(bearer|basic|token)\s+", "", value.strip(), flags=re.I)): return
        if VAR_REF.search(value) and not any(p.search(VAR_REF.sub("", value)) for p, _ in STRONG_SECRET):
            return                                                    # references an env var or secret store
        for pat, label in STRONG_SECRET:
            if pat.search(value):
                strong += 1
                add(findings, ctx, "HIGH", "inline-secret", 5, f"A {label} is written in {where} ({redact(pat.search(value).group(0))})"
                    + (": command lines show up in process listings and crash reports." if in_cmdline else "."),
                    "Remove it, rotate it, and use a short-lived credential from a secret store or protected file.")
                return
        if name and (SECRETISH_NAME.search(name) or name.lower() in SECRET_HEADERS):
            strong += 1
            add(findings, ctx, "MEDIUM", "literal-secret", 5, f"{where} '{name}' holds a literal value ({redact(value)}).", "Reference a secret store or an environment variable instead of writing the value.")

    [scan("env", k, v) for k, v in (env or {}).items()]; [scan("headers", k, v) for k, v in (headers or {}).items()]
    for prev, a in zip([""] + args, args):
        key_value = a.startswith("-") and "=" in a
        name = a.partition("=")[0].lstrip("-") if key_value else prev.lstrip("-") if prev.startswith("-") and SECRETISH_NAME.search(prev) and not a.startswith("-") else ""
        scan("a command-line argument", name, a.partition("=")[2] if key_value else a, True)
    if (env or {}).get("NODE_TLS_REJECT_UNAUTHORIZED") == "0" or (env or {}).get("PYTHONHTTPSVERIFY") == "0":
        add(findings, ctx, "HIGH", "tls-verify-off", 5, "TLS certificate verification is disabled in env.", "Never disable verification; fix the certificate chain instead.")
    return strong

def check_auto_approval(findings, ctx, server):
    for key in [k for k in ("autoApprove", "alwaysAllow", "auto_approve", "autoapprove", "trust", "autoApproveTools") if k in server]:
        val = server[key]
        if val is True or (isinstance(val, list) and any("*" in str(x) for x in val)) or val == "*":
            add(findings, ctx, "HIGH", "approval-bypass", 1, f"'{key}' approves tool calls without a human or policy decision.",
                "Approve exact, low-risk tools only; require argument-aware approval for sensitive, external, destructive or costly actions.")
        elif isinstance(val, list) and val:
            add(findings, ctx, "MEDIUM", "auto-approved-tools", 1, f"'{key}' auto-approves {len(val)} tool(s): {', '.join(map(str, val[:6]))}.", "Confirm each is read-only and low risk; bind approval to server identity, tool name and schema digest.")

def check_filesystem(findings, ctx, name, args):
    if "filesystem" in name.lower() or any("server-filesystem" in a for a in args):
        for a in args:
            if broad_root(a, "/?"):
                add(findings, ctx, "HIGH", "broad-filesystem-root", 3, f"Filesystem server is given a very broad root ({a}).", "Allow only exact, approved directories; prefer read-only roots.")

# ---------------------------------------------------------------- discovery
def find_servers(node, path=()):
    if isinstance(node, dict):
        for key, val in node.items():
            if key in ("mcpServers", "servers") and isinstance(val, dict):
                for name, definition in val.items():
                    if isinstance(definition, dict) and any(k in definition for k in ("command", "url", "serverUrl", "httpUrl", "type", "args")): yield ".".join(path + (key,)), name, definition
            else:
                yield from find_servers(val, path + (str(key),))
    elif isinstance(node, list):
        for i, item in enumerate(node): yield from find_servers(item, path + (str(i),))

def audit_document(label, doc, mode=None):
    findings, servers, secret_files = [], [], 0
    for scope, name, server in find_servers(doc):
        ctx, (command, args) = {"file": label, "scope": scope or "(top)", "server": name}, split_command(server)
        env, headers = (server.get(k) if isinstance(server.get(k), dict) else {} for k in ("env", "headers"))
        urls = [server[k] for k in URL_KEYS if isinstance(server.get(k), str)]
        if command: check_launcher(findings, ctx, command, args)
        [check_url(findings, ctx, u) for u in urls]; secret_files += check_secrets(findings, ctx, server, args, env, headers)
        check_auto_approval(findings, ctx, server); check_filesystem(findings, ctx, name, args)
        servers.append({"name": name, "scope": scope, "fingerprint": json.dumps([command, args, urls], sort_keys=True), "text": " ".join([name, command] + args + urls), "stdio": bool(command)})
    if mode is not None and secret_files and (mode & (stat.S_IRGRP | stat.S_IROTH)):
        findings.append(Finding(file=label, scope="(file)", server="*", severity="MEDIUM", rule="file-permissions", topic=TOPIC[5],
                                message=f"File contains secrets and is readable by group or others (mode {oct(mode & 0o777)}).",
                                fix="chmod 600 the file and keep it out of source control and synced folders."))
    return findings, servers

def cross_file_checks(all_servers):
    findings, seen = [], {}
    for label, servers in all_servers:
        for s in servers: seen.setdefault(s["name"], []).append((label, s))
    for name, entries in seen.items():
        if len(entries) > 1 and len({e[1]["fingerprint"] for e in entries}) > 1:
            findings.append(Finding(file=", ".join(sorted({e[0] for e in entries})), scope="(multiple)", server=name, severity="MEDIUM", rule="name-collision", topic=TOPIC[3],
                                    message="The same server name is defined with different commands or URLs.",
                                    fix="Namespace servers by authenticated identity and reject or review collisions instead of letting one win."))
    for label, servers in all_servers:
        untrusted = [s["name"] for s in servers if UNTRUSTED_HINT.search(s["text"])]
        sensitive = [s["name"] for s in servers if SENSITIVE_HINT.search(s["text"]) and s["name"] not in untrusted]
        if untrusted and sensitive:
            findings.append(Finding(file=label, scope="(file)", server=", ".join(untrusted[:3]) + " + " + ", ".join(sensitive[:3]), severity="MEDIUM", rule="cross-server-mix", topic=TOPIC[3],
                                    message="Heuristic: a server that ingests untrusted content (web, browser, fetch) sits beside servers with sensitive sources or actions.",
                                    fix="Use separate agents or contexts, or add destination-aware approval and redaction between them."))
    return findings

def gather(paths):
    files = []
    for p in paths:
        if os.path.isdir(p) and p != "-":
            base = os.path.abspath(p)
            for root, dirs, names in os.walk(base):
                dirs[:] = [] if root[len(base):].count(os.sep) >= 3 else [d for d in dirs if d not in SKIP_DIRS]
                files.extend(os.path.join(root, n) for n in names if n in CONFIG_NAMES)
        else:
            files.append(p)
    return files

def load(path):
    if path == "-": return "<stdin>", json.load(sys.stdin), None
    with open(path, encoding="utf-8") as handle: text = handle.read()
    try:
        mode = os.stat(path).st_mode if os.name != "nt" else None
    except OSError:
        mode = None
    return path, json.loads(text), mode

def main(argv=None):
    ap = argparse.ArgumentParser(description="Audit MCP configuration files against the MCP Security Best Practices guide.")
    ap.add_argument("paths", nargs="+", help="config files, folders, or - for stdin"); ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--min-severity", choices=["info", "low", "medium", "high"], default="low")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high"); args = ap.parse_args(argv)
    files = gather(args.paths)
    if not files:
        print("No MCP configuration files found.", file=sys.stderr)
        return 2
    findings, all_servers, errors, audited = [], [], [], 0
    for f in files:
        try:
            label, doc, mode = load(f)
        except (OSError, json.JSONDecodeError) as err:
            errors.append(f"{f}: {err}")
            continue
        fnd, servers = audit_document(label, doc, mode); findings.extend(fnd)
        all_servers.append((label, servers)); audited += len(servers)
    findings.extend(cross_file_checks(all_servers)); floor = SEVERITY[args.min_severity.upper()]
    shown = sorted([f for f in findings if SEVERITY[f["severity"]] >= floor], key=lambda f: (-SEVERITY[f["severity"]], f["file"], f["server"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY}
    if args.json: print(json.dumps({"servers_audited": audited, "counts": counts, "errors": errors, "findings": shown}, indent=2))
    else:
        print(f"Audited {audited} server definition(s) in {len(all_servers)} file(s). HIGH {counts['HIGH']}  MEDIUM {counts['MEDIUM']}  LOW {counts['LOW']}  INFO {counts['INFO']}")
        [print(f"\n[{f['severity']}] {f['rule']}  server={f['server']}  file={f['file']}\n  {f['message']}\n  Fix: {f['fix']}\n  Guide: {f['topic']}") for f in shown]
        [print(f"\n[ERROR] could not read {e}") for e in errors]
        print("\nNote: a configuration linter only. It cannot see tool manifests, OAuth settings or runtime behaviour; a clean result is not an approval.")
    if errors and not all_servers: return 2
    gate = {"high": 3, "medium": 2, "low": 1, "never": 99}[args.fail_on]
    return 1 if any(SEVERITY[f["severity"]] >= gate for f in findings) else 0

if __name__ == "__main__":
    try:
        import signal
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)      # exit quietly when piped into head, less, etc.
    except (AttributeError, ValueError):
        pass
    sys.exit(main())
