#!/usr/bin/env python3
"""Convert a Loon plugin (.lpx), Surge module (.sgmodule) or Egern module
(YAML) into a Reka native module (.rkmod), as losslessly as Reka allows.

Usage:
  convert_to_rkmod.py INPUT [-o OUTPUT.rkmod] [--version X.Y.Z]
                      [--format auto|loon|surge|egern] [--id MODULE.ID]
                      [--report PATH|-] [--strict] [--no-fetch-scripts]
                      [--name NAME] [--ignore-system]

INPUT is a local file or an http(s) URL. Script sources named by the
module are downloaded (read only, never run) and embedded in
script-sources: Surge/Loon-style $done scripts run unchanged with
api: legacy, and Egern ctx scripts run behind a small adapter on
api: reka/1. Use --no-fetch-scripts to skip downloading; those handlers
become stubs and the report says so.

Nothing is dropped silently: everything that could not be converted, or
that behaves differently in Reka, is listed in the JSON report
(--report) under "warnings" / "dropped", and summarised on stderr.
With --strict the exit code is 3 when anything was dropped or an
error-level warning was raised, and the output file is NOT written (a
previous good file is never overwritten by a lossy conversion), so a CI
job can refuse to publish it.

The Loon/Surge/Egern parsers are shared with convert_to_pmod.py (the
Pipe converter); only the emitter differs.

Requires PyYAML for Egern modules (pip install pyyaml); Loon and Surge
need only the standard library.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request

# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

class Report:
    def __init__(self, fmt, source):
        self.data = {
            "format": fmt,
            "source": source,
            "name": None,
            "converted": {},      # kind -> count
            "settings": {},       # original name -> {key, type, default}
            "decrypt_hosts": [],
            "connects": [],
            "scripts": [],        # {name, source, embedded, bytes}
            "warnings": [],       # {level, where, message, original?}
            "dropped": [],        # {where, message, original}
        }

    def count(self, kind, n=1):
        self.data["converted"][kind] = self.data["converted"].get(kind, 0) + n

    def warn(self, where, message, original=None, level="warning"):
        entry = {"level": level, "where": where, "message": message}
        if original is not None:
            entry["original"] = original
        self.data["warnings"].append(entry)

    def drop(self, where, message, original):
        self.data["dropped"].append(
            {"where": where, "message": message, "original": original})

    def has_errors(self):
        return bool(self.data["dropped"]) or any(
            w["level"] == "error" for w in self.data["warnings"])


# --------------------------------------------------------------------------
# JavaScript emission helpers
# --------------------------------------------------------------------------

class RawJS:
    """A fragment of JavaScript to emit verbatim."""
    def __init__(self, code):
        self.code = code


def js_str(s):
    return json.dumps(s, ensure_ascii=False)


def js_value(v, indent=0):
    """Emit a Python value as a JS literal (RawJS passes through)."""
    pad = "  " * indent
    pad2 = "  " * (indent + 1)
    if isinstance(v, RawJS):
        return v.code
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return js_str(v)
    if isinstance(v, (list, tuple)):
        if not v:
            return "[]"
        if all(isinstance(x, (str, int, float, bool)) or x is None for x in v) \
                and sum(len(str(x)) for x in v) < 72:
            return "[" + ", ".join(js_value(x, indent) for x in v) + "]"
        items = ",\n".join(pad2 + js_value(x, indent + 1) for x in v)
        return "[\n" + items + ",\n" + pad + "]"
    if isinstance(v, dict):
        if not v:
            return "{}"
        parts = []
        for k, val in v.items():
            key = k if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", str(k)) else js_str(str(k))
            parts.append(f"{pad2}{key}: {js_value(val, indent + 1)}")
        return "{\n" + ",\n".join(parts) + ",\n" + pad + "}"
    raise TypeError(f"cannot emit {type(v)}")


def js_comment(text, indent=0):
    pad = "  " * indent
    lines = []
    for line in str(text).splitlines() or [""]:
        lines.append(pad + "// " + line.replace("*/", "* /") if line else pad + "//")
    return "\n".join(lines)


# A text template: literal text with {{{name}}} (Surge/Egern) or {name}
# (Loon) placeholders referring to module arguments/settings.
PLACEHOLDER_RE = re.compile(r"\{\{\{\s*([^{}]+?)\s*\}\}\}|\{\s*([A-Za-z0-9_.\u0080-\uffff][^{}]*?)\s*\}")


def template_parts(text, brace_style, known=None):
    """Split text into [('lit', s), ('arg', name), ...].

    brace_style: 'triple' for {{{name}}} (Surge/Egern), 'loon' for
    {{{name}}} / ${name} / {name}, 'single' for {name}, 'both'.
    For the Loon/single forms, when known is given only declared names
    count as placeholders, so regex quantifiers like {1,3}, JSON braces
    and built-in variables such as ${url} stay literal.
    """
    if brace_style == "triple":
        rx = re.compile(r"\{\{\{\s*([^{}]+?)\s*\}\}\}")
        guarded_groups = ()
    elif brace_style == "loon":
        rx = re.compile(
            r"\{\{\{\s*([^{}]+?)\s*\}\}\}"
            r"|\$\{\s*([^{}]+?)\s*\}"
            r"|(?<!\{)\{\s*([^{}]+?)\s*\}(?!\})")
        guarded_groups = (1, 2)  # ${name} and {name}; {{{name}}} always counts
    elif brace_style == "single":
        rx = re.compile(r"(?<!\{)\{\s*([^{}]+?)\s*\}(?!\})")
        guarded_groups = (0,)
    else:
        rx = PLACEHOLDER_RE
        guarded_groups = (1,)
    parts, pos = [], 0
    for m in rx.finditer(text):
        if m.start() > pos:
            parts.append(("lit", text[pos:m.start()]))
        group = next(i for i, g in enumerate(m.groups()) if g is not None)
        name = m.group(group + 1).strip()
        if group in guarded_groups and known is not None and name not in known:
            parts.append(("lit", m.group(0)))
        else:
            parts.append(("arg", name))
        pos = m.end()
    if pos < len(text):
        parts.append(("lit", text[pos:]))
    return parts

def template_args(text, brace_style, known=None):
    return [v for k, v in template_parts(text, brace_style, known)
            if k == "arg"]


# --------------------------------------------------------------------------
# Settings registry
# --------------------------------------------------------------------------

class Setting:
    def __init__(self, original, key, type_, default, title=None, desc=None,
                 options=None):
        self.original = original
        self.key = key
        self.type = type_
        self.default = default
        self.title = title
        self.desc = desc
        self.options = options

    def js_type(self):
        return {"switch": "boolean", "number": "number"}.get(self.type, "string")

    def emit(self, indent=2):
        fields = {"type": self.type}
        if self.title and self.title != self.key:
            fields["title"] = self.title
        if self.desc:
            fields["desc"] = self.desc
        if self.options:
            fields["options"] = self.options
        if self.default is not None and self.type not in ("secret", "key"):
            fields["default"] = self.default
        return js_value(fields, indent)


class Settings:
    def __init__(self, report):
        self.report = report
        self.by_original = {}
        self.used_keys = set()
        self.order = []

    def _make_key(self, original, preferred=None):
        for cand in (preferred, original):
            if cand and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", cand) \
                    and cand not in self.used_keys:
                return cand
        base = re.sub(r"[^A-Za-z0-9_$]", "_", original)
        if not base or base[0].isdigit():
            base = "arg" + base
        if not re.search(r"[A-Za-z]", base):
            base = "arg"
        key, n = base, 1
        while key in self.used_keys:
            n += 1
            key = f"{base}{n}" if base != "arg" else f"arg{n}"
        return key

    def add(self, original, type_, default, title=None, desc=None,
            options=None, preferred_key=None):
        if original in self.by_original:
            s = self.by_original[original]
            # A later, more specific declaration wins for type/default.
            if type_:
                s.type = type_
            if default is not None:
                s.default = default
            if title and not s.title:
                s.title = title
            if desc and not s.desc:
                s.desc = desc
            if options and not s.options:
                s.options = options
            return s
        key = self._make_key(original, preferred_key)
        self.used_keys.add(key)
        s = Setting(original, key, type_ or "text", default,
                    title=title or (original if key != original else None),
                    desc=desc, options=options)
        self.by_original[original] = s
        self.order.append(s)
        self.report.data["settings"][original] = {
            "key": key, "type": s.type, "default": default}
        return s

    def ensure(self, original, where=""):
        """Return the setting for a placeholder, creating a text one if the
        module never declared it (and saying so)."""
        if original not in self.by_original:
            self.report.warn(
                where or "arguments",
                f"placeholder for undeclared argument {original!r}; "
                "created a text setting with an empty default")
            return self.add(original, "text", "")
        return self.by_original[original]

    def refresh_report(self):
        for s in self.order:
            self.report.data["settings"][s.original] = {
                "key": s.key, "type": s.type, "default": s.default}


def infer_setting_type(default_text):
    """Surge-style untyped argument default -> (type, python default)."""
    if default_text is None:
        return "text", ""
    t = default_text.strip()
    if t.lower() in ("true", "false"):
        return "switch", t.lower() == "true"
    if re.fullmatch(r"-?\d+", t):
        return "number", int(t)
    if re.fullmatch(r"-?\d+\.\d+", t):
        return "number", float(t)
    return "text", default_text


# --------------------------------------------------------------------------
# Module model
# --------------------------------------------------------------------------

class ScriptSource:
    """One distinct script body (by URL or inline identity)."""
    _seq = 0

    def __init__(self, url=None, inline=None, name_hint="script"):
        ScriptSource._seq += 1
        self.id = ScriptSource._seq
        self.url = url
        self.code = inline          # filled by fetching when url is set
        self.name_hint = name_hint
        self.embedded = inline is not None
        self.fetch_error = None
        self.local_path = None
        self.dialects = set()
        self.style = None  # 'egern' (default export) | 'compat' ($done style)


class HandlerReg:
    def __init__(self, name, type_, script, **kw):
        self.name = name            # registration name (unique)
        self.type = type_           # request/response/cron/event/run/rule/dns
        self.script = script        # ScriptSource or None for panel-only
        self.url_patterns = kw.get("url_patterns")      # list[str] glob
        self.guard_regex = kw.get("guard_regex")        # original regex
        self.guard_flags = kw.get("guard_flags", "")
        self.cron = kw.get("cron")                      # str or template
        self.event = kw.get("event")
        self.timeout = kw.get("timeout")                # seconds or None
        self.read = kw.get("read")                      # None|'text'|'bytes'
        self.body_none = kw.get("body_none", False)
        self.max_bytes = kw.get("max_bytes")
        self.argument = kw.get("argument")              # template text/object
        self.env = kw.get("env")                        # dict name->template
        self.enable = kw.get("enable")                  # setting original name
        self.enable_value = kw.get("enable_value")      # expected value or None
        self.method = kw.get("method")
        self.status = kw.get("status")
        self.dialect = kw.get("dialect", "surge")       # surge|loon|egern
        self.where = kw.get("where", "")
        self.original = kw.get("original", "")
        self.timeout_template = kw.get("timeout_template")
        # Egern env _compat.$argument template / other _compat.$ globals.
        self.compat_argument = kw.get("compat_argument")
        self.compat_globals = kw.get("compat_globals") or {}


class Module:
    def __init__(self, fmt, report):
        self.fmt = fmt
        self.report = report
        self.meta = {}
        self.settings = Settings(report)
        self.rules = []             # list of dicts {rule|comment|object...}
        self.rule_sets = []         # {name, url}
        self.final = None           # policy template text
        self.hosts = []             # ctx.host objects (python dicts)
        self.decrypt_hosts = []     # ordered, exclusions first at emit
        self.decrypt_http2 = None
        self.engine_hosts = []
        self.raw_hosts = []
        self.raw_keywords = []
        self.urls = []              # http entries (dicts, values may be RawJS)
        self.headers = []
        self.bodies = []
        self.replies = []
        self.http_extra = {}        # errorPage etc.
        self.set_obj = {}           # ctx.set nested dict
        self.dns_obj = {}           # ctx.dns dict
        self.panels = []
        self.handlers = []          # HandlerReg
        self.scripts = []           # ScriptSource
        self.connects = set()
        self.allow = set()
        self.brace_style = "triple" if fmt in ("surge", "egern") else "loon"
        self.header_comments = []
        self.arguments_desc = None
        self.ignore_system = False

    # -- template -> JS expression -------------------------------------
    def known_args(self):
        return set(self.settings.by_original) \
            if self.brace_style in ("single", "loon") else None

    def targs(self, text):
        return template_args(text, self.brace_style, self.known_args())

    def template_js(self, text, scope="ctx", where=""):
        """JS expression for a text template. scope: 'ctx' (configure) or
        'pipe' (handler). Plain text becomes a string literal."""
        parts = template_parts(text, self.brace_style, self.known_args())
        if all(k == "lit" for k, _ in parts):
            return RawJS(js_str(text))
        exprs = []
        for kind, val in parts:
            if kind == "lit":
                if val:
                    exprs.append(js_str(val))
            else:
                s = self.settings.ensure(val, where)
                exprs.append(f"{scope}.settings.{s.key}")
        if not exprs:
            return RawJS('""')
        if len(exprs) == 1 and exprs[0].startswith(f"{scope}.settings."):
            # A lone placeholder: keep it a string like the original
            # substitution would produce.
            return RawJS(f"String({exprs[0]})")
        return RawJS(" + ".join(exprs))

    def template_value(self, text, scope="ctx", where=""):
        """Like template_js but returns plain str when there is no
        placeholder (for embedding in dicts)."""
        if not self.targs(text):
            return text
        return self.template_js(text, scope, where)

    def add_decrypt_host(self, host):
        host = host.strip()
        if host and host not in self.decrypt_hosts:
            self.decrypt_hosts.append(host)

    def add_script(self, url=None, inline=None, name_hint="script",
                   local_path=None, dialect=None):
        for s in self.scripts:
            if url and s.url == url:
                if dialect:
                    s.dialects.add(dialect)
                return s
            if local_path and s.local_path == local_path and not s.url:
                if dialect:
                    s.dialects.add(dialect)
                return s
        s = ScriptSource(url=url, inline=inline, name_hint=name_hint)
        # Deterministic ids within one conversion, independent of how
        # many conversions ran earlier in the same process.
        s.id = len(self.scripts) + 1
        s.local_path = local_path
        if dialect:
            s.dialects.add(dialect)
        self.scripts.append(s)
        return s


# --------------------------------------------------------------------------
# Regex pattern -> Pipe handler url glob (+ guard)
# --------------------------------------------------------------------------

def _expand_host_alternatives(host_pat):
    """Expand a host regex fragment like (?:a|b)\\.example\\.com or
    api\\.example\\.com into literal hostnames. Returns list or None."""
    # Split top-level alternation inside one (?:...) group.
    m = re.fullmatch(r"\(\?:([^()]*)\)(.*)", host_pat)
    if m:
        alts = m.group(1).split("|")
        rest = m.group(2)
        out = []
        for alt in alts:
            sub = _expand_host_alternatives(alt + rest)
            if sub is None:
                return None
            out.extend(sub)
        return out
    if re.search(r"[()\[\]{}+*?|]", host_pat.replace("\\.", "").replace("\\-", "-")):
        # Wildcard-ish host: *.example.com style via [^.]+ or .+ etc.
        wild = re.sub(r"\(\?:\[\^/\]\+\)|\[\^.\]\+|\.\+|\.\*|\\w\+", "*", host_pat)
        wild = wild.replace("\\.", ".").replace("\\-", "-")
        if re.fullmatch(r"[A-Za-z0-9.*-]+", wild) and "*" in wild:
            return [wild]
        return None
    host = host_pat.replace("\\.", ".").replace("\\-", "-")
    if re.fullmatch(r"[A-Za-z0-9.-]+", host):
        return [host]
    return None


def regex_to_url_globs(pattern):
    """Best-effort conversion of a URL regex to Pipe handler url patterns.

    Returns (globs, exact) where exact=True means the glob set matches
    exactly what the regex matches (no guard needed). The caller keeps a
    regex guard in the handler whenever exact is False, so semantics are
    preserved either way; the glob only decides decryption hosts and
    pre-filtering.
    """
    pat = pattern
    # Inline flags at the start, e.g. (?i)
    flags = ""
    m = re.match(r"\(\?([imsx]+)\)", pat)
    if m:
        flags = m.group(1)
        pat = pat[m.end():]
    if pat.startswith("^"):
        pat = pat[1:]
    else:
        return ["*://*/*"], False
    # Scheme
    scheme = None
    for cand, val in (("https?://", "*"), ("https://", "https"),
                      ("http://", "http"), ("wss?://", "*"),
                      (r"https?:\/\/", "*"), (r"https:\/\/", "https"),
                      (r"http:\/\/", "http")):
        if pat.startswith(cand):
            scheme = val
            pat = pat[len(cand):]
            break
    if scheme is None:
        return ["*://*/*"], False
    # Host part: up to the first unescaped '/' that is not inside a group.
    depth, i, host_end = 0, 0, None
    while i < len(pat):
        c = pat[i]
        if c == "\\":
            if depth == 0 and i + 1 < len(pat) and pat[i + 1] == "/":
                host_end = i
                break
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "/" and depth == 0:
            host_end = i
            break
        i += 1
    if host_end is None:
        host_pat, path_pat = pat, ""
    else:
        host_pat, path_pat = pat[:host_end], pat[host_end:]
    # Optional port in host pattern
    port = ""
    pm = re.search(r":(\d+)$", host_pat)
    if pm:
        port = ":" + pm.group(1)
        host_pat = host_pat[:pm.start()]
    hosts = _expand_host_alternatives(host_pat)
    if not hosts:
        return ["*://*/*"], False
    # Path: literal prefix until a regex metacharacter.
    path = ""
    j = 0
    exact = True
    while j < len(path_pat):
        c = path_pat[j]
        if c == "\\" and j + 1 < len(path_pat):
            nxt = path_pat[j + 1]
            if nxt in "./-_~%?=&#":
                path += nxt
                j += 2
                continue
            exact = False
            break
        if c in ".^$*+?{}[]()|":
            exact = False
            break
        path += c
        j += 1
    if j < len(path_pat):
        exact = False
        # A trailing .* / .+ / $ etc. after a literal prefix: glob covers it.
        rest = path_pat[j:]
        if rest in (".*", ".+", "$", ".*$", ".+$", "(\\?.*)?$", "(?:\\?.*)?$"):
            glob_path = (path.rstrip("/") + "/*") if path else "/*"
            # Still not exact for .+ (needs one char) or $ anchors with
            # query strings; keep the guard.
            return [f"{scheme}://{h}{port}{glob_path}" for h in hosts], False
        glob_path = (path.rstrip("/") + "/*") if path else "/*"
        return [f"{scheme}://{h}{port}{glob_path}" for h in hosts], False
    # Whole pattern was literal.
    if not path:
        path = "/*"
        exact = False
    elif not path.endswith("*"):
        # Literal path: Pipe pattern matches that path with any query;
        # regex without $ also matches longer paths. Guard decides.
        exact = False
    if flags:
        exact = False
    return [f"{scheme}://{h}{port}{path}" for h in hosts], exact


def hosts_from_regex(pattern):
    """Literal hostnames a URL regex names (for decrypt hosts)."""
    globs, _ = regex_to_url_globs(pattern)
    hosts = []
    for g in globs:
        m = re.match(r"[^:]+://([^/:*]+)", g)
        if m and m.group(1) not in hosts:
            hosts.append(m.group(1))
    return hosts


# --------------------------------------------------------------------------
# Rule conversion (shared by Surge/Loon text rules and Egern structured)
# --------------------------------------------------------------------------

PIPE_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "DOMAIN-REGEX", "GEOSITE", "IP-CIDR", "GEOIP", "IP-ASN", "DEST-PORT",
    "SRC-PORT", "IN-PORT", "PROTOCOL", "HOSTNAME-TYPE", "SRC-IP",
    "PROCESS-NAME", "PROCESS-PATH-REGEX", "DEVICE-NAME", "MAC-ADDRESS",
    "USER-AGENT", "URL-REGEX", "SUBNET", "CELLULAR-RADIO",
    "CELLULAR-CARRIER", "RULE-SET", "AND", "OR", "NOT", "HANDLER",
}
RULE_TYPE_ALIASES = {
    "IP-CIDR6": "IP-CIDR", "DST-PORT": "DEST-PORT",
    "SRC-IP-CIDR": "SRC-IP", "NETWORK": "PROTOCOL",
    "PROCESS-PATH": "PROCESS-PATH-REGEX",
}
REJECT_POLICY_ALIASES = {
    "REJECT-200": "REJECT", "REJECT-DICT": "REJECT",
    "REJECT-ARRAY": "REJECT", "REJECT-IMG": "REJECT",
    "REJECT-TINYGIF": "REJECT-TINYGIF",
}
KNOWN_FLAGS = {"no-resolve", "extended-matching", "pre-matching",
               "include-children"}


def split_rule_fields(line):
    """Split a rule line on commas that are not inside quotes or the
    parentheses of a logical rule. Returns list of fields."""
    fields, buf, depth, quote = [], [], 0, None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            buf.append(c)
            if c == "\\" and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
            buf.append(c)
        elif c == "(":
            depth += 1
            buf.append(c)
        elif c == ")":
            depth -= 1
            buf.append(c)
        elif c == "," and depth == 0:
            fields.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
        i += 1
    fields.append("".join(buf).strip())
    return fields


def unquote(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        body = s[1:-1]
        if s[0] == '"':
            body = body.replace('\\"', '"').replace("\\\\", "\\")
        return body
    return s


def convert_rule(mod, line, where, original=None):
    """Convert one text rule; appends to mod.rules / mod.final.
    Returns True when converted (possibly with warnings)."""
    report = mod.report
    original = original if original is not None else line
    fields = split_rule_fields(line)
    if not fields or not fields[0]:
        report.drop(where, "empty rule", original)
        return False
    rtype = fields[0].upper()
    rtype = RULE_TYPE_ALIASES.get(rtype, rtype)

    if rtype in ("FINAL", "MATCH"):
        if len(fields) < 2:
            report.drop(where, "FINAL without a policy", original)
            return False
        if mod.final is not None:
            report.warn(where, "second FINAL rule ignored; Pipe has one "
                               "final route", original)
            return True
        mod.final = fields[1]
        extra = [f for f in fields[2:] if f and f != "dns-failed"]
        if extra:
            report.warn(where, f"FINAL options {extra} have no Pipe "
                               "counterpart and were left out", original)
        report.count("final")
        return True

    if rtype not in PIPE_RULE_TYPES and rtype not in ("DOMAIN-SET", "SCRIPT"):
        report.drop(where, f"rule type {fields[0]} does not exist in Pipe",
                    original)
        return False
    if len(fields) == 2 and mod.fmt == "loon":
        fields = fields + ["DIRECT"]
        report.warn(where, "Loon rule without a policy defaults to DIRECT",
                    original, level="info")
    if len(fields) < 3:
        report.drop(where, "rule without value/policy", original)
        return False

    value, policy, rest = fields[1], fields[2], fields[3:]
    flags, notify, capture = [], None, None
    i = 0
    while i < len(rest):
        f = rest[i]
        low = f.lower()
        if low in KNOWN_FLAGS:
            flags.append(low)
        elif low == "force-remote-dns":
            report.warn(where, "force-remote-dns was removed in Surge and "
                               "has no Pipe counterpart; left out", original)
        elif low == "dns-failed":
            report.warn(where, "dns-failed only applies to FINAL in Pipe; "
                               "left out", original)
        elif low.startswith("notification-text="):
            notify = {"text": f.split("=", 1)[1]}
        elif low.startswith("notification-interval="):
            secs = f.split("=", 1)[1]
            if notify is None:
                notify = {"text": ""}
            if secs.isdigit():
                notify["every"] = f"{secs}s"
        elif low.startswith("always-capture="):
            capture = f.split("=", 1)[1]
        elif low.startswith("update-interval="):
            pass  # handled with rule sets below
        elif low == "requires-resolve" and rtype == "SCRIPT":
            flags.append("requires-resolve")
        elif f:
            report.warn(where, f"unknown rule option {f!r} left out "
                               "(Surge/Loon ignore unknown options too)",
                        original)
        i += 1

    # Policy placeholder -> object form with a policy setting.
    policy_args = mod.targs(policy)
    policy_is_template = bool(policy_args)
    if len(policy_args) == 1 and policy.strip() in (
            "{{{" + policy_args[0] + "}}}", "{" + policy_args[0] + "}",
            "${" + policy_args[0] + "}"):
        setting = mod.settings.ensure(policy_args[0], where)
        if setting.type == "text" and isinstance(setting.default, str) \
                and setting.default:
            setting.type = "policy"

    if rtype == "SCRIPT":
        name = unquote(value)
        match = f"HANDLER,{name}"
        obj = {"match": match}
        if policy_is_template:
            obj["policy"] = mod.template_js(policy, where=where)
        else:
            obj["policy"] = policy
        if "requires-resolve" in flags:
            obj["requiresResolve"] = True
        for fl, key in (("no-resolve", "noResolve"),
                        ("extended-matching", "extendedMatching"),
                        ("pre-matching", "preMatching")):
            if fl in flags:
                obj[key] = True
        mod.rules.append({"object": obj})
        report.count("rules")
        return True

    if rtype in ("RULE-SET", "DOMAIN-SET"):
        target = unquote(value)
        if re.match(r"https?://", target):
            name = _rule_set_name(target)
            if not any(rs["name"] == name for rs in mod.rule_sets):
                mod.rule_sets.append({"name": name, "url": target})
                if rtype == "DOMAIN-SET":
                    report.warn(where, "DOMAIN-SET list becomes a Pipe rule "
                                       "set; Pipe reads domain lists in "
                                       "rule-set format (a leading dot is "
                                       "a suffix)", original)
            value = name
        rtype = "RULE-SET"

    if policy.upper() in REJECT_POLICY_ALIASES and not policy_is_template:
        new_policy = REJECT_POLICY_ALIASES[policy.upper()]
        if new_policy != policy.upper():
            report.warn(where, f"policy {policy} does not exist as a Pipe "
                               f"rule policy; converted to {new_policy} "
                               "(use a urls reject entry for an empty "
                               "200 answer)", original)
        policy = new_policy
    if policy.upper() == "PROXY" and mod.fmt == "loon":
        report.warn(where, "Loon policy PROXY means the selected proxy; in "
                           "Pipe it names a group called PROXY, which the "
                           "top-level module must define (or map it with "
                           "policies in ctx.use)", original)

    # Value placeholders (e.g. DOMAIN-SUFFIX,{{{HOST}}},DIRECT) need the
    # object form so the setting can be concatenated.
    value_args = mod.targs(value)
    needs_object = bool(value_args) or policy_is_template or notify or capture
    if rtype in ("AND", "OR", "NOT"):
        # Logical rule: value is the parenthesised conditions; keep whole.
        match_text = f"{rtype},{value}"
        if needs_object:
            obj = {"match": mod.template_value(match_text, where=where)}
            obj["policy"] = (mod.template_js(policy, where=where)
                             if policy_is_template else policy)
            _apply_rule_options(obj, flags, notify, capture)
            mod.rules.append({"object": obj})
        else:
            mod.rules.append({"rule": _join_rule(match_text, policy, flags)})
        report.count("rules")
        report.warn(where, f"{rtype} rules in a sub-module need the "
                           "'Redirect traffic' permission in Pipe",
                    original, level="info")
        return True

    if needs_object:
        match_text = f"{rtype},{unquote(value)}"
        obj = {"match": mod.template_value(match_text, where=where)}
        obj["policy"] = (mod.template_js(policy, where=where)
                         if policy_is_template else policy)
        _apply_rule_options(obj, flags, notify, capture)
        mod.rules.append({"object": obj})
    else:
        # Verbatim string form, with only the type alias applied.
        rebuilt = ",".join([rtype, value, policy] + flags)
        mod.rules.append({"rule": rebuilt})
    report.count("rules")
    return True


def _join_rule(match_text, policy, flags):
    return ",".join([match_text, policy] + flags)


def _apply_rule_options(obj, flags, notify, capture):
    for fl, key in (("no-resolve", "noResolve"),
                    ("extended-matching", "extendedMatching"),
                    ("pre-matching", "preMatching"),
                    ("include-children", "includeChildren")):
        if fl in flags:
            obj[key] = True
    if notify:
        obj["notify"] = notify
    if capture:
        obj["capture"] = capture


def _rule_set_name(url):
    base = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1]
    base = re.sub(r"\.[A-Za-z0-9]+$", "", base) or "rules"
    digest = hashlib.sha256(url.encode()).hexdigest()[:6]
    return f"{base} · {digest}"


# --------------------------------------------------------------------------
# INI-like parsing shared by Surge and Loon
# --------------------------------------------------------------------------

def strip_inline_comment(line):
    """Remove a trailing comment introduced by ' #', ' ;' or ' //'.
    Quoted spans are respected; '://' inside a regex is not a comment
    because the slashes there are not preceded by a space."""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
        elif c in " \t" and i + 1 < len(line):
            rest = line[i + 1:]
            if rest.startswith("#") or rest.startswith(";"):
                # '#!' requirement markers are handled by the caller.
                if rest.startswith("#!"):
                    return line, rest
                return line[:i].rstrip(), rest
            if rest.startswith("//"):
                return line[:i].rstrip(), rest
        i += 1
    return line, None


def parse_ini(text):
    """Return (meta_lines, sections) where sections is an ordered list of
    (name, [(lineno, raw_line), ...]). Comment lines inside [Rule] are
    kept (they become comments in the output); elsewhere they are kept
    too and each section parser decides."""
    meta = []
    sections = []
    current = None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # Join continuation lines: a line ending in '=' or ',' inside a
    # key=value section continues on the next line (community style).
    joined = []
    buf = None
    for idx, raw in enumerate(lines, 1):
        if buf is not None:
            buf[1] += " " + raw.strip()
            if not re.search(r"[=,]\s*$", raw):
                joined.append(buf)
                buf = None
            continue
        stripped = raw.strip()
        if re.search(r"[=,]\s*$", stripped) and stripped and \
                not stripped.startswith(("#", ";", "//", "[")) and \
                "=" in stripped and \
                not re.match(r"^[A-Z][A-Z0-9-]*,", stripped):
            buf = [idx, stripped]
            continue
        joined.append([idx, raw])
    if buf is not None:
        joined.append(buf)

    for lineno, raw in joined:
        line = raw.strip()
        if line.startswith("#!") and current is None:
            meta.append((lineno, line))
            continue
        m = re.match(r"^\[(.+)\]\s*$", line)
        if m:
            current = (m.group(1).strip(), [])
            sections.append(current)
            continue
        if current is None:
            if line.startswith("#!"):
                meta.append((lineno, line))
            elif line and not line.startswith(("#", ";", "//")):
                meta.append((lineno, line))
            continue
        current[1].append((lineno, raw))
    return meta, sections


def parse_meta(mod, meta_lines):
    """Fill mod.meta / settings from #! lines. Returns leftover notes."""
    report = mod.report
    for lineno, line in meta_lines:
        where = f"line {lineno}"
        if not line.startswith("#!"):
            report.warn(where, "line outside any section ignored", line)
            continue
        m = re.match(r"#!\s*([A-Za-z0-9_-]+)\s*=\s*(.*)$", line)
        if not m:
            # e.g. #!IOS-ONLY on its own line
            report.warn(where, "metadata marker without a value; not "
                               "converted", line)
            continue
        key, value = m.group(1).lower(), m.group(2).strip()
        if key == "name":
            mod.meta["name"] = value
        elif key in ("desc", "description"):
            mod.meta["desc"] = value.replace("\\n", " ")  # Pipe meta rejects newlines
        elif key == "author":
            # TG-Twilight[https://github.com/TG-Twilight] -> name only
            am = re.match(r"^(.*?)\s*\[(https?://[^\]]+)\]\s*$", value)
            if am:
                mod.meta["author"] = am.group(1).strip()
                mod.meta.setdefault("homepage", am.group(2))
            else:
                mod.meta["author"] = value
        elif key == "category" or key == "tag":
            mod.meta["category"] = value
        elif key == "homepage":
            mod.meta["homepage"] = value
        elif key == "icon":
            mod.meta["icon"] = value
        elif key == "system":
            platforms = []
            for part in re.split(r"[,/ ]+", value.lower()):
                platforms.append({"ios": "ios", "ipados": "ios",
                                  "mac": "macos", "macos": "macos",
                                  "tvos": "ios", "android": "android",
                                  "windows": "windows",
                                  "linux": "linux"}.get(part, part))
            platforms = sorted(set(p for p in platforms if p))
            if platforms and getattr(mod, "ignore_system", False):
                report.warn(where, f"#!system={value} ignored because "
                                   "--ignore-system was given; the module "
                                   "is not restricted to those platforms",
                            line, level="info")
            elif platforms:
                mod.meta["platforms"] = platforms
                report.warn(where, f"#!system={value} becomes meta.platforms "
                                   f"{platforms}; on other systems Pipe "
                                   "lists the module as not for this device",
                            line, level="info")
        elif key == "arguments":
            parse_surge_arguments(mod, value, where)
        elif key == "arguments-desc":
            mod.arguments_desc = value.replace("\\n", "\n")
        elif key == "requirement":
            report.warn(where, "#!requirement cannot be expressed in a "
                               "sub-module; check it by hand (ctx.device / "
                               "when in the top-level module)", line,
                        level="error")
        elif key in ("loon_version", "version", "system_version"):
            mod.meta.setdefault("source_version", value)
            report.warn(where, f"#!{key}={value} is a minimum-version "
                               "requirement with no Pipe field; kept only "
                               "in this report", line, level="info")
        elif key == "type":
            if value.lower() == "parser":
                report.warn(where, "#!type=parser is a Loon resource "
                                   "parser; Pipe has no parser sub-module, "
                                   "so only its ordinary sections were "
                                   "converted", line, level="error")
            else:
                report.warn(where, f"#!type={value} has no Pipe field; "
                                   "kept only in this report", line,
                            level="info")
        elif key == "source":
            report.warn(where, "#!source is a download-URL checksum for "
                               "Loon; not carried into Pipe", line,
                        level="info")
        elif key in ("date", "raw-url", "tg-channel", "select", "openurl",
                     "open-url"):
            if key in ("openurl", "open-url"):
                mod.meta["openUrl"] = value
            else:
                report.warn(where, f"#!{key} is display/update metadata "
                                   "with no Pipe field; kept only in this "
                                   "report", line, level="info")
        else:
            report.warn(where, f"unknown metadata #!{key} not converted",
                        line, level="info")


def parse_surge_arguments(mod, value, where):
    """#!arguments=name:default,name2:\"a,b\",flag"""
    # Split on commas outside double quotes.
    parts, buf, quote = [], [], False
    for c in value:
        if c == '"':
            quote = not quote
            buf.append(c)
        elif c == "," and not quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(c)
    if buf:
        parts.append("".join(buf))
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            name, default = part.split(":", 1)
            name, default = name.strip(), unquote(default.strip())
        else:
            name, default = part, None
        type_, py_default = infer_setting_type(default)
        mod.settings.add(name, type_, py_default)
        mod.report.count("arguments")


def parse_kv_line(line):
    """'key = value' -> (key, value) or None."""
    m = re.match(r"^([^=]+?)\s*=\s*(.*)$", line)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


def split_list_value(value):
    """Split a comma list value, honouring quotes; returns (modifier, items)
    where modifier is '%APPEND%' / '%INSERT%' / None."""
    modifier = None
    for mod_word in ("%APPEND%", "%INSERT%"):
        if value.startswith(mod_word):
            modifier = mod_word
            value = value[len(mod_word):].strip()
            if value.startswith(","):
                value = value[1:].strip()
            break
    items, buf, quote = [], [], None
    for c in value:
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            buf.append(c)
        elif c == ",":
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
    if buf or value:
        items.append("".join(buf).strip())
    return modifier, [unquote(i) for i in items if i != ""]


def truthy(value):
    return str(value).strip().lower() in ("true", "1", "yes", "on")


# [General] keys -> (target, field, kind). kind: list|bool|text|number|
# invert-bool. Targets: 'set' (ctx.set nested), 'dns' (ctx.dns),
# 'http' (ctx.http fields), 'drop' (known, no counterpart).
GENERAL_KEYS = {
    "force-http-engine-hosts": ("http", "engineHosts", "hostlist"),
    "always-raw-tcp-hosts": ("http", "rawHosts", "hostlist"),
    "always-raw-tcp-keywords": ("http", "rawKeywords", "list"),
    "show-error-page": ("http", "errorPage", "bool"),
    "show-error-page-for-reject": ("http", "rejectPage", "bool"),
    "dns-server": ("dns", "servers", "list"),
    "encrypted-dns-server": ("dns", "servers", "list"),
    "doh-server": ("dns", "servers", "list"),
    "dns-bootstrap-server": ("dns", "bootstrap", "list"),
    "dns-final": ("dns", "default", "text"),
    "dns-strategy": ("dns", "strategy", "text"),
    "ipv6": ("dns", "ipv6", "bool"),
    "encrypted-dns-follow-outbound-mode": ("dns", "followRules", "bool"),
    "doh-follow-outbound-mode": ("dns", "followRules", "bool"),
    "encrypted-dns-skip-cert-verification": ("dns", "verify", "invert-bool"),
    "doh-skip-cert-verification": ("dns", "verify", "invert-bool"),
    "always-real-ip": ("dns", "realIp", "hostlist"),
    "real-ip": ("dns", "realIp", "hostlist"),
    "doq-server": ("dns", "servers", "list"),
    "doh3-server": ("dns", "servers", "list"),
    "include-tun": ("set", "tunnel.include", "list"),
    "hijack-dns": ("dns", "answer", "list"),
    "allow-dns-svcb": ("dns", "svcb", "bool"),
    "read-etc-hosts": ("dns", "systemHosts", "bool"),
    "use-local-host-item-for-proxy": ("dns", "hostsForProxies", "bool"),
    "proxy-test-url": ("set", "tests.url", "text"),
    "internet-test-url": ("set", "tests.directUrl", "text"),
    "test-timeout": ("set", "tests.timeout", "duration"),
    "proxy-test-udp": ("set", "tests.udp", "bool"),
    "udp-policy-not-supported-behaviour": ("set", "traffic.udpFallback", "text"),
    "block-quic": ("set", "traffic.blockQuic", "text"),
    "wifi-assist": ("set", "traffic.wifiAssist", "bool"),
    "all-hybrid": ("set", "traffic.allHybrid", "bool"),
    "subnet-exp-wifi-always-match": ("set", "traffic.wifiMatchesAlways", "bool"),
    "geoip-maxmind-url": ("set", "geo.countryUrl", "text"),
    "ip-asn-maxmind-url": ("set", "geo.asnUrl", "text"),
    "region": ("set", "geo.region", "text"),
    "disable-geoip-db-auto-update": ("set", "geo.countryUpdates", "invert-bool"),
    "skip-proxy": ("set", "systemProxy.bypass", "hostlist"),
    "exclude-simple-hostnames": ("set", "systemProxy.bypassSimpleNames", "bool"),
    "set-system-socks-proxy": ("set", "systemProxy.socks", "bool"),
    "tun-excluded-routes": ("set", "tunnel.exclude", "list"),
    "bypass-tun": ("set", "tunnel.exclude", "list"),
    "tun-included-routes": ("set", "tunnel.include", "list"),
    "tun-excluded-apps": ("set", "tunnel.apps.except", "list"),
    "tun-included-apps": ("set", "tunnel.apps.only", "list"),
    "ipv6-vif": ("set", "tunnel.ipv6", "text"),
    "vif-lockdown": ("set", "tunnel.lockdown", "bool"),
    "icmp-forwarding": ("set", "tunnel.icmp", "bool"),
    "udp-priority": ("set", "tunnel.udpFirst", "bool"),
    "include-all-networks": ("set", "tunnel.allNetworks", "bool"),
    "include-local-networks": ("set", "tunnel.localNetworks", "bool"),
    "include-apns": ("set", "tunnel.apns", "bool"),
    "include-cellular-services": ("set", "tunnel.cellularServices", "bool"),
    "include-device-communication": ("set", "tunnel.deviceCommunication", "bool"),
    # Known keys with no Pipe counterpart / not allowed in a sub-module.
    "loglevel": ("drop", None, "removed in Surge itself"),
    "mptcp": ("drop", None, "no effect in Pipe"),
    "tls13": ("drop", None, "no effect in Pipe"),
    "no-error-alert": ("drop", None, "no effect in Pipe"),
    "hide-vpn-icon": ("drop", None, "no counterpart"),
    "compatibility-mode": ("drop", None, "tunnel.defaultRoute is not supported yet"),
    "http-api": ("drop", None, "a sub-module cannot open remote control"),
    "http-api-tls": ("drop", None, "a sub-module cannot open remote control"),
    "http-api-web-dashboard": ("drop", None, "a sub-module cannot open remote control"),
    "http-api-mcp": ("drop", None, "a sub-module cannot open remote control"),
    "external-controller-access": ("drop", None, "a sub-module cannot open remote control"),
    "allow-wifi-access": ("drop", None, "sharing is set in the top-level module"),
    "allow-hotspot-access": ("drop", None, "sharing is set in the top-level module"),
    "wifi-access-http-port": ("drop", None, "sharing is set in the top-level module"),
    "wifi-access-socks5-port": ("drop", None, "sharing is set in the top-level module"),
    "http-listen": ("drop", None, "sharing is set in the top-level module"),
    "socks5-listen": ("drop", None, "sharing is set in the top-level module"),
}


def _set_nested(obj, dotted, value):
    parts = dotted.split(".")
    for p in parts[:-1]:
        obj = obj.setdefault(p, {})
    obj[parts[-1]] = value


def convert_general(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        line, _ = strip_inline_comment(line)
        kv = parse_kv_line(line)
        if not kv:
            report.drop(f"[General] line {lineno}",
                        "not a key = value line", raw.strip())
            continue
        key, value = kv
        where = f"[General] {key}"
        spec = GENERAL_KEYS.get(key.lower())
        if spec is None:
            report.drop(where, "unknown [General] key; no Pipe mapping "
                               "known", raw.strip())
            continue
        target, field, kind = spec
        if value == "":
            report.warn(where, "empty value declares no entries; nothing "
                               "to convert", raw.strip(), level="info")
            continue
        if target == "drop":
            report.warn(where, f"left out: {kind}", raw.strip())
            continue
        modifier, items = split_list_value(value)
        if modifier is None and kind in ("list", "hostlist") \
                and mod.fmt != "loon":
            report.warn(where, "no %APPEND%: in Surge this replaces the "
                               "profile's list; in a Pipe sub-module lists "
                               "only grow, so the items are added instead",
                        raw.strip())
        if kind in ("list", "hostlist"):
            vals = [mod.template_value(i, where=where) for i in items]
            if target == "http":
                getattr(mod, {"engineHosts": "engine_hosts",
                              "rawHosts": "raw_hosts",
                              "rawKeywords": "raw_keywords"}[field]).extend(vals)
            elif target == "dns":
                mod.dns_obj.setdefault(field, []).extend(vals)
            else:
                # ctx.set list fields: merge into existing list if present.
                parts = field.split(".")
                obj = mod.set_obj
                for p in parts[:-1]:
                    obj = obj.setdefault(p, {})
                obj.setdefault(parts[-1], []).extend(vals)
        elif kind == "bool":
            val = truthy(value)
            if target == "http":
                mod.http_extra[field] = val
            elif target == "dns":
                mod.dns_obj[field] = val
            else:
                _set_nested(mod.set_obj, field, val)
        elif kind == "invert-bool":
            val = not truthy(value)
            if target == "dns":
                mod.dns_obj[field] = val
            else:
                _set_nested(mod.set_obj, field, val)
        elif kind == "duration":
            val = f"{value}s" if re.fullmatch(r"\d+(\.\d+)?", value) else value
            _set_nested(mod.set_obj, field, val)
        else:  # text
            val = mod.template_value(unquote(value), where=where)
            if target == "dns":
                mod.dns_obj[field] = val
            else:
                _set_nested(mod.set_obj, field, val)
        report.count("general")


def convert_mitm(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        line, _ = strip_inline_comment(line)
        kv = parse_kv_line(line)
        if not kv:
            report.drop(f"[MITM] line {lineno}", "not a key = value line",
                        raw.strip())
            continue
        key, value = kv
        where = f"[MITM] {key}"
        low = key.lower()
        if low == "hostname":
            modifier, items = split_list_value(value)
            if modifier is None and mod.fmt != "loon":
                report.warn(where, "no %APPEND%: in Surge this replaces the "
                                   "profile's decrypt list; a Pipe "
                                   "sub-module only adds hosts", raw.strip())
            for item in items:
                if mod.targs(item):
                    report.warn(where, "decrypt host from a setting cannot "
                                       "be listed statically; the literal "
                                       "placeholder was skipped", item,
                                level="error")
                    continue
                mod.add_decrypt_host(item)
            report.count("mitm_hosts", len(items))
        elif low == "h2":
            mod.decrypt_http2 = truthy(value)
            report.count("mitm")
        elif low in ("skip-server-cert-verify", "skip-cert-verify",
                     "skip_server_cert_verify"):
            report.warn(where, "decrypt.verify=false is not set by the "
                               "converter: it disables certificate checks "
                               "for every decrypted host. Set it by hand "
                               "only if you accept that", raw.strip(),
                        level="error")
        elif low == "client-source-address":
            report.drop(where, "decrypt.clients is a top-level decision; "
                               "not set from a sub-module", raw.strip())
        elif low in ("ca-p12", "ca-passphrase", "ca-keystore-name",
                     "server-certificates", "ca_p12", "ca_passphrase"):
            report.drop(where, "a sub-module cannot set the decryption CA "
                               "or certificates", raw.strip())
        elif low == "hostname-disabled":
            report.warn(where, "hostname-disabled is a UI state in Surge; "
                               "ignored", raw.strip(), level="info")
        elif low == "auto-quic-block":
            report.warn(where, "Pipe blocks QUIC to decrypted hosts by "
                               "default (decrypt.blockQuic); value not "
                               "carried over", raw.strip(), level="info")
        elif low == "tcp-connection":
            report.warn(where, "legacy MITM field, ignored", raw.strip(),
                        level="info")
        else:
            report.drop(where, "unknown [MITM] key", raw.strip())


def convert_host(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        line, _ = strip_inline_comment(line)
        kv = parse_kv_line(line)
        if not kv:
            report.drop(f"[Host] line {lineno}", "not a name = value line",
                        raw.strip())
            continue
        name, value = kv
        where = f"[Host] {name}"
        if name.upper().startswith(("DOMAIN-SET:", "RULE-SET:")):
            report.drop(where, "host entries for a whole rule set are not "
                               "converted", raw.strip())
            continue
        items = [i.strip() for i in value.split(",") if i.strip()]
        servers = []
        addresses = []
        alias = None
        script_name = None
        for item in items:
            if item.lower().startswith("server:"):
                srv = item[len("server:"):]
                if srv == "force-syslib":
                    report.warn(where, "server:force-syslib is not supported "
                                       "in Pipe; left out", raw.strip())
                else:
                    servers.append("system" if srv in ("system", "syslib")
                                   else srv)
            elif item.lower().startswith("script:"):
                script_name = item[len("script:"):]
            elif re.fullmatch(r"[0-9a-fA-F:.]+", item) and \
                    ("." in item or ":" in item) and \
                    re.search(r"\d", item):
                addresses.append(item)
            else:
                alias = item
        if script_name:
            mod.hosts.append({"name": name, "handler": script_name,
                              "_dns_script": script_name})
            report.count("hosts")
        elif addresses:
            if len(addresses) > 1:
                report.warn(where, "several addresses: Pipe host entries "
                                   "take one address; the first is used",
                            raw.strip())
            entry = {"name": name, "address": addresses[0]}
            if servers:
                report.warn(where, "address plus server: in one entry; "
                                   "the server is left out", raw.strip())
            mod.hosts.append(entry)
            report.count("hosts")
        elif alias:
            mod.hosts.append({"name": name, "alias": alias})
            report.count("hosts")
        elif servers:
            mod.hosts.append({"name": name, "servers": servers})
            report.count("hosts")
        else:
            report.drop(where, "unrecognised host value", raw.strip())


# --------------------------------------------------------------------------
# Surge rewrites
# --------------------------------------------------------------------------

def _split_tokens(line, maxsplit=None):
    """Whitespace split respecting single/double quotes. Returns tokens
    with quotes removed only when the whole token was quoted."""
    tokens, buf, quote = [], [], None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'" and (not buf or buf[-1] == "="):
            quote = c
            buf.append(c)
        elif c in " \t":
            if buf:
                tokens.append("".join(buf))
                buf = []
                if maxsplit is not None and len(tokens) >= maxsplit:
                    rest = line[i:].strip()
                    if rest:
                        tokens.append(rest)
                    return tokens
        else:
            buf.append(c)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def convert_surge_url_rewrite(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[URL Rewrite] line {lineno}"
        tokens = _split_tokens(line)
        if len(tokens) < 2:
            report.drop(where, "expected: pattern replacement [type]",
                        line)
            continue
        pattern, target = tokens[0], tokens[1]
        action = tokens[2].lower() if len(tokens) > 2 else "header"
        if len(tokens) > 3:
            report.warn(where, "extra tokens after the rewrite type "
                               "ignored", line)
        match = mod.template_value(pattern, where=where)
        if action == "header":
            to = target.replace("{{{GATEWAY_ADDRESS}}}", "$gateway")
            mod.urls.append({"match": match,
                             "to": mod.template_value(to, where=where)})
        elif action in ("302", "307"):
            to = target.replace("{{{GATEWAY_ADDRESS}}}", "$gateway")
            if "$" in to and re.search(r"\$\d", to):
                report.warn(where, "302/307 target uses $1 captures; Pipe "
                                   "does not decode them (a captured "
                                   "encoded URL stays encoded)", line,
                            level="info")
            mod.urls.append({"match": match,
                             "to": mod.template_value(to, where=where),
                             "action": action})
        elif action in ("reject", "reject-200", "reject-dict",
                        "reject-array", "reject-img", "reject-tinygif"):
            mod.urls.append({"match": match, "action": action})
        else:
            report.drop(where, f"unknown URL rewrite type {action!r}", line)
            continue
        report.count("url_rewrites")


def convert_surge_header_rewrite(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Header Rewrite] line {lineno}"
        tokens = _split_tokens(line)
        enable = None
        # {{{ARG}}} as first token: the Surge toggle idiom. The argument's
        # default is the direction keyword; any other value (often #)
        # disables the line.
        if tokens and template_args(tokens[0], "triple") and \
                tokens[0].startswith("{{{"):
            arg = template_args(tokens[0], "triple")[0]
            setting = mod.settings.ensure(arg, where)
            enable = (arg, setting.default if isinstance(setting.default, str)
                      else None)
            tokens = tokens[1:]
            report.warn(where, f"line toggled by argument {arg}: converted "
                               f"to a setting check (on when it equals "
                               f"{enable[1]!r})", line, level="info")
        direction = "request"
        if tokens and tokens[0].lower() in ("http-request", "http-response"):
            direction = tokens[0].lower()[len("http-"):]
            tokens = tokens[1:]
        elif enable and enable[1] in ("http-request", "http-response"):
            direction = enable[1][len("http-"):]
        if len(tokens) < 3:
            report.drop(where, "expected: [direction] pattern action "
                               "header [value]", line)
            continue
        pattern, action, header = tokens[0], tokens[1].lower(), tokens[2]
        rest = tokens[3:]
        entry = {"match": mod.template_value(pattern, where=where)}
        if direction == "response":
            entry["on"] = "response"
        if action == "header-del":
            entry["remove"] = [header]
        elif action == "header-add":
            if not rest:
                report.drop(where, "header-add without a value", line)
                continue
            value = unquote(" ".join(rest))
            entry["add"] = {header: mod.template_value(value, where=where)}
        elif action == "header-replace":
            if not rest:
                report.drop(where, "header-replace without a value", line)
                continue
            value = unquote(" ".join(rest))
            entry["replace"] = {header: mod.template_value(value, where=where)}
        elif action == "header-replace-regex":
            if len(rest) < 2:
                report.drop(where, "header-replace-regex needs find and "
                                   "replacement", line)
                continue
            entry["edit"] = [{"name": header,
                              "find": mod.template_value(rest[0], where=where),
                              "with": mod.template_value(
                                  unquote(" ".join(rest[1:])), where=where)}]
        else:
            report.drop(where, f"unknown header rewrite action {action!r}",
                        line)
            continue
        if enable:
            entry["_enable"] = enable
        mod.headers.append(entry)
        report.count("header_rewrites")


def convert_surge_body_rewrite(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Body Rewrite] line {lineno}"
        tokens = _split_tokens(line)
        if len(tokens) < 3:
            report.drop(where, "expected: kind pattern ...", line)
            continue
        kind, pattern = tokens[0].lower(), tokens[1]
        entry = {"match": mod.template_value(pattern, where=where)}
        if kind in ("http-request-jq", "http-response-jq"):
            if kind == "http-request-jq":
                entry["on"] = "request"
            # jq program: the rest of the line after the pattern, quotes
            # stripped. Re-derive from the raw line to keep inner spaces.
            rest = line[len(tokens[0]):].strip()
            rest = rest[len(pattern):].strip()
            program = unquote(rest)
            entry["jq"] = mod.template_value(program, where=where)
        elif kind in ("http-request", "http-response"):
            if kind == "http-request":
                entry["on"] = "request"
            pairs = tokens[2:]
            if len(pairs) % 2:
                report.drop(where, "body rewrite needs find/replacement "
                                   "pairs", line)
                continue
            entry["replace"] = [
                {"find": mod.template_value(unquote(pairs[i]), where=where),
                 "with": mod.template_value(unquote(pairs[i + 1]),
                                             where=where)}
                for i in range(0, len(pairs), 2)]
            report.warn(where, "body regex replace: in Pipe ^ and $ anchor "
                               "at line ends and look-around/back-references "
                               "are not supported in find", line,
                        level="info")
        else:
            report.drop(where, f"unknown body rewrite kind {kind!r}", line)
            continue
        mod.bodies.append(entry)
        report.count("body_rewrites")


def parse_kv_params(text, known_keys):
    """Parse 'k=v,k2=v2' where values may contain commas. Splits only on
    ',<known-key>=' boundaries. Returns dict."""
    if not text:
        return {}
    pattern = (r",\s*(?=(?:" + "|".join(re.escape(k) for k in known_keys)
               + r")\s*=)")
    parts = re.split(pattern, text)
    out = {}
    for part in parts:
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = unquote(v.strip())
        elif part.strip():
            out[part.strip()] = True
    return out


def convert_surge_map_local(mod, lines, base_dir=None):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Map Local] line {lineno}"
        tokens = _split_tokens(line, maxsplit=1)
        if len(tokens) < 2:
            report.drop(where, "expected: pattern key=value ...", line)
            continue
        pattern, rest = tokens
        # key=value pairs separated by spaces; values may be quoted.
        params = {}
        for tok in _split_tokens(rest):
            if "=" in tok:
                k, v = tok.split("=", 1)
                params[k.strip()] = unquote(v.strip())
        entry = {"match": mod.template_value(pattern, where=where)}
        dtype = params.get("data-type", "file")
        data = params.get("data", "")
        if "status-code" in params:
            try:
                entry["status"] = int(params["status-code"])
            except ValueError:
                report.warn(where, "non-numeric status-code ignored", line)
        if "header" in params:
            headers = {}
            for pair in params["header"].split("|"):
                if ":" in pair:
                    hk, hv = pair.split(":", 1)
                    headers[hk.strip()] = hv.strip()
            if headers:
                entry["headers"] = headers
            else:
                report.warn(where, "header value without ':' (base64 form) "
                                   "not converted", line)
        if dtype == "text":
            entry["text"] = mod.template_value(data, where=where)
        elif dtype == "base64":
            entry["base64"] = data
        elif dtype == "tiny-gif":
            entry["gif"] = True
        elif dtype == "json":
            try:
                entry["json"] = json.loads(data)
            except ValueError:
                entry["text"] = data
                entry.setdefault("headers", {})["Content-Type"] = \
                    "application/json"
        elif dtype == "file":
            if re.match(r"https?://", data):
                entry["url"] = data
                if "update-interval" in params:
                    secs = params["update-interval"]
                    if secs.isdigit() and int(secs) > 0:
                        entry["refresh"] = f"{secs}s"
            elif base_dir and os.path.isfile(os.path.join(base_dir, data)):
                path = os.path.join(base_dir, data)
                blob = open(path, "rb").read()
                try:
                    entry["text"] = blob.decode("utf-8")
                except UnicodeDecodeError:
                    entry["base64"] = base64.b64encode(blob).decode()
                report.warn(where, f"local file {data} embedded in the "
                                   "module", line, level="info")
            else:
                report.drop(where, f"Map Local file {data!r} is not beside "
                                   "the module; cannot embed it", line)
                continue
        else:
            report.drop(where, f"unknown data-type {dtype!r}", line)
            continue
        mod.replies.append(entry)
        report.count("replies")


def convert_surge_panel(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Panel] line {lineno}"
        kv = parse_kv_line(line)
        if not kv:
            report.drop(where, "expected: Name = title=...,content=...",
                        line)
            continue
        name, rest = kv
        params = parse_kv_params(
            rest, ["title", "content", "style", "script-name",
                   "update-interval", "icon", "icon-color"])
        panel = {"name": name}
        if "title" in params:
            panel["title"] = mod.template_value(str(params["title"]),
                                                where=where)
        if "content" in params:
            panel["text"] = mod.template_value(
                str(params["content"]).replace("\\n", "\n"), where=where)
        if params.get("style") in ("good", "info", "alert", "error"):
            panel["style"] = params["style"]
        if "icon" in params:
            panel["icon"] = str(params["icon"])
        if "icon-color" in params:
            panel["iconColor"] = str(params["icon-color"])
        if "script-name" in params:
            panel["_script_name"] = str(params["script-name"])
        if "update-interval" in params:
            secs = str(params["update-interval"])
            if secs.isdigit() and int(secs) > 0:
                panel["refresh"] = f"{secs}s"
        mod.panels.append(panel)
        report.count("panels")


# --------------------------------------------------------------------------
# Script registrations (shared)
# --------------------------------------------------------------------------

_reg_seq = {}


def unique_reg_name(mod, base):
    base = base.strip() or "script"
    name, n = base, 1
    used = {h.name for h in mod.handlers}
    while name in used:
        n += 1
        name = f"{base} {n}"
    return name


def add_http_handler(mod, name, type_, pattern, script, where, original,
                     timeout=None, read=None, body_none=False,
                     max_bytes=None, argument=None, env=None, enable=None,
                     enable_value=None, dialect="surge", method=None,
                     status=None, compat_argument=None,
                     compat_globals=None):
    globs, exact = regex_to_url_globs(pattern) if pattern else (["*://*/*"], False)
    guard = None if exact else pattern
    if pattern and globs == ["*://*/*"]:
        mod.report.warn(where, "could not derive handler url hosts from "
                               "the pattern; the handler is registered "
                               "for every address and the original regex "
                               "decides inside. Name decrypt hosts in "
                               "[MITM] for HTTPS", original)
    reg = HandlerReg(unique_reg_name(mod, name), type_, script,
                     url_patterns=globs, guard_regex=guard,
                     timeout=timeout, read=read, body_none=body_none,
                     max_bytes=max_bytes, argument=argument, env=env,
                     enable=enable, enable_value=enable_value,
                     dialect=dialect, where=where, original=original,
                     method=method, status=status,
                     compat_argument=compat_argument,
                     compat_globals=compat_globals)
    mod.handlers.append(reg)
    mod.report.count("handlers")
    return reg


SURGE_SCRIPT_KEYS = [
    "type", "script-path", "script-update-interval", "timeout", "argument",
    "engine", "debug", "pattern", "requires-body", "max-size",
    "binary-body-mode", "full-header-mode", "cronexp", "event-name",
    "wake-system", "enable",
]


def convert_surge_scripts(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Script] line {lineno}"
        # Line-level requirement markers.
        req = re.search(r"\s#!(IOS-ONLY|MACOS-ONLY|TVOS-ONLY)\s*$", line)
        if req:
            report.warn(where, f"line is {req.group(1)} in Surge; converted "
                               "without the platform condition", line)
            line = line[:req.start()].rstrip()
        # Modern form: Name = k=v,...
        name = None
        params_text = line
        kv = parse_kv_line(line)
        if kv and re.search(r"(^|,)\s*(type|script-path)\s*=", kv[1]):
            name, params_text = kv
        else:
            # Legacy form: <type> <value> <params>
            tokens = _split_tokens(line, maxsplit=2)
            if len(tokens) >= 3 and tokens[0].lower() in (
                    "http-request", "http-response", "cron", "event",
                    "generic", "rule", "dns"):
                params_text = tokens[2]
                legacy_type, legacy_value = tokens[0].lower(), tokens[1]
                params = parse_kv_params(params_text, SURGE_SCRIPT_KEYS)
                params.setdefault("type", legacy_type)
                if legacy_type in ("http-request", "http-response"):
                    params.setdefault("pattern", legacy_value)
                elif legacy_type == "cron":
                    params.setdefault("cronexp", legacy_value)
                elif legacy_type == "event":
                    params.setdefault("event-name", legacy_value)
                else:
                    name = legacy_value
                _surge_script(mod, name, params, where, line)
                continue
            report.drop(where, "unrecognised [Script] line form", line)
            continue
        params = parse_kv_params(params_text, SURGE_SCRIPT_KEYS)
        _surge_script(mod, name, params, where, line)


def _surge_script(mod, name, params, where, original):
    report = mod.report
    type_ = str(params.get("type", "generic")).lower()
    script_path = params.get("script-path")
    if not script_path:
        report.drop(where, "script without script-path", original)
        return
    script_path = str(script_path)
    if re.match(r"https?://", script_path):
        script = mod.add_script(url=script_path, name_hint=name or "script",
                                dialect="surge")
    else:
        # Local path: resolved against the module file later (base_dir).
        script = mod.add_script(url=None, name_hint=name or "script",
                                local_path=script_path, dialect="surge")
    if not name:
        name = script_path.rstrip("/").rsplit("/", 1)[-1]
        name = re.sub(r"\.js$", "", name) or "script"
    timeout = None
    if "timeout" in params:
        try:
            timeout = float(params["timeout"])
        except (TypeError, ValueError):
            report.warn(where, "non-numeric timeout ignored", original)
    argument = params.get("argument")
    if params.get("engine") not in (None, "auto"):
        report.warn(where, f"engine={params['engine']} has no Pipe "
                           "counterpart; the shim provides fetch/crypto "
                           "either way", original, level="info")
    if truthy(params.get("wake-system", False)):
        report.warn(where, "wake-system is not supported in Pipe; cron "
                           "runs only while the device is awake", original)
    if truthy(params.get("full-header-mode", False)):
        report.warn(where, "full-header-mode: the shim gives headers as a "
                           "plain object, so duplicate header lines are "
                           "merged", original)
    enable = None
    enable_value = None
    if "enable" in params:
        ev = str(params["enable"]).strip()
        args = template_args(ev, "triple")
        if args:
            enable = args[0]
            mod.settings.ensure(enable, where)
        elif not truthy(ev):
            report.warn(where, "script disabled with enable=false; "
                               "converted but not registered", original)
            return

    if type_ in ("http-request", "http-response"):
        pattern = params.get("pattern")
        if not pattern:
            report.drop(where, f"{type_} script without pattern", original)
            return
        requires = truthy(params.get("requires-body", False))
        binary = truthy(params.get("binary-body-mode", False))
        read = ("bytes" if binary else "text") if requires else None
        max_bytes = None
        if "max-size" in params:
            try:
                ms = int(params["max-size"])
                if ms == -1:
                    max_bytes = 8388608
                    report.warn(where, "max-size=-1 (unlimited) becomes "
                                       "maxBytes 8388608, Pipe's iPhone "
                                       "limit", original, level="info")
                elif ms > 0:
                    max_bytes = min(ms, 8388608)
                    if ms > 8388608:
                        report.warn(where, "max-size above 8 MiB capped at "
                                           "8388608 (Pipe iPhone limit)",
                                    original)
            except (TypeError, ValueError):
                pass
        add_http_handler(
            mod, name, "request" if type_ == "http-request" else "response",
            str(pattern), script, where, original, timeout=timeout,
            read=read, body_none=not requires, max_bytes=max_bytes,
            argument=argument, enable=enable, dialect="surge")
    elif type_ == "cron":
        cronexp = params.get("cronexp")
        if not cronexp:
            report.drop(where, "cron script without cronexp", original)
            return
        reg = HandlerReg(unique_reg_name(mod, name), "cron", script,
                         cron=str(cronexp), timeout=timeout,
                         argument=argument, enable=enable, dialect="surge",
                         where=where, original=original)
        mod.handlers.append(reg)
        report.count("handlers")
    elif type_ == "event":
        event = str(params.get("event-name", "")).lower()
        if event not in ("network-changed", "notification",
                         "engine-started", "profile-reloaded"):
            report.drop(where, f"event-name {event!r} has no Pipe "
                               "counterpart", original)
            return
        reg = HandlerReg(unique_reg_name(mod, name), "event", script,
                         event=event, timeout=timeout, argument=argument,
                         enable=enable, dialect="surge", where=where,
                         original=original)
        mod.handlers.append(reg)
        report.count("handlers")
    elif type_ == "generic":
        reg = HandlerReg(unique_reg_name(mod, name), "run", script,
                         timeout=timeout, argument=argument, enable=enable,
                         dialect="surge", where=where, original=original)
        mod.handlers.append(reg)
        report.count("handlers")
    elif type_ == "rule":
        reg = HandlerReg(unique_reg_name(mod, name), "rule", script,
                         timeout=timeout, argument=argument, enable=enable,
                         dialect="surge", where=where, original=original)
        # Rule scripts are referenced by their declared name; keep it.
        reg.name = name
        mod.handlers.append(reg)
        report.count("handlers")
    elif type_ == "dns":
        reg = HandlerReg(unique_reg_name(mod, name), "dns", script,
                         timeout=timeout, argument=argument, enable=enable,
                         dialect="surge", where=where, original=original)
        reg.name = name
        mod.handlers.append(reg)
        report.count("handlers")
    else:
        report.drop(where, f"unknown script type {type_!r}", original)


# --------------------------------------------------------------------------
# Surge / Loon section dispatch
# --------------------------------------------------------------------------

def convert_rule_section(mod, lines, section="[Rule]"):
    for lineno, raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("#", ";", "//")) and not line.startswith("#!"):
            comment = line.lstrip("#;/ ").strip()
            if comment:
                mod.rules.append({"comment": comment})
            continue
        where = f"{section} line {lineno}"
        req = re.search(r"\s#!(IOS-ONLY|MACOS-ONLY|TVOS-ONLY)\s*$", line)
        if req:
            mod.report.warn(where, f"rule is {req.group(1)} in the source; "
                                   "converted without the platform "
                                   "condition", line)
            line = line[:req.start()].rstrip()
        line, _ = strip_inline_comment(line)
        convert_rule(mod, line, where, original=raw.strip())


def convert_inline_ruleset(mod, name, lines):
    """[Ruleset Name] in Surge: rules without policies."""
    rules = []
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        line, _ = strip_inline_comment(line)
        rules.append(line)
    mod.rule_sets.append({"name": name, "rules": rules})
    mod.report.count("rule_sets")


SURGE_SECTIONS = {
    "general": convert_general,
    "mitm": convert_mitm,
    "host": convert_host,
    "url rewrite": convert_surge_url_rewrite,
    "header rewrite": convert_surge_header_rewrite,
    "body rewrite": convert_surge_body_rewrite,
    "script": convert_surge_scripts,
    "panel": convert_surge_panel,
}


def parse_surge(mod, text, base_dir=None):
    meta_lines, sections = parse_ini(text)
    parse_meta(mod, meta_lines)
    for name, lines in sections:
        low = name.lower()
        if low == "rule":
            convert_rule_section(mod, lines)
        elif low.startswith("ruleset "):
            convert_inline_ruleset(mod, name[len("ruleset "):].strip(), lines)
        elif low == "map local":
            convert_surge_map_local(mod, lines, base_dir=base_dir)
        elif low in SURGE_SECTIONS:
            SURGE_SECTIONS[low](mod, lines)
        elif low in ("proxy", "proxy group", "keystore", "replica",
                     "testing", "ponte", "dhcp", "port forwarding",
                     "ssid setting") or low.startswith(
                         ("wireguard", "tailscale")):
            for lineno, raw in lines:
                if raw.strip() and not raw.strip().startswith(
                        ("#", ";", "//")):
                    mod.report.drop(f"[{name}] line {lineno}",
                                    "profile section; a sub-module cannot "
                                    "define proxies/groups/keys (Pipe "
                                    "converts whole profiles itself)",
                                    raw.strip())
        else:
            for lineno, raw in lines:
                if raw.strip() and not raw.strip().startswith(
                        ("#", ";", "//")):
                    mod.report.drop(f"[{name}] line {lineno}",
                                    "unknown section", raw.strip())


# --------------------------------------------------------------------------
# Shared helpers for Loon / Egern
# --------------------------------------------------------------------------

def _split_top_commas(text):
    """Split on commas outside quotes, regex literals and brackets."""
    parts, buf = [], []
    quote = None
    depth = 0
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote in "\"'" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                if quote == "`" and i + 1 < len(text) and text[i + 1] == "`":
                    buf.append("`")
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if c in "\"'`":
            quote = c
            buf.append(c)
        elif c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth = max(0, depth - 1)
            buf.append(c)
        elif c == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
        i += 1
    if buf or text.strip():
        parts.append("".join(buf).strip())
    return [p for p in parts if p != ""]


def _scalar_token(token):
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return unquote(token), True
    return token, False


def _typed_scalar(token, type_name):
    value, quoted = _scalar_token(token)
    if type_name == "number":
        try:
            return int(value) if re.fullmatch(r"-?\d+", value) else float(value)
        except ValueError:
            return value
    if type_name == "boolean":
        return value.lower() == "true"
    return value


def _json_path_to_jq(path):
    path = path.strip()
    if path in ("", "$", "."):
        return "."
    if path.startswith("$."):
        path = path[2:]
    out = ""
    i = 0
    while i < len(path):
        if path[i] == ".":
            i += 1
            continue
        if path[i] == "[":
            m = re.match(r"\[\s*(?:(\d+)|'([^']*)'|\"([^\"]*)\")\s*\]",
                         path[i:])
            if not m:
                return None
            if m.group(1) is not None:
                out += f"[{m.group(1)}]"
            else:
                key = m.group(2) if m.group(2) is not None else m.group(3)
                out += f"[{json.dumps(key, ensure_ascii=False)}]"
            i += m.end()
            continue
        m = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", path[i:])
        if not m:
            return None
        out += "." + m.group(0)
        i += m.end()
    return out or "."


def _placeholder_name(mod, text):
    args = mod.targs(text.strip())
    if len(args) == 1 and text.strip() in (
            "{{{" + args[0] + "}}}", "${" + args[0] + "}",
            "{" + args[0] + "}"):
        return args[0]
    return None


def _jq_assignment(mod, jq_path, value_token, where):
    """jq program fragment 'path = value' for a Loon JSON action value."""
    token = value_token.strip()
    name = _placeholder_name(mod, token)
    if name:
        setting = mod.settings.ensure(name, where)
        if setting.type in ("switch", "number"):
            return f"{jq_path} = " + "{{{" + name + "}}}"
        return RawJS(f"{js_str(jq_path + ' = ')} + "
                     f"JSON.stringify(ctx.settings.{setting.key})")
    value, quoted = _scalar_token(token)
    if quoted:
        if mod.targs(value):
            return f"{jq_path} = \"{value}\""
        return f"{jq_path} = {json.dumps(value, ensure_ascii=False)}"
    if value.lower() in ("true", "false", "null") or \
            re.fullmatch(r"-?\d+(\.\d+)?([eE][+-]?\d+)?", value):
        return f"{jq_path} = {value.lower() if value.lower() in ('true','false','null') else value}"
    if value.startswith(("{", "[")):
        try:
            json.loads(value)
            return f"{jq_path} = {value}"
        except ValueError:
            pass
    # Bare word: Loon treats it as a string.
    return f"{jq_path} = {json.dumps(value, ensure_ascii=False)}"


def _combine_jq(mod, fragments, where):
    """Combine jq fragments (str templates or RawJS) into one bodies jq
    value: a plain/template string, or a RawJS concatenation."""
    if all(isinstance(f, str) for f in fragments):
        return mod.template_value(" | ".join(fragments), where=where)
    exprs = []
    for i, f in enumerate(fragments):
        if i:
            exprs.append(js_str(" | "))
        if isinstance(f, RawJS):
            exprs.append(f.code)
        else:
            exprs.append(mod.template_js(f, where=where).code)
    return RawJS(" + ".join(exprs))


_CONTENT_TYPES = {
    "json": "application/json", "text": "text/plain",
    "text/event-stream": "text/event-stream", "css": "text/css",
    "html": "text/html", "javascript": "application/javascript",
    "plain": "text/plain", "png": "image/png", "gif": "image/gif",
    "jpeg": "image/jpeg", "jpg": "image/jpeg", "tiff": "image/tiff",
    "svg": "image/svg+xml", "mp4": "video/mp4",
    "form-data": "multipart/form-data",
}


def _mock_reply_entry(mod, pattern, params, where, original, base_dir=None):
    """Loon mock-response-body params -> Pipe replies entry or None."""
    report = mod.report
    dtype = str(params.get("data-type", "text")).lower()
    entry = {"match": mod.template_value(pattern, where=where)}
    status = params.get("status-code", params.get("status"))
    if status is not None:
        try:
            entry["status"] = int(str(status))
        except ValueError:
            report.warn(where, "non-numeric mock status ignored", original)
    headers = {}
    if dtype in _CONTENT_TYPES:
        headers["Content-Type"] = _CONTENT_TYPES[dtype]
    if headers:
        entry["headers"] = headers
    is_b64 = truthy(params.get("mock-data-is-base64", False))
    data = params.get("data")
    data_path = params.get("data-path")
    if data is not None:
        data = str(data)
        if is_b64:
            entry["base64"] = data
        elif dtype == "gif" and data == "":
            entry.pop("headers", None)
            entry["gif"] = True
        else:
            entry["text"] = mod.template_value(data, where=where)
        return entry
    if data_path:
        data_path = str(data_path)
        if re.match(r"https?://", data_path):
            if is_b64:
                report.warn(where, "remote mock data marked base64 cannot "
                                   "be decoded by a replies url entry; "
                                   "the URL is used as-is", original)
            entry["url"] = data_path
            return entry
        if base_dir and os.path.isfile(os.path.join(base_dir, data_path)):
            blob = open(os.path.join(base_dir, data_path), "rb").read()
            if is_b64:
                entry["base64"] = blob.decode("utf-8", errors="replace").strip()
            else:
                try:
                    entry["text"] = blob.decode("utf-8")
                except UnicodeDecodeError:
                    entry["base64"] = base64.b64encode(blob).decode()
            report.warn(where, f"local mock file {data_path} embedded",
                        original, level="info")
            return entry
        report.drop(where, f"mock data file {data_path!r} is not beside "
                           "the module; cannot embed it", original)
        return None
    if dtype == "gif":
        entry.pop("headers", None)
        entry["gif"] = True
        return entry
    entry["text"] = ""
    return entry


def _inline_body_mock_handler(mod, pattern, data, where, original,
                              enable=None):
    """Request-body mock: no declarative Pipe form, so a tiny handler."""
    code = ("$done({ body: " + json.dumps(data, ensure_ascii=False) +
            " });\n")
    script = mod.add_script(inline=code, name_hint="mock request body",
                            dialect=mod.fmt)
    name = unique_reg_name(mod, "mock request body")
    add_http_handler(mod, name, "request", pattern, script, where, original,
                     read="text", body_none=False, enable=enable,
                     dialect=mod.fmt)
    mod.report.warn(where, "request-body mock converted to a small "
                           "handler script", original, level="info")


def _script_source(mod, path, name_hint, dialect):
    path = str(path).strip()
    if re.match(r"https?://", path):
        return mod.add_script(url=path, name_hint=name_hint, dialect=dialect)
    return mod.add_script(name_hint=name_hint, local_path=path,
                          dialect=dialect)


def _enable_from_text(mod, text, where):
    """enable={arg} / enable=${arg} / enable=true -> (arg, expected) or
    ('__disabled__', None) or None."""
    if text is None:
        return None
    text = str(text).strip()
    name = _placeholder_name(mod, text)
    if name:
        mod.settings.ensure(name, where)
        return (name, None)
    if truthy(text):
        return None
    if text.lower() in ("false", "0", "no", "off"):
        return ("__disabled__", None)
    mod.report.warn(where, f"enable value {text!r} not understood; the "
                           "item is converted as always enabled", text)
    return None


def _argument_from_text(mod, text, where):
    """Loon argument= value -> handler argument (str template, dict of
    typed setting references, or RawJS)."""
    if text is None:
        return None
    text = str(text).strip()
    m = re.fullmatch(r"\[\s*(.*?)\s*\]", text, re.S)
    if m and ("{" in m.group(1)):
        out = {}
        for item in _split_top_commas(m.group(1)):
            name = _placeholder_name(mod, item) or item.strip("{} $")
            setting = mod.settings.ensure(name, where)
            out[name] = RawJS(f"pipe.settings.{setting.key}")
        return out
    name = _placeholder_name(mod, text)
    if name:
        setting = mod.settings.ensure(name, where)
        return RawJS(f"pipe.settings.{setting.key}")
    return unquote(text)


# --------------------------------------------------------------------------
# Loon parser
# --------------------------------------------------------------------------

def _loon_arguments(mod, lines):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Argument] line {lineno}"
        kv = parse_kv_line(line)
        if not kv:
            report.drop(where, "expected: name = control,...", line)
            continue
        name, rest = kv
        tokens = _split_top_commas(rest)
        if not tokens:
            report.drop(where, "argument without a control type", line)
            continue
        control = tokens[0].lower()
        values, meta = [], {}
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            m = re.match(r"(type|tag|desc)\s*=\s*(.*)$", tok, re.S)
            if m:
                key, val = m.group(1), m.group(2)
                if key == "desc" and i + 1 < len(tokens):
                    val = ",".join([val] + tokens[i + 1:])
                    i = len(tokens)
                meta[key] = unquote(val.strip())
            else:
                values.append(tok)
            i += 1
        type_name = meta.get("type", "").lower() or None
        title = meta.get("tag")
        desc = meta.get("desc")
        if control == "switch":
            default = truthy(_scalar_token(values[0])[0]) if values else False
            mod.settings.add(name, "switch", default, title=title, desc=desc)
        elif control == "select":
            if not values:
                report.drop(where, "select argument without options", line)
                continue
            options = [_typed_scalar(v, type_name or "string")
                       for v in values]
            if type_name == "number":
                mod.settings.add(name, "number", options[0], title=title,
                                 desc=desc, options=options)
            else:
                mod.settings.add(name, "choice", str(options[0]),
                                 title=title, desc=desc,
                                 options=[str(o) for o in options])
        elif control == "input":
            default_token = values[0] if values else '""'
            if type_name == "number":
                mod.settings.add(name, "number",
                                 _typed_scalar(default_token, "number"),
                                 title=title, desc=desc)
            elif re.search(r"token|password|secret|api[_-]?key",
                           name, re.I) or \
                    (title and re.search(r"令牌|密码|密钥", title)):
                mod.settings.add(name, "secret", None, title=title,
                                 desc=desc)
                report.warn(where, f"argument {name} looks like a secret; "
                                   "converted to a secret setting and its "
                                   "default was not carried over",
                            re.sub(r'"[^"]*"', '"<redacted>"', line),
                            level="info")
            else:
                mod.settings.add(name, "text",
                                 _scalar_token(default_token)[0],
                                 title=title, desc=desc)
        else:
            report.drop(where, f"unknown argument control {control!r}", line)
            continue
        report.count("arguments")


def _loon_unescape(text):
    return text.replace("\\x20", " ")


def _loon_rewrite_legacy(mod, line, where, base_dir=None):
    report = mod.report
    tokens = _split_tokens(line)
    if len(tokens) < 2:
        report.drop(where, "expected: pattern action ...", line)
        return
    pattern = _loon_unescape(tokens[0])
    action = tokens[1].lower()
    rest = tokens[2:]
    match = mod.template_value(pattern, where=where)

    def count(kind):
        report.count(kind)

    if action == "header":
        if not rest:
            report.drop(where, "header rewrite without a target", line)
            return
        mod.urls.append({"match": match,
                         "to": mod.template_value(_loon_unescape(rest[0]),
                                                  where=where)})
        count("url_rewrites")
    elif action in ("302", "307"):
        if not rest:
            report.drop(where, "redirect without a target", line)
            return
        mod.urls.append({"match": match,
                         "to": mod.template_value(_loon_unescape(rest[0]),
                                                  where=where),
                         "action": action})
        count("url_rewrites")
    elif action in ("reject", "reject-200", "reject-img", "reject-dict",
                    "reject-array", "reject-tinygif"):
        mod.urls.append({"match": match, "action": action})
        count("url_rewrites")
    elif re.fullmatch(r"(response-)?header-(add|del|replace|replace-regex)",
                      action):
        direction = "response" if action.startswith("response-") else "request"
        verb = action.split("header-")[1]
        entry = {"match": match}
        if direction == "response":
            entry["on"] = "response"
        if verb == "del":
            if not rest:
                report.drop(where, "header-del without a header", line)
                return
            entry["remove"] = rest
        elif verb in ("add", "replace"):
            if len(rest) % 2:
                report.drop(where, f"header-{verb} needs header/value pairs",
                            line)
                return
            field = "add" if verb == "add" else "replace"
            entry[field] = {
                rest[i]: mod.template_value(
                    _loon_unescape(unquote(rest[i + 1])), where=where)
                for i in range(0, len(rest), 2)}
        else:  # replace-regex
            if len(rest) % 3:
                report.drop(where, "header-replace-regex needs "
                                   "header/find/replacement triples", line)
                return
            entry["edit"] = [
                {"name": rest[i],
                 "find": mod.template_value(_loon_unescape(rest[i + 1]),
                                            where=where),
                 "with": mod.template_value(
                     _loon_unescape(unquote(rest[i + 2])), where=where)}
                for i in range(0, len(rest), 3)]
        mod.headers.append(entry)
        count("header_rewrites")
    elif re.fullmatch(r"(request|response)-body-replace-regex", action):
        if len(rest) % 2 or not rest:
            report.drop(where, "body replace-regex needs find/replacement "
                               "pairs", line)
            return
        entry = {"match": match,
                 "replace": [
                     {"find": mod.template_value(_loon_unescape(rest[i]),
                                                 where=where),
                      "with": mod.template_value(
                          _loon_unescape(unquote(rest[i + 1])), where=where)}
                     for i in range(0, len(rest), 2)]}
        if action.startswith("request-"):
            entry["on"] = "request"
        mod.bodies.append(entry)
        count("body_rewrites")
    elif re.fullmatch(r"(request|response)-body-json-(add|replace|del|delete|jq)",
                      action):
        direction = "request" if action.startswith("request-") else "response"
        verb = action.rsplit("-", 1)[1]
        entry = {"match": match}
        if direction == "request":
            entry["on"] = "request"
        if verb == "jq":
            m = re.match(r"^\S+\s+\S+\s+(.*)$", line, re.S)
            program = unquote(m.group(1).strip()) if m else ""
            entry["jq"] = mod.template_value(program, where=where)
        elif verb in ("del", "delete"):
            paths = []
            for p in rest:
                jq_path = _json_path_to_jq(p)
                if jq_path is None:
                    report.drop(where, f"JSON path {p!r} not understood",
                                line)
                    return
                paths.append(jq_path)
            entry["jq"] = mod.template_value(
                "del(" + ", ".join(paths) + ")", where=where)
        else:
            if len(rest) % 2 or not rest:
                report.drop(where, f"json-{verb} needs path/value pairs",
                            line)
                return
            fragments = []
            for i in range(0, len(rest), 2):
                jq_path = _json_path_to_jq(rest[i])
                if jq_path is None:
                    report.drop(where, f"JSON path {rest[i]!r} not "
                                       "understood", line)
                    return
                fragments.append(_jq_assignment(mod, jq_path, rest[i + 1],
                                                where))
            if verb == "add":
                report.warn(where, "json-add becomes a jq assignment, "
                                   "which also replaces an existing value",
                            line, level="info")
            entry["jq"] = _combine_jq(mod, fragments, where)
        mod.bodies.append(entry)
        count("body_rewrites")
    elif action in ("mock-response-body", "mock-request-body"):
        params = {}
        for tok in rest:
            if "=" in tok:
                k, v = tok.split("=", 1)
                params[k.strip()] = unquote(v.strip())
        if action == "mock-response-body":
            entry = _mock_reply_entry(mod, pattern, params, where, line,
                                      base_dir)
            if entry is not None:
                mod.replies.append(entry)
                count("replies")
        else:
            entry = _mock_reply_entry(mod, pattern, params, where, line,
                                      base_dir)
            if entry is not None:
                data = entry.get("text", "")
                if not isinstance(data, str):
                    report.drop(where, "request-body mock with a templated "
                                       "or binary body is not converted",
                                line)
                    return
                _inline_body_mock_handler(mod, pattern, data, where, line)
                count("body_rewrites")
    else:
        report.drop(where, f"unknown Loon rewrite action {action!r}", line)


# --- Loon Rewrite v2 -------------------------------------------------------

def _split_top_level(text, sep):
    parts, buf = [], []
    quote, depth, i = None, 0, 0
    while i < len(text):
        c = text[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote in "\"'" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'`":
            quote = c
            buf.append(c)
        elif c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth = max(0, depth - 1)
            buf.append(c)
        elif depth == 0 and text.startswith(sep, i):
            parts.append("".join(buf).strip())
            buf = []
            i += len(sep)
            continue
        else:
            buf.append(c)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _loon_v2_value(token):
    """Parse one Rewrite-v2 argument. Returns (kind, value):
    kind: string|raw|number|bool|null|regex|array|variable."""
    token = token.strip()
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        return "array", [_loon_v2_value(t) for t in _split_top_commas(inner)] \
            if inner else []
    if token.startswith("`") and token.endswith("`") and len(token) >= 2:
        return "raw", token[1:-1].replace("``", "`")
    if token.startswith('"') and token.endswith('"') and len(token) >= 2:
        body = token[1:-1]
        body = body.replace("\\${", "\x00").replace('\\"', '"') \
                   .replace("\\n", "\n").replace("\\r", "\r") \
                   .replace("\\t", "\t").replace("\\\\", "\\") \
                   .replace("\x00", "${")
        return "string", body
    m = re.fullmatch(r"/(.*)/([ims]*)", token, re.S)
    if m:
        return "regex", (m.group(1), m.group(2))
    m = re.fullmatch(r"\$\{\s*([^{}]+?)\s*\}", token)
    if m:
        return "variable", m.group(1).strip()
    if token in ("true", "false"):
        return "bool", token == "true"
    if token == "null":
        return "null", None
    if re.fullmatch(r"-?\d+", token):
        return "number", int(token)
    if re.fullmatch(r"-?\d+\.\d+", token):
        return "number", float(token)
    return "string", token


def _v2_string_value(mod, parsed, where):
    kind, value = parsed
    if kind in ("string", "raw"):
        return mod.template_value(value, where=where)
    if kind == "variable":
        return mod.template_value("${" + value + "}", where=where)
    if kind in ("number", "bool"):
        return str(value).lower() if kind == "bool" else str(value)
    return str(value)


def _v2_regex_value(mod, parsed, where, original):
    kind, value = parsed
    if kind != "regex":
        return None
    pattern, flags = value
    if "i" in flags:
        pattern = "(?i)" + pattern
    if set(flags) - {"i"}:
        mod.report.warn(where, f"regex flags {flags!r}: only i is carried "
                               "over as (?i); m/s semantics may differ",
                        original)
    return pattern


def _loon_rewrite_v2(mod, line, where, base_dir=None):
    report = mod.report
    m = re.match(r"^(request|response)\s+if\s+(.+?)\s+then\s+(.+)$",
                 line, re.S)
    if not m:
        report.drop(where, "unrecognised Rewrite v2 line", line)
        return
    phase, condition, actions_text = m.group(1), m.group(2), m.group(3)
    if "||" in _split_top_level(condition, "||")[0:1] and \
            len(_split_top_level(condition, "||")) > 1:
        report.drop(where, "Rewrite v2 condition with || cannot be "
                           "expressed declaratively in Pipe", line)
        return
    url_pattern = None
    capture_name = None
    enables = []
    method = None
    status = None
    for cond in _split_top_level(condition, "&&"):
        cond = cond.strip().strip("()")
        um = re.fullmatch(
            r"\$\{url\}\s*~=\s*/(.*)/([ims]*)(?:\s+as\s+(\w+))?",
            cond, re.S)
        if um:
            url_pattern = um.group(1)
            if "i" in um.group(2):
                url_pattern = "(?i)" + url_pattern
            capture_name = um.group(3)
            continue
        vm = re.fullmatch(r"\$\{\s*([^{}]+?)\s*\}\s*==\s*(.+)", cond, re.S)
        if vm and vm.group(1).strip() in mod.settings.by_original:
            arg = vm.group(1).strip()
            kind, value = _loon_v2_value(vm.group(2))
            if kind == "variable":
                report.drop(where, "condition comparing two arguments is "
                                   "not converted", line)
                return
            enables.append((arg, value))
            continue
        mm = re.fullmatch(r"\$\{request\.method\}\s*==\s*\"([A-Z]+)\"",
                          cond)
        if mm:
            method = mm.group(1)
            continue
        sm = re.fullmatch(r"\$\{response\.status\}\s*==\s*(\d+)", cond)
        if sm:
            status = int(sm.group(1))
            continue
        report.drop(where, f"Rewrite v2 condition {cond!r} has no "
                           "declarative Pipe counterpart", line)
        return
    if method or status:
        report.drop(where, "Rewrite v2 method/status conditions cannot be "
                           "expressed on declarative Pipe entries", line)
        return
    if url_pattern is None:
        report.drop(where, "Rewrite v2 line without a ${url} regex "
                           "condition", line)
        return
    match = mod.template_value(url_pattern, where=where)
    enable = enables if enables else None

    for action_text in _split_top_level(actions_text, "|"):
        am = re.match(r"^([A-Za-z_.]+)\s*\((.*)\)\s*$", action_text, re.S)
        if not am:
            # Bare reject without parentheses.
            if action_text.strip() == "reject":
                entry = {"match": match, "action": "reject"}
                if enable:
                    entry["_enable"] = enable
                mod.urls.append(entry)
                report.count("url_rewrites")
                continue
            report.drop(where, f"unrecognised Rewrite v2 action "
                               f"{action_text!r}", line)
            continue
        action = am.group(1)
        args = [_loon_v2_value(t) for t in _split_top_commas(am.group(2))] \
            if am.group(2).strip() else []

        def batch(arg_list):
            """Expand batch array arguments into per-item arg tuples."""
            if arg_list and all(a[0] == "array" for a in arg_list):
                lengths = {len(a[1]) for a in arg_list}
                if len(lengths) != 1:
                    return None
                return [tuple(a[1][i] for a in arg_list)
                        for i in range(lengths.pop())]
            return [tuple(arg_list)]

        def attach(entry, bucket, kind):
            if enable:
                entry["_enable"] = enable
            bucket.append(entry)
            report.count(kind)

        if action in ("url.replace", "redirect"):
            if action == "url.replace":
                if len(args) != 1:
                    report.drop(where, "url.replace needs one argument",
                                line)
                    continue
                target = _v2_string_value(mod, args[0], where)
                entry = {"match": match, "to": target}
            else:
                if len(args) != 2:
                    report.drop(where, "redirect needs status and target",
                                line)
                    continue
                code = args[0][1]
                if code not in (302, 307):
                    report.drop(where, f"redirect status {code} is not "
                                       "302/307", line)
                    continue
                entry = {"match": match,
                         "to": _v2_string_value(mod, args[1], where),
                         "action": str(code)}
            # Capture references ${name.n} become $n in the target.
            if capture_name and isinstance(entry["to"], str):
                entry["to"] = re.sub(
                    r"\$\{" + re.escape(capture_name) + r"\.(\d+)\}",
                    r"$\1", entry["to"])
            attach(entry, mod.urls, "url_rewrites")
        elif action in ("reject", "reject_img", "reject_dict",
                        "reject_array", "reject_video"):
            if action == "reject_video":
                report.drop(where, "reject_video has no Pipe counterpart",
                            line)
                continue
            code = args[0][1] if args and args[0][0] == "number" else 200
            body = _v2_string_value(mod, args[1], where) \
                if len(args) > 1 else None
            simple = {("reject", 200): "reject-200",
                      ("reject_img", 200): "reject-img",
                      ("reject_dict", 200): "reject-dict",
                      ("reject_array", 200): "reject-array"}
            if body is None and (action, code) in simple:
                attach({"match": match, "action": simple[(action, code)]},
                       mod.urls, "url_rewrites")
            elif action == "reject" and body is None and code == 0:
                attach({"match": match, "action": "reject"}, mod.urls,
                       "url_rewrites")
            else:
                entry = {"match": match, "status": int(code),
                         "text": body if body is not None else
                         {"reject_dict": "{}", "reject_array": "[]"}.get(
                             action, "")}
                if action in ("reject_dict", "reject_array"):
                    entry["headers"] = {"Content-Type": "application/json"}
                attach(entry, mod.replies, "replies")
        elif re.fullmatch(r"(request|response)\.header\.(add|set|del|replace)",
                          action):
            direction, verb = action.split(".")[0], action.split(".")[2]
            if direction != phase:
                report.drop(where, f"{action} in a {phase} Rewrite", line)
                continue
            items = batch(args)
            if items is None:
                report.drop(where, "batch header arguments have unequal "
                                   "lengths", line)
                continue
            entry = {"match": match}
            if direction == "response":
                entry["on"] = "response"
            for item in items:
                if verb == "del":
                    entry.setdefault("remove", []).append(
                        _v2_string_value(mod, item[0], where))
                elif verb in ("add", "set"):
                    if len(item) < 2:
                        report.drop(where, f"header.{verb} needs name and "
                                           "value", line)
                        entry = None
                        break
                    entry.setdefault(verb, {})[
                        _v2_string_value(mod, item[0], where)] = \
                        _v2_string_value(mod, item[1], where)
                else:
                    if len(item) < 3:
                        report.drop(where, "header.replace needs name, "
                                           "regex and replacement", line)
                        entry = None
                        break
                    find = _v2_regex_value(mod, item[1], where, line)
                    if find is None:
                        report.drop(where, "header.replace second argument "
                                           "is not a regex", line)
                        entry = None
                        break
                    entry.setdefault("edit", []).append(
                        {"name": _v2_string_value(mod, item[0], where),
                         "find": find,
                         "with": _v2_string_value(mod, item[2], where)})
            if entry is not None:
                attach(entry, mod.headers, "header_rewrites")
        elif re.fullmatch(r"(request|response)\.body\.replace", action):
            direction = action.split(".")[0]
            items = batch(args)
            if items is None:
                report.drop(where, "batch body arguments have unequal "
                                   "lengths", line)
                continue
            entry = {"match": match, "replace": []}
            if direction == "request":
                entry["on"] = "request"
            ok = True
            for item in items:
                if len(item) < 2:
                    ok = False
                    break
                find = _v2_regex_value(mod, item[0], where, line)
                if find is None:
                    ok = False
                    break
                entry["replace"].append(
                    {"find": find,
                     "with": _v2_string_value(mod, item[1], where)})
            if ok:
                attach(entry, mod.bodies, "body_rewrites")
            else:
                report.drop(where, "body.replace needs regex/replacement "
                                   "pairs", line)
        elif re.fullmatch(r"(request|response)\.json\.(add|delete|replace|jq|jq_file)",
                          action):
            direction, verb = action.split(".")[0], action.split(".")[2]
            entry = {"match": match}
            if direction == "request":
                entry["on"] = "request"
            if verb == "jq":
                if not args:
                    report.drop(where, "json.jq without a program", line)
                    continue
                entry["jq"] = _v2_string_value(mod, args[0], where)
                attach(entry, mod.bodies, "body_rewrites")
            elif verb == "jq_file":
                path = _v2_string_value(mod, args[0], where) if args else ""
                if isinstance(path, str) and base_dir and \
                        os.path.isfile(os.path.join(base_dir, path)):
                    entry["jq"] = open(os.path.join(base_dir, path),
                                       encoding="utf-8").read()
                    attach(entry, mod.bodies, "body_rewrites")
                else:
                    report.drop(where, f"jq_file {path!r} is not beside "
                                       "the module; cannot embed it", line)
            elif verb == "delete":
                items = batch(args)
                paths = []
                ok = items is not None
                if ok:
                    for item in items:
                        jq_path = _json_path_to_jq(
                            str(_v2_string_value(mod, item[0], where)))
                        if jq_path is None:
                            ok = False
                            break
                        paths.append(jq_path)
                if ok:
                    entry["jq"] = "del(" + ", ".join(paths) + ")"
                    attach(entry, mod.bodies, "body_rewrites")
                else:
                    report.drop(where, "json.delete path not understood",
                                line)
            else:
                items = batch(args)
                if items is None:
                    report.drop(where, "batch json arguments have unequal "
                                       "lengths", line)
                    continue
                fragments, ok = [], True
                for item in items:
                    if len(item) < 2:
                        ok = False
                        break
                    jq_path = _json_path_to_jq(
                        str(_v2_string_value(mod, item[0], where)))
                    if jq_path is None:
                        ok = False
                        break
                    kind, value = item[1]
                    if kind == "variable":
                        fragments.append(_jq_assignment(
                            mod, jq_path, "${" + value + "}", where))
                    elif kind in ("string", "raw"):
                        fragments.append(
                            f"{jq_path} = " +
                            json.dumps(value, ensure_ascii=False)
                            if not mod.targs(value) else
                            f"{jq_path} = \"{value}\"")
                    elif kind in ("number", "bool", "null"):
                        fragments.append(
                            f"{jq_path} = {json.dumps(value)}")
                    else:
                        ok = False
                        break
                if ok:
                    if verb == "add":
                        report.warn(where, "json.add becomes a jq "
                                           "assignment, which also "
                                           "replaces an existing value",
                                    line, level="info")
                    entry["jq"] = _combine_jq(mod, fragments, where)
                    attach(entry, mod.bodies, "body_rewrites")
                else:
                    report.drop(where, "json action not understood", line)
        elif re.fullmatch(r"(request|response)\.body\.(mock|mock_file)",
                          action):
            direction, verb = action.split(".")[0], action.split(".")[2]
            if len(args) < 2:
                report.drop(where, "body.mock needs content type and data",
                            line)
                continue
            params = {"data-type": _v2_string_value(mod, args[0], where)}
            if verb == "mock_file":
                params["data-path"] = _v2_string_value(mod, args[1], where)
                if direction == "response" and len(args) > 2:
                    params["status-code"] = args[2][1]
                if len(args) > 3:
                    params["mock-data-is-base64"] = args[3][1]
            else:
                params["data"] = _v2_string_value(mod, args[1], where)
                if direction == "response" and len(args) > 2:
                    params["status-code"] = args[2][1]
                if len(args) > 3:
                    params["mock-data-is-base64"] = args[3][1]
                elif direction == "request" and len(args) > 2:
                    params["mock-data-is-base64"] = args[2][1]
            if not all(isinstance(v, str) for v in params.values()
                       if v is not None) and direction == "request":
                report.drop(where, "templated request-body mock is not "
                                   "converted", line)
                continue
            entry = _mock_reply_entry(mod, url_pattern, params, where, line,
                                      base_dir)
            if entry is None:
                continue
            if direction == "response":
                if enable:
                    entry["_enable"] = enable
                mod.replies.append(entry)
                report.count("replies")
            else:
                data = entry.get("text", "")
                if not isinstance(data, str):
                    report.drop(where, "binary/templated request-body mock "
                                       "is not converted", line)
                    continue
                _inline_body_mock_handler(
                    mod, url_pattern, data, where, line,
                    enable=enable[0] if enable else None)
                report.count("body_rewrites")
        else:
            report.drop(where, f"unknown Rewrite v2 action {action!r}",
                        line)


def _loon_rewrites(mod, lines, base_dir=None):
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Rewrite] line {lineno}"
        if re.match(r"^(request|response)\s+if\s+", line):
            _loon_rewrite_v2(mod, line, where, base_dir)
        else:
            _loon_rewrite_legacy(mod, line, where, base_dir)


LOON_SCRIPT_KEYS = [
    "script-path", "tag", "requires-body", "binary-body-mode", "timeout",
    "argument", "enable", "enabled", "img-url", "update-interval",
    "script-update-interval", "max-size", "debug",
]


def _loon_script_common(mod, params, where, original):
    """Returns dict of common fields or None when disabled/dropped."""
    report = mod.report
    script_path = params.get("script-path")
    if not script_path:
        report.drop(where, "script without script-path", original)
        return None
    enable = _enable_from_text(
        mod, params.get("enable", params.get("enabled")), where)
    if enable and enable[0] == "__disabled__":
        report.warn(where, "script disabled with enable=false; converted "
                           "but not registered", original)
        return None
    timeout = None
    if "timeout" in params:
        try:
            timeout = float(params["timeout"])
        except (TypeError, ValueError):
            report.warn(where, "non-numeric timeout ignored", original)
    name = str(params.get("tag") or
               str(script_path).rstrip("/").rsplit("/", 1)[-1])
    name = re.sub(r"\.js$", "", name) or "script"
    return {
        "script": _script_source(mod, script_path, name, "loon"),
        "name": name,
        "timeout": timeout,
        "argument": _argument_from_text(mod, params.get("argument"), where),
        "enable": enable[0] if enable else None,
        "enable_value": enable[1] if enable else None,
    }


def _loon_scripts(mod, lines, base_dir=None):
    report = mod.report
    for lineno, raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        where = f"[Script] line {lineno}"
        if "script(" in line and re.match(
                r"^(request|response|cron|network-changed|generic)\b", line):
            _loon_script_v2(mod, line, where)
            continue
        tokens = _split_tokens(line, maxsplit=2)
        kind = tokens[0].lower() if tokens else ""
        if kind in ("http-request", "http-response"):
            if len(tokens) < 3:
                report.drop(where, f"{kind} needs pattern and params", line)
                continue
            pattern, params_text = tokens[1], tokens[2]
            params = parse_kv_params(params_text, LOON_SCRIPT_KEYS)
            common = _loon_script_common(mod, params, where, line)
            if not common:
                continue
            requires = truthy(params.get("requires-body", False))
            binary = truthy(params.get("binary-body-mode", False))
            max_bytes = None
            if "max-size" in params:
                try:
                    ms = int(params["max-size"])
                    if ms <= 0:
                        max_bytes = 8388608
                    else:
                        max_bytes = min(ms, 8388608)
                except (TypeError, ValueError):
                    pass
            add_http_handler(
                mod, common["name"],
                "request" if kind == "http-request" else "response",
                pattern, common["script"], where, line,
                timeout=common["timeout"] if common["timeout"] is not None
                else 10,
                read=("bytes" if binary else "text") if requires else None,
                body_none=not requires, max_bytes=max_bytes,
                argument=common["argument"], enable=common["enable"],
                enable_value=common["enable_value"], dialect="loon")
        elif kind == "cron":
            if len(tokens) < 3:
                report.drop(where, "cron needs expression and params", line)
                continue
            cronexp = unquote(tokens[1])
            params = parse_kv_params(tokens[2], LOON_SCRIPT_KEYS)
            common = _loon_script_common(mod, params, where, line)
            if not common:
                continue
            reg = HandlerReg(unique_reg_name(mod, common["name"]), "cron",
                             common["script"], cron=cronexp,
                             timeout=common["timeout"],
                             argument=common["argument"],
                             enable=common["enable"],
                             enable_value=common["enable_value"],
                             dialect="loon", where=where, original=line)
            mod.handlers.append(reg)
            report.count("handlers")
        elif kind in ("network-changed", "generic"):
            params_text = line[len(tokens[0]):].strip()
            params = parse_kv_params(params_text, LOON_SCRIPT_KEYS)
            common = _loon_script_common(mod, params, where, line)
            if not common:
                continue
            if kind == "network-changed":
                reg = HandlerReg(unique_reg_name(mod, common["name"]),
                                 "event", common["script"],
                                 event="network-changed",
                                 timeout=common["timeout"],
                                 argument=common["argument"],
                                 enable=common["enable"],
                                 enable_value=common["enable_value"],
                                 dialect="loon", where=where, original=line)
            else:
                reg = HandlerReg(unique_reg_name(mod, common["name"]), "run",
                                 common["script"],
                                 timeout=common["timeout"],
                                 argument=common["argument"],
                                 enable=common["enable"],
                                 enable_value=common["enable_value"],
                                 dialect="loon", where=where, original=line)
            mod.handlers.append(reg)
            report.count("handlers")
        else:
            report.drop(where, "unrecognised Loon [Script] line form", line)


def _loon_script_v2(mod, line, where):
    report = mod.report
    # Split head / script(...) / with options, respecting quotes/brackets.
    idx = line.find("script(")
    head = line[:idx].strip()
    rest = line[idx + len("script("):]
    depth, quote, end = 1, None, None
    i = 0
    while i < len(rest):
        c = rest[i]
        if quote:
            if c == "\\" and quote in "\"'" and i + 1 < len(rest):
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                end = i
                break
        i += 1
    if end is None:
        report.drop(where, "unbalanced script(...) in Script v2 line", line)
        return
    args_text = rest[:end]
    tail = rest[end + 1:].strip()
    args = _split_top_commas(args_text)
    if not args:
        report.drop(where, "script(...) without a path", line)
        return
    kind, path = _loon_v2_value(args[0])
    if kind not in ("string", "raw"):
        report.drop(where, "script path is not a string", line)
        return
    argument = None
    if len(args) > 1:
        arg_text = args[1].strip()
        if arg_text.startswith("{") and arg_text.endswith("}"):
            inner = arg_text[1:-1].strip()
            out = {}
            for item in _split_top_commas(inner):
                name = _placeholder_name(mod, item) or item.strip()
                setting = mod.settings.ensure(name, where)
                out[name] = RawJS(f"pipe.settings.{setting.key}")
            argument = out
        else:
            akind, avalue = _loon_v2_value(arg_text)
            if akind == "variable":
                setting = mod.settings.ensure(avalue, where)
                argument = RawJS(f"pipe.settings.{setting.key}")
            elif akind in ("string", "raw"):
                argument = avalue
            else:
                argument = avalue
    opts = {}
    if tail:
        if not tail.startswith("with"):
            report.warn(where, f"trailing text after script(...) ignored: "
                               f"{tail!r}", line)
        else:
            opts = parse_kv_params(
                tail[len("with"):].strip(),
                ["enable", "enabled", "requires_body", "requires-body",
                 "binary_body", "binary-body-mode", "timeout", "tag",
                 "max_size", "max-size", "debug"])
    params = {"script-path": path}
    if "tag" in opts:
        params["tag"] = opts["tag"]
    if "timeout" in opts:
        params["timeout"] = opts["timeout"]
    if "enable" in opts or "enabled" in opts:
        params["enable"] = opts.get("enable", opts.get("enabled"))
    common = _loon_script_common(mod, params, where, line)
    if not common:
        return
    if argument is not None:
        common["argument"] = argument
    requires = truthy(opts.get("requires_body",
                               opts.get("requires-body", False)))
    binary = truthy(opts.get("binary_body",
                             opts.get("binary-body-mode", False)))

    m = re.match(r"^(request|response)\s+if\s+(.+?)\s+then\s*$", head, re.S)
    if m:
        phase, condition = m.group(1), m.group(2)
        if len(_split_top_level(condition, "||")) > 1:
            report.drop(where, "Script v2 condition with || is not "
                               "converted", line)
            return
        url_pattern, method, status = None, None, None
        enables = []
        for cond in _split_top_level(condition, "&&"):
            cond = cond.strip().strip("()")
            um = re.fullmatch(r"\$\{url\}\s*~=\s*/(.*)/([ims]*)"
                              r"(?:\s+as\s+\w+)?", cond, re.S)
            if um:
                url_pattern = um.group(1)
                continue
            vm = re.fullmatch(r"\$\{\s*([^{}]+?)\s*\}\s*==\s*(.+)",
                              cond, re.S)
            if vm and vm.group(1).strip() in mod.settings.by_original:
                enables.append((vm.group(1).strip(),
                                _loon_v2_value(vm.group(2))[1]))
                continue
            mm = re.fullmatch(r"\$\{request\.method\}\s*==\s*\"([A-Z]+)\"",
                              cond)
            if mm:
                method = mm.group(1)
                continue
            sm = re.fullmatch(r"\$\{response\.status\}\s*==\s*(\d+)", cond)
            if sm:
                status = int(sm.group(1))
                continue
            report.drop(where, f"Script v2 condition {cond!r} has no Pipe "
                               "counterpart", line)
            return
        if url_pattern is None:
            report.drop(where, "Script v2 line without a ${url} regex "
                               "condition", line)
            return
        enable = common["enable"]
        enable_value = common["enable_value"]
        if enables:
            if enable and enables[0][0] != enable:
                report.warn(where, "several enable conditions; only the "
                                   "first is enforced", line, level="error")
            enable, enable_value = enables[0]
            if len(enables) > 1:
                report.warn(where, "several enable conditions; only the "
                                   "first is enforced", line, level="error")
        add_http_handler(
            mod, common["name"], phase, url_pattern, common["script"],
            where, line,
            timeout=common["timeout"] if common["timeout"] is not None
            else 10,
            read=("bytes" if binary else "text") if requires else None,
            body_none=not requires, argument=common["argument"],
            enable=enable, enable_value=enable_value, dialect="loon",
            method=method, status=status)
        return
    m = re.match(r"^cron\s+(.+?)\s+then\s*$", head, re.S)
    if m:
        cronexp = m.group(1).strip()
        kind2, value = _loon_v2_value(cronexp)
        if kind2 in ("string", "raw"):
            cronexp = value
        elif kind2 == "variable":
            cronexp = "${" + value + "}"
        reg = HandlerReg(unique_reg_name(mod, common["name"]), "cron",
                         common["script"], cron=cronexp,
                         timeout=common["timeout"],
                         argument=common["argument"],
                         enable=common["enable"],
                         enable_value=common["enable_value"],
                         dialect="loon", where=where, original=line)
        mod.handlers.append(reg)
        report.count("handlers")
        return
    if re.match(r"^network-changed\s+then\s*$", head):
        reg = HandlerReg(unique_reg_name(mod, common["name"]), "event",
                         common["script"], event="network-changed",
                         timeout=common["timeout"],
                         argument=common["argument"],
                         enable=common["enable"],
                         enable_value=common["enable_value"],
                         dialect="loon", where=where, original=line)
        mod.handlers.append(reg)
        report.count("handlers")
        return
    if re.match(r"^generic\s+then\s*$", head):
        reg = HandlerReg(unique_reg_name(mod, common["name"]), "run",
                         common["script"], timeout=common["timeout"],
                         argument=common["argument"],
                         enable=common["enable"],
                         enable_value=common["enable_value"],
                         dialect="loon", where=where, original=line)
        mod.handlers.append(reg)
        report.count("handlers")
        return
    report.drop(where, "unrecognised Script v2 head", line)


def parse_loon(mod, text, base_dir=None):
    meta_lines, sections = parse_ini(text)
    parse_meta(mod, meta_lines)
    # Arguments first: placeholders elsewhere are recognised by name.
    for name, lines in sections:
        if name.lower() == "argument":
            _loon_arguments(mod, lines)
    for name, lines in sections:
        low = name.lower()
        if low == "argument":
            continue
        if low == "rule":
            convert_rule_section(mod, lines)
        elif low == "rewrite":
            _loon_rewrites(mod, lines, base_dir)
        elif low == "script":
            _loon_scripts(mod, lines, base_dir)
        elif low == "general":
            convert_general(mod, lines)
        elif low in ("mitm", "mitm hostname"):
            convert_mitm(mod, lines)
        elif low == "host":
            convert_host(mod, lines)
        elif low == "ip rewrite":
            for lineno, raw in lines:
                if raw.strip() and not raw.strip().startswith(
                        ("#", ";", "//")):
                    mod.report.drop(
                        f"[IP Rewrite] line {lineno}",
                        "Loon IP Rewrite (reflect/reject/drop by "
                        "destination IPv4) has no Pipe counterpart",
                        raw.strip())
        else:
            for lineno, raw in lines:
                if raw.strip() and not raw.strip().startswith(
                        ("#", ";", "//")):
                    mod.report.drop(f"[{name}] line {lineno}",
                                    "unknown Loon section", raw.strip())


# --------------------------------------------------------------------------
# Egern parser
# --------------------------------------------------------------------------

def _yaml_load(text):
    try:
        import yaml
    except ImportError:
        raise ValueError(
            "Egern modules need PyYAML: pip install pyyaml "
            "(in GitHub Actions, add a pip install step)")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("Egern module is not a YAML mapping")
    return data


def _egern_str(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _egern_env_value(mod, value, where):
    """Env values are strings in Egern; stringify typed settings."""
    if isinstance(value, str):
        name = _placeholder_name(mod, value)
        if name:
            setting = mod.settings.ensure(name, where)
            if setting.type in ("switch", "number"):
                return RawJS(f"String(pipe.settings.{setting.key})")
            return value
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return value


EGERN_RULE_TYPES = {
    "domain": "DOMAIN", "domain_suffix": "DOMAIN-SUFFIX",
    "domain_keyword": "DOMAIN-KEYWORD", "domain_regex": "DOMAIN-REGEX",
    "domain_wildcard": "DOMAIN-WILDCARD", "geoip": "GEOIP",
    "ip_cidr": "IP-CIDR", "ip_cidr6": "IP-CIDR", "asn": "IP-ASN",
    "ip_asn": "IP-ASN", "dest_port": "DEST-PORT", "dst_port": "DEST-PORT",
    "src_port": "SRC-PORT", "in_port": "IN-PORT", "protocol": "PROTOCOL",
    "url_regex": "URL-REGEX", "user_agent": "USER-AGENT",
    "process_name": "PROCESS-NAME", "src_ip": "SRC-IP",
    "subnet": "SUBNET", "cellular_radio": "CELLULAR-RADIO",
    "cellular_carrier": "CELLULAR-CARRIER", "rule_set": "RULE-SET",
    "domain_set": "DOMAIN-SET", "geosite": "GEOSITE",
    "hostname_type": "HOSTNAME-TYPE", "device_name": "DEVICE-NAME",
    "mac_address": "MAC-ADDRESS",
}


PIPE_PROTOCOLS = {"TCP", "UDP", "ICMP", "HTTP", "HTTPS", "TLS", "QUIC",
                  "STUN", "DOH", "DOH3", "DOQ", "DOT", "DNS", "UDP-DNS",
                  "MTPROTO"}


def _egern_condition_text(mod, item, where, original):
    """One logical-rule condition -> 'TYPE,value' text or None.

    Egern writes conditions as {kind: {match: ..., policy: ...}} and
    logical groups as {and: {match: [cond, ...], policy: ...}} (older
    files use {and: {rules: [...]}} or a bare list). Nested and/or/not
    and condition flags (no_resolve etc.) are preserved.
    """
    if isinstance(item, str):
        fields = split_rule_fields(item)
        return ",".join(fields[:2]) if len(fields) >= 2 else None
    if not isinstance(item, dict) or len(item) != 1:
        return None
    (kind, spec), = item.items()
    kind = str(kind).lower()
    if kind in ("and", "or", "not"):
        if isinstance(spec, dict):
            subs = spec.get("match", spec.get("rules", spec.get("conditions")))
        else:
            subs = spec
        if subs is None:
            return None
        if not isinstance(subs, list):
            subs = [subs]
        if kind == "not" and len(subs) != 1:
            mod.report.warn(where, "Egern not with several conditions "
                                   "cannot be expressed in Pipe (NOT takes "
                                   "exactly one)", original, level="error")
            return None
        parts = []
        for sub in subs:
            text = _egern_condition_text(mod, sub, where, original)
            if text is None:
                return None
            parts.append(f"({text})")
        return f"{kind.upper()},({','.join(parts)})"
    rtype = EGERN_RULE_TYPES.get(kind)
    if rtype is None or not isinstance(spec, dict):
        return None
    matches = spec.get("match")
    if matches is None:
        return None
    if not isinstance(matches, list):
        matches = [matches]
    flags = []
    for field, flag in (("no_resolve", "no-resolve"),
                        ("extended_matching", "extended-matching"),
                        ("pre_matching", "pre-matching"),
                        ("include_children", "include-children")):
        if spec.get(field):
            flags.append(flag)
    texts = []
    for match in matches:
        value = _egern_str(match)
        if rtype == "PROTOCOL":
            value = value.upper()
            if value not in PIPE_PROTOCOLS:
                mod.report.warn(
                    where, f"protocol {value!r} is not a Pipe PROTOCOL "
                           f"value ({', '.join(sorted(PIPE_PROTOCOLS))}); "
                           "the logical rule is not converted",
                    original, level="error")
                return None
        if "," in value:
            value = '"' + value.replace('"', '\\"') + '"'
        texts.append(",".join([rtype, value] + flags))
    if len(texts) == 1:
        return texts[0]
    # Several match values in one condition: any of them (OR).
    return "OR,(" + ",".join(f"({t})" for t in texts) + ")"


def _egern_rules(mod, items):
    report = mod.report
    if not isinstance(items, list):
        report.drop("rules", "rules is not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"rules[{idx}]"
        original = repr(item)[:300]
        if isinstance(item, str):
            convert_rule(mod, item, where, original=item)
            continue
        if not isinstance(item, dict) or not item:
            report.drop(where, "rule is not a mapping", original)
            continue
        if "type" in item:
            kind, spec = str(item["type"]).lower(), item
        elif len(item) == 1:
            (kind, spec), = item.items()
            kind = str(kind).lower()
        else:
            report.drop(where, "rule mapping with several keys and no "
                               "type field", original)
            continue
        if not isinstance(spec, dict):
            spec = {"match": spec}
        if spec.get("disabled"):
            report.warn(where, "rule is disabled in Egern; not converted",
                        original, level="info")
            continue
        policy = _egern_str(spec.get("policy", ""))
        if kind in ("default", "final", "match"):
            if not policy:
                report.drop(where, "default rule without a policy", original)
                continue
            convert_rule(mod, f"FINAL,{policy}", where, original=original)
            continue
        if kind in ("and", "or", "not"):
            if not policy:
                report.drop(where, "logical rule without a policy", original)
                continue
            cond = _egern_condition_text(mod, {kind: spec}, where, original)
            if cond is None:
                report.drop(where, "logical rule condition not understood",
                            original)
                continue
            flags = []
            for field, flag in (("no_resolve", "no-resolve"),
                                ("pre_matching", "pre-matching")):
                if spec.get(field):
                    flags.append(flag)
            line = ",".join([cond, policy] + flags)
            convert_rule(mod, line, where, original=original)
            continue
        rtype = EGERN_RULE_TYPES.get(kind)
        if rtype is None:
            report.drop(where, f"Egern rule type {kind!r} does not exist "
                               "in Pipe", original)
            continue
        if not policy:
            report.drop(where, "rule without a policy", original)
            continue
        matches = spec.get("match")
        if matches is None:
            report.drop(where, "rule without a match value", original)
            continue
        if not isinstance(matches, list):
            matches = [matches]
        flags = []
        for field, flag in (("no_resolve", "no-resolve"),
                            ("extended_matching", "extended-matching"),
                            ("pre_matching", "pre-matching"),
                            ("include_children", "include-children")):
            if spec.get(field):
                flags.append(flag)
        known = {"match", "policy", "no_resolve", "extended_matching",
                 "pre_matching", "include_children", "update_interval",
                 "disabled", "type"}
        for field in spec:
            if field not in known:
                report.warn(where, f"rule field {field!r} not converted",
                            original)
        for match in matches:
            value = _egern_str(match)
            if "," in value and not value.startswith('"'):
                value = '"' + value.replace('"', '\\"') + '"'
            line = ",".join([rtype, value, policy] + flags)
            convert_rule(mod, line, where, original=original)


def _egern_unwrap(item, kinds):
    """{- kind: {...}} or flat dict -> (kind, spec)."""
    if isinstance(item, dict) and len(item) == 1:
        (kind, spec), = item.items()
        if str(kind).lower() in kinds and isinstance(spec, dict):
            return str(kind).lower(), spec
    return None, item


def _egern_url_rewrites(mod, items):
    report = mod.report
    if not isinstance(items, list):
        report.drop("url_rewrites", "not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"url_rewrites[{idx}]"
        original = repr(item)[:300]
        _, spec = _egern_unwrap(item, {"url_rewrite"})
        if not isinstance(spec, dict):
            report.drop(where, "url rewrite is not a mapping", original)
            continue
        if spec.get("disabled"):
            report.warn(where, "disabled in Egern; not converted",
                        original, level="info")
            continue
        match = spec.get("match")
        location = spec.get("location", spec.get("to"))
        if match is None or location is None:
            report.drop(where, "url rewrite needs match and location",
                        original)
            continue
        entry = {"match": mod.template_value(_egern_str(match), where=where),
                 "to": mod.template_value(_egern_str(location), where=where)}
        status = spec.get("status_code", spec.get("status", 0))
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = 0
            report.warn(where, "non-numeric status_code ignored", original)
        if status in (302, 307):
            entry["action"] = str(status)
        elif status not in (0, 200):
            report.drop(where, f"url rewrite status_code {status} is not "
                               "0/302/307", original)
            continue
        mod.urls.append(entry)
        report.count("url_rewrites")


def _egern_rewrites(mod, items):
    """Top-level Egern `rewrites`: [{match, actions: [redirect/respond]}].

    redirect{status, location} -> ctx.http urls (Pipe `to` replaces the
    matched part and supports $1 capture substitution, like Egern).
    respond{status, headers, body} -> replies, except a 302/307 whose
    only header is Location, which is a urls redirect. Capture refs in
    other reply headers/body cannot be expressed declaratively and are
    dropped with a report entry. Pipe runs urls before replies, so
    interleaved redirect/respond order is not preserved exactly; the
    patterns in practice are disjoint and a warning says so.
    """
    report = mod.report
    if not isinstance(items, list):
        report.drop("rewrites", "not a list", repr(items)[:200])
        return
    kinds = set()
    for idx, item in enumerate(items):
        where = f"rewrites[{idx}]"
        original = repr(item)[:300]
        if not isinstance(item, dict):
            report.drop(where, "rewrite is not a mapping", original)
            continue
        if item.get("disabled"):
            report.warn(where, "disabled in Egern; not converted",
                        original, level="info")
            continue
        match = item.get("match")
        actions = item.get("actions")
        if match is None or not isinstance(actions, list) or not actions:
            report.drop(where, "rewrite needs match and actions", original)
            continue
        match_js = mod.template_value(_egern_str(match), where=where)
        for aidx, action in enumerate(actions):
            awhere = f"{where}.actions[{aidx}]"
            if aidx > 0:
                report.drop(awhere, "only the first action of an Egern "
                                    "rewrite is converted; Pipe urls/"
                                    "replies take the first match",
                            repr(action)[:300])
                continue
            if not isinstance(action, dict) or len(action) != 1:
                report.drop(awhere, "action is not a single-key mapping",
                            repr(action)[:300])
                continue
            (verb, spec), = action.items()
            verb = str(verb).lower()
            if not isinstance(spec, dict):
                spec = {}
            status = spec.get("status", spec.get("status_code"))
            try:
                status = int(status) if status is not None else None
            except (TypeError, ValueError):
                status = None
                report.warn(awhere, "non-numeric status ignored",
                            repr(action)[:200])
            if verb == "redirect":
                location = spec.get("location", spec.get("to"))
                if location is None:
                    report.drop(awhere, "redirect without location",
                                repr(action)[:300])
                    continue
                if status not in (None, 302, 307):
                    report.drop(awhere, f"redirect status {status} is not "
                                        "302/307; Pipe urls cannot express "
                                        "it", repr(action)[:300])
                    continue
                entry = {"match": match_js,
                         "to": mod.template_value(_egern_str(location),
                                                  where=awhere)}
                if status:
                    entry["action"] = str(status)
                mod.urls.append(entry)
                kinds.add("urls")
                report.count("url_rewrites")
            elif verb in ("respond", "response", "reply"):
                headers = spec.get("headers") or {}
                if not isinstance(headers, dict):
                    headers = {}
                headers = {str(k): _egern_str(v)
                           for k, v in headers.items()}
                location = None
                for k in list(headers):
                    if k.lower() == "location":
                        location = headers.pop(k)
                body = spec.get("body", spec.get("data"))
                if status in (302, 307) and location is not None and \
                        not headers and body is None:
                    mod.urls.append({
                        "match": match_js,
                        "to": mod.template_value(location, where=awhere),
                        "action": str(status)})
                    kinds.add("urls")
                    report.count("url_rewrites")
                    continue
                if location is not None:
                    headers["Location"] = location
                capture = [v for v in headers.values()
                           if re.search(r"\$\d", v)]
                if capture or (isinstance(body, str)
                               and re.search(r"\$\d", body)):
                    report.drop(awhere, "respond headers/body use $n "
                                        "capture substitution, which "
                                        "Pipe replies do not support",
                                repr(action)[:300])
                    continue
                entry = {"match": match_js}
                if status is not None:
                    if not 200 <= status <= 999:
                        report.drop(awhere, f"respond status {status} is "
                                            "outside Pipe's 200-999",
                                    repr(action)[:300])
                        continue
                    entry["status"] = status
                if headers:
                    entry["headers"] = {
                        k: mod.template_value(v, where=awhere)
                        for k, v in headers.items()}
                if isinstance(body, (dict, list)):
                    entry["json"] = body
                elif body is not None:
                    entry["text"] = mod.template_value(
                        _egern_str(body), where=awhere)
                else:
                    entry["text"] = ""
                mod.replies.append(entry)
                kinds.add("replies")
                report.count("replies")
            elif verb in ("reject", "block"):
                mod.urls.append({"match": match_js, "action": "reject"})
                kinds.add("urls")
                report.count("url_rewrites")
            else:
                report.drop(awhere, f"unknown rewrite action {verb!r}",
                            repr(action)[:300])
    if kinds == {"urls", "replies"}:
        report.warn("rewrites", "redirect and respond rewrites were "
                                "converted to Pipe urls and replies; "
                                "Pipe tries urls before replies, so "
                                "interleaved order is not preserved "
                                "(patterns are normally disjoint)",
                    level="info")


def _egern_header_rewrites(mod, items):
    report = mod.report
    if not isinstance(items, list):
        report.drop("header_rewrites", "not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"header_rewrites[{idx}]"
        original = repr(item)[:300]
        kind, spec = _egern_unwrap(
            item, {"add", "replace", "delete", "del", "set", "edit",
                   "http_request", "http_response", "request", "response"})
        if not isinstance(spec, dict):
            report.drop(where, "header rewrite is not a mapping", original)
            continue
        if spec.get("disabled"):
            report.warn(where, "disabled in Egern; not converted",
                        original, level="info")
            continue
        direction = "request"
        verb = None
        if kind in ("http_request", "request"):
            direction = "request"
            verb = str(spec.get("type", spec.get("action", "add"))).lower()
        elif kind in ("http_response", "response"):
            direction = "response"
            verb = str(spec.get("type", spec.get("action", "add"))).lower()
        elif kind:
            verb = kind
            direction = str(spec.get("type", "request")).lower()
        else:
            direction = str(spec.get("type", "request")).lower()
            verb = str(spec.get("action", spec.get("mode", "add"))).lower()
        if direction in ("http_request", "http-request"):
            direction = "request"
        if direction in ("http_response", "http-response"):
            direction = "response"
        match, name = spec.get("match"), spec.get("name")
        if match is None or name is None:
            report.drop(where, "header rewrite needs match and name",
                        original)
            continue
        entry = {"match": mod.template_value(_egern_str(match), where=where)}
        if direction == "response":
            entry["on"] = "response"
        value = spec.get("value", "")
        if verb in ("delete", "del", "remove"):
            entry["remove"] = [_egern_str(name)]
        elif verb in ("add", "replace", "set"):
            entry[verb] = {_egern_str(name): mod.template_value(
                _egern_str(value), where=where)}
        elif verb in ("edit", "replace_regex", "replace-regex"):
            find = spec.get("find", value)
            replacement = spec.get("replace", spec.get("with", ""))
            entry["edit"] = [{"name": _egern_str(name),
                              "find": mod.template_value(_egern_str(find),
                                                         where=where),
                              "with": mod.template_value(
                                  _egern_str(replacement), where=where)}]
        else:
            report.drop(where, f"unknown header rewrite action {verb!r}",
                        original)
            continue
        mod.headers.append(entry)
        report.count("header_rewrites")


def _egern_body_rewrites(mod, items):
    report = mod.report
    if not isinstance(items, list):
        report.drop("body_rewrites", "not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"body_rewrites[{idx}]"
        original = repr(item)[:300]
        kind, spec = _egern_unwrap(
            item, {"request_regex", "response_regex", "request_jq",
                   "response_jq"})
        if not isinstance(spec, dict):
            report.drop(where, "body rewrite is not a mapping", original)
            continue
        if spec.get("disabled"):
            report.warn(where, "disabled in Egern; not converted",
                        original, level="info")
            continue
        if kind is None:
            direction = str(spec.get("type", "response")).lower()
            kind = ("request" if "request" in direction else "response") + \
                   ("_jq" if "filter" in spec or "jq" in spec else "_regex")
        match = spec.get("match")
        if match is None:
            report.drop(where, "body rewrite without match", original)
            continue
        entry = {"match": mod.template_value(_egern_str(match), where=where)}
        if kind.startswith("request"):
            entry["on"] = "request"
        if kind.endswith("_jq"):
            program = spec.get("filter", spec.get("jq"))
            if program is None:
                report.drop(where, "jq body rewrite without filter",
                            original)
                continue
            entry["jq"] = mod.template_value(_egern_str(program),
                                             where=where)
        else:
            find, replacement = spec.get("find"), spec.get("replace")
            if find is None or replacement is None:
                report.drop(where, "regex body rewrite needs find and "
                                   "replace", original)
                continue
            entry["replace"] = [{
                "find": mod.template_value(_egern_str(find), where=where),
                "with": mod.template_value(_egern_str(replacement),
                                           where=where)}]
        mod.bodies.append(entry)
        report.count("body_rewrites")


def _egern_map_locals(mod, items, base_dir=None):
    report = mod.report
    if not isinstance(items, list):
        report.drop("map_locals", "not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"map_locals[{idx}]"
        original = repr(item)[:300]
        _, spec = _egern_unwrap(item, {"map_local"})
        if not isinstance(spec, dict):
            report.drop(where, "map local is not a mapping", original)
            continue
        if spec.get("disabled"):
            report.warn(where, "disabled in Egern; not converted",
                        original, level="info")
            continue
        match = spec.get("match")
        if match is None:
            report.drop(where, "map local without match", original)
            continue
        entry = {"match": mod.template_value(_egern_str(match), where=where)}
        status = spec.get("status_code", spec.get("status"))
        if status is not None:
            try:
                entry["status"] = int(status)
            except (TypeError, ValueError):
                report.warn(where, "non-numeric status ignored", original)
        headers = spec.get("headers")
        if isinstance(headers, dict) and headers:
            entry["headers"] = {str(k): _egern_str(v)
                                for k, v in headers.items()}
        body = spec.get("body", spec.get("data"))
        if isinstance(body, (dict, list)):
            entry["json"] = body
        elif body is not None:
            entry["text"] = mod.template_value(_egern_str(body), where=where)
        elif spec.get("url"):
            entry["url"] = _egern_str(spec["url"])
        elif spec.get("file"):
            path = _egern_str(spec["file"])
            if base_dir and os.path.isfile(os.path.join(base_dir, path)):
                blob = open(os.path.join(base_dir, path), "rb").read()
                try:
                    entry["text"] = blob.decode("utf-8")
                except UnicodeDecodeError:
                    entry["base64"] = base64.b64encode(blob).decode()
            else:
                report.drop(where, f"map local file {path!r} is not beside "
                                   "the module", original)
                continue
        else:
            entry["text"] = ""
        mod.replies.append(entry)
        report.count("replies")


def _egern_scriptings(mod, items, module_env=None):
    report = mod.report
    if not isinstance(items, list):
        report.drop("scriptings", "not a list", repr(items)[:200])
        return
    for idx, item in enumerate(items):
        where = f"scriptings[{idx}]"
        original = repr(item)[:300]
        kind, spec = _egern_unwrap(
            item, {"http_request", "http_response", "schedule", "generic",
                   "network"})
        if kind is None and isinstance(item, dict):
            kind = str(item.get("type", "")).lower()
            spec = item
        if not isinstance(spec, dict) or kind not in (
                "http_request", "http_response", "schedule", "generic",
                "network"):
            report.drop(where, f"unknown scripting type {kind!r}", original)
            continue
        if spec.get("disabled"):
            report.warn(where, "scripting disabled in Egern; not converted",
                        original, level="info")
            continue
        name = _egern_str(spec.get("name") or f"script {idx + 1}")
        script_url = spec.get("script_url", spec.get("script_path"))
        if not script_url:
            report.drop(where, "scripting without script_url", original)
            continue
        script = _script_source(mod, _egern_str(script_url), name, "egern")
        env = {}
        if isinstance(spec.get("env"), dict):
            env.update(spec["env"])
        if module_env:
            env.update(module_env)
        # Egern _compat.$argument / _compat.$<global> env entries feed
        # Surge-style scripts: the value is a template whose {{{arg}}}
        # placeholders are substituted before the script sees $argument.
        compat_argument = None
        compat_globals = {}
        for env_key in list(env):
            if str(env_key).startswith("_compat."):
                target = str(env_key)[len("_compat."):]
                value = env.pop(env_key)
                if target == "$argument":
                    compat_argument = _egern_str(value)
                elif re.fullmatch(r"\$[A-Za-z_]\w*", target):
                    compat_globals[target] = value
                else:
                    report.warn(where, f"env key {env_key!r} is not a "
                                       "$global; left out", original)
        env = {str(k): _egern_env_value(mod, v, where)
               for k, v in env.items()}
        for env_key in list(env):
            setting = mod.settings.by_original.get(f"env:{env_key}")
            if setting is not None:
                env[env_key] = RawJS(
                    f"String(pipe.settings.{setting.key})")
        timeout = spec.get("timeout")
        timeout_value, timeout_template = None, None
        if timeout is not None:
            if isinstance(timeout, (int, float)):
                timeout_value = float(timeout)
            elif isinstance(timeout, str) and mod.targs(timeout):
                timeout_template = timeout
            else:
                try:
                    timeout_value = float(timeout)
                except (TypeError, ValueError):
                    report.warn(where, "non-numeric timeout ignored",
                                original)
        known = {"name", "match", "script_url", "script_path", "env",
                 "update_interval", "max_size", "timeout", "body_required",
                 "binary_body", "disabled", "cron", "type"}
        for field in spec:
            if field not in known:
                report.warn(where, f"scripting field {field!r} not "
                                   "converted", original)
        if kind in ("http_request", "http_response"):
            match = spec.get("match")
            if match is None:
                report.drop(where, "http scripting without match", original)
                continue
            requires = bool(spec.get("body_required", False))
            binary = bool(spec.get("binary_body", False))
            max_bytes = None
            if spec.get("max_size") is not None:
                try:
                    ms = int(spec["max_size"])
                    if ms <= 0:
                        max_bytes = 8388608
                        report.warn(where, "max_size 0 (unlimited) becomes "
                                           "maxBytes 8388608, Pipe's "
                                           "iPhone limit", original,
                                    level="info")
                    else:
                        max_bytes = min(ms, 8388608)
                        if ms > 8388608:
                            report.warn(where, "max_size above 8 MiB capped "
                                               "at 8388608", original)
                except (TypeError, ValueError):
                    pass
            reg = add_http_handler(
                mod, name,
                "request" if kind == "http_request" else "response",
                _egern_str(match), script, where, original,
                timeout=timeout_value,
                read=("bytes" if binary else "text") if requires else None,
                body_none=not requires, max_bytes=max_bytes, env=env,
                dialect="egern", compat_argument=compat_argument,
                compat_globals=compat_globals)
            if timeout_template:
                reg.timeout_template = timeout_template
        elif kind == "schedule":
            cron = spec.get("cron")
            if cron is None:
                report.drop(where, "schedule scripting without cron",
                            original)
                continue
            reg = HandlerReg(unique_reg_name(mod, name), "cron", script,
                             cron=_egern_str(cron), timeout=timeout_value,
                             env=env, dialect="egern", where=where,
                             original=original,
                             compat_argument=compat_argument,
                             compat_globals=compat_globals)
            if timeout_template:
                reg.timeout_template = timeout_template
            mod.handlers.append(reg)
            report.count("handlers")
        elif kind == "network":
            reg = HandlerReg(unique_reg_name(mod, name), "event", script,
                             event="network-changed",
                             timeout=timeout_value, env=env,
                             dialect="egern", where=where, original=original,
                             compat_argument=compat_argument,
                             compat_globals=compat_globals)
            if timeout_template:
                reg.timeout_template = timeout_template
            mod.handlers.append(reg)
            report.count("handlers")
        else:  # generic
            reg = HandlerReg(unique_reg_name(mod, name), "run", script,
                             timeout=timeout_value, env=env,
                             dialect="egern", where=where, original=original,
                             compat_argument=compat_argument,
                             compat_globals=compat_globals)
            if timeout_template:
                reg.timeout_template = timeout_template
            mod.handlers.append(reg)
            report.count("handlers")


def _egern_mitm(mod, spec):
    report = mod.report
    if not isinstance(spec, dict):
        report.drop("mitm", "mitm is not a mapping", repr(spec)[:200])
        return
    if spec.get("enabled") is False:
        report.warn("mitm", "MITM disabled in Egern; hostnames are still "
                            "converted as decrypt hosts", level="info")
    hostnames = spec.get("hostnames", [])
    includes, excludes = [], []
    if isinstance(hostnames, dict):
        includes = hostnames.get("includes", []) or []
        excludes = hostnames.get("excludes", []) or []
    elif isinstance(hostnames, list):
        includes = hostnames
    for host in excludes:
        mod.add_decrypt_host("-" + _egern_str(host).lstrip("-"))
    for host in includes:
        host = _egern_str(host)
        if mod.targs(host):
            report.warn("mitm", "decrypt host from a setting cannot be "
                                "listed statically; skipped", host,
                        level="error")
            continue
        mod.add_decrypt_host(host)
    report.count("mitm_hosts", len(includes) + len(excludes))
    for key, value in spec.items():
        low = str(key).lower()
        if low in ("hostnames", "enabled"):
            continue
        if low in ("h2", "http2"):
            mod.decrypt_http2 = bool(value)
            report.count("mitm")
        elif low in ("skip_server_cert_verify", "skip-cert-verify",
                     "skip_server_certificate_verify"):
            if value:
                report.warn("mitm", "skip-server-cert-verify is not set "
                                    "by the converter: it disables "
                                    "certificate checks for every "
                                    "decrypted host", level="error")
        elif low in ("ca_p12", "ca_passphrase", "ca", "certificates"):
            # Never echo the value: it may be a passphrase.
            report.drop("mitm", f"{key}: a sub-module cannot set the "
                                "decryption CA or certificates", str(key))
        else:
            report.drop("mitm", f"unknown mitm field {key!r}", str(key))


def _egern_dns(mod, spec):
    report = mod.report
    if not isinstance(spec, dict):
        report.drop("dns", "dns is not a mapping", repr(spec)[:200])
        return
    for key, value in spec.items():
        low = str(key).lower()
        if low == "bootstrap" and isinstance(value, list):
            mod.dns_obj.setdefault("bootstrap", []).extend(
                _egern_str(v) for v in value)
            report.count("dns")
        elif low == "upstreams" and isinstance(value, dict):
            servers = []
            for group, entries in value.items():
                if isinstance(entries, list):
                    servers.extend(_egern_str(e) for e in entries)
                elif entries:
                    servers.append(_egern_str(entries))
            if len(value) > 1:
                report.warn("dns", "several upstream groups flattened into "
                                   "one server list; forward rules decide "
                                   "grouping in Egern", repr(list(value)))
            mod.dns_obj.setdefault("servers", []).extend(servers)
            report.count("dns")
        elif low == "hosts" and isinstance(value, dict):
            for name, target in value.items():
                target = _egern_str(target)
                if re.fullmatch(r"[0-9a-fA-F:.]+", target) and \
                        re.search(r"\d", target):
                    mod.hosts.append({"name": str(name),
                                      "address": target})
                else:
                    mod.hosts.append({"name": str(name), "alias": target})
                report.count("hosts")
        elif low == "block_ips" and isinstance(value, list):
            for ip in value:
                ip = _egern_str(ip)
                cidr = ip if "/" in ip else ip + ("/128" if ":" in ip
                                                  else "/32")
                convert_rule(mod, f"IP-CIDR,{cidr},REJECT,no-resolve",
                             "dns.block_ips", original=ip)
            report.warn("dns", "block_ips converted to REJECT rules",
                        level="info")
        elif low == "forward":
            report.drop("dns", "dns forward rules (per-domain upstream "
                               "selection) are not converted",
                        repr(value)[:300])
        else:
            report.drop("dns", f"dns field {key!r} not converted",
                        str(key))


def parse_egern(mod, text, base_dir=None):
    report = mod.report
    data = _yaml_load(text)

    # Preferred setting keys from env mappings: env key -> {{{argument}}}.
    preferred = {}
    scriptings = data.get("scriptings") or []
    if isinstance(scriptings, list):
        for item in scriptings:
            _, spec = _egern_unwrap(
                item, {"http_request", "http_response", "schedule",
                       "generic", "network"})
            if isinstance(spec, dict) and isinstance(spec.get("env"), dict):
                for env_key, env_val in spec["env"].items():
                    if isinstance(env_val, str):
                        name = _placeholder_name(mod, env_val)
                        if name and re.fullmatch(
                                r"[A-Za-z_$][A-Za-z0-9_$]*", str(env_key)):
                            preferred.setdefault(name, str(env_key))

    compat = data.get("compat_arguments") or {}
    if not isinstance(compat, dict):
        report.drop("compat_arguments", "not a mapping", repr(compat)[:200])
        compat = {}
    schema = data.get("compat_arguments_schema") or {}
    if not isinstance(schema, dict):
        schema = {}
    for name, default in compat.items():
        name = str(name)
        sch = schema.get(name) or {}
        if not isinstance(sch, dict):
            sch = {}
        title = sch.get("name") or (name if name != preferred.get(name)
                                    else None)
        desc = sch.get("description") or sch.get("desc")
        if "default_value" in sch and default is None:
            default = sch["default_value"]
        options = sch.get("options")
        if isinstance(options, list) and \
                [str(o).lower() for o in options] == ["true", "false"]:
            mod.settings.add(name, "switch",
                             _egern_str(default).lower() == "true",
                             title=title, desc=desc,
                             preferred_key=preferred.get(name))
        elif isinstance(options, list) and options:
            mod.settings.add(name, "choice", _egern_str(default),
                             title=title, desc=desc,
                             options=[_egern_str(o) for o in options],
                             preferred_key=preferred.get(name))
        elif isinstance(default, bool):
            mod.settings.add(name, "switch", default, title=title,
                             desc=desc, preferred_key=preferred.get(name))
        elif isinstance(default, (int, float)):
            mod.settings.add(name, "number", default, title=title,
                             desc=desc, preferred_key=preferred.get(name))
        else:
            mod.settings.add(name, "text", _egern_str(default), title=title,
                             desc=desc, preferred_key=preferred.get(name))
        report.count("arguments")
    for name, sch in schema.items():
        if str(name) not in compat and isinstance(sch, dict):
            report.warn("compat_arguments_schema",
                        f"schema for undeclared argument {name!r} ignored",
                        str(name), level="info")

    env_schema = data.get("env_schema") or {}
    mod.egern_env_schema = env_schema if isinstance(env_schema, dict) else {}
    for env_key, sch in mod.egern_env_schema.items():
        if not isinstance(sch, dict):
            sch = {}
        options = sch.get("options")
        default = sch.get("default_value", "")
        if isinstance(options, list) and \
                [str(o).lower() for o in options] == ["true", "false"]:
            mod.settings.add(f"env:{env_key}", "switch",
                             _egern_str(default).lower() == "true",
                             title=sch.get("name") or str(env_key),
                             desc=sch.get("description"),
                             preferred_key=str(env_key))
        elif isinstance(options, list) and options:
            mod.settings.add(f"env:{env_key}", "choice",
                             _egern_str(default),
                             title=sch.get("name") or str(env_key),
                             desc=sch.get("description"),
                             options=[_egern_str(o) for o in options],
                             preferred_key=str(env_key))
        else:
            mod.settings.add(f"env:{env_key}", "text", _egern_str(default),
                             title=sch.get("name") or str(env_key),
                             desc=sch.get("description"),
                             preferred_key=str(env_key))
        report.count("arguments")

    module_env = data.get("env") if isinstance(data.get("env"), dict) \
        else None
    if module_env:
        report.warn("env", "module-level env applied to every scripting",
                    level="info")

    handled = {"name", "description", "desc", "author", "homepage",
               "manual", "icon", "open_url", "category", "tag", "version",
               "compat_arguments", "compat_arguments_schema",
               "compat_arguments_desc", "env_schema", "env", "dns",
               "rules", "rewrites", "url_rewrites", "header_rewrites",
               "body_rewrites",
               "map_locals", "scriptings", "mitm", "http_captures",
               "widgets", "bypass_tunnel_proxy", "real_ip_domains"}
    if data.get("name"):
        mod.meta["name"] = _egern_str(data["name"])
    if data.get("description") or data.get("desc"):
        mod.meta["desc"] = _egern_str(data.get("description")
                                      or data.get("desc"))
    if data.get("author"):
        mod.meta["author"] = _egern_str(data["author"])
    if data.get("homepage"):
        mod.meta["homepage"] = _egern_str(data["homepage"])
    elif data.get("manual"):
        mod.meta["homepage"] = _egern_str(data["manual"])
    if data.get("icon"):
        icon = _egern_str(data["icon"])
        if re.match(r"https?://", icon):
            mod.meta["icon"] = icon
        else:
            report.warn("icon", f"icon {icon!r} is an SF Symbol name, not "
                                "a URL; Pipe meta.icon expects a URL, so "
                                "it was left out", icon, level="info")
    if data.get("open_url"):
        mod.meta["openUrl"] = _egern_str(data["open_url"])
    if data.get("category") or data.get("tag"):
        mod.meta["category"] = _egern_str(data.get("category")
                                          or data.get("tag"))
    if data.get("compat_arguments_desc"):
        mod.arguments_desc = _egern_str(data["compat_arguments_desc"])

    if data.get("dns") is not None:
        _egern_dns(mod, data["dns"])
    if data.get("rules") is not None:
        _egern_rules(mod, data["rules"])
    if data.get("rewrites") is not None:
        _egern_rewrites(mod, data["rewrites"])
    if data.get("url_rewrites") is not None:
        _egern_url_rewrites(mod, data["url_rewrites"])
    if data.get("header_rewrites") is not None:
        _egern_header_rewrites(mod, data["header_rewrites"])
    if data.get("body_rewrites") is not None:
        _egern_body_rewrites(mod, data["body_rewrites"])
    if data.get("map_locals") is not None:
        _egern_map_locals(mod, data["map_locals"], base_dir)
    if data.get("scriptings") is not None:
        _egern_scriptings(mod, data["scriptings"], module_env)
    if data.get("mitm") is not None:
        _egern_mitm(mod, data["mitm"])
    if data.get("http_captures"):
        captures = data["http_captures"]
        if isinstance(captures, list):
            for host in captures:
                mod.add_decrypt_host(_egern_str(host))
            mod.allow.add("captured")
            report.warn("http_captures",
                        "capture hostnames converted to decrypt hosts "
                        "with the 'captured' permission; Pipe will "
                        "decrypt and record those hosts",
                        repr(captures)[:200])
            report.count("mitm_hosts", len(captures))
    if data.get("bypass_tunnel_proxy"):
        items = data["bypass_tunnel_proxy"]
        if isinstance(items, list):
            _set_nested(mod.set_obj, "tunnel.exclude",
                        [_egern_str(i) for i in items])
            report.count("general")
    if data.get("real_ip_domains"):
        items = data["real_ip_domains"]
        if isinstance(items, list):
            mod.dns_obj.setdefault("realIp", []).extend(
                _egern_str(i) for i in items)
            report.count("dns")
    if data.get("widgets"):
        widgets = data["widgets"]
        if isinstance(widgets, list):
            for idx, widget in enumerate(widgets):
                where = f"widgets[{idx}]"
                if not isinstance(widget, dict):
                    report.drop(where, "widget is not a mapping",
                                repr(widget)[:200])
                    continue
                wname = _egern_str(widget.get("name") or f"widget {idx+1}")
                script_name = _egern_str(widget.get("script_name")
                                         or wname)
                reg = next((h for h in mod.handlers if h.type == "run"
                            and h.dialect == "egern"
                            and (h.name == script_name or
                                 h.name.startswith(script_name + " "))),
                           None)
                if reg is None:
                    report.drop(where, f"widget {wname!r} has no generic "
                                       "scripting to render it; Pipe "
                                       "panels need a run handler",
                                repr(widget)[:200])
                    continue
                if widget.get("env"):
                    report.warn(where, "widget env differs from the "
                                       "scripting env; Pipe panels "
                                       "cannot pass per-panel env, so the "
                                       "scripting env is used",
                                repr(widget)[:200])
                mod.panels.append({"name": wname, "title": wname,
                                   "_script_name": reg.name})
                report.count("panels")
                report.warn(where, "Egern widget converted to a Pipe "
                                   "panel; the widget DSL return value "
                                   "becomes panel text/rows",
                            repr(widget)[:200], level="info")
    for key in data:
        if key not in handled:
            # Do not echo values: profile fields may hold secrets.
            report.drop(str(key), "top-level Egern field with no Pipe "
                                  "sub-module counterpart (proxies, "
                                  "policy groups, ports and profile "
                                  "settings belong to the top-level "
                                  "module)", str(key))


# --------------------------------------------------------------------------
# Script fetching, connects/allow inference, final checks
# --------------------------------------------------------------------------

def fetch_text(url, timeout=30):
    req = urllib.request.Request(
        url, headers={"User-Agent": "convert_to_rkmod.py (Reka module converter)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def finalize_scripts(mod, base_dir=None, fetch=True):
    report = mod.report
    for script in mod.scripts:
        label = script.url or getattr(script, "local_path", None) \
            or script.name_hint
        if script.code is None:
            if getattr(script, "local_path", None) and base_dir:
                path = os.path.join(base_dir, script.local_path)
                if os.path.isfile(path):
                    script.code = open(path, encoding="utf-8",
                                       errors="replace").read()
                    script.embedded = True
                else:
                    script.fetch_error = f"local file not found: {script.local_path}"
            elif script.url and fetch:
                try:
                    script.code = fetch_text(script.url)
                    script.embedded = True
                except Exception as exc:  # noqa: BLE001 - report, don't crash
                    script.fetch_error = f"download failed: {exc}"
            elif script.url:
                script.fetch_error = "--no-fetch-scripts"
        size = len(script.code.encode()) if script.code else 0
        entry = {
            "name": script.name_hint, "source": label,
            "embedded": bool(script.embedded and script.code is not None),
            "bytes": size}
        report.data["scripts"].append(entry)
        script.report_entry = entry
        if not script.embedded or script.code is None:
            report.warn("script", f"script source not embedded ({label}): "
                                  f"{script.fetch_error}; its handler "
                                  "does nothing", label, level="error")
            continue
        if size > 500_000:
            report.warn("script", f"script is {size} bytes; Pipe handlers "
                                  "share an 8 MiB compile budget and "
                                  "about 500 KB of code fits — this may "
                                  "fail to compile", label, level="error")
        _scan_script(mod, script)
        if getattr(script, "style", None):
            script.report_entry["style"] = script.style


def _scan_script(mod, script):
    code = script.code or ""
    label = script.url or script.name_hint
    # Script style: Egern ctx scripts default-export a function;
    # Surge/Loon-style scripts use $request/$response/$done globals
    # (common in Egern modules via _compat.$argument). The latter run
    # through the Surge/Loon compatibility shim.
    if re.search(r"^\s*export\s+default\s+", code, re.M):
        script.style = "egern"
    elif re.search(r"\$(?:done|request|response|argument|"
                   r"persistentStore|notification|httpClient)\b", code):
        script.style = "compat"
        if "egern" in getattr(script, "dialects", set()):
            mod.report.warn(
                "script", f"{label} is a Surge-style script (no Egern "
                          "default export); it runs through the "
                          "compatibility shim with $request/$response/"
                          "$done/$argument globals", label, level="info")
    elif "egern" in getattr(script, "dialects", set()):
        script.style = "egern"
        mod.report.warn("script", f"{label} has no Egern default export "
                                  "and no Surge-style globals; its "
                                  "handler may do nothing", label,
                        level="error")
    # Hosts the script itself contacts -> connects.
    for m in re.finditer(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(?:[/\"'`\s]|$)",
                         code):
        host = m.group(1).lower()
        if host in ("localhost",) or re.match(
                r"(?:127\.|192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.)",
                host):
            mod.allow.add("local-network")
            if host != "localhost":
                mod.connects.add(host)
            continue
        if "." in host:
            mod.connects.add(host)
    if re.search(r"\$(?:httpClient|task)\b|ctx\.http|fetch\s*\(", code) and \
            not mod.connects:
        mod.report.warn("script", f"{label} makes HTTP requests but no "
                                  "literal host was found; connects may "
                                  "be incomplete and fetches to unlisted "
                                  "hosts will be refused", label)
    # Permissions the script needs.
    if re.search(r"wifi|ssid", code, re.I) and \
            re.search(r"\$network|\$loon|ctx\.device|pipe\.network", code):
        mod.allow.add("wifi-name")
    if re.search(r"setSelectGroupPolicy|setSelectPolicy|setOutboundMode|"
                 r"setRunningModel|getSelectedPolicy|getSelectPolicy|"
                 r"setSelectedPolicy", code):
        mod.allow.add("routing")
    if re.search(r"\$httpAPI|pipe\.api", code):
        mod.report.warn("script", f"{label} uses the internal HTTP API; "
                                  "the matching Pipe allow words depend "
                                  "on the operations it calls and were "
                                  "not guessed", label)
    if re.search(r"policy-descriptor|policyDescriptor", code):
        mod.report.warn("script", f"{label} uses policy-descriptor, "
                                  "which the shim does not map; those "
                                  "fetches use the default policy", label)
    if re.search(r"insecure\s*:\s*true|skipTlsVerify|skip-tls-verify",
                 code):
        mod.report.warn("script", f"{label} asks to skip certificate "
                                  "checks; Pipe fetch always verifies",
                        label)
    if re.search(r"Env\s*\(|new Env|\$loon|loon_version", code) and \
            re.search(r"isLoon|isSurge|isQuanX|isQX", code):
        mod.report.warn("script", f"{label} branches on the host app "
                                  "(Env.js style); the shim presents "
                                  "Surge/Loon globals, so check which "
                                  "branch it takes", label, level="info")
    if re.search(r"\beval\s*\(|new\s+Function\s*\(", code):
        mod.report.warn("script", f"{label} uses eval/new Function, which "
                                  "Pipe refuses; that part will throw",
                        label, level="error")
    if re.search(r"import\s*\(", code):
        mod.report.warn("script", f"{label} uses dynamic import(), which "
                                  "Pipe refuses", label, level="error")
    if re.search(r"CryptoJS|require\s*\(\s*[\"']crypto", code):
        mod.report.warn("script", f"{label} references CryptoJS/crypto "
                                  "package; Pipe provides crypto.subtle "
                                  "only, so those calls will fail unless "
                                  "the script bundles its own copy", label)


def finalize_module(mod):
    """Cross-checks after parsing: decrypt hosts for rewrites, settings
    report refresh, counts."""
    report = mod.report
    # HTTPS rewrites/replies need decrypt hosts. Add literal hosts named
    # by the patterns when the module did not list them.
    rewrite_entries = mod.urls + mod.headers + mod.bodies + mod.replies
    for entry in rewrite_entries:
        match = entry.get("match")
        if isinstance(match, str) and ("https" in match or "wss" in match):
            for host in hosts_from_regex(match):
                if host not in mod.decrypt_hosts and \
                        f"-{host}" not in mod.decrypt_hosts:
                    mod.add_decrypt_host(host)
                    report.warn("decrypt", f"added {host} to decrypt hosts "
                                           "because an HTTPS rewrite names "
                                           "it", match, level="info")
    # Handler url hosts decrypt themselves; nothing needed.
    # Cross-reference checks: HANDLER rules, dns hosts, duplicate names.
    handler_names = [h.name for h in mod.handlers]
    for name in sorted(set(handler_names)):
        if handler_names.count(name) > 1:
            report.warn("handlers", f"duplicate handler name {name!r}; "
                                    "Pipe registration names must be "
                                    "unique", name, level="error")
    rule_handlers = {h.name for h in mod.handlers if h.type == "rule"}
    dns_handlers = {h.name for h in mod.handlers if h.type == "dns"}
    for item in mod.rules:
        obj = item.get("object") or {}
        match = obj.get("match")
        if isinstance(match, str) and match.startswith("HANDLER,"):
            ref = match[len("HANDLER,"):]
            if ref not in rule_handlers:
                report.warn("rules", f"rule references script {ref!r} "
                                     "but no rule handler with that name "
                                     "was converted", match, level="error")
        rule = item.get("rule")
        if isinstance(rule, str) and rule.startswith("HANDLER,"):
            ref = split_rule_fields(rule)[1] if len(
                split_rule_fields(rule)) > 1 else ""
            if ref not in rule_handlers:
                report.warn("rules", f"rule references script {ref!r} "
                                     "but no rule handler with that name "
                                     "was converted", rule, level="error")
    for host in mod.hosts:
        ref = host.get("_dns_script")
        if ref and ref not in dns_handlers:
            report.warn("hosts", f"host {host.get('name')!r} references "
                                 f"dns script {ref!r} but no dns handler "
                                 "with that name was converted",
                        str(host), level="error")
    report.data["name"] = mod.meta.get("name")
    report.data["decrypt_hosts"] = list(mod.decrypt_hosts)
    report.data["connects"] = sorted(mod.connects)
    mod.settings.refresh_report()
    # Arguments description -> append to settings desc where empty? Keep
    # as a module-level note in the report instead.
    if getattr(mod, "arguments_desc", None):
        report.data["arguments_desc"] = mod.arguments_desc



# --------------------------------------------------------------------------
# .rkmod emission
# --------------------------------------------------------------------------

class BlockStr(str):
    """A string to emit as a YAML block scalar (script code)."""


class FlowList(list):
    """A list to emit in YAML flow style [a, b]."""


_YAML_PLAIN_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9 _.\-/+@()']*$")
_YAML_RESERVED = {"true", "false", "null", "yes", "no", "on", "off", "~"}


def _yaml_scalar(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return repr(value)
    text = str(value)
    if (text and _YAML_PLAIN_RE.match(text)
            and text.lower() not in _YAML_RESERVED
            and not re.fullmatch(r"-?\d+(\.\d+)?", text)
            and "  " not in text and not text.endswith(" ")):
        return text
    return json.dumps(text, ensure_ascii=False)


def _yaml_lines(value, indent):
    """YAML lines for a value at the given indent (no leading key)."""
    pad = "  " * indent
    if isinstance(value, BlockStr):
        lines = ["|"]
        for line in str(value).rstrip("\n").split("\n"):
            lines.append(pad + "  " + line if line else "")
        return lines
    if isinstance(value, FlowList):
        return ["[" + ", ".join(_yaml_scalar(v) for v in value) + "]"]
    if isinstance(value, dict):
        if not value:
            return ["{}"]
        lines = []
        for key, val in value.items():
            sub = _yaml_lines(val, indent + 1)
            if len(sub) == 1 and not isinstance(val, (dict, list)) \
                    or (len(sub) == 1 and isinstance(val, FlowList)):
                lines.append(f"{pad}{_yaml_scalar(key)}: {sub[0]}")
            elif isinstance(val, BlockStr):
                lines.append(f"{pad}{_yaml_scalar(key)}: |")
                lines.extend(sub[1:])
            elif isinstance(val, dict) and val:
                lines.append(f"{pad}{_yaml_scalar(key)}:")
                lines.extend(sub)
            elif isinstance(val, list) and val:
                lines.append(f"{pad}{_yaml_scalar(key)}:")
                lines.extend(sub)
            else:
                lines.append(f"{pad}{_yaml_scalar(key)}: {sub[0]}")
        return lines
    if isinstance(value, list):
        if not value:
            return ["[]"]
        lines = []
        for item in value:
            if isinstance(item, str) and item.startswith("\x00comment\x00"):
                lines.append(pad + "# " + item[len("\x00comment\x00"):])
                continue
            sub = _yaml_lines(item, indent + 1)
            if isinstance(item, dict) and item:
                lines.append(pad + "- " + sub[0].strip())
                lines.extend(sub[1:])
            elif isinstance(item, list) and item:
                lines.append(pad + "-")
                lines.extend(sub)
            else:
                lines.append(pad + "- " + sub[0])
        return lines
    return [_yaml_scalar(value)]


def _slug(text, fallback="item"):
    slug = re.sub(r"[^A-Za-z0-9]+", "-", str(text)).strip("-").lower()
    return slug or fallback


def _template_to_reka(mod, text):
    """Module argument placeholders -> Reka {{arg.<key>}} interpolation."""
    if not isinstance(text, str):
        return text
    parts = template_parts(text, mod.brace_style, mod.known_args())
    if all(kind == "lit" for kind, _ in parts):
        return text
    out = []
    for kind, val in parts:
        if kind == "lit":
            out.append(val)
        else:
            setting = mod.settings.ensure(val)
            out.append("{{arg." + setting.key + "}}")
    return "".join(out)


def _rawjs_to_template(mod, code):
    """Reverse the parser's template_js expressions back to {{arg.x}} text.

    Handles string literals, ctx/pipe.settings.<key> references (optionally
    wrapped in String(...)) joined with +. Returns None when the expression
    is anything else.
    """
    parts, buf, depth, quote = [], [], 0, None
    i = 0
    while i < len(code):
        c = code[i]
        if quote:
            buf.append(c)
            if c == "\\" and i + 1 < len(code):
                buf.append(code[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'`":
            quote = c
            buf.append(c)
        elif c == "(":
            depth += 1
            buf.append(c)
        elif c == ")":
            depth -= 1
            buf.append(c)
        elif c == "+" and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf).strip())
    out = []
    for part in parts:
        m = re.fullmatch(
            r"(?:String\()?(?:ctx|pipe)\.settings\.([A-Za-z_$][\w$]*)\)?",
            part)
        if m:
            out.append("{{arg." + m.group(1) + "}}")
            continue
        if len(part) >= 2 and part[0] == '"' and part[-1] == '"':
            try:
                out.append(json.loads(part))
                continue
            except ValueError:
                return None
        return None
    return "".join(out)


def _value_to_reka(mod, value, where=""):
    if isinstance(value, RawJS):
        text = _rawjs_to_template(mod, value.code)
        if text is None:
            mod.report.warn(where or "value",
                            "template expression could not be turned "
                            f"back into {{{{arg.…}}}} form: {value.code[:120]}")
            return value.code
        return text
    if isinstance(value, str):
        return _template_to_reka(mod, value)
    if isinstance(value, dict):
        return {str(k): _value_to_reka(mod, v, where)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_value_to_reka(mod, v, where) for v in value]
    return value


def _enable_expr(mod, enable):
    """Parser _enable (arg, expected) / list thereof -> $arg expression."""
    if isinstance(enable, (list, tuple)) and enable and \
            isinstance(enable[0], (list, tuple)):
        return " && ".join(_enable_expr(mod, item) for item in enable)
    arg, expected = enable
    key = mod.settings.ensure(arg).key
    if expected is None or expected is True:
        return f"$arg.{key}"
    if expected is False:
        return f"!$arg.{key}"
    if isinstance(expected, str) and re.fullmatch(r"[\w.-]+", expected):
        return f"$arg.{key} == {expected}"
    return f"$arg.{key} == {json.dumps(expected, ensure_ascii=False)}"


_REKA_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
    "DOMAIN-PATTERN", "GEOSITE", "IP-CIDR", "GEOIP", "IP-ASN",
    "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "NETWORK", "NETWORK-SCENE",
    "PROCESS-NAME", "PROCESS-PATH", "PROCESS-PATH-WILDCARD",
    "PROCESS-NAME-WILDCARD", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
    "RULE-SET", "SUB-RULE", "AND", "OR", "NOT", "MATCH", "PROTOCOL",
    "URL-REGEX", "USER-AGENT", "IN-TYPE", "IN-NAME", "IN-PORT", "UID",
}
_RULE_TYPE_TO_REKA = {
    "DEST-PORT": "DST-PORT",
    "DOMAIN-WILDCARD": "DOMAIN-PATTERN",
    "SRC-IP": "SRC-IP-CIDR",
}
_BUILTIN_POLICIES = {
    "DIRECT": "direct", "REJECT": "reject", "REJECT-DROP": "reject-drop",
    "PASS": "pass",
}


def _policy_to_reka(mod, policy):
    text = str(policy).strip()
    if text.upper() in _BUILTIN_POLICIES:
        return _BUILTIN_POLICIES[text.upper()]
    return _template_to_reka(mod, text)


def _rule_flags_to_reka(mod, flags, counters):
    kept = []
    for flag in flags:
        low = flag.lower()
        if low in ("no-resolve", "pre-matching"):
            kept.append(low)
        elif low in ("extended-matching", "include-children"):
            counters[low] = counters.get(low, 0) + 1
        elif low:
            counters["unknown-flag:" + low] = \
                counters.get("unknown-flag:" + low, 0) + 1
    return kept


def _condition_to_reka(mod, text, counters):
    """Rewrite rule types/flags inside a logical-rule condition text."""
    def fix(m):
        rtype = _RULE_TYPE_TO_REKA.get(m.group(1), m.group(1))
        return "(" + rtype + ","
    text = re.sub(r"\(([A-Z][A-Z0-9-]*),", fix, text)
    for flag in ("extended-matching", "include-children"):
        n = text.count("," + flag)
        if n:
            counters[flag] = counters.get(flag, 0) + n
            text = text.replace("," + flag, "")
    return text


def _rule_to_reka(mod, item, counters):
    """One parser rule item -> Reka rule string/dict, or None to skip."""
    report = mod.report
    if "comment" in item:
        return "\x00comment\x00" + str(item["comment"])
    if "object" in item:
        obj = item["object"]
        match = _value_to_reka(mod, obj.get("match", ""), "rules")
        policy = obj.get("policy")
        if isinstance(policy, RawJS):
            text = _rawjs_to_template(mod, policy.code)
            m = re.fullmatch(r"\{\{arg\.([\w$]+)\}\}", text or "")
            policy = f"$arg.{m.group(1)}" if m else text
        else:
            policy = _policy_to_reka(mod, policy or "")
        entry = {"match": match, "policy": policy}
        if obj.get("noResolve"):
            entry["match"] = match + ", no-resolve"
        if obj.get("preMatching"):
            entry["pre-matching"] = True
        for key in ("extendedMatching", "includeChildren"):
            if obj.get(key):
                flag = "extended-matching" if key == "extendedMatching" \
                    else "include-children"
                counters[flag] = counters.get(flag, 0) + 1
        for key in ("notify", "capture", "requiresResolve"):
            if obj.get(key):
                report.warn("rules", f"rule option {key} has no Reka "
                                     "module counterpart; left out",
                            str(match)[:160])
        return entry
    line = item.get("rule", "")
    fields = split_rule_fields(line)
    if len(fields) < 2:
        report.drop("rules", "rule without policy", line)
        return None
    rtype = _RULE_TYPE_TO_REKA.get(fields[0].upper(), fields[0].upper())
    if rtype == "MATCH":
        return "MATCH, " + _policy_to_reka(mod, fields[1])
    if rtype not in _REKA_RULE_TYPES:
        report.drop("rules", f"rule type {fields[0]} does not exist in "
                             "Reka modules", line)
        return None
    if len(fields) < 3:
        report.drop("rules", "rule without value/policy", line)
        return None
    value, policy, rest = fields[1], fields[2], fields[3:]
    flags = _rule_flags_to_reka(mod, rest, counters)
    policy_text = _policy_to_reka(mod, policy)
    if rtype in ("AND", "OR", "NOT"):
        cond = _condition_to_reka(mod, value, counters)
        cond = _template_to_reka(mod, cond)
        return ", ".join([f"{rtype}, {cond}", policy_text] + flags) \
            if flags else f"{rtype}, {cond}, {policy_text}"
    value = _template_to_reka(mod, unquote(value))
    if rtype == "SRC-IP-CIDR" and "/" not in value and \
            re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value):
        value += "/32"
    whole_arg = re.fullmatch(r"\{\{arg\.([\w$]+)\}\}", policy_text)
    if whole_arg:
        entry = {"match": f"{rtype}, {value}",
                 "policy": f"$arg.{whole_arg.group(1)}"}
        if "no-resolve" in flags:
            entry["match"] += ", no-resolve"
        if "pre-matching" in flags:
            entry["pre-matching"] = True
        return entry
    return ", ".join([rtype, value, policy_text] + flags)


_EGERN_ADAPTER_JS = r'''
// ---- Egern ctx adapter (generated by convert_to_rkmod.py) ----
// Runs the original Egern-style script (default export taking ctx)
// on Reka's reka/1 API. ctx.env values are strings, as in Egern.
const __egern_headers = (h) => {
  const map = new Map();
  const deleted = new Set();
  if (h) {
    const entries = typeof h.entries === "function"
      ? [...h.entries()]
      : Object.entries(typeof h.toObject === "function" ? h.toObject() : h);
    for (const [k, v] of entries) {
      map.set(String(k).toLowerCase(), [String(k), String(v)]);
    }
  }
  const api = {
    get: (n) => {
      const e = map.get(String(n).toLowerCase());
      return e ? e[1] : null;
    },
    has: (n) => map.has(String(n).toLowerCase()),
    set: (n, v) => {
      map.set(String(n).toLowerCase(), [String(n), String(v)]);
      deleted.delete(String(n));
    },
    append: (n, v) => api.set(n, v),
    delete: (n) => {
      map.delete(String(n).toLowerCase());
      deleted.add(String(n));
    },
    keys: () => [...map.values()].map((e) => e[0])[Symbol.iterator](),
    entries: () => [...map.values()][Symbol.iterator](),
    forEach: (fn) => { for (const [k, v] of map.values()) fn(v, k); },
    toObject: () => Object.fromEntries([...map.values()]),
    __patch: () => {
      const out = Object.fromEntries([...map.values()]);
      for (const name of deleted) out[name] = null;
      return out;
    },
  };
  return api;
};
const __egern_body = (body) => {
  if (body == null) return { text: undefined, bytes: undefined };
  if (typeof body === "string") {
    return { text: body, bytes: new TextEncoder().encode(body) };
  }
  return { text: new TextDecoder().decode(body), bytes: body };
};
const __egern_msg = (msg, body) => {
  if (!msg) return undefined;
  const { text, bytes } = __egern_body(body);
  const wrapped = {
    url: msg.url,
    method: msg.method,
    status: msg.status,
    statusCode: msg.status,
    headers: __egern_headers(msg.headers),
    body: text,
    text: async () => text ?? "",
    json: async () => JSON.parse(text ?? "null"),
    arrayBuffer: async () => (bytes ?? new Uint8Array()).buffer,
    bytes: async () => bytes ?? new Uint8Array(),
    clone: () => wrapped,
  };
  return wrapped;
};
const __egern_http = (method) => async (url, options = {}) => {
  const { timeout, policy, headers, body, credentials, ...rest } = options;
  const resp = await reka.fetch(url, {
    method,
    headers,
    body,
    policy,
    timeout: timeout ? (timeout > 600 ? timeout / 1000 : timeout) : undefined,
    insecure: rest.insecure,
  });
  return {
    status: resp.status,
    statusCode: resp.status,
    headers: __egern_headers(resp.headers),
    text: () => resp.text(),
    json: () => resp.json(),
    bytes: () => resp.bytes(),
    arrayBuffer: async () => (await resp.bytes()).buffer,
  };
};
const __egern_run = async (fn, ctx, envSpec) => {
  if (typeof fn !== "function") {
    console.log("Egern script has no default export; traffic unchanged");
    return null;
  }
  const args = ctx.args ?? {};
  const env = {};
  for (const [key, spec] of Object.entries(envSpec ?? {})) {
    if (spec && typeof spec === "object" && "arg" in spec) {
      env[key] = String(args[spec.arg] ?? "");
    } else if (spec && typeof spec === "object" && "lit" in spec) {
      env[key] = String(spec.lit).replace(
        /\{\{arg\.([\w$]+)\}\}/g, (_, name) => String(args[name] ?? ""));
    } else {
      env[key] = String(spec ?? "");
    }
  }
  const ectx = {
    request: __egern_msg(ctx.request, ctx.request?.body),
    response: __egern_msg(ctx.response, ctx.response?.body),
    env,
    argument: env,
    settings: args,
    script: { name: ctx.script?.name, type: ctx.script?.on },
    storage: {
      get: (key) => reka.store.get(key) ?? null,
      set: (key, value) => {
        reka.store.set(key,
          typeof value === "string" ? value : JSON.stringify(value));
      },
      delete: (key) => { reka.store.delete(key); },
      remove: (key) => { reka.store.delete(key); },
    },
    http: {
      get: __egern_http("GET"), post: __egern_http("POST"),
      put: __egern_http("PUT"), delete: __egern_http("DELETE"),
      head: __egern_http("HEAD"), patch: __egern_http("PATCH"),
    },
    notify: (...a) => {
      if (a[0] && typeof a[0] === "object") reka.notify(a[0]);
      else reka.notify({ title: a[0], body: a[1], ...(a[2] ?? {}) });
    },
    respond: (asked = {}) => ({ __egernRespond: asked }),
    log: (...a) => console.log(...a),
    device: {
      system: reka.env?.platform, language: reka.env?.locale,
      wifi: null, model: null,
    },
    network: (() => {
      try { return reka.net.current(); } catch { return undefined; }
    })(),
  };
  let result;
  try {
    result = await fn(ectx);
  } catch (error) {
    console.log("script error, traffic unchanged:", String(error));
    return null;
  }
  if (result == null) return null;
  if (typeof result === "object" && result.__egernRespond) {
    const r = result.__egernRespond;
    if (ctx.response) return null;
    return reka.respond({
      status: r.status ?? r.statusCode ?? 200,
      headers: r.headers,
      body: r.body,
    });
  }
  if (typeof result === "object") {
    const out = {};
    if (result.url) out.url = result.url;
    if (result.method) out.method = result.method;
    if (result.status) out.status = result.status;
    if (result.headers) {
      out.headers = typeof result.headers.__patch === "function"
        ? result.headers.__patch()
        : result.headers;
    }
    if (result.body !== undefined) {
      if (typeof result.body === "string" ||
          result.body instanceof Uint8Array) {
        out.body = result.body;
      } else {
        out.json = result.body;
      }
    }
    return Object.keys(out).length ? out : null;
  }
  return null;
};
'''.strip("\n")


def _script_style(mod, script):
    style = getattr(script, "style", None)
    if style:
        return style
    return "egern" if "egern" in getattr(script, "dialects", set()) \
        else "compat"


def _env_spec(mod, handler):
    """Handler env dict -> {env key: {arg: key} | {lit: text}} for the
    Egern adapter. Falls back to every module argument."""
    env = handler.env
    if not env:
        return {s.key: {"arg": s.key} for s in mod.settings.order}
    spec = {}
    for key, value in env.items():
        if isinstance(value, RawJS):
            m = re.fullmatch(
                r"(?:String\()?(?:ctx|pipe)\.settings\.([A-Za-z_$][\w$]*)\)?",
                value.code.strip())
            if m:
                spec[str(key)] = {"arg": m.group(1)}
                continue
            text = _rawjs_to_template(mod, value.code)
            spec[str(key)] = {"lit": text if text is not None else value.code}
        elif isinstance(value, str):
            name = _placeholder_name(mod, value) \
                if "_placeholder_name" in globals() else None
            if name:
                spec[str(key)] = {"arg": mod.settings.ensure(name).key}
            else:
                spec[str(key)] = {"lit": _template_to_reka(mod, value)}
        else:
            spec[str(key)] = {"lit": str(value)}
    return spec


def _filter_pipe_warnings(mod):
    """Parser warnings are worded for Pipe; adapt them for Reka."""
    report = mod.report
    kept = []
    for w in report.data["warnings"]:
        msg = w["message"]
        if "Redirect traffic' permission in Pipe" in msg:
            continue
        if "becomes maxBytes 8388608" in msg:
            continue
        if "could not derive handler url hosts" in msg:
            continue
        if "runs through the compatibility shim" in msg:
            w = dict(w, message="Surge-style script; embedded unchanged "
                                "and run with api: legacy "
                                "($request/$response/$done/$argument)")
        elif "Pipe tries urls before replies" in msg:
            w = dict(w, message="redirect and respond rewrites were "
                                "split into http-rewrites and map-local; "
                                "their relative order in Reka is not "
                                "documented (patterns are normally "
                                "disjoint)")
        else:
            w = dict(w, message=msg.replace("Pipe", "Reka")
                     .replace(".pmod", ".rkmod"))
        kept.append(w)
    report.data["warnings"] = kept
    for d in report.data["dropped"]:
        d["message"] = d["message"].replace("Pipe", "Reka") \
            .replace(".pmod", ".rkmod")


def emit_rkmod(mod, version, source_desc, module_id=None):
    report = mod.report
    _filter_pipe_warnings(mod)
    name = mod.meta.get("name") or "Converted module"
    if not module_id:
        module_id = "converted." + _slug(name, "module")
    counters = {}
    emitted = {}

    doc = {"schema-version": 1, "kind": "module"}

    meta = {"id": module_id, "name": name}
    desc = mod.meta.get("desc")
    if desc:
        meta["description"] = str(desc).replace("\n", " ")
    meta["version"] = str(version)
    if mod.meta.get("author"):
        meta["author"] = str(mod.meta["author"])
    if mod.meta.get("homepage"):
        meta["homepage"] = str(mod.meta["homepage"])
    if mod.meta.get("category"):
        meta["category"] = str(mod.meta["category"])
        meta["tags"] = FlowList([str(mod.meta["category"])])
    platforms = mod.meta.get("platforms")
    if platforms:
        mapped = [p for p in platforms if p in ("ios", "macos")]
        if mapped:
            meta["platforms"] = FlowList(mapped)
    if mod.meta.get("icon"):
        report.warn("meta", "module icon is an image URL; Reka meta.icon "
                            "is an SF Symbol name, so the icon was left "
                            "out", str(mod.meta["icon"])[:160],
                    level="info")
    doc["meta"] = meta

    # Arguments (settings)
    if mod.settings.order:
        arguments = {}
        type_map = {"switch": "bool", "text": "string", "number": "number",
                    "choice": "select", "secret": "secret",
                    "policy": "policy"}
        for s in mod.settings.order:
            entry = {"type": type_map.get(s.type, "string")}
            if s.default is not None and s.type != "secret":
                entry["default"] = s.default
            label = s.title or s.original
            if label and label != s.key:
                entry["label"] = label
            if s.desc:
                entry["description"] = s.desc
            if s.options:
                entry["options"] = s.options
            arguments[s.key] = entry
        doc["arguments"] = arguments
        emitted["arguments"] = len(arguments)

    # Permissions (only when scripts run)
    if mod.handlers:
        code_all = "\n".join(s.code or "" for s in mod.scripts)
        uses_http = bool(re.search(
            r"\$httpClient|\$task|ctx\.http|reka\.fetch|fetch\s*\(",
            code_all))
        permissions = {}
        if mod.connects:
            permissions["fetch"] = FlowList(sorted(mod.connects))
            if uses_http:
                report.warn("permissions",
                            "permissions.fetch is limited to the hosts "
                            "found as literals in the scripts "
                            f"({', '.join(sorted(mod.connects))}); a "
                            "script fetching another host at runtime "
                            "would be refused", level="info")
        elif uses_http:
            report.warn("permissions",
                        "scripts make HTTP requests but no literal host "
                        "was found; permissions.fetch is omitted "
                        "(allow all)")
        else:
            permissions["fetch"] = []
        permissions["notify"] = bool(re.search(
            r"\$notification|\$notify|ctx\.notify|reka\.notify", code_all))
        permissions["api"] = False
        doc["permissions"] = permissions

    # MITM
    if mod.decrypt_hosts:
        hostnames = [h for h in mod.decrypt_hosts
                     if not h.startswith("-")]
        excludes = [h[1:] for h in mod.decrypt_hosts
                    if h.startswith("-")]
        mitm = {}
        if hostnames:
            mitm["hostnames"] = hostnames
        if excludes:
            mitm["exclude-hostnames"] = excludes
        if mod.decrypt_http2 is not None:
            mitm["h2"] = bool(mod.decrypt_http2)
        mitm["auto-quic-block"] = True
        doc["mitm"] = mitm
        emitted["mitm_hostnames"] = len(hostnames)
        emitted["mitm_excludes"] = len(excludes)

    # Rule sets
    if mod.rule_sets:
        rule_sets = {}
        for rs in mod.rule_sets:
            rs_id = _slug(rs.get("name", "rules"), "rules")
            base, n = rs_id, 2
            while rs_id in rule_sets:
                rs_id = f"{base}-{n}"
                n += 1
            if rs.get("url"):
                rule_sets[rs_id] = {"behavior": "classical",
                                    "format": "surge",
                                    "url": rs["url"]}
            else:
                rule_sets[rs_id] = {"behavior": "classical",
                                    "entries": rs.get("rules", [])}
            rs["_reka_id"] = rs_id
        doc["rule-sets"] = rule_sets
        emitted["rule_sets"] = len(rule_sets)

    # Rules
    rules_out = []
    for item in mod.rules:
        converted = _rule_to_reka(mod, item, counters)
        if converted is not None:
            rules_out.append(converted)
    if mod.final is not None:
        report.warn("FINAL", "module final route (MATCH) was left out: "
                             "module rules run before profile rules, so "
                             "a MATCH here would swallow all traffic",
                    str(mod.final))
    if rules_out:
        doc["rules"] = rules_out
        emitted["rules"] = sum(
            1 for r in rules_out
            if not (isinstance(r, str) and r.startswith("\x00comment\x00")))

    # HTTP rewrites (urls)
    http_rewrites = []
    for entry in mod.urls:
        entry = dict(entry)
        enable = entry.pop("_enable", None)
        action = str(entry.get("action", "header")).lower()
        out = {"match": _value_to_reka(mod, entry.get("match", ""),
                                       "http-rewrites")}
        if action.startswith("reject"):
            out["action"] = "reject"
            out["response"] = {
                "reject": "error", "reject-200": "200",
                "reject-dict": "dict", "reject-array": "array",
                "reject-img": "gif", "reject-tinygif": "gif",
            }.get(action, "error")
        elif action in ("302", "307"):
            out["action"] = int(action)
            out["target"] = _value_to_reka(mod, entry.get("to", ""),
                                           "http-rewrites")
        else:
            out["action"] = "header"
            out["target"] = _value_to_reka(mod, entry.get("to", ""),
                                           "http-rewrites")
        if enable:
            out["enabled"] = _enable_expr(mod, enable)
        http_rewrites.append(out)
    if http_rewrites:
        doc["http-rewrites"] = http_rewrites
        emitted["http_rewrites"] = len(http_rewrites)

    # Header rewrites
    header_rewrites = []
    for entry in mod.headers:
        entry = dict(entry)
        enable = entry.pop("_enable", None)
        match = _value_to_reka(mod, entry.get("match", ""),
                               "header-rewrites")
        phase = entry.get("on", "request")
        expanded = []
        for header in entry.get("remove", []):
            expanded.append({"op": "del", "name": header})
        for op, key in (("add", "add"), ("replace", "replace"),
                        ("replace", "set")):
            for header, value in (entry.get(key) or {}).items():
                expanded.append({"op": op, "name": header,
                                 "value": _value_to_reka(
                                     mod, value, "header-rewrites")})
        for edit in entry.get("edit", []):
            expanded.append({
                "op": "replace-regex", "name": edit.get("name"),
                "pattern": _value_to_reka(mod, edit.get("find", ""),
                                          "header-rewrites"),
                "value": _value_to_reka(mod, edit.get("with", ""),
                                        "header-rewrites")})
        for part in expanded:
            out = {"match": match, "phase": phase}
            out.update(part)
            if enable:
                out["enabled"] = _enable_expr(mod, enable)
            header_rewrites.append(out)
    if header_rewrites:
        doc["header-rewrites"] = header_rewrites
        emitted["header_rewrites"] = len(header_rewrites)

    # Body rewrites
    body_rewrites = []
    for entry in mod.bodies:
        entry = dict(entry)
        enable = entry.pop("_enable", None)
        out = {"match": _value_to_reka(mod, entry.get("match", ""),
                                       "body-rewrites"),
               "phase": entry.get("on", "response")}
        if entry.get("jq") is not None:
            out["jq"] = _value_to_reka(mod, entry["jq"], "body-rewrites")
        elif entry.get("replace") is not None:
            pairs = []
            for pair in entry["replace"]:
                item = {"pattern": _value_to_reka(
                    mod, pair.get("find", ""), "body-rewrites")}
                value = _value_to_reka(mod, pair.get("with", ""),
                                       "body-rewrites")
                if value != "":
                    item["value"] = value
                pairs.append(item)
            out["replace"] = pairs
        if enable:
            out["enabled"] = _enable_expr(mod, enable)
        body_rewrites.append(out)
    if body_rewrites:
        doc["body-rewrites"] = body_rewrites
        emitted["body_rewrites"] = len(body_rewrites)

    # Map local (replies)
    map_local = []
    for entry in mod.replies:
        entry = dict(entry)
        enable = entry.pop("_enable", None)
        out = {"match": _value_to_reka(mod, entry.get("match", ""),
                                       "map-local")}
        if entry.get("json") is not None:
            out["data-type"] = "json"
            out["data"] = json.dumps(
                _value_to_reka(mod, entry["json"], "map-local"),
                ensure_ascii=False)
        elif entry.get("base64") is not None:
            out["data-type"] = "base64"
            out["data"] = entry["base64"]
        elif entry.get("gif"):
            out["data-type"] = "tiny-gif"
        elif entry.get("url"):
            out["url"] = entry["url"]
            if entry.get("refresh"):
                report.warn("map-local",
                            "map-local refresh interval was left out; "
                            "Reka serves the bundled/remote resource "
                            "without a per-entry refresh", entry["url"],
                            level="info")
        else:
            text = _value_to_reka(mod, entry.get("text", ""), "map-local")
            if text == "" and entry.get("status") in (200, 404):
                # An empty 200/404 reply is exactly an http-rewrite
                # reject; keep it in map-local to preserve status.
                out["data-type"] = "text"
                out["data"] = ""
            else:
                out["data-type"] = "text"
                out["data"] = text
        if entry.get("status") is not None:
            out["status-code"] = entry["status"]
        if entry.get("headers"):
            out["headers"] = _value_to_reka(mod, entry["headers"],
                                            "map-local")
        if enable:
            out["enabled"] = _enable_expr(mod, enable)
        map_local.append(out)
    if map_local:
        doc["map-local"] = map_local
        emitted["map_local"] = len(map_local)

    # Scripts + handlers
    handlers_by_script = {}
    for handler in mod.handlers:
        if handler.script is not None:
            handlers_by_script.setdefault(handler.script.id,
                                          []).append(handler)
    script_sources = {}
    source_id_by_script = {}
    entry_by_handler = {}
    for script in mod.scripts:
        label = script.url or script.name_hint
        style = _script_style(mod, script)
        source_id = _slug(script.name_hint, f"script-{script.id}")
        base, n = source_id, 2
        while source_id in script_sources:
            source_id = f"{base}-{n}"
            n += 1
        source_id_by_script[script.id] = source_id
        if script.code is None:
            report.warn("script",
                        f"script source not embedded ({label}): "
                        f"{script.fetch_error}; its handlers do nothing",
                        label, level="error")
            script_sources[source_id] = {
                "code": BlockStr(
                    "// script source was not embedded: " + str(label))}
            continue
        if style == "egern":
            code = script.code
            imports = re.findall(
                r"^\s*import\s+.*?from\s+[\"'][^\"']+[\"'];?\s*$",
                code, re.M)
            if imports:
                report.warn("script",
                            f"{label}: {len(imports)} import statement(s) "
                            "removed; Reka scripts have no packages",
                            "; ".join(i.strip() for i in imports))
                code = re.sub(
                    r"^\s*import\s+.*?from\s+[\"'][^\"']+[\"'];?\s*$", "",
                    code, flags=re.M)
            has_default = bool(re.search(r"^\s*export\s+default\s+",
                                         code, re.M))
            if has_default:
                code = re.sub(r"^(\s*)export\s+default\s+",
                              r"\1const __egern_default = ", code,
                              flags=re.M)
            else:
                report.warn("script",
                            f"{label} has no default export; its "
                            "handlers do nothing", label, level="error")
                code += "\nconst __egern_default = undefined;\n"
            code = re.sub(
                r"^\s*export\s+(?=(?:async\s+)?function|const|let|var|class)",
                "", code, flags=re.M)
            entries = []
            for idx, handler in enumerate(
                    handlers_by_script.get(script.id, [])):
                entry_name = f"run_{idx}"
                entry_by_handler[id(handler)] = entry_name
                spec = json.dumps(_env_spec(mod, handler),
                                  ensure_ascii=False)
                entries.append(
                    f"export function {entry_name}(ctx) {{\n"
                    f"  return __egern_run(__egern_default, ctx, {spec});\n"
                    f"}}")
            full = (_EGERN_ADAPTER_JS + "\n\n// ---- original script: "
                    + str(label) + " ----\n" + code.rstrip() + "\n\n"
                    + "\n".join(entries) + "\n")
        else:
            # The unindented first line pins the YAML block scalar
            # indentation, so the original script's own leading spaces
            # (significant inside template literals) survive verbatim.
            full = ("// ---- original script: " + str(label) + " ----\n"
                    + script.code)
            if not full.endswith("\n"):
                full += "\n"
        size = len(full.encode())
        if size > 128 * 1024:
            if script.url:
                report.warn("script",
                            f"{label} is {size} bytes, over the 128 KiB "
                            "inline script-sources limit; referenced by "
                            "URL instead of embedded (Reka downloads "
                            "and updates it)", label)
                script_sources[source_id] = {"url": script.url,
                                             "interval": 86400}
                continue
            report.drop("script",
                        f"script is {size} bytes, over the 128 KiB "
                        "inline limit and has no URL to reference", label)
            continue
        script_sources[source_id] = {"code": BlockStr(full)}
    if script_sources:
        doc["script-sources"] = script_sources
        emitted["script_sources"] = len(script_sources)

    scripts_out = []
    used_ids = set()
    max_body_capped = 0
    for handler in mod.handlers:
        if handler.type in ("rule", "dns"):
            report.drop("handlers",
                        f"{handler.type} scripts cannot run in a Reka "
                        "module (no dns/rule hot-path scripts)",
                        handler.original or handler.name)
            continue
        script = handler.script
        style = _script_style(mod, script) if script else "compat"
        hid = _slug(handler.name, "script")
        base, n = hid, 2
        while hid in used_ids:
            hid = f"{base}-{n}"
            n += 1
        used_ids.add(hid)
        entry = {"id": hid, "name": handler.name}
        on_map = {"request": "http-request", "response": "http-response",
                  "cron": "cron", "event": "event", "run": "manual"}
        entry["on"] = on_map.get(handler.type, "manual")
        entry["api"] = "reka/1" if style == "egern" else "legacy"
        if handler.type in ("request", "response"):
            pattern = handler.guard_regex or ""
            pattern = _template_to_reka(mod, pattern)
            if style == "egern":
                if handler.method or handler.status:
                    match = {"url": pattern}
                    if handler.method:
                        match["method"] = FlowList(
                            [str(handler.method).upper()])
                    if handler.status:
                        match["status"] = FlowList([handler.status])
                    entry["match"] = match
                else:
                    entry["match"] = pattern
                entry["body"] = ("none" if handler.body_none
                                 else handler.read or "text")
                if handler.max_bytes:
                    if handler.max_bytes > 4 * 1024 * 1024:
                        entry["max-body-size"] = -1
                        max_body_capped += 1
                    else:
                        entry["max-body-size"] = handler.max_bytes
            else:
                entry["pattern"] = pattern
                if handler.read:
                    entry["requires-body"] = True
                    if handler.read == "bytes":
                        entry["binary-body-mode"] = True
                if handler.max_bytes:
                    if handler.max_bytes > 4 * 1024 * 1024:
                        entry["max-size"] = -1
                        max_body_capped += 1
                    else:
                        entry["max-size"] = handler.max_bytes
                entry["format"] = handler.dialect \
                    if handler.dialect in ("surge", "loon", "stash") \
                    else "surge"
        if handler.type == "cron" and handler.cron is not None:
            entry["cron"] = _template_to_reka(mod, str(handler.cron))
        if handler.type == "event" and handler.event:
            entry["event"] = handler.event
        if script is not None:
            entry["source"] = source_id_by_script[script.id]
            if style == "egern":
                entry["entry"] = entry_by_handler.get(id(handler),
                                                      "run_0")
        # Arguments
        if style != "egern":
            argument = None
            if handler.compat_argument is not None:
                argument = _template_to_reka(
                    mod, str(handler.compat_argument))
                if re.search(r'"\{\{arg\.', argument):
                    report.warn("handlers",
                                "script argument interpolates a text "
                                "setting inside JSON quotes; Reka "
                                "{{arg.…}} substitution does not "
                                "JSON-escape it, so a quote in the "
                                "value would break the JSON",
                                handler.name, level="info")
            elif handler.argument is not None:
                if isinstance(handler.argument, (dict, list)):
                    argument = json.dumps(
                        _value_to_reka(mod, handler.argument,
                                       handler.where),
                        ensure_ascii=False)
                else:
                    argument = _template_to_reka(
                        mod, str(handler.argument))
            if argument is not None:
                entry["argument"] = argument
                entry["argument-type"] = "string"
        if handler.timeout:
            entry["timeout"] = int(handler.timeout) \
                if float(handler.timeout).is_integer() \
                else handler.timeout
        elif getattr(handler, "timeout_template", None):
            report.warn("handlers",
                        "templated timeout was left out; Reka script "
                        "timeout is a plain number of seconds",
                        handler.name)
        if handler.enable:
            entry["enabled"] = _enable_expr(mod, handler.enable
                                           if handler.enable_value is None
                                           else (handler.enable,
                                                 handler.enable_value))
        scripts_out.append(entry)
    if max_body_capped:
        report.warn("handlers",
                    f"{max_body_capped} handler(s) asked for an "
                    "unlimited/8 MiB body; emitted max-body-size/max-size "
                    "-1, which is the platform maximum (4 MiB on iOS, "
                    "8 MiB on macOS), so larger bodies skip the script "
                    "on iOS", level="info")
    if scripts_out:
        doc["scripts"] = scripts_out
        emitted["scripts"] = len(scripts_out)

    # Panels
    if mod.panels:
        panels = []
        for panel in mod.panels:
            out = {"id": _slug(panel.get("name", "panel"), "panel"),
                   "title": _value_to_reka(
                       mod, panel.get("title", panel.get("name", "")),
                       "panels")}
            if panel.get("text"):
                out["content"] = _value_to_reka(mod, panel["text"],
                                                "panels")
            icon = panel.get("icon")
            if icon and re.fullmatch(r"[A-Za-z0-9.]+", str(icon)):
                out["icon"] = str(icon)
            elif icon:
                report.warn("panels",
                            "panel icon is not an SF Symbol name; left "
                            "out", str(icon)[:120], level="info")
            if panel.get("style") in ("neutral", "accent", "good",
                                      "warn", "error"):
                out["tone"] = panel["style"]
            refresh = panel.get("refresh")
            if refresh:
                m = re.fullmatch(r"(\d+)s", str(refresh))
                if m:
                    out["interval"] = max(60, int(m.group(1)))
            script_name = panel.get("_script_name")
            if script_name:
                match = next(
                    (s for s in scripts_out
                     if s["name"] == script_name
                     or s["name"].startswith(str(script_name) + " ")),
                    None)
                if match:
                    out["script"] = match["id"]
                else:
                    report.warn("panels",
                                f"panel script {script_name!r} not found "
                                "among converted scripts; panel is "
                                "static", str(panel.get("name", "")))
            panels.append(out)
        doc["panels"] = panels
        emitted["panels"] = len(panels)

    # Anything the model holds that a .rkmod cannot express.
    for field, label in (("hosts", "host entries"),
                         ("dns_obj", "DNS settings"),
                         ("set_obj", "general settings"),
                         ("http_extra", "HTTP extra settings"),
                         ("engine_hosts", "engine hosts"),
                         ("raw_hosts", "raw hosts"),
                         ("raw_keywords", "raw keywords")):
        value = getattr(mod, field, None)
        if value:
            report.warn(field, f"{label} have no .rkmod counterpart in "
                               "this converter and were left out",
                        repr(value)[:200])

    for flag, count in sorted(counters.items()):
        if flag.startswith("unknown-flag:"):
            report.warn("rules",
                        f"{count} rule(s) carried the unknown flag "
                        f"{flag.split(':', 1)[1]!r}; the flag was left "
                        "out, the rules were kept")
        else:
            report.warn("rules",
                        f"{count} rule(s) carried {flag}, which Reka "
                        "does not document; the flag was left out and "
                        "the rules kept (Reka domain rules match the "
                        "Fake-IP/sniffed hostname, which covers part "
                        "of extended-matching)")

    report.data["emitted"] = emitted
    report.data["module_id"] = module_id

    header = [
        f"# {name} — converted from a {source_desc} module by "
        "convert_to_rkmod.py.",
        f"# Source: {report.data.get('source')}",
    ]
    for script in mod.scripts:
        if script.url:
            header.append(f"# Script source: {script.url}")
    notes = [w for w in report.data["warnings"] if w["level"] != "info"]
    if report.data["dropped"]:
        header.append(
            f"# WARNING: {len(report.data['dropped'])} item(s) could "
            "not be converted; see the conversion report. Originals:")
        for d in report.data["dropped"][:50]:
            header.append(f"#   [{d['where']}] {d['original'][:200]}")
    for w in notes[:20]:
        header.append(f"# NOTE: [{w['where']}] {w['message']}")
    body = "\n".join(_yaml_lines(doc, 0))
    return "\n".join(header) + "\n\n" + body + "\n"


# --------------------------------------------------------------------------
# Format detection + CLI
# --------------------------------------------------------------------------

def detect_format(text, filename=""):
    name = filename.lower()
    if name.endswith((".yaml", ".yml")):
        return "egern"
    if name.endswith(".lpx") or name.endswith(".plugin"):
        return "loon"
    if name.endswith((".sgmodule", ".srmodule")):
        return "surge"
    head = text[:4000]
    if re.search(r"^\s*(compat_arguments|scriptings|body_rewrites|"
                 r"header_rewrites|url_rewrites|mitm)\s*:", head, re.M) or \
            (re.search(r"^name\s*:", head, re.M) and
             re.search(r"^(rules|scriptings|mitm)\s*:", head, re.M)):
        return "egern"
    if re.search(r"^\[(Argument|Rewrite|Script)\]", head, re.M) and \
            re.search(r"http-(?:request|response)\s+\S+\s+script-path", head):
        return "loon"
    if "#!loon_version" in head or re.search(r"^\[Argument\]", head, re.M):
        return "loon"
    if re.search(r"^\[(Rewrite|MitM|IP Rewrite)\]", head, re.M) and \
            re.search(r"^(?:request|response)\s+if\s+|script\(|"
                      r"mock-(?:request|response)-body|"
                      r"(?:request|response)-body-json-", head, re.M):
        return "loon"
    return "surge"


def convert(text, fmt, source, version="1.0.0", base_dir=None,
            fetch_scripts=True, name_override=None, ignore_system=False,
            module_id=None):
    report = Report(fmt, source)
    mod = Module(fmt, report)
    mod.ignore_system = ignore_system
    if fmt == "surge":
        parse_surge(mod, text, base_dir=base_dir)
        source_desc = "Surge"
    elif fmt == "loon":
        parse_loon(mod, text, base_dir=base_dir)
        source_desc = "Loon"
    elif fmt == "egern":
        parse_egern(mod, text, base_dir=base_dir)
        source_desc = "Egern"
    else:
        raise ValueError(f"unknown format {fmt}")
    if name_override:
        mod.meta["name"] = name_override
    finalize_scripts(mod, base_dir=base_dir, fetch=fetch_scripts)
    finalize_module(mod)
    rkmod = emit_rkmod(mod, version, source_desc, module_id=module_id)
    return rkmod, report


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Convert a Loon/Surge/Egern module to a Reka "
                    ".rkmod module.")
    ap.add_argument("input", help="module file path or http(s) URL")
    ap.add_argument("-o", "--output", help="output .rkmod path "
                                           "(default: <module name>.rkmod)")
    ap.add_argument("--version", default="1.0.0",
                    help="meta.version for the .rkmod (default 1.0.0)")
    ap.add_argument("--format", default="auto",
                    choices=["auto", "loon", "surge", "egern"])
    ap.add_argument("--report", metavar="PATH",
                    help="write the JSON conversion report to PATH "
                         "('-' for stdout)")
    ap.add_argument("--strict", action="store_true",
                    help="exit 3 if anything was dropped or an "
                         "error-level warning was raised")
    ap.add_argument("--no-fetch-scripts", action="store_true",
                    help="do not download script sources; handlers "
                         "become stubs")
    ap.add_argument("--name", help="override the module name")
    ap.add_argument("--id", dest="module_id",
                    help="meta.id for the .rkmod (default: "
                         "converted.<slug of module name>)")
    ap.add_argument("--ignore-system", action="store_true",
                    help="do not turn #!system into meta.platforms "
                         "(keep the module usable on every system)")
    args = ap.parse_args(argv)

    if re.match(r"https?://", args.input):
        try:
            text = fetch_text(args.input)
        except Exception as exc:  # noqa: BLE001
            print(f"error: cannot download {args.input}: {exc}",
                  file=sys.stderr)
            return 2
        base_dir = None
        filename = urllib.parse.urlparse(args.input).path
    else:
        try:
            text = open(args.input, encoding="utf-8",
                        errors="replace").read()
        except OSError as exc:
            print(f"error: cannot read {args.input}: {exc}", file=sys.stderr)
            return 2
        base_dir = os.path.dirname(os.path.abspath(args.input))
        filename = args.input

    fmt = args.format if args.format != "auto" else \
        detect_format(text, filename)
    try:
        rkmod, report = convert(
            text, fmt, args.input, version=args.version, base_dir=base_dir,
            fetch_scripts=not args.no_fetch_scripts,
            name_override=args.name, ignore_system=args.ignore_system,
            module_id=args.module_id)
    except Exception as exc:  # noqa: BLE001 - top-level guard for CI
        print(f"error: conversion failed: {exc}", file=sys.stderr)
        return 2

    output = args.output
    if not output:
        name = report.data.get("name") or "converted"
        output = re.sub(r"[/\\:]", "-", name) + ".rkmod"
    strict_failed = args.strict and report.has_errors()
    if not strict_failed:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(rkmod)

    if args.report:
        payload = json.dumps(report.data, ensure_ascii=False, indent=2)
        if args.report == "-":
            print(payload)
        else:
            with open(args.report, "w", encoding="utf-8") as fh:
                fh.write(payload + "\n")

    counts = report.data["converted"]
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"{fmt} -> {output} ({summary})", file=sys.stderr)
    for w in report.data["warnings"]:
        if w["level"] != "info":
            print(f"  {w['level']}: [{w['where']}] {w['message']}",
                  file=sys.stderr)
    for d in report.data["dropped"]:
        print(f"  dropped: [{d['where']}] {d['message']}: "
              f"{d['original'][:120]}", file=sys.stderr)
    if strict_failed:
        print("strict mode: lossy conversion, output not written, "
              "exiting 3", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
