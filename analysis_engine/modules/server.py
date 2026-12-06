"""Server and infrastructure: SSRF, RCE, path traversal, insecure file upload design,
security misconfiguration, information disclosure and sensitive information exposure."""

from __future__ import annotations

import re
from urllib.parse import unquote

from analysis_engine.classify import profile
from analysis_engine.modules.base import AnalysisModule, endpoint_steps, query_params, steps_for
from analysis_engine.signals import Signal, Strength
from database.enums import VulnCategory as C

METADATA_CONTENT = re.compile(r"(ami-id|instance-id|iam/security-credentials|computeMetadata|"
                              r"\"AccessKeyId\"|LAB-INTERNAL-METADATA)", re.I)
FETCH_ERRORS = re.compile(r"(Connection refused|getaddrinfo|Name or service not known|cURL error \d+|"
                          r"failed to open stream: HTTP request failed|java\.net\.(ConnectException|UnknownHost))", re.I)
FILE_CONTENT = re.compile(r"(\broot:x:0:0:|\[boot loader\]|for 16-bit app support|<\?php|DB_PASSWORD\s*=|"
                          r"\[REDACTED PRIVATE KEY\])", re.I)
FILE_ERRORS = re.compile(r"(failed to open stream: No such file|No such file or directory|FileNotFoundException|"
                         r"java\.io\.IOException|open_basedir restriction|ENOENT: no such file)", re.I)
DIR_LISTING = re.compile(r"(<title>Index of /|<h1>Index of /|Directory listing for /|\[To Parent Directory\])", re.I)
DEBUG_PAGES = re.compile(r"(Traceback \(most recent call last\)|Werkzeug Debugger|DEBUG = True|"
                         r"You're seeing this error because you have <code>DEBUG = True|Whoops! There was an error|"
                         r"Symfony Profiler|at [a-z]+\.[a-z.]+\([A-Za-z]+\.java:\d+\)|Exception in thread \"|"
                         r"Fatal error: .{0,80} in /[^ ]+ on line \d+|ActionController::RoutingError|"
                         r"Microsoft .NET Framework Version)", re.I)
DEFAULT_PAGES = re.compile(r"(Apache2 (Ubuntu|Debian) Default Page|Welcome to nginx!|IIS Windows Server|"
                           r"<h1>It works!</h1>|Test Page for the Apache)", re.I)
PHPINFO = re.compile(r"<title>(PHP \d[\d.]* - )?phpinfo\(\)</title>|PHP Version \d[\d.]*</h1>", re.I)
GIT_HEAD = re.compile(r"^ref: refs/heads/", re.M)
ENV_FILE = re.compile(r"^(APP_KEY|DB_(HOST|USER|PASSWORD|DATABASE)|SECRET_KEY|AWS_[A-Z_]+)\s*=", re.M)
REDACTED_SECRET = re.compile(r"\[REDACTED (PRIVATE KEY|AWS KEY|GITHUB TOKEN|SLACK TOKEN|API KEY|GOOGLE KEY|"
                             r"STRIPE KEY)\]")
INTERNAL_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                         r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
ACTUATOR = re.compile(r"\"(activeProfiles|propertySources|beans|contexts)\"\s*:", re.I)
VERSION = re.compile(r"\d+\.\d+")
_BACKUP = re.compile(r"\.(bak|old|orig|backup|swp|sql|tar|tgz|zip|7z|gz)$|~$", re.I)
_EXEC_EXT = re.compile(r"\.(php\d?|phtml|jsp|aspx?|cgi|pl|html?|svg)$", re.I)


class ServerModule(AnalysisModule):
    id = "server"
    name = "Server and infrastructure"
    description = ("SSRF, RCE, path traversal, file upload design, security misconfiguration, information "
                   "disclosure, sensitive information exposure")
    categories = (C.SSRF, C.RCE, C.PATH_TRAVERSAL, C.FILE_UPLOAD, C.SECURITY_MISCONFIGURATION,
                  C.INFORMATION_DISCLOSURE, C.SENSITIVE_DATA_EXPOSURE)

    def run(self, ctx) -> list[Signal]:
        out: list[Signal] = []
        for e in ctx.endpoints:
            p = e.profile
            for name in p.params_with("url_fetch"):
                out.append(self.signal(
                    C.SSRF, f"URL-fetch parameter '{name}'", e.url, Strength.PATTERN, key=f"param:{name}",
                    refs=[e.ref], confidence=0.2,
                    explanation=f"'{name}' looks like a URL the server may fetch on the client's behalf.",
                    reproducibility=endpoint_steps(e, "Point it at a request catcher YOU own and check for an "
                                                      "inbound request. Never use internal or metadata addresses.")))
            for name in p.params_with("file_path"):
                out.append(self.signal(
                    C.PATH_TRAVERSAL, f"File/path parameter '{name}'", e.url, Strength.PATTERN, key=f"param:{name}",
                    refs=[e.ref], confidence=0.2,
                    explanation=f"'{name}' looks like a file name or path used on the server.",
                    reproducibility=endpoint_steps(e, "Check whether a harmless relative path to a file that "
                                                      "already appears in the application is resolved.")))
            for name in p.params_with("code"):
                if p.function not in {"static", "metadata"} and not p.params_with("object_id"):
                    out.append(self.signal(
                        C.RCE, f"Code/expression parameter '{name}'", e.url, Strength.PATTERN, key=f"param:{name}",
                        refs=[e.ref], confidence=0.1,
                        explanation=f"'{name}' may be evaluated or deserialised on the server.",
                        reproducibility=endpoint_steps(e, "Review how the value is processed; use harmless, "
                                                          "non-persistent probes only.")))
            if p.function == "upload":
                out.append(self.signal(
                    C.FILE_UPLOAD, "File upload function", e.url, Strength.PATTERN, key="upload", refs=[e.ref],
                    confidence=0.2,
                    explanation="Upload features must validate type by content, rename files and serve them safely.",
                    reproducibility=endpoint_steps(e, "Upload a harmless .txt file renamed to .html and check the "
                                                      "Content-Type and Content-Disposition it is served with.")))
            if _BACKUP.search(p.path):
                out.append(self.signal(
                    C.INFORMATION_DISCLOSURE, "Backup/archive file reference", e.url, Strength.PATTERN,
                    key="backup-file", refs=[e.ref], confidence=0.25,
                    explanation="The URL points at a backup or archive file that may contain source or data.",
                    reproducibility=endpoint_steps(e, "Check with a single request whether the file is served; do "
                                                      "not download large archives.")))
            if p.path.endswith(".map"):
                out.append(self.signal(
                    C.INFORMATION_DISCLOSURE, "JavaScript source map", e.url, Strength.OBSERVED, key="source-map",
                    refs=[e.ref], informational=True,
                    explanation="Source maps disclose original front-end source code."))
        for a in ctx.assets:
            versioned = [t for t in a.technologies if VERSION.search(t)]
            if a.web_server and VERSION.search(a.web_server):
                versioned.append(a.web_server)
            if versioned and a.url:
                out.append(self.signal(
                    C.INFORMATION_DISCLOSURE, f"Software versions disclosed by {a.host}", a.url, Strength.OBSERVED,
                    key="versions", refs=[f"asset:{a.id}"], informational=True,
                    explanation=f"Response headers reveal versions: {', '.join(sorted(set(versioned))[:5])}."))
        for x in ctx.exchanges:
            out.extend(self._from_exchange(x))
        return out

    def _from_exchange(self, x) -> list[Signal]:
        out: list[Signal] = []
        body = x.body or ""
        p = profile(x.url)
        params = dict(query_params(x.url))
        url_param = next((n for n in p.params_with("url_fetch") if "://" in unquote(params.get(n, ""))), None)
        if url_param and METADATA_CONTENT.search(body):
            out.append(self.signal(
                C.SSRF, f"Internal/metadata content returned via '{url_param}'", x.url, Strength.STRONG,
                key=f"param:{url_param}", refs=[x.ref], confidence=0.75,
                explanation="The response to a request with a URL parameter contains internal or cloud-metadata "
                            f"content ('{METADATA_CONTENT.search(body).group(0)}').",
                reproducibility=steps_for(x, "Stop testing this parameter and report it.")))
        elif url_param and FETCH_ERRORS.search(body):
            out.append(self.signal(
                C.SSRF, f"Server-side fetch error for '{url_param}'", x.url, Strength.OBSERVED,
                key=f"param:{url_param}", refs=[x.ref], confidence=0.4,
                explanation="A network error from a server-side fetch is shown, so the server fetches the URL.",
                reproducibility=steps_for(x, "Confirm with a request catcher YOU own.")))
        file_param = next(iter(p.params_with("file_path")), None)
        if body and FILE_CONTENT.search(body) and (file_param or "../" in unquote(x.url)):
            out.append(self.signal(
                C.PATH_TRAVERSAL, "System or configuration file content in response", x.url, Strength.STRONG,
                key=f"param:{file_param}" if file_param else "file-content", refs=[x.ref], confidence=0.75,
                explanation=f"The response contains file content ('{FILE_CONTENT.search(body).group(0)[:40]}') "
                            "for a request with a file/path parameter.",
                reproducibility=steps_for(x, "Do not read further files; report it.")))
        elif body and file_param and FILE_ERRORS.search(body):
            out.append(self.signal(
                C.PATH_TRAVERSAL, f"File-system error for parameter '{file_param}'", x.url, Strength.OBSERVED,
                key=f"param:{file_param}", refs=[x.ref], confidence=0.35,
                explanation="A file-system error shows the parameter is used as a file path."))
        if p.function in {"upload", "download"} and _EXEC_EXT.search(p.path) and x.status == 200 \
                and "html" in x.content_type and "attachment" not in x.headers.get("content-disposition", "").lower():
            out.append(self.signal(
                C.FILE_UPLOAD, "User file served inline as active content", x.url, Strength.OBSERVED,
                key="upload-served", refs=[x.ref], confidence=0.5,
                explanation="A user-supplied file with an active extension is served inline as HTML.",
                reproducibility=steps_for(x, "Check whether the file was uploaded by a user.")))
        if x.status == 200 and DIR_LISTING.search(body):
            out.append(self.signal(C.SECURITY_MISCONFIGURATION, "Directory listing enabled", x.url, Strength.STRONG,
                                   key="dir-listing", refs=[x.ref], severity="low", confidence=0.75,
                                   explanation="The server lists directory contents.",
                                   reproducibility=steps_for(x)))
        if DEBUG_PAGES.search(body):
            out.append(self.signal(
                C.INFORMATION_DISCLOSURE, "Debug output or stack trace exposed", x.url, Strength.STRONG,
                key="debug", refs=[x.ref], severity="low", confidence=0.7,
                explanation=f"The response contains debug output ('{DEBUG_PAGES.search(body).group(0)[:60]}').",
                reproducibility=steps_for(x)))
        if x.status == 200 and DEFAULT_PAGES.search(body):
            out.append(self.signal(C.SECURITY_MISCONFIGURATION, "Default server page", x.url, Strength.OBSERVED,
                                   key="default-page", refs=[x.ref], informational=True,
                                   explanation="A default web-server page is served."))
        if x.status == 200 and PHPINFO.search(body):
            out.append(self.signal(C.INFORMATION_DISCLOSURE, "phpinfo() page exposed", x.url, Strength.STRONG,
                                   key="phpinfo", refs=[x.ref], severity="medium", confidence=0.8,
                                   explanation="phpinfo() discloses configuration, paths and environment variables.",
                                   reproducibility=steps_for(x)))
        if x.status == 200 and p.path.lower().endswith("/.git/head") and GIT_HEAD.search(body):
            out.append(self.signal(C.INFORMATION_DISCLOSURE, "Git repository metadata exposed", x.url, Strength.STRONG,
                                   key="git", refs=[x.ref], severity="medium", confidence=0.8,
                                   explanation="/.git/HEAD is readable; the repository (source code, history) may "
                                               "be downloadable.",
                                   reproducibility=steps_for(x, "Do not download the repository; report it.")))
        if x.status == 200 and ENV_FILE.search(body):
            out.append(self.signal(C.SENSITIVE_DATA_EXPOSURE, "Environment/configuration file exposed", x.url,
                                   Strength.STRONG, key="env-file", refs=[x.ref], severity="high", confidence=0.8,
                                   explanation="The response contains environment variables (configuration secrets).",
                                   reproducibility=steps_for(x, "Do not use any credential; report it.")))
        secret = REDACTED_SECRET.search(body)
        if secret and x.status == 200:
            out.append(self.signal(
                C.SENSITIVE_DATA_EXPOSURE, f"Secret in response ({secret.group(1).lower()})", x.url, Strength.STRONG,
                key=f"secret:{secret.group(1).lower()}", refs=[x.ref], severity="high", confidence=0.65,
                explanation=f"A {secret.group(1).lower()} was present in the response (masked at capture, the "
                            "value is never stored).",
                extra_fp=["Check that it is not a public/publishable key or a documented example value."],
                reproducibility=steps_for(x, "Do not use the secret; report it so it can be rotated.")))
        if x.status == 200 and x.is_json and ACTUATOR.search(body) and "actuator" in p.path.lower():
            out.append(self.signal(C.INFORMATION_DISCLOSURE, "Spring Boot actuator exposed", x.url, Strength.STRONG,
                                   key="actuator", refs=[x.ref], severity="medium", confidence=0.75,
                                   explanation="Actuator endpoints disclose configuration and internals.",
                                   reproducibility=steps_for(x)))
        ip = INTERNAL_IP.search(body)
        if ip and x.status is not None:
            out.append(self.signal(C.INFORMATION_DISCLOSURE, "Internal IP address disclosed", x.url, Strength.OBSERVED,
                                   key="internal-ip", refs=[x.ref], informational=True,
                                   explanation=f"The response contains an internal address ({ip.group(0)})."))
        if x.is_html and x.status == 200 and x.headers:
            missing = [h for h in ("content-security-policy", "x-content-type-options") if h not in x.headers]
            if x.url.lower().startswith("https://") and "strict-transport-security" not in x.headers:
                missing.append("strict-transport-security")
            if missing:
                out.append(self.signal(
                    C.SECURITY_MISCONFIGURATION, "Missing security headers", x.url, Strength.OBSERVED,
                    key="missing-headers", refs=[x.ref], informational=True,
                    explanation=f"The HTML response has no {', '.join(missing)} header(s)."))
        return out
