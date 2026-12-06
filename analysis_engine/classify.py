"""Endpoint understanding: what an endpoint does and what its parameters are for.

Pure functions over URLs (no network). The result drives which analysis modules apply
and how a hypothesis is prioritised (a sensitive operation matters more than a static page).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

# Endpoint functions, most specific first. (name, path pattern)
_FUNCTIONS: list[tuple[str, re.Pattern[str]]] = [
    ("password_reset", re.compile(r"(forgot|reset|recover)[-_/]?(password|pass|pwd|account)?|password[-_/]?(reset|"
                                  r"forgot|recovery)", re.I)),
    ("login", re.compile(r"/(log[-_]?in|sign[-_]?in|auth(enticate)?|session(s)?/new|sso|oauth2?/authorize)(/|$|\.)",
                         re.I)),
    ("logout", re.compile(r"/(log[-_]?out|sign[-_]?out)(/|$)", re.I)),
    ("register", re.compile(r"/(register|sign[-_]?up|join|create[-_]?account)(/|$|\.)", re.I)),
    ("mfa", re.compile(r"/(mfa|2fa|otp|totp|verify[-_]?code)(/|$)", re.I)),
    ("graphql", re.compile(r"/graphql(/|$)|/graphiql", re.I)),
    ("api_doc", re.compile(r"(swagger|openapi|api[-_]?docs|redoc)(\.json|\.ya?ml|/|$)", re.I)),
    ("upload", re.compile(r"(upload|attachments?/new|import|avatar|media/new|files?/new|documents?/add)", re.I)),
    ("download", re.compile(r"/(download|export|attachment|file|files|document|report)s?(/|$|\.)", re.I)),
    ("admin", re.compile(r"/(admin|administrator|manage(ment)?|internal|staff|backoffice|superuser|root|console|"
                         r"actuator|debug)(/|$)", re.I)),
    ("payment", re.compile(r"/(checkout|payment|pay|billing|invoice|order|cart|purchase|subscription|refund|"
                           r"transfer|wallet|coupon|redeem)s?(/|$)", re.I)),
    ("account", re.compile(r"/(account|profile|settings|me|user|users|member|members|customer|customers)(/|$)", re.I)),
    ("messaging", re.compile(r"/(message|messages|inbox|chat|comment|comments|notification)s?(/|$)", re.I)),
    ("webhook", re.compile(r"/(webhook|callback|hook)s?(/|$)", re.I)),
    ("redirect", re.compile(r"/(redirect|redir|go|out|link|r)(/|$)", re.I)),
    ("search", re.compile(r"/(search|find|query|lookup)(/|$)", re.I)),
    ("static", re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4|pdf)$", re.I)),
    ("metadata", re.compile(r"/(\.git|\.env|\.svn|\.DS_Store|robots\.txt|sitemap\.xml|security\.txt|\.well-known)",
                            re.I)),
]
_API = re.compile(r"(^|/)(api|rest|v\d+|graphql|rpc|json)(/|$)|\.json$", re.I)
SENSITIVE_FUNCTIONS = frozenset({"password_reset", "login", "register", "mfa", "admin", "payment", "account",
                                 "upload", "download", "messaging", "webhook"})
STATE_CHANGING_WORDS = re.compile(r"(update|edit|change|delete|remove|create|add|transfer|send|save|set|cancel|"
                                  r"approve|invite|grant|revoke|email|password|settings)", re.I)

# Parameter roles (a parameter can have several).
PARAM_ROLES: dict[str, re.Pattern[str]] = {
    "object_id": re.compile(r"^(id|uid|uuid|guid|pk|user(_?id)?|account(_?id)?|order(_?id)?|invoice(_?id)?|"
                            r"doc(ument)?(_?id)?|profile(_?id)?|customer(_?id)?|item(_?id)?|file(_?id)?|"
                            r"message(_?id)?|ticket(_?id)?|.*_id|.*Id)$"),
    "redirect": re.compile(r"^(redirect|redirect_?uri|redirect_?url|return|return_?to|return_?url|returnurl|next|"
                           r"continue|dest|destination|goto|go|forward|out|rurl|redir|u|to|target|callback)$", re.I),
    "url_fetch": re.compile(r"^(url|uri|link|src|source|feed|host|domain|webhook|callback_?url|image(_?url)?|img|"
                            r"imageurl|fetch|proxy|remote|load|file_?url|pdf|endpoint|site|server)$", re.I),
    "file_path": re.compile(r"^(file|filename|file_?name|path|filepath|doc|document|folder|dir|directory|include|"
                            r"page|template|tpl|view|layout|download|attachment|lang|locale)$", re.I),
    "command": re.compile(r"^(cmd|command|exec|execute|run|ping|ip|host(name)?|process|shell|daemon|args?|"
                          r"option)$", re.I),
    "template": re.compile(r"^(template|tpl|view|layout|preview|render|greeting|message_?template|"
                           r"expression|expr)$", re.I),
    "code": re.compile(r"^(code|eval|script|expression|expr|formula|calc|function|func|class|object|data|payload|"
                       r"serialized|state)$", re.I),
    "free_text": re.compile(r"^(q|s|query|search|keyword|keywords|term|name|message|comment|text|title|msg|error|"
                            r"body|content|description|subject|greeting)$", re.I),
    "sql_like": re.compile(r"^(sort|sortby|sort_by|order|orderby|order_by|filter|category|cat|column|col|where|"
                           r"limit|offset|page|year|type|group|by|field|fields)$", re.I),
    "ldap": re.compile(r"^(uid|cn|dn|ou|ldap|directory|username|user|login|member|group)$", re.I),
    "xml": re.compile(r"^(xml|soap|saml(request|response)?|wsdl|feed|rss|svg)$", re.I),
    "auth_token": re.compile(r"(token|session|sessid|sid|jsessionid|phpsessid|auth|key|apikey|api_key|secret|"
                             r"signature|sig|code|reset)$", re.I),
    "privilege": re.compile(r"^(role|roles|is_?admin|admin|privilege|privileges|permission|permissions|group|"
                            r"user_?type|account_?type|level|access(_?level)?|scope|is_?staff|superuser)$", re.I),
    "business": re.compile(r"^(price|amount|total|qty|quantity|discount|coupon|promo|voucher|credit|balance|"
                           r"points|fee|rate|plan|tier)$", re.I),
}
_NUMERIC_SEGMENT = re.compile(r"/(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
                              r"[0-9a-f]{24})(?=/|$)", re.I)


@dataclass
class EndpointProfile:
    url: str
    host: str
    path: str
    function: str
    is_api: bool
    params: dict[str, list[str]] = field(default_factory=dict)      # name -> roles
    param_values: dict[str, str] = field(default_factory=dict)
    path_object_ids: list[str] = field(default_factory=list)
    sensitive: bool = False
    state_changing_hint: bool = False
    scheme: str = "https"

    def roles(self) -> set[str]:
        return {r for roles in self.params.values() for r in roles}

    def params_with(self, role: str) -> list[str]:
        return [p for p, roles in self.params.items() if role in roles]

    def as_dict(self) -> dict:
        return {"function": self.function, "is_api": self.is_api, "params": self.params,
                "path_object_ids": self.path_object_ids, "sensitive": self.sensitive,
                "state_changing_hint": self.state_changing_hint}


def endpoint_function(path: str, category_hint: str | None = None) -> str:
    for name, pattern in _FUNCTIONS:
        if pattern.search(path):
            return name
    if category_hint in {"login", "register", "api_doc", "robots", "sitemap", "security_txt", "script", "static"}:
        return {"robots": "metadata", "sitemap": "metadata", "security_txt": "metadata", "script": "static"}.get(
            category_hint, category_hint)
    if _API.search(path) or category_hint == "api":
        return "api"
    return "page"


def param_roles(name: str) -> list[str]:
    return [role for role, pattern in PARAM_ROLES.items() if pattern.match(name)]


def profile(url: str, category_hint: str | None = None) -> EndpointProfile:
    parts = urlsplit(url)
    path = unquote(parts.path or "/")
    function = endpoint_function(path, category_hint)
    params: dict[str, list[str]] = {}
    values: dict[str, str] = {}
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key not in params:
            params[key] = param_roles(key)
            values[key] = value
    ids = [m.group(1) for m in _NUMERIC_SEGMENT.finditer(path)]
    is_api = bool(_API.search(path)) or function in {"api", "graphql"} or category_hint == "api"
    return EndpointProfile(
        url=url, host=(parts.hostname or "").lower(), path=path, function=function, is_api=is_api,
        params=params, param_values=values, path_object_ids=ids,
        sensitive=function in SENSITIVE_FUNCTIONS or bool(ids and function in {"api", "account", "download"}),
        state_changing_hint=bool(STATE_CHANGING_WORDS.search(path)), scheme=(parts.scheme or "https").lower(),
    )
