"""Injection: SQL injection, XSS, command injection, SSTI, LDAP and XML injection indicators."""

from __future__ import annotations

import re
from urllib.parse import unquote

from analysis_engine.classify import profile
from analysis_engine.knowledge import info
from analysis_engine.modules.base import AnalysisModule, endpoint_steps, query_params, reflected_unencoded, steps_for
from analysis_engine.signals import Signal, Strength
from database.enums import VulnCategory as C

SQL_ERRORS = re.compile(
    r"(you have an error in your sql syntax|warning: mysql|mysqli?_|unclosed quotation mark|"
    r"quoted string not properly terminated|ORA-\d{5}|SQLSTATE\[|PG::SyntaxError|pg_query\(\)|"
    r"psycopg2?\.errors|sqlite3?\.OperationalError|SQLite3::|near \".{0,40}\": syntax error|"
    r"syntax error at or near|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|"
    r"javax\.persistence|org\.hibernate\.exception|SequelizeDatabaseError)", re.I)
TEMPLATE_ERRORS = re.compile(r"(jinja2\.exceptions|TemplateSyntaxError|Twig_Error|Twig\\Error|freemarker\.core|"
                             r"org\.thymeleaf|Liquid::SyntaxError|mako\.exceptions|VelocityException)", re.I)
TEMPLATE_PROBES = [(re.compile(r"\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7\s*%>|#\{\s*7\s*\*\s*7\s*\}"),
                    "49"), (re.compile(r"\{\{\s*7\s*\*\s*'7'\s*\}\}"), "7777777")]
COMMAND_OUTPUT = re.compile(r"(uid=\d+\([a-z_][a-z0-9_-]*\)\s+gid=\d+|\broot:x:0:0:|"
                            r"Windows IP Configuration|Volume Serial Number is)", re.I)
SHELL_ERRORS = re.compile(r"(sh: \d+: .{1,80}: not found|/bin/(ba)?sh: |is not recognized as an internal or external "
                          r"command|syntax error near unexpected token)", re.I)
LDAP_ERRORS = re.compile(r"(javax\.naming\.(directory|NamingException)|LDAPException|Bad search filter|"
                         r"ldap_search\(\)|com\.sun\.jndi\.ldap|Invalid DN syntax|IPWorksASP\.LDAP)", re.I)
XML_ERRORS = re.compile(r"(XML parsing error|org\.xml\.sax|lxml\.etree|SimpleXMLElement|DOMDocument::loadXML|"
                        r"XmlException|DOCTYPE is disallowed|EntityRef: expecting|xml\.parsers\.expat|"
                        r"SAXParseException|undefined entity)", re.I)


class InjectionModule(AnalysisModule):
    id = "injection"
    name = "Injection"
    description = "SQL injection, XSS, command injection, SSTI, LDAP injection, XML injection / XXE"
    categories = (C.SQLI, C.XSS, C.COMMAND_INJECTION, C.SSTI, C.LDAP_INJECTION, C.XML_INJECTION)

    def run(self, ctx) -> list[Signal]:
        out: list[Signal] = []
        for e in ctx.endpoints:
            p = e.profile
            if p.function in {"static", "metadata"}:
                continue
            for name, roles in p.params.items():
                if "free_text" in roles:
                    out.append(self._pattern(C.XSS, e, name, "Free-text parameter may be reflected into pages.",
                                             "Send a harmless unique marker such as vx7q<>\"' and check how and "
                                             "where it is reflected and whether it is encoded.", 0.15))
                if "sql_like" in roles or "object_id" in roles:
                    out.append(self._pattern(C.SQLI, e, name, "Parameter is typically used in database queries.",
                                             "Compare a valid value with the same value plus a single quote; look only "
                                             "for error or behaviour differences. Never extract data.", 0.1))
                if "command" in roles:
                    out.append(self._pattern(C.COMMAND_INJECTION, e, name,
                                             "Parameter name suggests it is passed to a system command.",
                                             "Check input validation with harmless values only (e.g. a hostname "
                                             "with a trailing space). Never chain commands on a real program.", 0.15))
                if "template" in roles:
                    out.append(self._pattern(C.SSTI, e, name, "Parameter may be rendered by a template engine.",
                                             "Send a harmless arithmetic expression such as {{7*7}} and check "
                                             "whether 49 appears where the value is shown.", 0.15))
                if "ldap" in roles and p.function in {"login", "account", "search"}:
                    out.append(self._pattern(C.LDAP_INJECTION, e, name,
                                             "Directory-style parameter on a login/search function.",
                                             "Check whether characters such as * ( ) change the result for your "
                                             "own account; no enumeration.", 0.1))
                if "xml" in roles:
                    out.append(self._pattern(C.XML_INJECTION, e, name, "Parameter carries XML data.",
                                             "Check whether DTDs are accepted using a harmless internal entity "
                                             "only; never reference external files or hosts.", 0.15))
            if re.search(r"(\.xml$|/soap|/xmlrpc|/saml|/wsdl)", p.path, re.I):
                out.append(self.signal(C.XML_INJECTION, "XML-based endpoint", e.url, Strength.PATTERN,
                                       explanation="The endpoint accepts or serves XML; parsers may resolve entities.",
                                       refs=[e.ref], key="xml-endpoint", confidence=0.15,
                                       reproducibility=endpoint_steps(e, "Review whether the parser accepts DTDs.")))
        for x in ctx.exchanges:
            out.extend(self._from_exchange(x))
        return out

    def _pattern(self, category, e, name, why, how, conf) -> Signal:
        return self.signal(category, f"{info(category).name} candidate: parameter '{name}'", e.url, Strength.PATTERN, explanation=f"'{name}': {why} (endpoint function: {e.profile.function})",
                           refs=[e.ref], key=f"param:{name}", confidence=conf,
                           reproducibility=endpoint_steps(e, how))

    def _from_exchange(self, x) -> list[Signal]:
        out: list[Signal] = []
        sent = unquote(x.url)
        params = query_params(x.url)
        if x.body and SQL_ERRORS.search(x.body):
            quote_sent = "'" in sent or '"' in sent
            out.append(self.signal(
                C.SQLI, "Database error message in response", x.url,
                Strength.STRONG if quote_sent else Strength.OBSERVED,
                explanation=("The response contains a database error message"
                             + (" after a quote character was sent" if quote_sent else "")
                             + f": '{SQL_ERRORS.search(x.body).group(0)[:80]}'. Input may reach a SQL query unsafely."),
                refs=[x.ref], key="sql-error", confidence=0.65 if quote_sent else 0.4,
                reproducibility=steps_for(x, "Compare with the same request without the quote character.")))
        if x.is_html:
            for name, value in params:
                state = reflected_unencoded(x, value)
                if state is True:
                    csp = "content-security-policy" in x.headers
                    out.append(self.signal(
                        C.XSS, f"Unencoded reflection of parameter '{name}'", x.url, Strength.OBSERVED,
                        explanation=f"The value of '{name}' (with HTML special characters) appears unencoded in an "
                                    "HTML response." + (" A Content-Security-Policy is present and may block "
                                                        "script execution." if csp else ""),
                        refs=[x.ref], key=f"param:{name}", confidence=0.4 if csp else 0.55,
                        reproducibility=steps_for(x, "Check the reflection context (HTML body, attribute, script).")))
                elif state is False:
                    out.append(self.signal(C.XSS, f"Parameter '{name}' is reflected HTML-encoded", x.url,
                                           Strength.OBSERVED, explanation="Special characters are encoded on output.",
                                           refs=[x.ref], key=f"param:{name}", negative=True))
        elif x.is_json:
            for name, value in params:
                if reflected_unencoded(x, value):
                    out.append(self.signal(C.XSS, f"Reflection of '{name}' in a JSON response", x.url,
                                           Strength.OBSERVED, informational=True, refs=[x.ref],
                                           key=f"json-reflect:{name}",
                                           explanation="The value is reflected in JSON. This is only exploitable if "
                                                       "a client renders it as HTML or the content type is sniffed."))
        for probe, expected in TEMPLATE_PROBES:
            if probe.search(sent) and x.body and expected in x.body and not probe.search(x.body):
                out.append(self.signal(C.SSTI, "Template expression was evaluated", x.url, Strength.STRONG,
                                       explanation=f"The request contained a template expression and the response "
                                                   f"contains its result ({expected}) instead of the expression.",
                                       refs=[x.ref], key="template-eval", confidence=0.7,
                                       reproducibility=steps_for(x, "Repeat with a different harmless expression.")))
        if x.body and TEMPLATE_ERRORS.search(x.body):
            out.append(self.signal(C.SSTI, "Template engine error in response", x.url, Strength.OBSERVED,
                                   explanation="A template engine error message is shown to the client.",
                                   refs=[x.ref], key="template-error"))
        if x.body and COMMAND_OUTPUT.search(x.body):
            p = profile(x.url)
            category = C.PATH_TRAVERSAL if p.params_with("file_path") and "root:x:0:0" in x.body else C.COMMAND_INJECTION
            out.append(self.signal(category, "Operating-system output in response", x.url, Strength.STRONG,
                                   explanation=f"The response contains operating-system output "
                                               f"('{COMMAND_OUTPUT.search(x.body).group(0)[:60]}').",
                                   refs=[x.ref], key="os-output", confidence=0.75,
                                   reproducibility=steps_for(x, "Report immediately; do not run further commands.")))
        if x.body and SHELL_ERRORS.search(x.body):
            out.append(self.signal(C.COMMAND_INJECTION, "Shell error message in response", x.url, Strength.OBSERVED,
                                   explanation="A shell error suggests input reaches a command interpreter.",
                                   refs=[x.ref], key="shell-error"))
        if x.body and LDAP_ERRORS.search(x.body):
            out.append(self.signal(C.LDAP_INJECTION, "LDAP error message in response", x.url, Strength.OBSERVED,
                                   explanation="A directory (LDAP) error is exposed; input may reach an LDAP filter.",
                                   refs=[x.ref], key="ldap-error"))
        if x.body and XML_ERRORS.search(x.body):
            out.append(self.signal(C.XML_INJECTION, "XML parser error in response", x.url, Strength.OBSERVED,
                                   explanation="An XML parser error is exposed; check the parser's DTD/entity settings.",
                                   refs=[x.ref], key="xml-error"))
        return out
