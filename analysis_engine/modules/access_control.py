"""Access control: IDOR, BOLA, BFLA, broken access control, horizontal / vertical
authorization weaknesses and privilege-escalation indicators."""

from __future__ import annotations

import json
import re

from analysis_engine.modules.base import AnalysisModule, endpoint_steps, steps_for
from analysis_engine.signals import Signal, Strength
from database.enums import VulnCategory as C

_USER_DATA_KEYS = re.compile(r'"(email|username|user_?id|owner(_?id)?|account(_?id)?|phone|address|full_?name|'
                             r'first_?name|last_?name|balance|ssn|dob)"\s*:', re.I)
_LOGIN_PAGE = re.compile(r'(type=["\']password["\']|<form[^>]*(login|signin|sign-in)|please (log|sign) in)', re.I)
_ADMIN_CONTENT = re.compile(r"(admin(istration)? (panel|dashboard|console)|manage users|user management|"
                            r"system settings|\"(users|roles|permissions)\"\s*:\s*\[)", re.I)
_PRIV_IN_RESPONSE = re.compile(r'"(role|roles|is_?admin|is_?staff|permissions|user_?type)"\s*:', re.I)


class AccessControlModule(AnalysisModule):
    id = "access_control"
    name = "Access control"
    description = "IDOR, BOLA, BFLA, broken access control, horizontal/vertical authorization, privilege escalation"
    categories = (C.IDOR, C.BOLA, C.BFLA, C.BROKEN_ACCESS_CONTROL, C.AUTHORIZATION, C.PRIVILEGE_ESCALATION)

    def run(self, ctx) -> list[Signal]:
        out: list[Signal] = []
        for e in ctx.endpoints:
            p = e.profile
            if p.function in {"static", "metadata"}:
                continue
            id_params = p.params_with("object_id")
            if id_params or p.path_object_ids:
                category = C.BOLA if p.is_api else C.IDOR
                where = f"parameter '{id_params[0]}'" if id_params else "path segment"
                out.append(self.signal(
                    category, f"Object reference in {where} ({p.function})", e.url, Strength.PATTERN,
                    explanation=(f"The {where} references an object. The server must check that the caller may "
                                 f"access that specific object. Endpoint function: {p.function}."),
                    refs=[e.ref], key="object-ref", variant="horizontal",
                    confidence=0.25 if p.sensitive else 0.15,
                    reproducibility=endpoint_steps(e, "Request an object created by your test account A while "
                                                      "logged in as your test account B and compare.")))
            if p.function == "admin":
                out.append(self.signal(
                    C.BFLA, "Administrative function", e.url, Strength.PATTERN,
                    explanation="The path looks like an administrative or internal function; it must only be "
                                "reachable for privileged roles.",
                    refs=[e.ref], key="admin-function", variant="vertical", confidence=0.2,
                    reproducibility=endpoint_steps(e, "Call it with a normal (non-admin) test account and "
                                                      "without authentication; compare with an admin account.")))
            priv = p.params_with("privilege")
            if priv:
                out.append(self.signal(
                    C.PRIVILEGE_ESCALATION, f"Privilege-related parameter '{priv[0]}'", e.url, Strength.PATTERN,
                    explanation=f"'{priv[0]}' looks like a role/permission value controlled by the client "
                                "(mass assignment / privilege escalation indicator).",
                    refs=[e.ref], key=f"priv-param:{priv[0]}", variant="vertical", confidence=0.2,
                    reproducibility=endpoint_steps(e, f"Check whether the server accepts a changed '{priv[0]}' "
                                                      "value for your own test account (read-back only).")))

        for x in ctx.exchanges:
            out.extend(self._from_exchange(x))
        return out

    def _from_exchange(self, x) -> list[Signal]:
        out: list[Signal] = []
        from analysis_engine.classify import profile

        p = profile(x.url)
        if x.status in (401, 403):
            out.append(self.signal(
                C.AUTHORIZATION, "Access is denied (control present)", x.url, Strength.OBSERVED,
                explanation=f"The server answered {x.status}: an access check exists for this request.",
                refs=[x.ref], key="denied", negative=True))
            return out
        if x.status != 200:
            return out
        if p.function == "admin" and not x.authenticated:
            if _LOGIN_PAGE.search(x.body):
                out.append(self.signal(C.BFLA, "Admin path shows a login page", x.url, Strength.OBSERVED,
                                       explanation="The administrative path asks for authentication.",
                                       refs=[x.ref], key="admin-function", negative=True))
            elif _ADMIN_CONTENT.search(x.body):
                out.append(self.signal(
                    C.BFLA, "Administrative content returned without authentication", x.url, Strength.STRONG,
                    explanation="The response to an unauthenticated request contains administrative content.",
                    refs=[x.ref], key="admin-function", variant="vertical",
                    reproducibility=steps_for(x, "Compare with the response for an unprivileged test account.")))
        has_object = bool(p.params_with("object_id") or p.path_object_ids)
        if has_object and x.is_json and not x.authenticated and _USER_DATA_KEYS.search(x.body):
            category = C.BOLA if p.is_api else C.IDOR
            out.append(self.signal(
                category, "User data returned for an object request without authentication", x.url,
                Strength.OBSERVED,
                explanation="A request without cookies or Authorization header returned user-related fields "
                            "for a referenced object. If the object is not public, authorization is missing.",
                refs=[x.ref], key="object-ref", variant="horizontal", confidence=0.5,
                reproducibility=steps_for(x, "Confirm the object is private and belongs to your own test "
                                             "account; never access other users' data.")))
        if x.is_json and _PRIV_IN_RESPONSE.search(x.body):
            try:
                data = json.loads(x.body)
            except ValueError:
                data = None
            if isinstance(data, dict):
                out.append(self.signal(
                    C.PRIVILEGE_ESCALATION, "Role/permission fields exposed in an object", x.url, Strength.OBSERVED,
                    explanation="The object contains role/permission fields; if the same object is writable by "
                                "its owner, check that these fields are not accepted on update (mass assignment).",
                    refs=[x.ref], key="priv-fields", informational=True, confidence=0.3))
        return out
