# SPDX-License-Identifier: GPL-3.0-or-later
"""The API's reference page, made from its OpenAPI specification.

The specification is in English only, and so are the descriptions taken from
it; the page marks them as such.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Final

from flask import current_app
from flask_babel import LazyString
from flask_babel import lazy_gettext as _l

from aineca.auth import BLUEPRINT_PERMISSIONS
from aineca.auth.roles import PERMISSIONS, ROLE_LABELS

GROUPS: Final[dict[str, LazyString]] = {
    "health": _l("Service health"),
    "ca-certificates-api": _l("CA certificates"),
    "me-api": _l("Your account"),
    "my-api": _l("Your requests and certificates"),
    "registration-api": _l("Registration authority"),
    "subscribers-api": _l("Subscribers"),
    "authorities-api": _l("Certification authorities"),
    "ca-profiles-api": _l("CA profiles"),
    "profiles-api": _l("Certificate profiles"),
    "officers-api": _l("Registration officers"),
    "proposals-api": _l("Second approvals"),
    "users-api": _l("Users and roles"),
    "settings-api": _l("Settings"),
    "messages-api": _l("Messages on any request"),
    "audit-log": _l("Audit log"),
    "certificate-registration-api": _l("Registering a client certificate"),
}
_METHODS: Final = ("get", "post", "put", "patch", "delete")
_DEPTH: Final = 4
_SAMPLES: Final = {"integer": 1, "number": 1, "boolean": True, "string": "…"}


@dataclass(frozen=True)
class Field:
    """A parameter, or a field of a request or an answer."""

    name: str
    type: str
    required: bool = False
    description: str = ""
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class Operation:
    """One call of the API."""

    method: str
    path: str
    summary: str
    roles: tuple[LazyString, ...]
    public: bool
    parameters: tuple[tuple[str, Field], ...]
    body: tuple[Field, ...]
    body_type: str
    example: str
    status: str
    answer: tuple[Field, ...]
    answer_list: bool

    @property
    def id(self) -> str:
        """An identifier for the page."""
        return re.sub(r"[^a-z0-9]+", "-", f"{self.method}-{self.path}".lower()).strip("-")

    @property
    def curl(self) -> str:
        """A command that makes this call."""
        lines = [f"curl -X {self.method}" if self.method != "GET" else "curl"]
        if not self.public:
            lines.append('-H "Authorization: Bearer $TOKEN"')
        if self.body_type == "json":
            lines += ['-H "Content-Type: application/json"', f"-d {shlex.quote(self.example)}"]
        elif self.body_type == "file":
            lines += [f"-F {f.name}=@file" for f in self.body]
        elif self.method != "GET":
            # Every write says it sends JSON, even without a body.
            lines.append('-H "Content-Type: application/json"')
        lines.append(f'"$AINECA{self.path}"')
        return " \\\n  ".join(lines)


@dataclass
class Group:
    """The calls on one subject."""

    name: str
    title: LazyString
    description: str
    operations: list[Operation] = field(default_factory=list)


class _Reader:
    """Reads schemas, following their references."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self._schemas = spec.get("components", {}).get("schemas", {})

    def resolve(self, schema: dict[str, Any]) -> dict[str, Any]:
        """Follow a schema's reference, if it is one."""
        if "allOf" in schema and len(schema["allOf"]) == 1:
            schema = schema["allOf"][0]
        name = schema.get("$ref", "").rpartition("/")[2]
        found: dict[str, Any] = self._schemas[name] if name else schema
        return found

    def type_of(self, schema: dict[str, Any]) -> str:
        """Name a schema's type, as in JSON."""
        schema = self.resolve(schema)
        kind = schema.get("type", "")
        if isinstance(kind, list):
            return " | ".join(kind)
        if kind == "array":
            inner = self.type_of(schema.get("items", {}))
            return f"array of {inner}" if inner else "array"
        return str(schema.get("format") or kind)

    def fields(self, schema: dict[str, Any], prefix: str = "", depth: int = 0) -> Iterator[Field]:
        """List a schema's fields, those of inner objects after their parent."""
        schema = self.resolve(schema)
        required = schema.get("required", [])
        for name, inner in schema.get("properties", {}).items():
            found = self.resolve(inner)
            yield Field(
                prefix + name,
                self.type_of(inner),
                name in required,
                inner.get("description", found.get("description", "")),
                tuple(str(v) for v in found.get("enum", ()) if v),
            )
            if depth < _DEPTH:
                yield from self.fields(inner, f"{prefix}{name}.", depth + 1)

    def example(self, schema: dict[str, Any], depth: int = 0) -> Any:
        """Make a value that fits a schema, for the caller to adapt."""
        schema = self.resolve(schema)
        kind = schema.get("type", "string")
        kind = kind[0] if isinstance(kind, list) else kind
        if schema.get("enum"):
            return next((v for v in schema["enum"] if v), "")
        if kind in _SAMPLES and schema.get("default") not in {None, ""}:
            return schema["default"]
        if kind == "array":
            return [self.example(schema.get("items", {}), depth + 1)] if depth < _DEPTH else []
        if kind == "object":
            if depth >= _DEPTH:
                return {}
            return {
                name: self.example(inner, depth + 1)
                for name, inner in schema.get("properties", {}).items()
                if not inner.get("readOnly")
                and ("default" not in inner or inner["default"] is not None)
            }
        return _SAMPLES.get(kind, "…")


def _permissions() -> dict[tuple[str, str], str]:
    """The permission each call needs, by path and method."""
    needed = {}
    for rule in current_app.url_map.iter_rules():
        blueprint = rule.endpoint.partition(".")[0]
        view = getattr(current_app.view_functions[rule.endpoint], "view_class", None)
        path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule.rule)
        for method in _METHODS if view else ():
            handler = getattr(view, method, None)
            default = BLUEPRINT_PERMISSIONS.get(blueprint, "")
            needed[path, method] = getattr(handler, "aineca_permission", default)
    return needed


def _operation(
    reader: _Reader, path: str, method: str, item: dict[str, Any], permission: str
) -> Operation:
    content = item.get("requestBody", {}).get("content", {})
    body_type = "json" if "application/json" in content else "file" if content else ""
    body = next(iter(content.values()))["schema"] if content else {}
    status = next((s for s in item["responses"] if s.startswith("2")), "")
    answers = item["responses"].get(status, {}).get("content", {})
    answer = reader.resolve(next(iter(answers.values()))["schema"]) if answers else {}
    listed = answer.get("type") == "array"
    example = reader.example(body) if body_type == "json" else {}
    parameters = [
        (
            p["in"],
            Field(
                p["name"],
                reader.type_of(p.get("schema", {})),
                p.get("required", False),
                p.get("description", ""),
                tuple(v for v in p.get("schema", {}).get("enum", ()) if v),
            ),
        )
        for p in item.get("parameters", [])
    ]
    roles = [ROLE_LABELS[r] for r in ROLE_LABELS if r in PERMISSIONS.get(permission, ())]
    return Operation(
        method=method.upper(),
        path=path,
        summary=item.get("summary", ""),
        roles=tuple(roles),
        public=item.get("security") == [],
        parameters=tuple(parameters),
        body=tuple(reader.fields(body)),
        body_type=body_type,
        example=json.dumps(example, indent=2, ensure_ascii=False) if body_type == "json" else "",
        status=status,
        answer=tuple(reader.fields(answer["items"] if listed else answer)),
        answer_list=listed,
    )


def groups(spec: dict[str, Any]) -> list[Group]:
    """Describe every call, by subject.

    Args:
        spec: The OpenAPI specification.

    Returns:
        The groups, in the order of the page.
    """
    about = {tag["name"]: tag.get("description", "") for tag in spec["tags"]}
    found = {name: Group(name, title, about[name]) for name, title in GROUPS.items()}
    reader, needed = _Reader(spec), _permissions()
    for path, item in spec["paths"].items():
        shared = item.get("parameters", [])
        for method in _METHODS:
            if method not in item:
                continue
            call = {**item[method], "parameters": shared + item[method].get("parameters", [])}
            operation = _operation(reader, path, method, call, needed.get((path, method), ""))
            found[call["tags"][0]].operations.append(operation)
    return list(found.values())
