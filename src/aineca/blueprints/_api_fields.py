# SPDX-License-Identifier: GPL-3.0-or-later
"""Fields shared by the API's schemas."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import marshmallow as ma

from aineca import inputs


def computed(
    kind: str | list[str], value: Callable[[Any], Any], description: str = ""
) -> ma.fields.Function:
    """A field of an answer, worked out from the object.

    Args:
        kind: Its JSON type, which the specification cannot guess.
        value: Works the value out.
        description: What it is, for the specification.

    Returns:
        The field.
    """
    metadata: dict[str, Any] = {"type": kind}
    if description:
        metadata["description"] = description
    return ma.fields.Function(value, metadata=metadata)


class _Text(ma.fields.String):
    """A text of a request, checked as in the pages; its limit is published."""

    _check = staticmethod(inputs.line)

    def __init__(self, limit: int, **options: Any) -> None:
        """Create the field.

        Args:
            limit: The most characters it may have.
            options: Those of any field.
        """
        self.limit = limit
        super().__init__(validate=ma.validate.Length(max=limit), **options)

    def _deserialize(self, value: Any, attr: Any, data: Any, **kwargs: Any) -> str:
        text = super()._deserialize(value, attr, data, **kwargs)
        try:
            return self._check(str(text), self.limit)
        except inputs.InputError as exc:
            raise ma.ValidationError(str(exc)) from None


class Line(_Text):
    """A text of one line, with nothing invisible: a name, a title."""


class Prose(_Text):
    """A text that may have several lines: a comment, a description, a PEM file."""

    _check = staticmethod(inputs.prose)


def lines(limit: int, most: int = inputs.LIST, **options: Any) -> ma.fields.List[Any]:
    """A list of texts of one line.

    Args:
        limit: The most characters each may have.
        most: The most texts.
        options: Those of any field.

    Returns:
        The field.
    """
    return ma.fields.List(Line(limit), validate=ma.validate.Length(max=most), **options)


class NamePageSchema(ma.Schema):
    """Where a list of accounts, ordered by user name, starts."""

    after = Line(
        inputs.NAME, load_default="", metadata={"description": "Only the names after this one"}
    )
    limit = ma.fields.Integer(load_default=50, validate=ma.validate.Range(1, 500))


SEND_LINK = (
    "Send the setup link to the account's address by e-mail instead of returning it. "
    "Only for an account that is a subscriber and nothing else, while administrators "
    "allow setup links by e-mail"
)


def setup_link_field(hours: int) -> ma.fields.String:
    """The setup link of an answer, absent when it went by e-mail.

    Args:
        hours: How long a link returned works.

    Returns:
        The field.
    """
    return ma.fields.String(
        required=True,
        allow_none=True,
        metadata={
            "description": f"Give it to the owner; it works once, for {hours} hours. "
            "Null when e-mail was asked for: link_sent says whether it went; if not, "
            "the owner asks for one from the sign-in page, or the account is reset"
        },
    )


def link_sent_field() -> ma.fields.Boolean:
    """Whether the setup link went by e-mail.

    Returns:
        The field.
    """
    return ma.fields.Boolean(
        required=True,
        metadata={"description": "Whether AINECA is sending the setup link by e-mail"},
    )
