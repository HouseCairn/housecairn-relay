# SPDX-License-Identifier: AGPL-3.0-only
"""The JSON parser of every route: DRF's, with a body nested too deep for Python's parser
refused as any other body that is not JSON (400), instead of a server error."""

from __future__ import annotations

from collections.abc import Mapping
from typing import IO, Any

from rest_framework.exceptions import ParseError
from rest_framework.parsers import JSONParser


class SafeJSONParser(JSONParser):
    def parse(
        self,
        stream: IO[Any],
        media_type: str | None = None,
        parser_context: Mapping[str, Any] | None = None,
    ) -> Any:
        try:
            return super().parse(stream, media_type, parser_context)
        except RecursionError as error:
            raise ParseError("The body is not valid JSON.") from error
