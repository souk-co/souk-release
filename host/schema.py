"""Validation for the JSON Schema subset used by host tool arguments."""

from collections.abc import Sequence
from typing import TypedDict, cast


class Schema(TypedDict, total=False):
    """The subset validate() enforces, once schema_problem() accepts it."""

    type: str | list[str]
    properties: dict[str, "Schema"]
    required: Sequence[str]
    items: "Schema"
    enum: list[object]
    anyOf: list["Schema"]
    additionalProperties: "bool | Schema"
    description: str
    # Refused in a program's tool: only host tools state bounds.
    minimum: int
    maximum: int


class Invalid(TypedDict):
    path: str
    expected: str | list[str]


def validate(
    value: object,
    schema: Schema,
    *,
    partial: bool = False,
    path: str = "$",
    required: Sequence[str] = (),
) -> Invalid | None:
    """Return the first safe error; paths never include caller-controlled map keys."""
    if "anyOf" in schema:
        errors = [validate(value, option, path=path) for option in schema["anyOf"]]
        if all(errors):
            return Invalid(
                path=path, expected=" or ".join(str(e["expected"]) for e in errors if e)
            )
        return None
    kind = schema.get("type")
    types = kind if isinstance(kind, list) else [kind] if kind else []
    matches = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": type(value) is int,
        "number": type(value) in (int, float),
        "boolean": type(value) is bool,
        "null": value is None,
    }
    expected = " or ".join(types)
    if types and not any(matches[t] for t in types):
        return Invalid(path=path, expected=expected)
    if "enum" in schema and not any(
        type(value) is type(option) and value == option for option in schema["enum"]
    ):
        return Invalid(path=path, expected=expected + " from enum")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        low, high = schema.get("minimum"), schema.get("maximum")
        if (low is not None and value < low) or (high is not None and value > high):
            bounds = f"from {low}" if low is not None else ""
            bounds += f" up to {high}" if high is not None else ""
            return Invalid(path=path, expected=f"{expected} {bounds.strip()}")
    if isinstance(value, dict):
        # A JSON object, whose keys are text.
        entries = cast("dict[str, object]", value)
        properties = schema.get("properties", {})
        if not partial:
            for key in (*schema.get("required", ()), *required):
                if key not in entries:
                    return Invalid(
                        path=f"{path}.{key}",
                        expected=properties.get(key, {}).get("type", "required field"),
                    )
        for key, item in entries.items():
            if key in properties:
                error = validate(item, properties[key], path=f"{path}.{key}")
            else:
                extra = schema.get("additionalProperties", True)
                if extra is False:
                    return Invalid(path=path + ".*", expected="declared property")
                error = (
                    validate(item, extra, path=path + ".*")
                    if isinstance(extra, dict)
                    else None
                )
            if error:
                return error
    if isinstance(value, list) and "items" in schema:
        listed = cast("list[object]", value)
        for index, item in enumerate(listed):
            error = validate(item, schema["items"], path=f"{path}[{index}]")
            if error:
                return error
    return None


KEYWORDS = {
    "type",
    "properties",
    "required",
    "items",
    "enum",
    "anyOf",
    "additionalProperties",
    "description",
}
TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def schema_problem(schema: object) -> str | None:
    """Why validate() can't enforce this schema, or None: only its subset is accepted."""
    if not isinstance(schema, dict):
        return "a schema is an object"
    # A JSON object, whose keys are text.
    schema = cast("dict[str, object]", schema)
    if extra := schema.keys() - KEYWORDS:
        return "unsupported schema keywords: " + ", ".join(sorted(extra))
    kind = schema.get("type", [])
    kinds = cast("list[object]", kind) if isinstance(kind, list) else [kind]
    if not all(isinstance(k, str) and k in TYPES for k in kinds):
        return "type must be among " + ", ".join(sorted(TYPES))
    shapes: dict[str, type | tuple[type, ...]] = dict(
        description=str,
        enum=list,
        required=list,
        properties=dict,
        anyOf=list,
        items=dict,
        additionalProperties=(bool, dict),
    )
    for key, shape in shapes.items():
        if key in schema and not isinstance(schema[key], shape):
            return f"{key} has the wrong shape"
    # The shapes checked above: required and anyOf lists, properties an object.
    required = cast("list[object]", schema.get("required", []))
    if not all(isinstance(r, str) for r in required):
        return "required lists property names"
    children = [
        *cast("dict[str, object]", schema.get("properties", {})).values(),
        *cast("list[object]", schema.get("anyOf", [])),
    ]
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), dict):
            children.append(schema[key])
    return next(filter(None, map(schema_problem, children)), None)
