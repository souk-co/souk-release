from schema import validate


def test_nested_payout_error_never_exposes_values_or_dynamic_keys():
    schema = {
        "type": "object",
        "properties": {
            "payouts": {"type": "object", "additionalProperties": {"type": "integer"}},
        },
        "required": ["payouts"],
    }
    assert validate({"payouts": {"private-member": "private-value"}}, schema) == {
        "path": "$.payouts.*",
        "expected": "integer",
    }
    assert validate({"payouts": {"member": True}}, schema)["expected"] == "integer"
    assert validate({"payouts": {"member": 3}}, schema) is None
    assert validate({}, schema, partial=True) is None
    assert validate({}, schema)["path"] == "$.payouts"


def test_nested_required_enum_bounds_and_extra_properties():
    schema = {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {"mode": {"type": "string", "enum": ["read"]}},
            "required": ["mode"],
            "additionalProperties": False,
        },
    }
    assert validate([{}], schema, partial=True)["path"] == "$[0].mode"
    assert validate([{"mode": "private-value"}], schema) == {
        "path": "$[0].mode",
        "expected": "string from enum",
    }
    assert validate([{"mode": "read", "private-key": 1}], schema)["path"] == "$[0].*"
    assert validate([{"mode": "read"}], schema) is None
    days = {"type": "integer", "minimum": 1, "maximum": 30}
    assert [validate(n, days) is None for n in (0, 1, 30, 31)] == [0, 1, 1, 0]


def test_every_host_tool_says_what_it_does_and_what_each_argument_holds():
    from tools import builtins

    for tool in builtins().values():
        if tool.schema is None:  # runtime natives bring the runtime's own schema
            continue
        assert tool.schema["description"], tool.name
        for name, field in tool.schema["properties"].items():
            assert field.get("description"), f"{tool.name}.{name}"
