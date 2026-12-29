import pytest

from ai_hacking_agent.policy.safe_json import validate_json_structure


def test_safe_json_accepts_bounded_json_values():
    validate_json_structure({
        "target": "example.com",
        "ports": [80, 443],
        "enabled": True,
        "metadata": None,
        "weight": 1.5,
    })


def test_safe_json_rejects_cycles():
    value = []
    value.append(value)
    with pytest.raises(ValueError, match="cycle"):
        validate_json_structure(value)


def test_safe_json_rejects_excessive_depth_and_node_count():
    nested = {}
    cursor = nested
    for _ in range(40):
        cursor["next"] = {}
        cursor = cursor["next"]
    with pytest.raises(ValueError, match="nested too deeply"):
        validate_json_structure(nested)
    with pytest.raises(ValueError, match="too many values"):
        validate_json_structure([1, 2, 3], max_nodes=3)


@pytest.mark.parametrize("value", [
    {"number": float("nan")},
    {"number": float("inf")},
    {1: "non-string key"},
    {"invalid": "\ud800"},
    {"object": object()},
])
def test_safe_json_rejects_non_json_values(value):
    with pytest.raises(ValueError):
        validate_json_structure(value)


def test_safe_json_accepts_shared_non_cyclic_references():
    shared = {"ok": True}
    validate_json_structure({"left": shared, "right": shared})
