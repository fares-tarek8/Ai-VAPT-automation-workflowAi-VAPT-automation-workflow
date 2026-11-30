from agent_host import Triage
from pydantic import ValidationError


def test_summary(name, summary, expected):
    try:
        result = Triage.model_validate({
            "summary": summary,
            "notes": [],
            "next_steps": ["Review security findings."]
        })

        assert result.summary == expected
        assert result.notes == []
        assert result.next_steps == [
            "Review security findings."
        ]

        print(f"[PASS] {name}")
        print(f"Summary: {result.summary}\n")

    except (ValidationError, AssertionError) as exc:
        print(f"[FAIL] {name}: {exc}\n")


# Test 1: Normal summary
test_summary(
    "Clean summary",
    "The scan detected missing security headers.",
    "The scan detected missing security headers."
)

# Test 2: Malformed summary
test_summary(
    "Duplicated JSON",
    "The scan detected missing security headers."
    "','notes':[],'next_steps':['Review findings']}{",
    "The scan detected missing security headers."
)

# Test 3: Extra whitespace
test_summary(
    "Extra whitespace",
    "   Security findings require review.   ",
    "Security findings require review."
)

# Test 4: Empty summary
try:
    Triage.model_validate({
        "summary": "",
        "notes": [],
        "next_steps": []
    })
    print("[FAIL] Empty summary was accepted")
except ValidationError:
    print("[PASS] Empty summary rejected")
