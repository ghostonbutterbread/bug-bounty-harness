"""Vulnerability class labels and aliases shared by MapStore, controls, and gadgets."""
from __future__ import annotations

import functools
import json
from pathlib import Path

CLASS_SKILLS = Path(__file__).resolve().parent / "class-skills.json"


def _class_key(value: str) -> str:
    return "-".join(str(value).strip().lower().replace("_", " ").split())


@functools.lru_cache(maxsize=1)
def class_labels() -> dict[str, str]:
    """Class name or alias -> canonical class, from agents/class-skills.json."""
    classes = json.loads(CLASS_SKILLS.read_text(encoding="utf-8"))["classes"]
    return {_class_key(label): name for name, spec in classes.items()
            for label in [name, *(spec.get("aliases") or [])]}
