from __future__ import annotations

import importlib.util
import sys
from contextlib import contextmanager
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_module(module_path: Path, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
        return module
    finally:
        sys.modules.pop(module_name, None)


@contextmanager
def _fresh_import_state(*names: str):
    """Hide the named modules, then put back the very objects other tests already imported."""
    original_path = list(sys.path)
    saved = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    try:
        yield
    finally:
        sys.path[:] = original_path
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(saved)


def test_recon_modules_use_receipt_selected_helper_root() -> None:
    modules = {
        "ai_recon_portable_test": PROJECT_ROOT / "agents" / "ai_recon.py",
        "autonomous_recon_portable_test": PROJECT_ROOT / "agents" / "autonomous_recon.py",
    }

    with _fresh_import_state("scope_validator", "rate_limiter"):
        for module_name, module_path in modules.items():
            module = _load_module(module_path, module_name)
            assert module.ScopeValidator is not None
            assert module.RateLimiter is not None
        assert str(PROJECT_ROOT / "agents") in sys.path


def test_code_review_tolerates_absent_optional_bounty_tools() -> None:
    with _fresh_import_state("subagent_logger"):
        module = _load_module(PROJECT_ROOT / "agents" / "code_review.py", "code_review_portable_test")
        assert module.SubagentLogger is None
        assert callable(module.compute_pte_lite)


def test_import_checks_leave_the_shared_modules_in_place() -> None:
    marker = type(sys)("scope_validator")
    before = sys.modules.get("scope_validator")
    sys.modules["scope_validator"] = marker
    try:
        test_recon_modules_use_receipt_selected_helper_root()
        assert sys.modules["scope_validator"] is marker
    finally:
        if before is None:
            sys.modules.pop("scope_validator", None)
        else:
            sys.modules["scope_validator"] = before
