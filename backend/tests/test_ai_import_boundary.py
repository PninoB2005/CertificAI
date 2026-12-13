"""Architecture test — the AI module imports no crypto / CA / signing module.

Validates: Requirements 13.4

Requirement 13.4 states that the AI module never generates, modifies, or
validates any digital signature or certificate. The design enforces this
*structurally*: ``app/services/ai_service.py`` must not import the crypto / CA /
signing / verification / certificate layer, nor the ``cryptography`` package.

This is an **architecture test**, not a property/hypothesis test. It is
deterministic: it statically parses the AI service source with the :mod:`ast`
module, collects every imported module name (both ``import X`` and
``from X import Y``), and asserts none of them is — or lives under — a forbidden
module. A second, stronger check parses the first-party ``app.*`` modules the AI
service imports (transitively) and asserts the forbidden layer is never pulled
in through an intermediary either. The direct static check is the primary,
authoritative assertion; the transitive check is defence in depth.

Keeping this test free of the application runtime (no DB, no FastAPI, no crypto
import) means it can run in isolation and its own imports never violate the
boundary it is protecting.
"""

from __future__ import annotations

import ast
from pathlib import Path

# --- Locate the source under test --------------------------------------------

# tests/ -> backend/ ; the app package lives next to the tests directory.
_BACKEND_ROOT = Path(__file__).resolve().parent.parent
_APP_ROOT = _BACKEND_ROOT / "app"
_AI_SERVICE = _APP_ROOT / "services" / "ai_service.py"


# --- The forbidden import surface (design "Layering rule", R13.4) ------------

# First-party modules the AI layer must never depend on. Matching is by prefix
# so a submodule (e.g. ``app.services.crypto_service.helpers``) is caught too.
FORBIDDEN_APP_PREFIXES: tuple[str, ...] = (
    "app.services.crypto_service",
    "app.services.ca_service",
    "app.services.signing_service",
    "app.services.verification_service",
    "app.services.certificate_service",
)

# Third-party crypto primitive package. The AI layer operates on plain numbers
# only and must never reach for cryptographic primitives directly.
FORBIDDEN_THIRD_PARTY_PREFIXES: tuple[str, ...] = ("cryptography",)

_ALL_FORBIDDEN_PREFIXES: tuple[str, ...] = (
    FORBIDDEN_APP_PREFIXES + FORBIDDEN_THIRD_PARTY_PREFIXES
)


def _is_forbidden(module: str) -> bool:
    """Return ``True`` if ``module`` is or lives under a forbidden prefix.

    Prefix matching is dotted-component aware: ``cryptography`` matches
    ``cryptography.hazmat`` but not an unrelated ``cryptographyx``.
    """
    for prefix in _ALL_FORBIDDEN_PREFIXES:
        if module == prefix or module.startswith(prefix + "."):
            return True
    return False


# --- Static import extraction via ast ----------------------------------------


def _resolve_relative(module: str | None, level: int, source: Path) -> str:
    """Resolve a relative import (``from . import x``) to an absolute module.

    ``level`` is the number of leading dots; ``module`` is the text after them
    (possibly ``None`` for ``from . import x``). The package of ``source`` is
    derived from its path relative to the backend root so a relative import maps
    back to its ``app.<...>`` dotted name.
    """
    package_parts = source.relative_to(_BACKEND_ROOT).with_suffix("").parts
    # Drop the module's own file name to get its containing package, then ascend
    # one extra level per leading dot beyond the first.
    base = list(package_parts[:-1])
    if level > 1:
        base = base[: len(base) - (level - 1)]
    if module:
        base = base + module.split(".")
    return ".".join(base)


def _imported_modules(source: Path) -> set[str]:
    """Return every module name imported by ``source`` (absolute dotted names).

    Covers both ``import a.b`` (records ``a.b``) and ``from a.b import c``
    (records ``a.b``), including relative ``from`` imports resolved against the
    source file's package.
    """
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                modules.add(_resolve_relative(node.module, node.level, source))
            elif node.module:
                modules.add(node.module)
    return modules


def _first_party_app_module_to_path(module: str) -> Path | None:
    """Map an ``app.<...>`` dotted module to its source file, if it exists.

    Returns the ``.py`` file for a module, or the package ``__init__.py`` for a
    package. Non-``app`` modules (stdlib / third-party) return ``None`` so the
    transitive walk stays within first-party code.
    """
    if module != "app" and not module.startswith("app."):
        return None
    rel = Path(*module.split("."))
    candidate = _BACKEND_ROOT / rel.with_suffix(".py")
    if candidate.is_file():
        return candidate
    pkg_init = _BACKEND_ROOT / rel / "__init__.py"
    if pkg_init.is_file():
        return pkg_init
    return None


def _transitive_app_imports(entry: Path) -> dict[str, set[str]]:
    """Walk first-party ``app.*`` imports reachable from ``entry``.

    Returns a mapping of ``module name -> set of modules it imports`` for every
    first-party module reachable from the entry file. Third-party / stdlib
    modules are recorded as edges but not traversed (their sources are not
    first-party and cannot be meaningfully parsed here).
    """
    start_module = ".".join(
        entry.relative_to(_BACKEND_ROOT).with_suffix("").parts
    )
    graph: dict[str, set[str]] = {}
    seen_paths: set[Path] = set()
    stack: list[tuple[str, Path]] = [(start_module, entry)]
    while stack:
        module_name, path = stack.pop()
        if path in seen_paths:
            continue
        seen_paths.add(path)
        imports = _imported_modules(path)
        graph[module_name] = imports
        for imported in imports:
            child = _first_party_app_module_to_path(imported)
            if child is not None and child not in seen_paths:
                stack.append((imported, child))
    return graph


# --- Tests -------------------------------------------------------------------


def test_ai_service_source_exists() -> None:
    """The AI service module under test is present (guards path assumptions)."""
    assert _AI_SERVICE.is_file(), f"expected AI service at {_AI_SERVICE}"


def test_ai_service_imports_no_forbidden_module_directly() -> None:
    """PRIMARY: ``ai_service.py`` imports no crypto/CA/signing/cert module.

    Deterministic static check: parse the AI service and assert none of its
    direct imports is or lives under a forbidden prefix (R13.4). A failure here
    is an architecture violation — the AI layer has reached into the crypto
    layer — and must be flagged rather than worked around.

    Validates: Requirements 13.4
    """
    imports = _imported_modules(_AI_SERVICE)
    offending = sorted(m for m in imports if _is_forbidden(m))
    assert not offending, (
        "ai_service.py violates the R13.4 import boundary by importing "
        f"forbidden module(s): {offending}. The AI layer must not depend on "
        "the crypto / CA / signing / verification / certificate layer or the "
        "'cryptography' package."
    )


def test_ai_service_does_not_import_the_cryptography_package() -> None:
    """``ai_service.py`` never imports the ``cryptography`` primitive package.

    The AI layer scores plain numeric features; reaching for cryptographic
    primitives would couple it to certificate/signature material (R13.4).

    Validates: Requirements 13.4
    """
    imports = _imported_modules(_AI_SERVICE)
    crypto_pkg = sorted(
        m
        for m in imports
        if m == "cryptography" or m.startswith("cryptography.")
    )
    assert not crypto_pkg, (
        "ai_service.py imports the 'cryptography' package: "
        f"{crypto_pkg}. The AI layer must not use crypto primitives (R13.4)."
    )


def test_ai_service_transitively_imports_no_forbidden_module() -> None:
    """STRONGER: no first-party module reachable from the AI service is forbidden.

    Parse every first-party ``app.*`` module transitively reachable from the AI
    service and assert the forbidden crypto layer is never pulled in through an
    intermediary either. This catches an indirect dependency (AI -> helper ->
    crypto) that the direct check alone would miss.

    Validates: Requirements 13.4
    """
    graph = _transitive_app_imports(_AI_SERVICE)
    violations: list[str] = []
    for module_name, imported in sorted(graph.items()):
        for dep in sorted(imported):
            if _is_forbidden(dep):
                violations.append(f"{module_name} -> {dep}")
    assert not violations, (
        "The AI service transitively depends on the forbidden crypto layer "
        f"via: {violations}. The AI module (and everything it imports) must "
        "stay free of the crypto / CA / signing / verification / certificate "
        "layer (R13.4)."
    )


def test_boundary_detector_flags_a_known_forbidden_module() -> None:
    """Sanity check: the forbidden-prefix matcher actually fires.

    Guards against the architecture test silently passing because the matcher
    is broken (e.g. an empty prefix list). A representative forbidden module and
    one of its submodules must be rejected; a benign stdlib/first-party module
    must be accepted.
    """
    assert _is_forbidden("app.services.crypto_service")
    assert _is_forbidden("app.services.ca_service.helpers")
    assert _is_forbidden("cryptography")
    assert _is_forbidden("cryptography.hazmat.primitives")
    assert not _is_forbidden("app.core.config")
    assert not _is_forbidden("math")
    # A name that merely shares a prefix string but not a dotted boundary.
    assert not _is_forbidden("cryptographyx")
