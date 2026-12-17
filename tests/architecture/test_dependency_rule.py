"""The dependency rule of docs/architecture.md, beyond what the import-linter contracts express."""

import ast
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "secrets_rotation"


def imported_modules(layer: str) -> list[tuple[str, str]]:
    found = []
    for path in sorted((PACKAGE / layer).rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if isinstance(node, ast.Import):
                found.extend((path.name, alias.name) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    # Relative imports may not climb out of the layer.
                    package = path.parent.relative_to(PACKAGE.parent).parts
                    depth = len(package) - (node.level - 1)
                    found.append((path.name, ".".join([*package[:depth], *filter(None, [node.module])])))
                else:
                    found.append((path.name, node.module))
    return found


def allowed(module: str, own: tuple[str, ...]) -> bool:
    return module.split(".")[0] in sys.stdlib_module_names or any(
        module == prefix or module.startswith(f"{prefix}.") for prefix in own
    )


@pytest.mark.parametrize(
    ("layer", "own"),
    [
        ("domain", ("secrets_rotation.domain",)),
        ("application", ("secrets_rotation.domain", "secrets_rotation.application")),
    ],
)
def test_layer_imports_only_the_standard_library_and_inner_layers(layer, own):
    modules = imported_modules(layer)
    assert modules, f"no imports found under {layer}"
    offending = [(name, module) for name, module in modules if not allowed(module, own)]
    assert offending == []


def test_the_checker_catches_outward_imports():
    assert not allowed("boto3", ("secrets_rotation.domain",))
    assert not allowed("secrets_rotation.infrastructure.aws", ("secrets_rotation.domain",))
    assert not allowed("secrets_rotation.domainx", ("secrets_rotation.domain",))
    assert allowed("collections.abc", ("secrets_rotation.domain",))


def test_every_rotator_has_one_composition_root_with_a_lambda_handler():
    roots = sorted(
        path.stem for path in (PACKAGE / "composition").glob("*.py") if path.stem not in {"__init__", "runtime"}
    )
    assert roots == ["cloudflare_token", "iam_access_key", "postgres_alternating_users", "random_value"]
    for root in roots:
        tree = ast.parse((PACKAGE / "composition" / f"{root}.py").read_text())
        assert "lambda_handler" in {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
