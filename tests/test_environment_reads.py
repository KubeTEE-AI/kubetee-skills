"""The packaged clients read the process environment only by variable name.

Each client needs two settings, ``KUBETEE_API_KEY`` and ``KUBETEE_BASE_URL``. Reading them
one by one with ``os.environ.get(name)`` keeps the rest of the environment out of the
client's reach, and lets a reviewer or a skill scanner see at a glance that nothing else
is read.
"""

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CLIENTS = (
    REPO_ROOT / "shared" / "kubetee_gateway_client.py",
    REPO_ROOT / "shared" / "kubetee_generation_client.py",
)


def environ_uses(tree: ast.AST) -> list[tuple[int, bool]]:
    """``(line, is_get_receiver)`` for every ``os.environ`` expression in *tree*."""

    get_receivers = {
        id(node.func.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
    }
    return [
        (node.lineno, id(node) in get_receivers)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    ]


@pytest.mark.parametrize("path", CLIENTS, ids=lambda path: path.name)
def test_client_reads_environment_variables_only_by_name(path):
    uses = environ_uses(ast.parse(path.read_text(encoding="utf-8")))

    assert uses, "the client reads its key and base URL from the environment"
    assert [line for line, is_get in uses if not is_get] == []


def test_environ_uses_detects_a_whole_mapping_binding():
    source = "import os\nenvironment = os.environ\nkey = os.environ.get('KUBETEE_API_KEY')\n"

    assert environ_uses(ast.parse(source)) == [(2, False), (3, True)]
