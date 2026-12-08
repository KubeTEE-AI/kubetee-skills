import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

# pytest imports this file with tests/ on sys.path, so the shared helper resolves.
import synthetic_tls


@pytest.fixture(scope="session")
def tls_material(tmp_path_factory):
    """One synthetic CA, two same-CA replica leaves and one leaf from another CA."""

    synthetic_tls.openssl_or_skip()
    return synthetic_tls.make_tls_material(tmp_path_factory.mktemp("synthetic-tls"))
