import json
import os
import pathlib

import pytest

HERE = pathlib.Path(__file__).parent


@pytest.fixture(scope="session")
def vectors():
    """Real traffic captured from a KDX 1600 client talking to a KDX server (throwaway test account)."""
    return json.loads((HERE / "vectors.json").read_text())


@pytest.fixture(scope="session")
def real_blob():
    """The official story blob, extracted from a client binary you own.  Set KDX_CLIENT_EXE to enable."""
    path = os.environ.get("KDX_CLIENT_EXE")
    if not path:
        pytest.skip("set KDX_CLIENT_EXE=/path/to/KDXClient.exe to run tests that need the real blob")
    from kdx.blob import extract_from_file
    return extract_from_file(path)
