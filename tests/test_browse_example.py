"""The example's handling of server-supplied names (they are untrusted input)."""
import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location("browse", pathlib.Path(__file__).parent.parent / "examples" / "browse.py")
browse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(browse)


def test_server_names_cannot_escape_the_download_folder():
    for bad in ("../../etc/passwd", "..\\..\\x", "/abs/name", ".hidden", "..", "", "a\x00b"):
        name = browse.safe_filename(bad)
        assert name and "/" not in name and "\\" not in name and not name.startswith(".") and "\x00" not in name


def test_terminal_escapes_are_neutralised_and_paths_resolve():
    assert "\x1b" not in browse.safe_text(b"\x1b[2Jboo")
    assert browse.resolve(("a", "b"), "..") == ("a",) and browse.resolve(("a",), "/x/./y") == ("x", "y")
    assert browse.resolve((), "../..") == ()
