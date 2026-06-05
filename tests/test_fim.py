import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from endpoint_scanner import fim


def _write(p: Path, content: str):
    p.write_text(content, encoding="utf-8")


def test_detects_add_modify_delete(tmp_path):
    (tmp_path / "a.txt").write_text("alpha")
    (tmp_path / "b.txt").write_text("bravo")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.txt").write_text("charlie")

    base = fim.baseline(str(tmp_path))
    assert set(base) == {"a.txt", "b.txt", "sub/c.txt"}

    # mutate: modify a, delete b, add d
    (tmp_path / "a.txt").write_text("ALPHA-changed")
    (tmp_path / "b.txt").unlink()
    (tmp_path / "d.txt").write_text("delta")

    diff = fim.check(str(tmp_path), base)
    assert diff.modified == ["a.txt"]
    assert diff.deleted == ["b.txt"]
    assert diff.added == ["d.txt"]
    assert diff.changed is True


def test_no_changes_is_clean(tmp_path):
    (tmp_path / "x.txt").write_text("same")
    base = fim.baseline(str(tmp_path))
    diff = fim.check(str(tmp_path), base)
    assert not diff.changed
