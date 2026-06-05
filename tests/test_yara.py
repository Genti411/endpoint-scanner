import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from endpoint_scanner import yara_scan

RULES = str(Path(__file__).resolve().parent.parent / "rules")
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def test_eicar_is_detected(tmp_path):
    (tmp_path / "harmless.txt").write_text("just a normal file")
    (tmp_path / "evil.com").write_text(EICAR)
    rules = yara_scan.compile_rules(RULES)
    findings = yara_scan.scan_path(rules, str(tmp_path))
    hit_rules = {f["rule"] for f in findings}
    assert "EICAR_Test_File" in hit_rules
    # the benign file must NOT match anything
    assert all(not f["file"].endswith("harmless.txt") for f in findings)


def test_webshell_and_mimikatz_detected(tmp_path):
    (tmp_path / "shell.php").write_text("<?php eval(base64_decode($_POST['x'])); ?>")
    (tmp_path / "creds.txt").write_text("sekurlsa::logonpasswords")
    rules = yara_scan.compile_rules(RULES)
    hit_rules = {f["rule"] for f in yara_scan.scan_path(rules, str(tmp_path))}
    assert "PHP_Webshell_Indicators" in hit_rules
    assert "Mimikatz_Indicators" in hit_rules


def test_clean_dir_no_matches(tmp_path):
    (tmp_path / "readme.md").write_text("# hello\nnothing to see")
    rules = yara_scan.compile_rules(RULES)
    assert yara_scan.scan_path(rules, str(tmp_path)) == []
