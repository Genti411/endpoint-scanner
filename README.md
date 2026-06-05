# Endpoint Scanner — File Integrity Monitoring + YARA

A host/endpoint security tool with two classic controls: **File Integrity
Monitoring** (detect unauthorized changes to files) and **YARA** scanning (detect
malware and suspicious artifacts by signature). Both are staples of EDR, malware
triage, and compliance (FIM is a PCI-DSS requirement).

| Area | What's shown |
|------|--------------|
| **Endpoint security** | host change detection + signature scanning |
| **File Integrity Monitoring** | SHA-256 baseline + add/modify/delete diff |
| **YARA** | compiled rules, matches with severity/metadata |
| **Tooling** | a CLI that exits non-zero on changes/matches (cron/CI tripwire) |

## Use

```bash
docker build -t endpoint-scanner .

# File Integrity Monitoring
docker run --rm -v "$PWD/target:/data" endpoint-scanner baseline /data -o /data/.manifest.json
# ... time passes, files change ...
docker run --rm -v "$PWD/target:/data" endpoint-scanner check /data -m /data/.manifest.json

# YARA scan (uses the bundled rules/)
docker run --rm -v "$PWD/target:/data" endpoint-scanner yara /data
```

Or locally: `pip install -r requirements.txt && python -m endpoint_scanner.cli --help`.

`check` and `yara` return exit code 1 when changes or matches are found, so they
work as a scheduled tripwire.

## Detection rules (`rules/`)

- **EICAR_Test_File** — the standard antivirus test string (safe to test with).
- **PHP_Webshell_Indicators** — `eval(base64_decode(`, `system($_`, etc.
- **Encoded_PowerShell** — `powershell ... -EncodedCommand`.
- **Mimikatz_Indicators** — `sekurlsa::logonpasswords`, `lsadump::sam`.

## Tests

```bash
pip install -r requirements.txt pytest && python -m pytest
```

FIM tests verify add/modify/delete detection; YARA tests verify EICAR, webshell,
and Mimikatz detection — and that benign files produce no matches.

## Layout

```
endpoint_scanner/fim.py        SHA-256 baseline + diff
endpoint_scanner/yara_scan.py  compile rules + scan
endpoint_scanner/cli.py        baseline / check / yara commands
rules/*.yar                    YARA detection rules
tests/                         FIM + YARA tests
```
