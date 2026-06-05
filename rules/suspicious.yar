rule PHP_Webshell_Indicators
{
    meta:
        description = "Common PHP webshell function patterns"
        severity = "high"
    strings:
        $a = "eval(base64_decode("
        $b = "system($_"
        $c = "shell_exec($_"
        $d = "passthru($_"
    condition:
        any of them
}

rule Encoded_PowerShell
{
    meta:
        description = "PowerShell launched with an encoded command (obfuscated execution)"
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
    condition:
        $ps and ($enc1 or $enc2)
}

rule Mimikatz_Indicators
{
    meta:
        description = "Mimikatz credential-dumping strings"
        severity = "critical"
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "mimikatz" nocase
        $c = "lsadump::sam" nocase
    condition:
        any of them
}
