<#
.SYNOPSIS
    Bring the LSFTP defensive stack up and run the attacker suite (Windows).

.DESCRIPTION
    1. build + start ca / db / server
    2. run the attacker container (compose profile "attack")
    3. print attacker/output/attack_report.txt

    Exit code: the attacker suite's own code (0 = every attack blocked).
#>
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

Write-Host '== [1/3] build and start ca + db + server =='
docker compose up -d --build ca db server
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '== [2/3] run the attack simulation suite =='
docker compose --profile attack run --rm -T attacker
$status = $LASTEXITCODE

Write-Host '== [3/3] attack report =='
$report = 'attacker/output/attack_report.txt'
if (Test-Path $report) { Get-Content $report } else { Write-Host 'no report produced' }

exit $status
