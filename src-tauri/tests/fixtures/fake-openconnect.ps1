# fake-openconnect.ps1 - proses anak palsu untuk menguji supervisor engine.
# Meniru openconnect: membaca password dari baris pertama stdin, menulis prompt
# ke stderr tanpa newline, membaca jawaban dari stdin, dan menulis berkas info.

$ErrorActionPreference = 'Stop'

$mode = $env:FAKE_OC_MODE
if (-not $mode) { $mode = 'basic' }
$infoPath = $env:FAKE_OC_INFO
$outPath = $env:FAKE_OC_OUT
$exitCode = 0
if ($env:FAKE_OC_EXIT) { $exitCode = [int]$env:FAKE_OC_EXIT }

function Write-Out([string]$text) {
    if ($outPath) {
        $enc = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText($outPath, $text + "`n", $enc)
    }
}

function Write-Info([string]$dns, [int]$routeCount, [int]$dummy) {
    if (-not $infoPath) { return }
    $addr = $env:FAKE_OC_ADDR
    if (-not $addr) { $addr = '10.250.10.25' }
    $gateway = $env:FAKE_OC_GATEWAY
    if (-not $gateway) { $gateway = '103.229.164.113' }
    $lines = @(
        'version=1',
        'reason=connect',
        'tundev=SplitFortiVPN',
        'tunidx=27',
        "vpngateway=$gateway",
        "internal_ip4_address=$addr",
        'internal_ip4_netmask=255.255.255.255',
        "internal_ip4_dns=$dns",
        'internal_ip4_mtu=1354',
        "route_count=$routeCount",
        "dummy_route=$dummy"
    )
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($infoPath, (($lines -join "`r`n") + "`r`n"), $enc)
}

function Wait-Forever {
    # Blokir sampai stdin ditutup atau proses dihentikan engine.
    while ($true) {
        $line = [Console]::In.ReadLine()
        if ($null -eq $line) { break }
    }
}

# Baris pertama stdin selalu password (--passwd-on-stdin).
$password = [Console]::In.ReadLine()
if ($null -eq $password) { $password = '' }
Write-Out "password=$password"

if ($mode -eq 'exit_before_info') {
    [Console]::Error.WriteLine('SSL negotiation with vpn.example.com')
    [Console]::Error.Flush()
    exit $exitCode
}

[Console]::Out.WriteLine('stdout-hello')
[Console]::Out.Flush()
[Console]::Error.WriteLine('Connected as 10.250.10.25, using SSL')
[Console]::Error.Flush()

if ($mode -eq 'zero') {
    Write-Info '' 0 1
    Wait-Forever
    exit 0
}

if ($mode -eq 'domain_no_dns') {
    Write-Info '' 1 0
    Wait-Forever
    exit 0
}

if ($mode -eq 'change_info') {
    Write-Info '10.1.8.28' 3 0
    [Console]::Error.WriteLine('SSL connected (info pertama)')
    [Console]::Error.Flush()
    Start-Sleep -Milliseconds 700
    Write-Info '10.1.8.29' 3 0
    [Console]::Error.WriteLine('SSL connected (info kedua)')
    [Console]::Error.Flush()
    Wait-Forever
    exit 0
}

if ($mode -eq 'exit_after_info') {
    Write-Info '10.1.8.28 10.1.8.29' 2 0
    [Console]::Error.WriteLine('SSL connected')
    [Console]::Error.Flush()
    Start-Sleep -Milliseconds 250
    exit $exitCode
}

# mode basic: prompt OTP tanpa newline, baca jawaban, tulis info, lalu bertahan.
[Console]::Error.Write('Token:')
[Console]::Error.Flush()
$otp = [Console]::In.ReadLine()
if ($null -eq $otp) { $otp = '' }
Write-Out "otp=$otp"

Write-Info '10.1.8.28 10.1.8.29' 2 0
[Console]::Error.WriteLine('SSL connected')
[Console]::Error.Flush()
Wait-Forever
exit 0
