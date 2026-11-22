param(
    [string]$HotspotInterface,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AppArguments
)
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'build.ps1')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Set-Location (Join-Path $PSScriptRoot '..')

# Windows Mobile Hotspot normally exposes a Microsoft Wi-Fi Direct virtual adapter.
if (-not $HotspotInterface) {
    $addresses = @(try {
        Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' } |
            ForEach-Object { Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue } |
            Where-Object { $_.IPAddress -notlike '169.254.*' }
    } catch { Write-Verbose $_ })
    if ($addresses.Count -eq 1) {
        $HotspotInterface = '{0}/{1}' -f $addresses[0].IPAddress, $addresses[0].PrefixLength
    } else {
        Write-Host 'Hotspot capture disabled. Enable Mobile Hotspot before startup or specify -HotspotInterface IPv4/prefix.'
    }
}
$javaArgs = @('-cp', 'build/main', 'com.demo.netguard.NetGuardApp') + $AppArguments
if ($HotspotInterface) { $javaArgs += @('--hotspot-interface', $HotspotInterface) }
& java @javaArgs
exit $LASTEXITCODE
