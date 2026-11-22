param([Parameter(Mandatory)][ipaddress]$Gateway)
# Gets Windows Mobile Hotspot's connected-client list and maps each client's MAC address
# to its current neighbor-table IPv4 address. Emits only device metadata as compact JSON.
$ErrorActionPreference = 'Stop'
$null = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if (-not $profile) { throw 'No internet connection profile.' }
$manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
if ($manager.TetheringOperationalState -ne 'On') { throw 'Windows Mobile Hotspot is not active on this profile.' }
$adapter = Get-NetIPAddress -IPAddress $Gateway.IPAddressToString -AddressFamily IPv4
$addresses = @{}
# Builds a normalized MAC-to-IP lookup from the hotspot adapter's IPv4 neighbor entries.
foreach ($item in Get-NetNeighbor -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4) {
    if ($item.State -notin 'Unreachable','Incomplete') {
        $addresses[($item.LinkLayerAddress -replace '[:-]','').ToUpperInvariant()] = $item.IPAddress
    }
}
$devices = @(foreach ($client in $manager.GetTetheringClients()) {
    # Combines Windows tethering identity with the matching IP and any reported host name.
    $mac = $client.MacAddress
    $ip = $addresses[($mac -replace '[:-]','').ToUpperInvariant()]
    $names = @($client.HostNames | ForEach-Object { $_.CanonicalName })
    [pscustomobject]@{ mac=$mac; ip=$ip; name=($names | Where-Object { $_ -and $_ -notmatch '^[0-9.:]+$' } | Select-Object -First 1) }
})
ConvertTo-Json -InputObject $devices -Compress
