param(
    # One or more LAN controller addresses (array or comma-separated string).
    [string[]]$ControllerIp = @(),
    [string]$InstallDir = '%LOCALAPPDATA%\Programs\SecureDesktopStream\Sunshine',
    # sunshine.exe the program-scoped rules apply to; defaults to <InstallDir>\sunshine.exe.
    [string]$SunshineExe = '',
    [bool]$EnableMic = $true,
    [switch]$OpenPairing,
    [switch]$ClosePairing,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Numerics

$RuleGroup = 'Secure Desktop Stream'

if ($Uninstall) {
    Get-NetFirewallRule -DisplayName 'SDS-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Output 'Removed all SDS-* Windows Defender Firewall rules.'
    exit 0
}

# Destinations sunshine.exe may still reach: loopback, RFC 1918, link-local, IPv6 ULA.
# Everything outside these ranges is blocked outbound for sunshine.exe.
$NonLanIPv4 = @(
    '0.0.0.0-9.255.255.255', '11.0.0.0-126.255.255.255', '128.0.0.0-169.253.255.255',
    '169.255.0.0-172.15.255.255', '172.32.0.0-192.167.255.255', '192.169.0.0-255.255.255.255'
)
$NonLanIPv6 = @(
    '::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    'fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
)

function Test-LanAddress([System.Net.IPAddress]$Ip) {
    $b = $Ip.GetAddressBytes()
    if ($Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
            ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
    }
    return (($b[0] -band 0xfe) -eq 0xfc) -or ($b[0] -eq 0xfe -and ($b[1] -band 0xc0) -eq 0x80)
}

function ConvertTo-Number([System.Net.IPAddress]$Ip) {
    $bytes = $Ip.GetAddressBytes()
    [Array]::Reverse($bytes)
    return New-Object System.Numerics.BigInteger -ArgumentList (, [byte[]]($bytes + [byte]0))
}

function ConvertFrom-Number([System.Numerics.BigInteger]$Value, [int]$Length) {
    $raw = $Value.ToByteArray()
    $bytes = New-Object byte[] $Length
    [Array]::Copy($raw, $bytes, [Math]::Min($raw.Length, $Length))
    [Array]::Reverse($bytes)
    return (New-Object System.Net.IPAddress -ArgumentList (, $bytes)).ToString()
}

# Address ranges of one family that exclude exactly the given addresses.
function Get-ComplementRange([System.Net.IPAddress[]]$Exclude, [System.Net.Sockets.AddressFamily]$Family) {
    $length = if ($Family -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 16 }
    $max = [System.Numerics.BigInteger]::Pow(2, $length * 8) - 1
    $points = @($Exclude | Where-Object { $_.AddressFamily -eq $Family } | ForEach-Object { ConvertTo-Number $_ } | Sort-Object -Unique)
    $ranges = @()
    $start = [System.Numerics.BigInteger]::Zero
    foreach ($point in $points) {
        if ($point -gt $start) { $ranges += '{0}-{1}' -f (ConvertFrom-Number $start $length), (ConvertFrom-Number ($point - 1) $length) }
        $start = $point + 1
    }
    if ($start -le $max) { $ranges += '{0}-{1}' -f (ConvertFrom-Number $start $length), (ConvertFrom-Number $max $length) }
    return $ranges
}

$controllers = @()
foreach ($item in $ControllerIp) {
    foreach ($part in ($item -split ',')) {
        $text = $part.Trim()
        if (-not $text) { continue }
        $parsed = $null
        if (-not [System.Net.IPAddress]::TryParse($text, [ref]$parsed)) {
            throw "ControllerIp must be an IPv4/IPv6 literal: $text"
        }
        if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $parsed.ScopeId = 0 }
        if (-not (Test-LanAddress $parsed)) {
            throw "ControllerIp must be a LAN address (RFC 1918, link-local or IPv6 ULA): $text"
        }
        $controllers += $parsed
    }
}
if ($controllers.Count -eq 0) { throw 'At least one -ControllerIp is required.' }
$remote = @($controllers | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
$nonController = @(
    (Get-ComplementRange $controllers ([System.Net.Sockets.AddressFamily]::InterNetwork)) +
    (Get-ComplementRange $controllers ([System.Net.Sockets.AddressFamily]::InterNetworkV6))
)

$expandedDir = [Environment]::ExpandEnvironmentVariables($InstallDir)
if (-not $SunshineExe) { $SunshineExe = Join-Path $expandedDir 'sunshine.exe' }
$SunshineExe = [Environment]::ExpandEnvironmentVariables($SunshineExe)
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Protect-PrivateDirectory([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to protect a reparse point: $Path"
    }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm("O:$sid" + "D:P(A;OICI;FA;;;$sid)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function New-SdsRule([hashtable]$Rule) {
    New-NetFirewallRule -Group $RuleGroup @Rule | Out-Null
}

Protect-PrivateDirectory (Join-Path $env:USERPROFILE 'Downloads\Moonlight')
Protect-PrivateDirectory (Join-Path $env:USERPROFILE 'Downloads\Moonlight\Outbox')
Protect-PrivateDirectory (Join-Path $expandedDir 'config')

# 47989/tcp stays blocked for everyone (block rules win over allow rules) except while pairing.
if ($OpenPairing) {
    Get-NetFirewallRule -DisplayName 'SDS-Pairing-47989' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -DisplayName 'SDS-Block-Pairing-47989' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    New-SdsRule @{ DisplayName = 'SDS-Pairing-47989'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 47989; RemoteAddress = $remote; Profile = 'Private,Domain' }
    Write-Output "Opened 47989/tcp temporarily for pairing from $($remote -join ', ')"
    exit 0
}

if ($ClosePairing) {
    Get-NetFirewallRule -DisplayName 'SDS-Pairing-47989' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -DisplayName 'SDS-Block-Pairing-47989' -ErrorAction SilentlyContinue | Enable-NetFirewallRule
    Write-Output 'Closed 47989/tcp pairing firewall rule'
    exit 0
}

Get-NetFirewallRule -DisplayName 'SDS-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-SdsRule @{ DisplayName = 'SDS-Block-WebUI-47990'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = 47990 }
New-SdsRule @{ DisplayName = 'SDS-Block-Pairing-47989'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = 47989 }
New-SdsRule @{ DisplayName = 'SDS-Block-NonController-TCP'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = @('47984', '47989', '47990', '48010'); RemoteAddress = $nonController }
New-SdsRule @{ DisplayName = 'SDS-Block-NonController-UDP'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'UDP'; LocalPort = '47998-48010'; RemoteAddress = $nonController }
New-SdsRule @{ DisplayName = 'SDS-Block-Sunshine-NonController-In'; Direction = 'Inbound'; Action = 'Block'; Program = $SunshineExe; RemoteAddress = $nonController }
New-SdsRule @{ DisplayName = 'SDS-Block-Sunshine-NonLAN-Out'; Direction = 'Outbound'; Action = 'Block'; Program = $SunshineExe; RemoteAddress = @($NonLanIPv4 + $NonLanIPv6) }
New-SdsRule @{ DisplayName = 'SDS-Allow-HTTPS-47984'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 47984; RemoteAddress = $remote; Profile = 'Private,Domain' }
New-SdsRule @{ DisplayName = 'SDS-Allow-RTSP-48010'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 48010; RemoteAddress = $remote; Profile = 'Private,Domain' }
New-SdsRule @{ DisplayName = 'SDS-Allow-Stream-UDP'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = '47998-48000'; RemoteAddress = $remote; Profile = 'Private,Domain' }
if ($EnableMic) {
    New-SdsRule @{ DisplayName = 'SDS-Allow-Mic-48002'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = 48002; RemoteAddress = $remote; Profile = 'Private,Domain' }
}

# Rules Windows created from an "allow access" prompt would widen exposure; block rules above still win.
$foreign = @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue |
    Where-Object { $_.Program -and ([Environment]::ExpandEnvironmentVariables($_.Program) -ieq $SunshineExe) } |
    Get-NetFirewallRule | Where-Object { $_.DisplayName -notlike 'SDS-*' })
foreach ($rule in $foreign) { Write-Warning "Non-SDS firewall rule references sunshine.exe: $($rule.DisplayName) ($($rule.Action))" }

$public = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq 'Public' })
foreach ($net in $public) { Write-Warning "Network '$($net.Name)' is Public; SDS allow rules apply only to Private/Domain networks." }

Write-Output "Hardened Windows firewall and private directories configured for controllers $($remote -join ', ') (program $SunshineExe)"
