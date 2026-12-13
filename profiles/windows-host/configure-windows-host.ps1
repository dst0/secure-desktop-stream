param(
    # One or more LAN controller addresses (array or comma-separated string).
    [string[]]$ControllerIp = @(),
    # Optional Tailscale client addresses (100.64.0.0/10, IPv4 host addresses) reaching the host through a
    # SNAT-free subnet router; each gets the same allow rules as a controller, never the whole range.
    [string[]]$TailnetClientIp = @(),
    [string]$InstallDir = '%LOCALAPPDATA%\Programs\SecureDesktopStream\Sunshine',
    # sunshine.exe the program-scoped rules apply to; defaults to <InstallDir>\sunshine.exe.
    [string]$SunshineExe = '',
    [bool]$EnableMic = $true,
    [string]$TargetUserSid = '',
    [string]$TargetUserProfile = '',
    [switch]$OpenPairing,
    [switch]$ClosePairing,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Numerics

$RuleGroup = 'Secure Desktop Stream'

if ($OpenPairing -and $ClosePairing) {
    throw 'Cannot specify both -OpenPairing and -ClosePairing.'
}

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

function Test-TailnetAddress([System.Net.IPAddress]$Ip) {
    if ($Ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $Ip.GetAddressBytes()
    if ($b[0] -ne 100 -or $b[1] -lt 64 -or $b[1] -gt 127) { return $false }
    $text = $Ip.ToString()
    return -not ($text -eq '100.64.0.0' -or $text -eq '100.127.255.255' -or $text -eq '100.100.100.100')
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
    return , $ranges
}

function Get-NonControllerRange([System.Net.IPAddress[]]$Addresses) {
    $combined = [string[]]@(
        (Get-ComplementRange $Addresses ([System.Net.Sockets.AddressFamily]::InterNetwork)) +
        (Get-ComplementRange $Addresses ([System.Net.Sockets.AddressFamily]::InterNetworkV6))
    )
    return , $combined
}

function Get-RuleLanAddresses([string]$RuleName) {
    $found = @()
    $rule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if ($rule) {
        $addrFilters = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        foreach ($filter in @($addrFilters)) {
            if ($null -ne $filter -and $filter.RemoteAddress) {
                foreach ($entry in @($filter.RemoteAddress)) {
                    $candidate = ([string]$entry).Trim()
                    if (-not $candidate -or $candidate -eq 'Any') { continue }
                    $candidate = $candidate -replace '/(?:32|128|255\.255\.255\.255)$', ''
                    $parsedExisting = $null
                    if ([System.Net.IPAddress]::TryParse($candidate, [ref]$parsedExisting)) {
                        if ($parsedExisting.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $parsedExisting.ScopeId = 0 }
                        if (Test-LanAddress $parsedExisting) {
                            $found += $parsedExisting
                        }
                    }
                }
            }
        }
    }
    return $found
}

function Get-RuleTailnetAddresses([string]$RuleName) {
    $found = @()
    $rule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if ($rule) {
        foreach ($filter in @($rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)) {
            if ($null -ne $filter -and $filter.RemoteAddress) {
                foreach ($entry in @($filter.RemoteAddress)) {
                    $candidate = (([string]$entry).Trim()) -replace '/(?:32|255\.255\.255\.255)$', ''
                    $parsedExisting = $null
                    if ([System.Net.IPAddress]::TryParse($candidate, [ref]$parsedExisting) -and (Test-TailnetAddress $parsedExisting)) {
                        $found += $parsedExisting
                    }
                }
            }
        }
    }
    return $found
}

if ($ClosePairing) {
    Get-NetFirewallRule -DisplayName 'SDS-Pairing-47989' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $blockPairingRules = @(Get-NetFirewallRule -DisplayName 'SDS-Block-Pairing-47989' -ErrorAction SilentlyContinue)
    if ($blockPairingRules.Count -eq 0) {
        throw 'Cannot close 47989/tcp pairing rule on -ClosePairing: SDS-Block-Pairing-47989 is missing; re-run full configuration with -ControllerIp.'
    }
    $blockPairingRules | Enable-NetFirewallRule
    $existingControllers = [System.Net.IPAddress[]]@(Get-RuleLanAddresses 'SDS-Allow-HTTPS-47984')
    if ($existingControllers.Count -eq 0) {
        throw 'Cannot restore non-controller block rules on -ClosePairing: SDS-Allow-HTTPS-47984 has no valid LAN controller addresses; re-run full configuration with -ControllerIp.'
    }
    $existingTailnet = @(Get-RuleTailnetAddresses 'SDS-Allow-HTTPS-47984-Tailnet')
    $nonController = Get-NonControllerRange ([System.Net.IPAddress[]]@(@($existingControllers) + @($existingTailnet)))
    $nonCtrlTcpRules = @(Get-NetFirewallRule -DisplayName 'SDS-Block-NonController-TCP' -ErrorAction SilentlyContinue)
    $nonCtrlProgRules = @(Get-NetFirewallRule -DisplayName 'SDS-Block-Sunshine-NonController-In' -ErrorAction SilentlyContinue)
    if ($nonCtrlTcpRules.Count -eq 0 -or $nonCtrlProgRules.Count -eq 0) {
        throw 'Cannot restore non-controller block rules on -ClosePairing: required SDS-Block-* rule is missing; re-run full configuration with -ControllerIp.'
    }
    $nonCtrlTcpRules | Set-NetFirewallRule -RemoteAddress $nonController
    $nonCtrlProgRules | Set-NetFirewallRule -RemoteAddress $nonController
    Write-Output 'Closed 47989/tcp pairing firewall rule'
    exit 0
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

$tailnetClients = @()
foreach ($item in $TailnetClientIp) {
    foreach ($part in ($item -split ',')) {
        $text = $part.Trim()
        if (-not $text) { continue }
        $parsed = $null
        if (-not [System.Net.IPAddress]::TryParse($text, [ref]$parsed)) {
            throw "TailnetClientIp must be an IPv4 literal: $text"
        }
        if (-not (Test-TailnetAddress $parsed)) {
            throw "TailnetClientIp must be an IPv4 host address inside 100.64.0.0/10: $text"
        }
        $tailnetClients += $parsed
    }
}
$tailnetRemote = @($tailnetClients | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
# Block rules win over allow rules on Windows, so tailnet clients must be excluded from the block ranges too.
$nonController = Get-NonControllerRange ([System.Net.IPAddress[]]@(@($controllers) + @($tailnetClients)))

$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($TargetUserSid) {
    if ($TargetUserSid.Contains("`r") -or $TargetUserSid.Contains("`n") -or ($TargetUserSid -notmatch '^S-1-\d+(-\d+)+$')) {
        throw "Invalid -TargetUserSid format: $TargetUserSid"
    }
    $sid = $TargetUserSid
} else {
    $sid = $currentSid
}

if ($TargetUserProfile) {
    if ($TargetUserProfile.Contains([char]0) -or $TargetUserProfile.Contains("`r") -or $TargetUserProfile.Contains("`n") -or (($TargetUserProfile -split '[\\/]') -contains '..')) {
        throw "Invalid -TargetUserProfile path: $TargetUserProfile"
    }
    $targetProfile = [System.IO.Path]::GetFullPath($TargetUserProfile)
} else {
    $targetProfile = $env:USERPROFILE
}

function Expand-SdsTargetVariables([string]$RawValue) {
    if (-not $RawValue) { return $RawValue }
    $expanded = $RawValue
    if ($TargetUserProfile) {
        $targetLocalAppData = Join-Path $targetProfile 'AppData\Local'
        $targetAppData = Join-Path $targetProfile 'AppData\Roaming'
        $expanded = [Regex]::Replace($expanded, '%USERPROFILE%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $targetProfile }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $expanded = [Regex]::Replace($expanded, '%LOCALAPPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $targetLocalAppData }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $expanded = [Regex]::Replace($expanded, '%APPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $targetAppData }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    return [Environment]::ExpandEnvironmentVariables($expanded)
}

$expandedDir = Expand-SdsTargetVariables $InstallDir
if (-not $SunshineExe) { $SunshineExe = Join-Path $expandedDir 'sunshine.exe' }
$SunshineExe = Expand-SdsTargetVariables $SunshineExe

function Protect-PrivateDirectory([string]$Path) {
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($fullPath)
    $segments = @()
    $probe = $fullPath
    while ($probe -and ($probe -ine $root)) {
        $segments += $probe
        $parent = Split-Path -Path $probe -Parent
        if (-not $parent -or ($parent -ieq $probe)) { break }
        $probe = $parent
    }
    [Array]::Reverse($segments)
    foreach ($segment in $segments) {
        $existingItem = Get-Item -LiteralPath $segment -Force -ErrorAction SilentlyContinue
        if ($null -ne $existingItem) {
            if ($existingItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to traverse or protect a reparse point: $segment"
            }
        }
    }
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) {
            throw "Refusing to protect non-directory path: $fullPath"
        }
        if ((Get-Item -LiteralPath $fullPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to protect a reparse point: $fullPath"
        }
    } else {
        [IO.Directory]::CreateDirectory($fullPath) | Out-Null
        if ((Get-Item -LiteralPath $fullPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to protect a reparse point: $fullPath"
        }
    }
    $owner = (Get-Acl -LiteralPath $fullPath).GetOwner([Security.Principal.SecurityIdentifier])
    if ($null -eq $owner -or $owner.Value -notin @($sid, $currentSid, 'S-1-5-18', 'S-1-5-32-544')) {
        $ownerVal = if ($null -eq $owner) { '<null>' } else { $owner.Value }
        throw "Untrusted directory owner ($ownerVal) on private path: $fullPath"
    }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)")
    Set-Acl -LiteralPath $fullPath -AclObject $acl
}

function New-SdsRule([hashtable]$Rule) {
    return (New-NetFirewallRule -Group $RuleGroup @Rule)
}

if (-not $OpenPairing) {
    Protect-PrivateDirectory (Join-Path $targetProfile 'Downloads\Moonlight')
    Protect-PrivateDirectory (Join-Path $targetProfile 'Downloads\Moonlight\Outbox')
    Protect-PrivateDirectory (Join-Path $expandedDir 'config')
}

# 47989/tcp stays blocked for everyone (block rules win over allow rules) except while pairing.
if ($OpenPairing) {
    $allControllers = [System.Net.IPAddress[]]@(@($controllers) + @(Get-RuleLanAddresses 'SDS-Allow-HTTPS-47984') + @(Get-RuleTailnetAddresses 'SDS-Allow-HTTPS-47984-Tailnet') + @($tailnetClients))
    $pairingNonController = Get-NonControllerRange $allControllers
    Get-NetFirewallRule -DisplayName 'SDS-Block-NonController-TCP' -ErrorAction SilentlyContinue | Set-NetFirewallRule -RemoteAddress $pairingNonController
    Get-NetFirewallRule -DisplayName 'SDS-Block-Sunshine-NonController-In' -ErrorAction SilentlyContinue | Set-NetFirewallRule -RemoteAddress $pairingNonController
    Get-NetFirewallRule -DisplayName 'SDS-Pairing-47989' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -DisplayName 'SDS-Block-Pairing-47989' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    [void](New-SdsRule @{ DisplayName = 'SDS-Pairing-47989'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 47989; RemoteAddress = $remote; Profile = 'Private,Domain' })
    Write-Output "Opened 47989/tcp temporarily for pairing from $($remote -join ', ')"
    exit 0
}

# Capture existing rules first, create all replacement block and allow rules, and only then remove old rules.
$existingSdsRules = @(Get-NetFirewallRule -DisplayName 'SDS-*' -ErrorAction SilentlyContinue)
$oldAllowRules = @($existingSdsRules | Where-Object { $_.DisplayName -like 'SDS-Allow-*' -or $_.DisplayName -like 'SDS-Pairing-*' })
$oldBlockRules = @($existingSdsRules | Where-Object { $_.DisplayName -notlike 'SDS-Allow-*' -and $_.DisplayName -notlike 'SDS-Pairing-*' })
$createdRules = @()
try {
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-WebUI-47990'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = 47990 }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-Pairing-47989'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = 47989 }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-NonController-TCP'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'TCP'; LocalPort = @('47984', '47989', '47990', '48010'); RemoteAddress = $nonController }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-NonController-UDP'; Direction = 'Inbound'; Action = 'Block'; Protocol = 'UDP'; LocalPort = '47998-48010'; RemoteAddress = $nonController }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-Sunshine-NonController-In'; Direction = 'Inbound'; Action = 'Block'; Program = $SunshineExe; RemoteAddress = $nonController }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Block-Sunshine-NonLAN-Out'; Direction = 'Outbound'; Action = 'Block'; Program = $SunshineExe; RemoteAddress = @($NonLanIPv4 + $NonLanIPv6) }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-HTTPS-47984'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 47984; RemoteAddress = $remote; Profile = 'Private,Domain' }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-RTSP-48010'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 48010; RemoteAddress = $remote; Profile = 'Private,Domain' }
    $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-Stream-UDP'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = '47998-48000'; RemoteAddress = $remote; Profile = 'Private,Domain' }
    if ($EnableMic) {
        $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-Mic-48002'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = 48002; RemoteAddress = $remote; Profile = 'Private,Domain' }
    }
    if ($tailnetRemote.Count -gt 0) {
        $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-HTTPS-47984-Tailnet'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 47984; RemoteAddress = $tailnetRemote; Profile = 'Private,Domain' }
        $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-RTSP-48010-Tailnet'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = 48010; RemoteAddress = $tailnetRemote; Profile = 'Private,Domain' }
        $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-Stream-UDP-Tailnet'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = '47998-48000'; RemoteAddress = $tailnetRemote; Profile = 'Private,Domain' }
        if ($EnableMic) {
            $createdRules += New-SdsRule @{ DisplayName = 'SDS-Allow-Mic-48002-Tailnet'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = 48002; RemoteAddress = $tailnetRemote; Profile = 'Private,Domain' }
        }
    }
} catch {
    if ($createdRules.Count -gt 0) {
        $createdRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
    throw
}
if ($oldAllowRules.Count -gt 0) {
    $oldAllowRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
if ($oldBlockRules.Count -gt 0) {
    $oldBlockRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

# Rules Windows created from an "allow access" prompt would widen exposure; block rules above still win.
$foreign = @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue |
    Where-Object { $_.Program -and ([Environment]::ExpandEnvironmentVariables($_.Program) -ieq $SunshineExe) } |
    Get-NetFirewallRule | Where-Object { $_.DisplayName -notlike 'SDS-*' })
foreach ($rule in $foreign) { Write-Warning "Non-SDS firewall rule references sunshine.exe: $($rule.DisplayName) ($($rule.Action))" }

$public = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq 'Public' })
foreach ($net in $public) { Write-Warning "Network '$($net.Name)' is Public; SDS allow rules apply only to Private/Domain networks." }

Write-Output "Hardened Windows firewall and private directories configured for controllers $($remote -join ', ') (program $SunshineExe)"
