# Multi-Channel Windows Event Collector
# Collects from: System, Security (if elevated), Kernel-PnP, DeviceSetupManager
# Each channel has its own checkpoint file for deduplication.
# Extracts actual event subject user from Security events.
# Event 4663 requires File System auditing and an applicable object/folder SACL.

[CmdletBinding()]
param(
    [switch]$Once,
    [int]$BatchSize = 100,
    [int]$PollSeconds = 5
)

$ErrorActionPreference = "Stop"

$ApiUrl = "http://127.0.0.1:8000/api/events"

$ProjectRoot = if ($PSScriptRoot) {
    (Resolve-Path "$PSScriptRoot\..\..").Path
} else {
    (Get-Location).Path
}
$CheckpointDir = Join-Path $ProjectRoot "data\outputs"

# ── Channel Definitions ──────────────────────────────────────────────────────

$Channels = @(
    @{
        Name        = "System"
        LogName     = "System"
        Prefix      = "System"
        EventIDs    = @(7045, 7040)
        NeedsAdmin  = $false
        Description = "Service lifecycle events"
    },
    @{
        Name        = "Security"
        LogName     = "Security"
        Prefix      = "Security"
        EventIDs    = @(4624, 4625, 4648, 4663, 4672, 4688, 6416, 5156, 5157)
        NeedsAdmin  = $true
        Description = "Logon, process, device, file, and Windows Filtering Platform events"
    },
    @{
        Name        = "KernelPnP"
        LogName     = "Microsoft-Windows-Kernel-PnP/Device Management"
        Prefix      = "KernelPnP"
        EventIDs    = @(1010)  # Surprise removal / device disconnect (handled by classify_event)
        NeedsAdmin  = $false
        Description = "USB device connect/disconnect"
    },
    @{
        Name        = "DeviceSetup"
        LogName     = "Microsoft-Windows-DeviceSetupManager/Admin"
        Prefix      = "DeviceSetup"
        EventIDs    = @()  # Collect all events (no specific classification mapping yet; events appear as UNCLASSIFIED)
        NeedsAdmin  = $false
        Description = "Device container servicing"
    },
    @{
        Name        = "DriverFrameworks"
        LogName     = "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
        Prefix      = "DriverFrameworks"
        EventIDs    = @(2003, 2010, 2100, 2101, 2105, 2106)
        NeedsAdmin  = $false
        Description = "User-mode driver device arrival/completion"
    }
)

# ── Helper Functions ──────────────────────────────────────────────────────────

function Test-LogAccessible {
    param([string]$LogName)
    try {
        Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Get-Checkpoint {
    param([string]$Prefix)
    $file = Join-Path $CheckpointDir "${Prefix}_checkpoint.txt"
    if (Test-Path $file) {
        try {
            return [long](Get-Content $file -Raw).Trim()
        } catch {
            return 0
        }
    }
    return 0
}

function Set-Checkpoint {
    param([string]$Prefix, [long]$RecordId)
    $file = Join-Path $CheckpointDir "${Prefix}_checkpoint.txt"
    Set-Content -Path $file -Value $RecordId
}

function Set-ChannelHeartbeat {
    param([string]$Prefix)
    $file = Join-Path $CheckpointDir "${Prefix}_heartbeat.txt"
    Set-Content -Path $file -Value ([DateTime]::UtcNow.ToString("o"))
}

function Initialize-Checkpoint {
    param([string]$Prefix, [string]$LogName)
    $file = Join-Path $CheckpointDir "${Prefix}_checkpoint.txt"
    if (Test-Path $file) {
        $val = Get-Checkpoint -Prefix $Prefix
        Write-Host "[$Prefix] Resuming after record ID $val"
        return $val
    }

    # Initialize to latest record so we only collect NEW events going forward
    try {
        $latest = Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop
        $rid = [long]$latest.RecordId
        Set-Checkpoint -Prefix $Prefix -RecordId $rid
        Write-Host "[$Prefix] Initialized checkpoint at record ID $rid (collecting new events only)"
        return $rid
    } catch {
        Write-Host "[$Prefix] No events in log, starting from 0"
        Set-Checkpoint -Prefix $Prefix -RecordId 0
        return 0
    }
}

function Extract-SecurityEventUser {
    # Extract the actual event subject user from Security event XML.
    # For logon events (4624/4625/4648): TargetUserName + TargetDomainName
    # For 4672: SubjectUserName
    # For 4688: SubjectUserName (process creator)
    # For 6416 and 4663: SubjectUserName
    # Returns $null if extraction fails (caller should NOT fall back to $env:USERNAME).
    param($Event)

    try {
        $xml = [xml]$Event.ToXml()
        $eventId = $Event.Id
        $ns = @{ e = "http://schemas.microsoft.com/win/2004/08/events/event" }

        $eventData = $xml.Event.EventData.Data

        if ($eventId -in @(4624, 4625, 4648)) {
            # Logon events: use TargetUserName (the account being logged into)
            $targetUser = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
            $targetDomain = ($eventData | Where-Object { $_.Name -eq "TargetDomainName" }).'#text'

            # Skip machine accounts (end with $) and anonymous logons
            if ($targetUser -and $targetUser -ne "-" -and $targetUser -ne "ANONYMOUS LOGON" -and -not $targetUser.EndsWith('$')) {
                if ($targetDomain -and $targetDomain -ne "-" -and $targetDomain -ne "NT AUTHORITY") {
                    return "$targetDomain\$targetUser"
                }
                return $targetUser
            }
            return $null
        }

        if ($eventId -in @(4672, 4688, 6416, 4663)) {
            $subjectUser = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
            $subjectDomain = ($eventData | Where-Object { $_.Name -eq "SubjectDomainName" }).'#text'

            if ($subjectUser -and $subjectUser -ne "-" -and -not $subjectUser.EndsWith('$')) {
                if ($subjectDomain -and $subjectDomain -ne "-" -and $subjectDomain -ne "NT AUTHORITY") {
                    return "$subjectDomain\$subjectUser"
                }
                return $subjectUser
            }
            return $null
        }

    } catch {
        # XML parsing failed — return null, do NOT guess
        return $null
    }

    return $null
}

function Extract-SecurityEventDetails {
    # Extract structured details from Security event XML
    param($Event)

    $details = @{
        log_name  = "Security"
        record_id = $Event.RecordId
        level     = $Event.LevelDisplayName
        message   = $Event.Message
    }

    try {
        $xml = [xml]$Event.ToXml()
        $eventData = $xml.Event.EventData.Data

        if ($Event.Id -in @(5156, 5157)) {
            $networkFields = @{
                process_id = "ProcessID"
                application = "Application"
                direction = "Direction"
                source_address = "SourceAddress"
                source_port = "SourcePort"
                destination_address = "DestAddress"
                destination_port = "DestPort"
                protocol = "Protocol"
            }
            foreach ($key in $networkFields.Keys) {
                $fieldName = $networkFields[$key]
                $field = $eventData |
                    Where-Object { $_.Name -eq $fieldName } |
                    Select-Object -First 1
                if ($field) {
                    $details[$key] = $field.'#text'
                }
            }
            $connectionAction = if ($Event.Id -eq 5156) {
                "PERMITTED"
            } else {
                "BLOCKED"
            }
            $details["connection_action"] = $connectionAction
        }

        switch ($Event.Id) {
            4624 {
                $details["logon_type"] = ($eventData | Where-Object { $_.Name -eq "LogonType" }).'#text'
                $details["target_user"] = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
                $details["target_domain"] = ($eventData | Where-Object { $_.Name -eq "TargetDomainName" }).'#text'
                $details["source_ip"] = ($eventData | Where-Object { $_.Name -eq "IpAddress" }).'#text'
                $details["logon_process"] = ($eventData | Where-Object { $_.Name -eq "LogonProcessName" }).'#text'
                $details["workstation"] = ($eventData | Where-Object { $_.Name -eq "WorkstationName" }).'#text'
            }
            4625 {
                $details["logon_type"] = ($eventData | Where-Object { $_.Name -eq "LogonType" }).'#text'
                $details["target_user"] = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
                $details["target_domain"] = ($eventData | Where-Object { $_.Name -eq "TargetDomainName" }).'#text'
                $details["source_ip"] = ($eventData | Where-Object { $_.Name -eq "IpAddress" }).'#text'
                $details["failure_reason"] = ($eventData | Where-Object { $_.Name -eq "FailureReason" }).'#text'
                $details["status"] = ($eventData | Where-Object { $_.Name -eq "Status" }).'#text'
                $details["sub_status"] = ($eventData | Where-Object { $_.Name -eq "SubStatus" }).'#text'
                $details["workstation"] = ($eventData | Where-Object { $_.Name -eq "WorkstationName" }).'#text'
            }
            4648 {
                $details["target_user"] = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
                $details["target_server"] = ($eventData | Where-Object { $_.Name -eq "TargetServerName" }).'#text'
                $details["subject_user"] = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
            }
            4672 {
                $details["subject_user"] = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
                $details["privileges"] = ($eventData | Where-Object { $_.Name -eq "PrivilegeList" }).'#text'
            }
            4688 {
                $details["new_process"] = ($eventData | Where-Object { $_.Name -eq "NewProcessName" }).'#text'
                $details["command_line"] = ($eventData | Where-Object { $_.Name -eq "CommandLine" }).'#text'
                $details["subject_user"] = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
                $details["parent_process"] = ($eventData | Where-Object { $_.Name -eq "ParentProcessName" }).'#text'
            }
            6416 {
                $details["subject_user"] = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
                $details["class_name"] = ($eventData | Where-Object { $_.Name -eq "ClassName" }).'#text'
                $details["device_id"] = ($eventData | Where-Object { $_.Name -eq "DeviceId" }).'#text'
                $details["device_description"] = ($eventData | Where-Object { $_.Name -eq "DeviceDescription" }).'#text'
            }
            4663 {
                $details["subject_user"] = ($eventData | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
                $details["subject_domain"] = ($eventData | Where-Object { $_.Name -eq "SubjectDomainName" }).'#text'
                $details["file_path"] = ($eventData | Where-Object { $_.Name -eq "ObjectName" }).'#text'
                $details["access_mask"] = ($eventData | Where-Object { $_.Name -eq "AccessMask" }).'#text'
                $details["access_list"] = ($eventData | Where-Object { $_.Name -eq "AccessList" }).'#text'
                $details["process_name"] = ($eventData | Where-Object { $_.Name -eq "ProcessName" }).'#text'
            }
        }
    } catch {
        # XML parsing failed — keep basic details
    }

    return $details
}

function Extract-DeviceEventDetails {
    # Extract device identity from Kernel-PnP or DeviceSetupManager messages
    param($Event, [string]$LogPrefix)

    $details = @{
        log_name  = $Event.LogName
        record_id = $Event.RecordId
        level     = $Event.LevelDisplayName
        message   = $Event.Message
    }

    $msg = $Event.Message
    if (-not $msg) { return $details }

    # Extract USB device info from Kernel-PnP messages
    if ($msg -match 'USB\\VID_([0-9A-Fa-f]+)&PID_([0-9A-Fa-f]+)\\([^\s]+)') {
        $details["device_type"] = "USB"
        $details["vendor_id"] = $Matches[1]
        $details["product_id"] = $Matches[2]
        $details["device_serial"] = $Matches[3]
    }

    if ($msg -match 'USBSTOR#Disk&Ven_([^&]+)&Prod_([^&]+)&Rev_([^#]+)') {
        $details["device_vendor"] = $Matches[1].Trim('_').Trim()
        $details["device_product"] = $Matches[2].Trim('_').Trim()
        $details["device_revision"] = $Matches[3].Trim()
        $details["device_type"] = "USB_STORAGE"
    }

    # Detect connect vs disconnect/removal
    if ($msg -match 'surprise removed|has been removed') {
        $details["device_action"] = "DISCONNECTED"
    } elseif ($msg -match 'was configured|was started|arrived') {
        $details["device_action"] = "CONNECTED"
    } elseif ($msg -match 'has been serviced') {
        $details["device_action"] = "SERVICED"
    }

    # Extract device container name from DeviceSetupManager
    if ($msg -match "device container '([^']+)'") {
        $details["device_container_name"] = $Matches[1]
    }

    # Extract DriverFrameworks UserMode XML details
    if ($LogPrefix -eq "DriverFrameworks") {
        try {
            $xml = [xml]$Event.ToXml()
            $instanceId = $xml.Event.UserData.UMDFHostDeviceRequest.InstanceId
            if ($instanceId) {
                $details["instance_id"] = $instanceId
                if ($instanceId -match 'USBSTOR#DISK&VEN_([^&]+)&PROD_([^&]+)&REV_([^#]+)') {
                    $details["device_vendor"] = $Matches[1].Trim('_').Trim()
                    $details["device_product"] = $Matches[2].Trim('_').Trim()
                    $details["device_revision"] = $Matches[3].Trim()
                    $details["device_type"] = "USB_STORAGE"
                }
                if ($instanceId -match 'USB\\VID_([0-9A-Fa-f]+)&PID_([0-9A-Fa-f]+)') {
                    $details["device_type"] = "USB"
                    $details["vendor_id"] = $Matches[1]
                    $details["product_id"] = $Matches[2]
                }
            }
            $details["device_action"] = "USB_OPERATION"
        } catch {}
    }

    return $details
}

# ── Main ──────────────────────────────────────────────────────────────────────

Write-Host "================================================================"
Write-Host "Multi-Channel Windows Event Collector"
Write-Host "API: $ApiUrl"
Write-Host "Poll interval: $PollSeconds seconds"
Write-Host "================================================================"

if (-not (Test-Path $CheckpointDir)) {
    New-Item -ItemType Directory -Path $CheckpointDir -Force | Out-Null
}

# Test API
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -Method Get -ErrorAction Stop | Out-Null
} catch {
    Write-Error "FastAPI is unavailable. Start the API before running the collector."
    exit 1
}

# Check which channels are accessible
$ActiveChannels = @()
foreach ($ch in $Channels) {
    if ($ch.NeedsAdmin) {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Write-Host "[$($ch.Name)] SKIPPED - requires elevation (run as Administrator for $($ch.Description))"
            continue
        }
    }

    if (Test-LogAccessible -LogName $ch.LogName) {
        $ch["LastRecordId"] = Initialize-Checkpoint -Prefix $ch.Prefix -LogName $ch.LogName
        $ActiveChannels += $ch
        Write-Host "[$($ch.Name)] ACTIVE - $($ch.Description)"
    } else {
        Write-Host "[$($ch.Name)] UNAVAILABLE - log not accessible or disabled"
    }
}

if ($ActiveChannels.Count -eq 0) {
    Write-Error "No event channels are accessible. Nothing to collect."
    exit 1
}

Write-Host ""
Write-Host "Active channels: $($ActiveChannels.Count) / $($Channels.Count)"
Write-Host "Stop with Ctrl+C"
Write-Host ""

# ── Collection Loop ───────────────────────────────────────────────────────────

while ($true) {
    $totalCollected = 0

    foreach ($ch in $ActiveChannels) {
        $lastRecordId = $ch.LastRecordId

        try {
            # Build XPath filter
            $xpathParts = @("EventRecordID > $lastRecordId")

            if ($ch.EventIDs.Count -gt 0) {
                $idFilter = ($ch.EventIDs | ForEach-Object { "EventID=$_" }) -join " or "
                $xpathParts += "($idFilter)"
            }

            $xpath = "*[System[$($xpathParts -join ' and ')]]"

            $events = @(
                Get-WinEvent -LogName $ch.LogName -FilterXPath $xpath `
                    -MaxEvents $BatchSize -ErrorAction SilentlyContinue |
                    Sort-Object RecordId
            )
            if (-not $Once) {
                Set-ChannelHeartbeat -Prefix $ch.Prefix
            }

            foreach ($event in $events) {
                # Determine user_name based on channel
                $userName = $null

                if ($ch.Prefix -eq "Security") {
                    # Extract actual event subject — NOT $env:USERNAME
                    $userName = Extract-SecurityEventUser -Event $event
                    $eventDetails = Extract-SecurityEventDetails -Event $event
                } elseif ($ch.Prefix -in @("KernelPnP", "DeviceSetup", "DriverFrameworks")) {
                    # Device events: attribute to current console user (device was connected on this machine)
                    # But mark it explicitly so downstream can distinguish
                    $userName = $env:USERNAME
                    $eventDetails = Extract-DeviceEventDetails -Event $event -LogPrefix $ch.Prefix
                    $eventDetails["user_attribution"] = "console_user"
                } else {
                    # System events: use $env:USERNAME (collector machine user)
                    $userName = $env:USERNAME
                    $eventDetails = @{
                        log_name  = $ch.LogName
                        record_id = $event.RecordId
                        level     = $event.LevelDisplayName
                        message   = $event.Message
                    }
                    $eventDetails["user_attribution"] = "collector_account"
                }

                $sourceEventId = "$($ch.Prefix)-$($event.RecordId)"

                $payload = @{
                    source_event_id = $sourceEventId
                    event_timestamp = $event.TimeCreated.ToUniversalTime().ToString("o")
                    host_name       = $env:COMPUTERNAME
                    user_name       = $userName
                    event_source    = $event.ProviderName
                    event_type      = if ($event.LevelDisplayName) { $event.LevelDisplayName } else { "Unknown" }
                    event_code      = [string]$event.Id
                    details         = $eventDetails
                } | ConvertTo-Json -Depth 5

                try {
                    $response = Invoke-RestMethod `
                        -Uri $ApiUrl `
                        -Method Post `
                        -ContentType "application/json" `
                        -Body $payload `
                        -ErrorAction Stop

                    if ($response.duplicate -eq $true) {
                        # Silent skip for duplicates
                    } else {
                        Write-Host "[$($ch.Prefix)] Event $($event.RecordId) | ID=$($event.Id) | User=$userName | DB=$($response.event_id)"
                        $totalCollected++
                    }

                    $ch.LastRecordId = [long]$event.RecordId
                    Set-Checkpoint -Prefix $ch.Prefix -RecordId $ch.LastRecordId
                } catch {
                    Write-Warning "[$($ch.Prefix)] Event $($event.RecordId) failed: $($_.Exception.Message)"
                    break
                }
            }
        } catch {
            Write-Warning "[$($ch.Prefix)] Log read failed: $($_.Exception.Message)"
        }
    }

    if ($totalCollected -gt 0) {
        Write-Host "Collected $totalCollected new event(s)"
    }

    if ($Once) {
        Write-Host "Single-pass collection completed. Exiting."
        break
    }

    Start-Sleep -Seconds $PollSeconds
}
