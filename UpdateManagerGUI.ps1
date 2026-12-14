<#
.SYNOPSIS
    Update Manager GUI - lets a user review and check off individual Dell
    (Dell Command | Update) and Windows Updates before installing them, and
    automatically kicks off a Symantec Endpoint Security "Live Update" in
    the background with no user selection required.

.NOTES
    Log Path: C:\ProgramData\MaaS360\UpdateManagerGUI.log

    IMPORTANT OPERATIONAL NOTES - READ BEFORE DEPLOYING VIA MaaS360
    -----------------------------------------------------------------
    1. This is an INTERACTIVE GUI. Unlike the original Install.ps1 (which ran
       silently as SYSTEM with no one watching), this script needs to be shown
       ON THE LOGGED-IN USER'S DESKTOP so they can check boxes and click
       "Install Selected". If MaaS360 launches it as SYSTEM in Session 0, the
       user will never see the window. Deploy it so it runs in the user's
       interactive session (e.g. MaaS360's "run as logged on user" option, a
       scheduled task with -LogonType Interactive, or a shortcut/self-service
       action the user launches themselves). The script auto-elevates itself
       via a UAC prompt if it isn't already running as Administrator, so it
       no longer needs to be manually launched with "Run as administrator" -
       but the logged-in user does need to be able to approve that UAC prompt
       (a local admin account, or Credential Guard/EPM approval flow).

    2. DELL COMMAND | UPDATE CAN'T SELECT UPDATES ONE-BY-ONE.
       Dell's dcu-cli.exe only supports applying updates by -updateType and
       -updateSeverity filters (confirmed against Dell's official 5.x CLI
       reference) - there is no "install just these two driver updates and
       skip that other driver update" switch. So the checkboxes for Dell
       updates are genuinely useful for visibility/awareness, but under the
       hood "Install Selected" can only ask DCU for "all Driver+Critical
       updates" etc. If you check one Driver/Critical update but leave
       another Driver/Critical update unchecked, DCU will install BOTH -
       the script detects this and warns you with the exact list before it
       proceeds, so nothing installs silently that you didn't expect.
       Windows Updates don't have this limitation - those install exactly,
       and only, what you check.

    3. SYMANTEC PATH MAY NEED ADJUSTING FOR YOUR ENVIRONMENT.
       This targets the modern Broadcom-branded "Endpoint Security Agent"
       (cloud-managed SES/SEP 16), which exposes a command-line tool called
       agentcli.exe with an "lu start" (LiveUpdate) command - confirmed
       against Broadcom's official documentation. The exact folder name
       includes a version number, so the script searches for it with a
       wildcard. If your fleet still runs the older, classic
       SEPM-managed Symantec Endpoint Protection client instead, its
       LiveUpdate trigger is different and isn't included here - check
       with Broadcom/Symantec docs for that product line and adjust
       Find-SymantecAgentCli below if needed.
    4. BLOCKING SPECIFIC DELL UPDATES (SupportAssist OS Recovery Plugin / Remediation).
       Dell added a real per-update blocklist feature in DCU v5.7+ (dcu-cli.exe
       /configure -localblockedswb=<ID1>;<ID2>), but it blocks by the update's
       "Software Bundle ID" (SWB) - a 5-6 character code - not by name, and
       Dell can reissue the same update under a NEW SWB in a later release. So
       rather than hardcoding an ID that could go stale, the script looks up
       the CURRENT SWB for the two blocked titles from DCU's own activity log
       every time it scans, and (re)applies the block with whatever ID is
       current. See $script:BlockedUpdateTitleMatches below to add/remove
       blocked titles. Requires DCU v5.7 or later - the script checks and
       warns if it's older.
#>

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ---------------------------------------------------------------------------
# Dell updates to permanently block by title (case-insensitive substring match).
# Add or remove entries here as needed.
# ---------------------------------------------------------------------------
$script:BlockedUpdateTitleMatches = @(
    "SupportAssist OS Recovery Plugin",
    "SupportAssist Remediation"
)

# ---------------------------------------------------------------------------
# Admin check - auto-elevate rather than requiring the user to remember to
# right-click "Run as administrator" (inconsistent behavior across machines
# was traced back to this: some launches were already elevated, some weren't).
# ---------------------------------------------------------------------------
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    try {
        if ($PSCommandPath) {
            # Running as a .ps1 via powershell.exe - relaunch powershell elevated with the same script.
            Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"") -Verb RunAs | Out-Null
        } else {
            # Likely a compiled .exe (e.g. via ps2exe) - relaunch the current executable elevated.
            $exePath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            Start-Process -FilePath $exePath -Verb RunAs | Out-Null
        }
    } catch {
        [System.Windows.Forms.MessageBox]::Show(
            "This tool needs to run as Administrator to scan and apply Dell/Windows updates, and the automatic elevation prompt was cancelled or failed.`n`nPlease right-click the tool and choose 'Run as administrator', then try again.",
            "Administrator Required", "OK", "Warning"
        ) | Out-Null
    }
    exit
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
$LogDir = "C:\ProgramData\MaaS360"
$LogFile = Join-Path $LogDir "UpdateManagerGUI.log"
$InstallHistoryPath = Join-Path $LogDir "InstallHistory.log"

# Dell's dcu-cli.exe explicitly rejects -report paths under C:\ProgramData EXCEPT
# C:\ProgramData\Dell (confirmed in Dell's own CLI usage notes - this is what was
# causing exit code 107, "invalid option value", with no report file produced).
# -report also expects a FOLDER, not a filename - DCU writes DCUApplicableUpdates.xml
# inside whatever folder you give it.
$DellReportFolder = "C:\ProgramData\Dell\UpdateManagerGUI"
$DellReportPath = Join-Path $DellReportFolder "DCUApplicableUpdates.xml"
$DellApplyLogPath = Join-Path $DellReportFolder "DCU_ApplyLog.log"

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
if (-not (Test-Path $DellReportFolder)) { New-Item -ItemType Directory -Path $DellReportFolder -Force | Out-Null }

function Write-Log {
    Param ([string]$Message, [string]$Type = "INFO")
    $TimeStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "[$TimeStamp] [$Type] $Message"
}

# Structured, pipe-delimited install history - used by the "Recent Installs"
# panel to offer targeted uninstall (Windows KBs only - see that panel's notes
# on why Dell items aren't handled the same way).
# Format: Timestamp|Source|Identifier|Title
function Write-InstallHistory {
    param([string]$Source, [string]$Identifier, [string]$Title)
    $TimeStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $cleanTitle = $Title -replace '\|', '-'
    Add-Content -Path $InstallHistoryPath -Value "$TimeStamp|$Source|$Identifier|$cleanTitle"
}
Write-Log "========================================="
Write-Log "Update Manager GUI started."

# ---------------------------------------------------------------------------
# Locate Dell Command | Update CLI
# ---------------------------------------------------------------------------
$script:DCUPath = @(
    "C:\Program Files\Dell\CommandUpdate\dcu-cli.exe",
    "C:\Program Files (x86)\Dell\CommandUpdate\dcu-cli.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

# DCU's blocklist feature (-localblockedswb) requires v5.7 or later.
$script:DCUVersion = $null
$script:DCUSupportsBlocklist = $false
if ($script:DCUPath) {
    try {
        $script:DCUVersion = (Get-Item $script:DCUPath).VersionInfo.FileVersion
        if ($script:DCUVersion) {
            $verParts = $script:DCUVersion -split '\.' | ForEach-Object { [int]($_ -replace '[^\d]', '') }
            $verObj = New-Object System.Version ($verParts -join '.')
            $script:DCUSupportsBlocklist = ($verObj -ge (New-Object System.Version "5.7"))
        }
    } catch { $script:DCUVersion = "unknown" }
}

# DCU's own persistent activity log - always written after a scan, and used
# by Dell's official docs as the way to look up an update's SWB ID.
$DellActivityLogPath = "C:\ProgramData\Dell\UpdateService\Log\Activity.log"

# ---------------------------------------------------------------------------
# Locate the Symantec Endpoint Security Agent's agentcli.exe (see note #3 above)
# ---------------------------------------------------------------------------
function Find-SymantecAgentCli {
    $candidates = @()
    $candidates += Get-ChildItem "C:\Program Files\Broadcom\Endpoint Security Agent\*\bin64\agentcli.exe" -ErrorAction SilentlyContinue
    $candidates += Get-ChildItem "C:\Program Files (x86)\Broadcom\Endpoint Security Agent\*\bin\agentcli.exe" -ErrorAction SilentlyContinue
    # Some environments still show the pre-Broadcom-rebrand folder name:
    $candidates += Get-ChildItem "C:\Program Files\Symantec\Endpoint Security Agent\*\bin64\agentcli.exe" -ErrorAction SilentlyContinue
    if ($candidates.Count -eq 0) { return $null }
    return ($candidates | Sort-Object FullName -Descending | Select-Object -First 1).FullName
}
$script:SymantecCliPath = Find-SymantecAgentCli

# ---------------------------------------------------------------------------
# Background scan logic (runs off the UI thread so the window stays responsive)
# ---------------------------------------------------------------------------
$ScanScriptBlock = {
    param($DCUPath, $ReportFolder, $ReportPath, $ActivityLogPath, $TitleMatches, $DCUSupportsBlocklist, $SymantecCliPath, $ProgressState, $SharedResults, $StatusState)

    function Set-Progress($text) { $ProgressState.Text = $text }
    function Add-Result($Source, $Title, $Info, $Type, $Severity, $Key) {
        [void]$SharedResults.Add([PSCustomObject]@{
            Source = $Source; Title = $Title; Info = $Info; Type = $Type; Severity = $Severity; Key = $Key
        })
    }
    function Get-DellSwbIdsForTitles {
        param([string]$ActivityLogPath, [string[]]$TitleMatches)
        $found = New-Object System.Collections.Generic.List[string]
        if (-not (Test-Path $ActivityLogPath)) { return $found }
        try { $lines = Get-Content $ActivityLogPath -ErrorAction Stop } catch { return $found }
        $pattern = '^\s*([A-Za-z0-9]{5,6}):\s*(.+?)\s+-\s+\w+\s+--\s+\w+\s+--\s+\w+\s*$'
        foreach ($line in $lines) {
            $m = [regex]::Match($line, $pattern)
            if ($m.Success) {
                $id = $m.Groups[1].Value
                $title = $m.Groups[2].Value
                foreach ($t in $TitleMatches) {
                    if ($title -like "*$t*") {
                        $entry = "$id|$title"
                        if (-not $found.Contains($entry)) { $found.Add($entry) }
                    }
                }
            }
        }
        return $found
    }

    # ---- Dell Command | Update scan ----
    Set-Progress "Scanning for Dell updates (Dell Command | Update)..."
    if ($DCUPath -and (Test-Path $DCUPath)) {
        try {
            if (Test-Path $ReportPath) { Remove-Item $ReportPath -Force -ErrorAction SilentlyContinue }
            # -report takes a FOLDER (DCU writes DCUApplicableUpdates.xml inside it), and
            # that folder must not be under a restricted C:\ProgramData path other than
            # C:\ProgramData\Dell - otherwise DCU exits 107 ("invalid option value").
            $proc = Start-Process -FilePath $DCUPath -ArgumentList "/scan -silent -report=`"$ReportFolder`"" -Wait -NoNewWindow -PassThru

            # ---- Enforce the permanent blocklist (see $script:BlockedUpdateTitleMatches) ----
            # This runs on every scan because Dell can reissue the same update under a
            # new SWB ID in a later release - re-checking keeps the block current.
            if ($DCUSupportsBlocklist -and $TitleMatches.Count -gt 0) {
                $blockEntries = Get-DellSwbIdsForTitles -ActivityLogPath $ActivityLogPath -TitleMatches $TitleMatches
                if ($blockEntries.Count -gt 0) {
                    $ids = ($blockEntries | ForEach-Object { ($_ -split '\|')[0] }) -join ";"
                    try {
                        Start-Process -FilePath $DCUPath -ArgumentList "/configure -localblockedswb=$ids" -Wait -NoNewWindow | Out-Null
                        $titles = ($blockEntries | ForEach-Object { ($_ -split '\|')[1] }) -join ", "
                        $StatusState.DellBlocklist = "Blocked: $titles (IDs: $ids)"
                    } catch {
                        $StatusState.DellBlocklist = "Found blocked-title update(s) but failed to register block: $_"
                    }
                } else {
                    $StatusState.DellBlocklist = "No currently-offered updates matched the blocklist."
                }
            } elseif (-not $DCUSupportsBlocklist) {
                $StatusState.DellBlocklist = "DCU version does not support the blocklist feature (requires v5.7+) - blocked titles may still be offered."
            }

            if (Test-Path $ReportPath) {
                try {
                    [xml]$xmlReport = Get-Content $ReportPath
                    $nodes = @($xmlReport.updates.update)
                    $validCount = 0
                    $skippedBlank = 0
                    foreach ($n in $nodes) {
                        # Guard against phantom/blank entries (a node with no name isn't a real,
                        # actionable update - seen on at least one machine where the report
                        # contained an entry with no name/type/version/severity populated).
                        $nameText = "$($n.name)".Trim()
                        if ([string]::IsNullOrWhiteSpace($nameText)) { $skippedBlank++; continue }

                        $sev = if ($n.urgency) { "$($n.urgency)" } elseif ($n.severity) { "$($n.severity)" } else { "Unknown" }
                        $typ = if ($n.type) { "$($n.type)" } else { "Unknown" }
                        $ver = if ($n.version) { "Version $($n.version)" } else { "Version unknown" }
                        # Skip anything matching the blocklist so it doesn't show as installable,
                        # even if DCU's report hasn't caught up to the freshly-registered block yet.
                        $isBlocked = $false
                        foreach ($t in $TitleMatches) { if ($nameText -like "*$t*") { $isBlocked = $true; break } }
                        if ($isBlocked) { continue }
                        Add-Result "Dell" $nameText $ver $typ $sev "$typ|$sev"
                        $validCount++
                    }
                    if ($skippedBlank -gt 0) {
                        # Keep a copy of the raw report so a blank/malformed entry can actually be
                        # inspected later instead of just disappearing silently.
                        try { Copy-Item $ReportPath (Join-Path (Split-Path $ReportPath) "DCU_LastReport_WithBlankEntry.xml") -Force -ErrorAction SilentlyContinue } catch {}
                    }
                    if ($validCount -eq 0) {
                        $StatusState.Dell = if ($skippedBlank -gt 0) { "Scan returned $skippedBlank blank/unusable entr$(if($skippedBlank -eq 1){'y'}else{'ies'}) and no real updates - see DCU_LastReport_WithBlankEntry.xml." } else { "No Dell updates found." }
                    } else {
                        $StatusState.Dell = "$validCount Dell update(s) found."
                    }
                } catch {
                    $StatusState.Dell = "Scan ran, but the report file could not be parsed: $_"
                }
            } elseif ($proc.ExitCode -eq 500) {
                $StatusState.Dell = "No Dell updates found."
            } elseif ($proc.ExitCode -eq 107) {
                $StatusState.Dell = "Dell scan rejected the report path (exit code 107). This shouldn't happen with the built-in path - if it does, the report folder may need to be recreated or a permissions issue is blocking it."
            } else {
                $StatusState.Dell = "Dell scan finished (exit code $($proc.ExitCode)) but produced no report file."
            }
        } catch {
            $StatusState.Dell = "Error running Dell Command | Update: $_"
        }
    } else {
        $StatusState.Dell = "Dell Command | Update CLI not found on this machine."
    }

    # ---- Windows Update scan ----
    Set-Progress "Scanning for Windows Updates..."
    try {
        $UpdateSession = New-Object -ComObject Microsoft.Update.Session
        $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
        $SearchResult = $UpdateSearcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        foreach ($u in $SearchResult.Updates) {
            $kb = if ($u.KBArticleIDs.Count -gt 0) { "KB$($u.KBArticleIDs[0])" } else { "No KB" }
            $sizeMB = [math]::Round($u.MaxDownloadSize / 1MB, 1)
            Add-Result "Windows" "$($u.Title)" "$kb - ~$sizeMB MB" "Windows Update" "$($u.MsrcSeverity)" "$($u.Identity.UpdateID)"
        }
        if ($SearchResult.Updates.Count -eq 0) { $StatusState.Windows = "No Windows Updates found." }
    } catch {
        $StatusState.Windows = "Error searching Windows Updates: $_"
    }

    # ---- Symantec Endpoint Security Live Update - runs automatically, no selection needed ----
    Set-Progress "Running Symantec Endpoint Security Live Update..."
    if ($SymantecCliPath -and (Test-Path $SymantecCliPath)) {
        try {
            $symProc = Start-Process -FilePath $SymantecCliPath -ArgumentList "lu start --wait" -Wait -NoNewWindow -PassThru
            if ($symProc.ExitCode -eq 0) {
                $StatusState.Symantec = "Live Update completed successfully."
            } else {
                $StatusState.Symantec = "Live Update finished with exit code $($symProc.ExitCode). Check the Symantec LiveUpdate logs for details."
            }
        } catch {
            $StatusState.Symantec = "Error running Symantec Live Update: $_"
        }
    } else {
        $StatusState.Symantec = "Symantec agentcli.exe was not found on this machine - Live Update was skipped."
    }

    Set-Progress "Scan complete."
}

# ---------------------------------------------------------------------------
# Background install logic
# ---------------------------------------------------------------------------
$InstallScriptBlock = {
    param($DCUPath, $DellApplyLogPath, $ApplyDellUpdates, $WinUpdateIds, $ProgressState, $StatusState)

    function Set-Progress($t) { $ProgressState.Text = $t }
    $StatusState.RebootRequired = $false
    $StatusState.DellResult = ""
    $StatusState.WindowsResult = ""
    $StatusState.RestorePoint = ""
    $StatusState.InstalledWinList = ""

    # ---- System Restore point, created before any changes are made ----
    # NOTE: this protects OS/registry/driver state and can undo most driver or
    # app installs going wrong. It does NOT cover Dell BIOS or firmware updates -
    # those have no software rollback path (see project reference doc).
    Set-Progress "Creating System Restore point..."
    try {
        try {
            # The default 24-hour minimum interval between restore points would
            # otherwise silently skip this if one was already made recently today.
            Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\SystemRestore" -Name "SystemRestorePointCreationFrequency" -Value 0 -ErrorAction SilentlyContinue
        } catch {}
        Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description "Before Update Manager GUI install - $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -RestorePointType "APPLICATION_INSTALL" -ErrorAction Stop
        $StatusState.RestorePoint = "Restore point created successfully."
    } catch {
        $StatusState.RestorePoint = "Could not create a restore point (System Restore may be disabled by policy on this machine): $_"
    }

    if ($ApplyDellUpdates -and $DCUPath) {
        Set-Progress "Installing Dell updates..."
        # NOTE: dcu-cli.exe cannot install individual updates by ID/title - it can
        # only apply everything currently applicable (optionally narrowed by
        # -updateType/-updateSeverity, whose accepted values are a fixed lowercase
        # vocabulary that does NOT match the free-text wording in the scan report,
        # e.g. "Urgent" is not a valid -updateSeverity value). Passing mismatched
        # filter text causes DCU to silently match zero updates and exit 0 as if
        # nothing was wrong - which is what was happening here. So this runs a
        # plain, unfiltered /applyUpdates, identical to clicking "Update All" in
        # the DCU app itself, which is the only way to reliably guarantee the
        # updates you saw in the scan actually get installed.
        try {
            if (Test-Path $DellApplyLogPath) { Remove-Item $DellApplyLogPath -Force -ErrorAction SilentlyContinue }
            $argList = "/applyUpdates -silent -reboot=disable -outputLog=`"$DellApplyLogPath`""
            $proc = Start-Process -FilePath $DCUPath -ArgumentList $argList -Wait -NoNewWindow -PassThru
            switch ($proc.ExitCode) {
                0   { $StatusState.DellResult = "Dell updates installed successfully. No reboot required." }
                1   { $StatusState.DellResult = "Dell updates installed successfully. A reboot IS required."; $StatusState.RebootRequired = $true }
                500 { $StatusState.DellResult = "DCU reported no applicable updates at install time (they may have changed since the scan - try scanning again)." }
                default { $StatusState.DellResult = "Dell Command | Update returned exit code $($proc.ExitCode). See the DCU apply log for details ($DellApplyLogPath)." }
            }
        } catch {
            $StatusState.DellResult = "Error applying Dell updates: $_"
        }
    }

    if ($WinUpdateIds.Count -gt 0) {
        Set-Progress "Downloading and installing selected Windows Updates..."
        try {
            $UpdateSession = New-Object -ComObject Microsoft.Update.Session
            $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
            $SearchResult = $UpdateSearcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $UpdateCollection = New-Object -ComObject Microsoft.Update.UpdateColl
            foreach ($u in $SearchResult.Updates) {
                if ($WinUpdateIds -contains $u.Identity.UpdateID) { $UpdateCollection.Add($u) | Out-Null }
            }
            if ($UpdateCollection.Count -gt 0) {
                $Downloader = $UpdateSession.CreateUpdateDownloader()
                $Downloader.Updates = $UpdateCollection
                $Downloader.Download() | Out-Null

                $Installer = $UpdateSession.CreateUpdateInstaller()
                $Installer.Updates = $UpdateCollection
                $InstallResult = $Installer.Install()

                $StatusState.WindowsResult = "Installed $($UpdateCollection.Count) Windows Update(s). Result code: $($InstallResult.ResultCode)."
                if ($InstallResult.RebootRequired) { $StatusState.RebootRequired = $true }

                # Record exactly what was installed (KB + title) so the "Recent
                # Installs" panel can offer targeted uninstall later.
                $entries = @()
                foreach ($u in $UpdateCollection) {
                    $kb = if ($u.KBArticleIDs.Count -gt 0) { "KB$($u.KBArticleIDs[0])" } else { "NoKB" }
                    $cleanTitle = "$($u.Title)" -replace '\|', '-'
                    $entries += "$kb|$cleanTitle"
                }
                $StatusState.InstalledWinList = $entries -join ";;"
            } else {
                $StatusState.WindowsResult = "None of the selected Windows Updates were still applicable (they may have already been installed or superseded)."
            }
        } catch {
            $StatusState.WindowsResult = "Error installing Windows Updates: $_"
        }
    }

    Set-Progress "Install complete."
}

# ---------------------------------------------------------------------------
# Build the form
# ---------------------------------------------------------------------------
$form = New-Object System.Windows.Forms.Form
$form.Text = "Update Manager - Dell / Windows / Symantec"
$form.Size = New-Object System.Drawing.Size(980, 700)
$form.StartPosition = "CenterScreen"
$form.MinimumSize = New-Object System.Drawing.Size(820, 500)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Review available Dell and Windows updates below, check the ones to install, then click Install Selected.`nSymantec Endpoint Security Live Update runs automatically in the background - no selection needed."
$lblTitle.Location = New-Object System.Drawing.Point(15, 10)
$lblTitle.Size = New-Object System.Drawing.Size(940, 40)
$lblTitle.Anchor = "Top,Left,Right"
$form.Controls.Add($lblTitle)

$btnScan = New-Object System.Windows.Forms.Button
$btnScan.Text = "Scan for Updates"
$btnScan.Location = New-Object System.Drawing.Point(15, 55)
$btnScan.Size = New-Object System.Drawing.Size(140, 30)
$form.Controls.Add($btnScan)

$btnCancelScan = New-Object System.Windows.Forms.Button
$btnCancelScan.Text = "Cancel Scan"
$btnCancelScan.Location = New-Object System.Drawing.Point(160, 55)
$btnCancelScan.Size = New-Object System.Drawing.Size(100, 30)
$btnCancelScan.Enabled = $false
$form.Controls.Add($btnCancelScan)

$btnSelectAll = New-Object System.Windows.Forms.Button
$btnSelectAll.Text = "Check All"
$btnSelectAll.Location = New-Object System.Drawing.Point(270, 55)
$btnSelectAll.Size = New-Object System.Drawing.Size(100, 30)
$form.Controls.Add($btnSelectAll)

$btnInstall = New-Object System.Windows.Forms.Button
$btnInstall.Text = "Install Selected"
$btnInstall.Location = New-Object System.Drawing.Point(380, 55)
$btnInstall.Size = New-Object System.Drawing.Size(120, 30)
$btnInstall.BackColor = [System.Drawing.Color]::FromArgb(220, 237, 220)
$form.Controls.Add($btnInstall)

$btnViewLog = New-Object System.Windows.Forms.Button
$btnViewLog.Text = "View Log"
$btnViewLog.Location = New-Object System.Drawing.Point(510, 55)
$btnViewLog.Size = New-Object System.Drawing.Size(100, 30)
$form.Controls.Add($btnViewLog)

$btnViewDcuLog = New-Object System.Windows.Forms.Button
$btnViewDcuLog.Text = "View DCU Log"
$btnViewDcuLog.Location = New-Object System.Drawing.Point(620, 55)
$btnViewDcuLog.Size = New-Object System.Drawing.Size(120, 30)
$form.Controls.Add($btnViewDcuLog)

$btnRecentInstalls = New-Object System.Windows.Forms.Button
$btnRecentInstalls.Text = "Recent Installs"
$btnRecentInstalls.Location = New-Object System.Drawing.Point(750, 55)
$btnRecentInstalls.Size = New-Object System.Drawing.Size(130, 30)
$form.Controls.Add($btnRecentInstalls)

$progressBar = New-Object System.Windows.Forms.ProgressBar
$progressBar.Style = "Marquee"
$progressBar.Location = New-Object System.Drawing.Point(15, 95)
$progressBar.Size = New-Object System.Drawing.Size(940, 15)
$progressBar.Anchor = "Top,Left,Right"
$progressBar.Visible = $false
$form.Controls.Add($progressBar)

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = "Click 'Scan for Updates' to begin."
if ($script:DCUPath -and -not $script:DCUSupportsBlocklist) {
    $lblStatus.Text = "Click 'Scan for Updates' to begin. NOTE: DCU version ($($script:DCUVersion)) is older than 5.7 - the SupportAssist blocklist will NOT be enforced until DCU is upgraded."
}
$lblStatus.Location = New-Object System.Drawing.Point(15, 115)
$lblStatus.Size = New-Object System.Drawing.Size(940, 20)
$lblStatus.Anchor = "Top,Left,Right"
$form.Controls.Add($lblStatus)

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Location = New-Object System.Drawing.Point(15, 140)
$grid.Size = New-Object System.Drawing.Size(940, 350)
$grid.Anchor = "Top,Bottom,Left,Right"
$grid.AllowUserToAddRows = $false
$grid.RowHeadersVisible = $false
$grid.SelectionMode = "FullRowSelect"
$grid.AutoSizeColumnsMode = "Fill"
$grid.MultiSelect = $true

foreach ($c in @(
    @{n="Select";h="";w=30;chk=$true;vis=$true},
    @{n="Source";h="Source";w=70;chk=$false;vis=$true},
    @{n="Title";h="Update";w=0;chk=$false;vis=$true},
    @{n="Info";h="Details";w=0;chk=$false;vis=$true},
    @{n="Type";h="Type";w=0;chk=$false;vis=$true},
    @{n="Severity";h="Severity";w=0;chk=$false;vis=$true},
    @{n="Key";h="Key";w=0;chk=$false;vis=$false}
)) {
    if ($c.chk) {
        $col = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn
    } else {
        $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $col.ReadOnly = $true
    }
    $col.Name = $c.n; $col.HeaderText = $c.h; $col.Visible = $c.vis
    $grid.Columns.Add($col) | Out-Null
}
$form.Controls.Add($grid)

$lblCount = New-Object System.Windows.Forms.Label
$lblCount.Text = "0 updates found"
$lblCount.Location = New-Object System.Drawing.Point(15, 498)
$lblCount.Size = New-Object System.Drawing.Size(300, 20)
$lblCount.Anchor = "Top,Left"
$form.Controls.Add($lblCount)

$grpStatus = New-Object System.Windows.Forms.GroupBox
$grpStatus.Text = "Status"
$grpStatus.Location = New-Object System.Drawing.Point(15, 525)
$grpStatus.Size = New-Object System.Drawing.Size(940, 135)
$grpStatus.Anchor = "Bottom,Left,Right"
$form.Controls.Add($grpStatus)

$lblDellStatus = New-Object System.Windows.Forms.Label
$lblDellStatus.Text = "Dell: not scanned yet."
$lblDellStatus.Location = New-Object System.Drawing.Point(10, 20)
$lblDellStatus.Size = New-Object System.Drawing.Size(910, 18)
$grpStatus.Controls.Add($lblDellStatus)

$lblWindowsStatus = New-Object System.Windows.Forms.Label
$lblWindowsStatus.Text = "Windows: not scanned yet."
$lblWindowsStatus.Location = New-Object System.Drawing.Point(10, 40)
$lblWindowsStatus.Size = New-Object System.Drawing.Size(910, 18)
$grpStatus.Controls.Add($lblWindowsStatus)

$lblSymantecStatus = New-Object System.Windows.Forms.Label
$lblSymantecStatus.Text = "Symantec Live Update: not run yet."
$lblSymantecStatus.Location = New-Object System.Drawing.Point(10, 60)
$lblSymantecStatus.Size = New-Object System.Drawing.Size(910, 18)
$grpStatus.Controls.Add($lblSymantecStatus)

$lblDellBlocklist = New-Object System.Windows.Forms.Label
$lblDellBlocklist.Text = "Dell Blocklist: not checked yet."
$lblDellBlocklist.Location = New-Object System.Drawing.Point(10, 80)
$lblDellBlocklist.Size = New-Object System.Drawing.Size(910, 18)
$grpStatus.Controls.Add($lblDellBlocklist)

$lblRestorePoint = New-Object System.Windows.Forms.Label
$lblRestorePoint.Text = "System Restore: not created yet (created automatically before each install)."
$lblRestorePoint.Location = New-Object System.Drawing.Point(10, 100)
$lblRestorePoint.Size = New-Object System.Drawing.Size(910, 18)
$grpStatus.Controls.Add($lblRestorePoint)

$btnClose = New-Object System.Windows.Forms.Button
$btnClose.Text = "Close"
$btnClose.Location = New-Object System.Drawing.Point(860, 650)
$btnClose.Size = New-Object System.Drawing.Size(95, 30)
$btnClose.Anchor = "Bottom,Right"
$form.Controls.Add($btnClose)
$btnClose.Add_Click({ $form.Close() })

# ---------------------------------------------------------------------------
# Async scan wiring (mirrors a background-runspace + polling-timer pattern)
# ---------------------------------------------------------------------------
$script:psInstance = $null
$script:asyncResult = $null
$script:scanStartTime = $null
$script:lastDrainedIndex = 0
$script:timer = New-Object System.Windows.Forms.Timer
$script:timer.Interval = 500

function Drain-SharedResults {
    if (-not $script:sharedResults) { return }
    $count = $script:sharedResults.Count
    for ($i = $script:lastDrainedIndex; $i -lt $count; $i++) {
        $item = $script:sharedResults[$i]
        $r = $grid.Rows.Add()
        $row = $grid.Rows[$r]
        $row.Cells["Select"].Value = $false
        $row.Cells["Source"].Value = $item.Source
        $row.Cells["Title"].Value = $item.Title
        $row.Cells["Info"].Value = $item.Info
        $row.Cells["Type"].Value = $item.Type
        $row.Cells["Severity"].Value = $item.Severity
        $row.Cells["Key"].Value = $item.Key
    }
    $script:lastDrainedIndex = $count
    $lblCount.Text = "$($grid.Rows.Count) update(s) found"
}

function Update-StatusLabels {
    if ($script:statusState) {
        if ($script:statusState.Dell) { $lblDellStatus.Text = "Dell: $($script:statusState.Dell)" }
        elseif ($script:statusState.DellResult) { $lblDellStatus.Text = "Dell: $($script:statusState.DellResult)" }
        if ($script:statusState.Windows) { $lblWindowsStatus.Text = "Windows: $($script:statusState.Windows)" }
        elseif ($script:statusState.WindowsResult) { $lblWindowsStatus.Text = "Windows: $($script:statusState.WindowsResult)" }
        if ($script:statusState.Symantec) { $lblSymantecStatus.Text = "Symantec Live Update: $($script:statusState.Symantec)" }
        if ($script:statusState.DellBlocklist) { $lblDellBlocklist.Text = "Dell Blocklist: $($script:statusState.DellBlocklist)" }
    }
}

$btnScan.Add_Click({
    $grid.Rows.Clear()
    $script:scanStartTime = Get-Date
    $script:scanProgress = [hashtable]::Synchronized(@{ Text = "Starting scan..." })
    $script:sharedResults = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $script:statusState = [hashtable]::Synchronized(@{ Dell = "Running..."; Windows = "Running..."; Symantec = "Running..."; DellBlocklist = "Checking..." })
    $script:lastDrainedIndex = 0
    $lblStatus.Text = "Starting scan... 0:00 elapsed"
    $lblDellStatus.Text = "Dell: running..."
    $lblWindowsStatus.Text = "Windows: running..."
    $lblSymantecStatus.Text = "Symantec Live Update: running..."
    $progressBar.Visible = $true
    $btnScan.Enabled = $false
    $btnInstall.Enabled = $false
    $btnCancelScan.Enabled = $true
    Write-Log "Scan started."

    $script:psInstance = [powershell]::Create()
    $script:psInstance.AddScript($ScanScriptBlock).
        AddArgument($script:DCUPath).
        AddArgument($DellReportFolder).
        AddArgument($DellReportPath).
        AddArgument($DellActivityLogPath).
        AddArgument($script:BlockedUpdateTitleMatches).
        AddArgument($script:DCUSupportsBlocklist).
        AddArgument($script:SymantecCliPath).
        AddArgument($script:scanProgress).
        AddArgument($script:sharedResults).
        AddArgument($script:statusState) | Out-Null
    $script:asyncResult = $script:psInstance.BeginInvoke()
    $script:timer.Start()
})

$btnCancelScan.Add_Click({
    if ($script:psInstance) {
        $lblStatus.Text = "Cancelling..."
        try { $script:psInstance.Stop() } catch {}
        $script:timer.Stop()
        Drain-SharedResults
        Update-StatusLabels
        $script:psInstance.Dispose()
        $lblStatus.Text = "Scan cancelled."
        $progressBar.Visible = $false
        $btnScan.Enabled = $true
        $btnInstall.Enabled = $true
        $btnCancelScan.Enabled = $false
        Write-Log "Scan cancelled by user." "WARNING"
    }
})

$script:timer.Add_Tick({
    Drain-SharedResults
    Update-StatusLabels

    if ($script:asyncResult.IsCompleted) {
        $script:timer.Stop()
        try { $script:psInstance.EndInvoke($script:asyncResult) | Out-Null } catch {}
        $script:psInstance.Dispose()

        $elapsed = (Get-Date) - $script:scanStartTime
        $lblStatus.Text = "Scan complete in {0:mm\:ss}." -f $elapsed
        $progressBar.Visible = $false
        $btnScan.Enabled = $true
        $btnInstall.Enabled = $true
        $btnCancelScan.Enabled = $false
        Write-Log "Scan complete. Dell: $($script:statusState.Dell) | Windows: $($script:statusState.Windows) | Symantec: $($script:statusState.Symantec)"
    } elseif ($script:scanStartTime) {
        $elapsed = (Get-Date) - $script:scanStartTime
        $phase = if ($script:scanProgress) { $script:scanProgress.Text } else { "Scanning..." }
        $lblStatus.Text = "{0} ({1:mm\:ss} elapsed)" -f $phase, $elapsed
    }
})

$btnSelectAll.Add_Click({
    $anyUnchecked = $false
    foreach ($row in $grid.Rows) { if ($row.Cells["Select"].Value -ne $true) { $anyUnchecked = $true; break } }
    foreach ($row in $grid.Rows) { $row.Cells["Select"].Value = $anyUnchecked }
    $btnSelectAll.Text = if ($anyUnchecked) { "Uncheck All" } else { "Check All" }
})

$btnViewLog.Add_Click({
    if (Test-Path $LogFile) { Start-Process notepad.exe -ArgumentList "`"$LogFile`"" }
    else { [System.Windows.Forms.MessageBox]::Show("No log file yet at $LogFile") | Out-Null }
})

$btnViewDcuLog.Add_Click({
    if (Test-Path $DellApplyLogPath) { Start-Process notepad.exe -ArgumentList "`"$DellApplyLogPath`"" }
    else { [System.Windows.Forms.MessageBox]::Show("No DCU apply log yet - run Install Selected with a Dell update checked first.") | Out-Null }
})

# ---------------------------------------------------------------------------
# Install Selected
# ---------------------------------------------------------------------------
$script:installPsInstance = $null
$script:installAsyncResult = $null
$script:installTimer = New-Object System.Windows.Forms.Timer
$script:installTimer.Interval = 500

$btnInstall.Add_Click({
    $selectedRows = @($grid.Rows | Where-Object { $_.Cells["Select"].Value -eq $true })
    if ($selectedRows.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Check the box next to at least one update first.") | Out-Null
        return
    }

    $winIds = @($selectedRows | Where-Object { $_.Cells["Source"].Value -eq "Windows" } | ForEach-Object { $_.Cells["Key"].Value })
    $dellChecked = @($selectedRows | Where-Object { $_.Cells["Source"].Value -eq "Dell" })
    $applyDell = $dellChecked.Count -gt 0

    # Dell's CLI can only apply ALL currently-applicable updates in one shot - it has
    # no way to install just the specific item(s) checked below. So checking any Dell
    # row triggers a full "Install All Dell Updates" (the same thing DCU's own
    # "Update All" button does), not just the checked rows.
    if ($applyDell) {
        $allDellRows = @($grid.Rows | Where-Object { $_.Cells["Source"].Value -eq "Dell" })
        $names = ($allDellRows | ForEach-Object { $_.Cells["Title"].Value }) -join "`n - "
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Dell Command | Update's command line can only install ALL currently applicable Dell updates at once - it cannot install just the item(s) you checked.`n`nChecking any Dell update will install ALL of these:`n - $names`n`nContinue anyway?",
            "Dell Update Selection Limitation", "YesNo", "Warning")
        if ($confirm -ne "Yes") { return }
    }

    $confirmInstall = [System.Windows.Forms.MessageBox]::Show(
        "Proceed with installing updates now?",
        "Confirm Install", "YesNo", "Question")
    if ($confirmInstall -ne "Yes") { return }

    Write-Log "Install started. Apply all Dell updates: $applyDell. Windows UpdateIDs: $($winIds -join '; ')"

    # Capture what's currently in the Dell grid now, since /applyUpdates (unfiltered)
    # will install all of it - this is what "Recent Installs" will record for Dell.
    $script:dellNamesAtInstallTime = @()
    if ($applyDell) {
        $script:dellNamesAtInstallTime = @($grid.Rows | Where-Object { $_.Cells["Source"].Value -eq "Dell" } | ForEach-Object { $_.Cells["Title"].Value })
    }

    $script:installStartTime = Get-Date
    $script:installProgress = [hashtable]::Synchronized(@{ Text = "Starting install..." })
    $script:installStatus = [hashtable]::Synchronized(@{ RebootRequired = $false; DellResult = ""; WindowsResult = ""; RestorePoint = ""; InstalledWinList = "" })
    $lblStatus.Text = "Starting install..."
    $progressBar.Visible = $true
    $btnScan.Enabled = $false
    $btnInstall.Enabled = $false

    $script:installPsInstance = [powershell]::Create()
    $script:installPsInstance.AddScript($InstallScriptBlock).
        AddArgument($script:DCUPath).
        AddArgument($DellApplyLogPath).
        AddArgument($applyDell).
        AddArgument($winIds).
        AddArgument($script:installProgress).
        AddArgument($script:installStatus) | Out-Null
    $script:installAsyncResult = $script:installPsInstance.BeginInvoke()
    $script:installTimer.Start()
})

$script:installTimer.Add_Tick({
    if ($script:installProgress) {
        $elapsed = (Get-Date) - $script:installStartTime
        $lblStatus.Text = "{0} ({1:mm\:ss} elapsed)" -f $script:installProgress.Text, $elapsed
    }

    if ($script:installAsyncResult.IsCompleted) {
        $script:installTimer.Stop()
        try { $script:installPsInstance.EndInvoke($script:installAsyncResult) | Out-Null } catch {}
        $script:installPsInstance.Dispose()

        if ($script:installStatus.DellResult) { $lblDellStatus.Text = "Dell: $($script:installStatus.DellResult)" }
        if ($script:installStatus.WindowsResult) { $lblWindowsStatus.Text = "Windows: $($script:installStatus.WindowsResult)" }
        if ($script:installStatus.RestorePoint) { $lblRestorePoint.Text = "System Restore: $($script:installStatus.RestorePoint)" }

        # Record install history for the "Recent Installs" panel.
        if ($script:installStatus.WindowsResult -like "Installed *" -and $script:installStatus.InstalledWinList) {
            foreach ($entry in ($script:installStatus.InstalledWinList -split ";;")) {
                if (-not $entry) { continue }
                $parts = $entry -split '\|', 2
                Write-InstallHistory -Source "Windows" -Identifier $parts[0] -Title $parts[1]
            }
        }
        if ($script:installStatus.DellResult -like "Dell updates installed successfully*" -and $script:dellNamesAtInstallTime.Count -gt 0) {
            foreach ($name in $script:dellNamesAtInstallTime) {
                Write-InstallHistory -Source "Dell" -Identifier "N/A" -Title $name
            }
        }

        $progressBar.Visible = $false
        $btnScan.Enabled = $true
        $btnInstall.Enabled = $true
        $lblStatus.Text = "Install complete."
        Write-Log "Install complete. Dell: $($script:installStatus.DellResult) | Windows: $($script:installStatus.WindowsResult) | RestorePoint: $($script:installStatus.RestorePoint) | RebootRequired: $($script:installStatus.RebootRequired)"

        if ($script:installStatus.RebootRequired) {
            [System.Windows.Forms.MessageBox]::Show("Updates were installed. A restart is required to finish - please save your work and reboot when convenient.", "Restart Required", "OK", "Information") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Updates were installed. No restart is required at this time.", "Install Complete", "OK", "Information") | Out-Null
        }
    }
})

# ---------------------------------------------------------------------------
# Recent Installs panel - reads our own install history and offers one-click
# uninstall for Windows KBs. Dell items are shown for visibility only; they
# are NOT one-click reversible (see the project reference guide for manual
# driver-rollback / BIOS-recovery steps).
# ---------------------------------------------------------------------------
function Show-RecentInstallsDialog {
    $histForm = New-Object System.Windows.Forms.Form
    $histForm.Text = "Recent Installs"
    $histForm.Size = New-Object System.Drawing.Size(760, 520)
    $histForm.StartPosition = "CenterParent"

    $lblNote = New-Object System.Windows.Forms.Label
    $lblNote.Text = "Windows Updates can be uninstalled individually below. Dell items are NOT one-click reversible - drivers may support 'Roll Back Driver' in Device Manager; BIOS/firmware updates generally cannot be undone in software."
    $lblNote.Location = New-Object System.Drawing.Point(10, 10)
    $lblNote.Size = New-Object System.Drawing.Size(720, 40)
    $histForm.Controls.Add($lblNote)

    $histGrid = New-Object System.Windows.Forms.DataGridView
    $histGrid.Location = New-Object System.Drawing.Point(10, 55)
    $histGrid.Size = New-Object System.Drawing.Size(720, 360)
    $histGrid.Anchor = "Top,Bottom,Left,Right"
    $histGrid.AllowUserToAddRows = $false
    $histGrid.RowHeadersVisible = $false
    $histGrid.AutoSizeColumnsMode = "Fill"

    foreach ($c in @(
        @{n="Select"; h=""; chk=$true},
        @{n="DateTime"; h="Installed"; chk=$false},
        @{n="Source"; h="Source"; chk=$false},
        @{n="Identifier"; h="ID"; chk=$false},
        @{n="Title"; h="Title"; chk=$false}
    )) {
        if ($c.chk) { $col = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn }
        else { $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn; $col.ReadOnly = $true }
        $col.Name = $c.n; $col.HeaderText = $c.h
        $histGrid.Columns.Add($col) | Out-Null
    }
    $histForm.Controls.Add($histGrid)

    if (Test-Path $InstallHistoryPath) {
        $lines = @(Get-Content $InstallHistoryPath | Where-Object { $_ -and $_.Trim() })
        [array]::Reverse($lines)
        foreach ($line in $lines) {
            $parts = $line -split '\|', 4
            if ($parts.Count -lt 4) { continue }
            $r = $histGrid.Rows.Add()
            $row = $histGrid.Rows[$r]
            $isWindows = ($parts[1] -eq "Windows")
            $row.Cells["Select"].Value = $false
            $row.Cells["Select"].ReadOnly = -not $isWindows
            if (-not $isWindows) { $row.Cells["Select"].Style.BackColor = [System.Drawing.Color]::LightGray }
            $row.Cells["DateTime"].Value = $parts[0]
            $row.Cells["Source"].Value = $parts[1]
            $row.Cells["Identifier"].Value = $parts[2]
            $row.Cells["Title"].Value = $parts[3]
        }
    }

    $btnUninstall = New-Object System.Windows.Forms.Button
    $btnUninstall.Text = "Uninstall Selected (Windows only)"
    $btnUninstall.Location = New-Object System.Drawing.Point(10, 425)
    $btnUninstall.Size = New-Object System.Drawing.Size(220, 30)
    $btnUninstall.Anchor = "Bottom,Left"
    $histForm.Controls.Add($btnUninstall)

    $btnHistClose = New-Object System.Windows.Forms.Button
    $btnHistClose.Text = "Close"
    $btnHistClose.Location = New-Object System.Drawing.Point(635, 425)
    $btnHistClose.Size = New-Object System.Drawing.Size(95, 30)
    $btnHistClose.Anchor = "Bottom,Right"
    $histForm.Controls.Add($btnHistClose)
    $btnHistClose.Add_Click({ $histForm.Close() })

    $btnUninstall.Add_Click({
        $toUninstall = @($histGrid.Rows | Where-Object { $_.Cells["Source"].Value -eq "Windows" -and $_.Cells["Select"].Value -eq $true })
        if ($toUninstall.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Check at least one Windows update to uninstall first.") | Out-Null
            return
        }
        $names = ($toUninstall | ForEach-Object { "$($_.Cells['Identifier'].Value): $($_.Cells['Title'].Value)" }) -join "`n - "
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Uninstall these Windows update(s)?`n`n - $names`n`nA restart may be required afterward.",
            "Confirm Uninstall", "YesNo", "Warning")
        if ($confirm -ne "Yes") { return }

        $results = @()
        $rebootNeeded = $false
        foreach ($row in $toUninstall) {
            $kb = "$($row.Cells['Identifier'].Value)" -replace '^KB', ''
            if (-not $kb -or $kb -eq "NoKB") { $results += "$($row.Cells['Title'].Value): skipped (no KB number recorded)"; continue }
            try {
                $proc = Start-Process -FilePath "wusa.exe" -ArgumentList "/uninstall /kb:$kb /quiet /norestart" -Wait -NoNewWindow -PassThru
                switch ($proc.ExitCode) {
                    0 { $results += "KB${kb}: uninstalled successfully." }
                    3010 { $results += "KB${kb}: uninstalled successfully - restart required."; $rebootNeeded = $true }
                    default { $results += "KB${kb}: wusa returned exit code $($proc.ExitCode) (it may already be superseded by a newer update)." }
                }
                Write-Log "Uninstalled via Recent Installs panel: KB$kb (exit $($proc.ExitCode))"
            } catch {
                $results += "KB${kb}: error - $_"
            }
        }
        [System.Windows.Forms.MessageBox]::Show(($results -join "`n"), "Uninstall Results", "OK", "Information") | Out-Null
        if ($rebootNeeded) {
            [System.Windows.Forms.MessageBox]::Show("A restart is required to finish removing the selected update(s).", "Restart Required", "OK", "Information") | Out-Null
        }
    })

    [void]$histForm.ShowDialog($form)
}

$btnRecentInstalls.Add_Click({ Show-RecentInstallsDialog })

[void]$form.ShowDialog()

