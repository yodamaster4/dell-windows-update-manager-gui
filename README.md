# Update Manager GUI

A Windows PowerShell WinForms tool that lets a user review the Dell and Windows updates available on their PC, check the ones to install, and start the installation. It also starts a Symantec/Broadcom Endpoint Security LiveUpdate in the background, enforces a blocklist of Dell updates by title, and includes a Recent Installs panel that can uninstall Windows updates (KBs).

## Problem

Silent, fully automatic update scripts install everything without the user seeing what changed. On the other hand, asking end users to work through Dell Command | Update and Windows Update separately is inconsistent and easy to skip. This tool gives the user, or a technician working with them, one window that lists the available Dell and Windows updates so they can review and choose before anything is installed. It also handles antivirus definition updates and keeps unwanted Dell updates blocked.

## Features

- **Combined update list.** Scans Dell Command | Update (`dcu-cli.exe`) and the Windows Update Agent COM API, and lists the results in one grid with source, title, details, type and severity.
- **Per-update selection.** Each row has a checkbox, plus Check All / Uncheck All.
- **Background scanning.** Scans run in a background PowerShell runspace, so the window stays responsive. Progress text and elapsed time are shown, and a scan can be cancelled.
- **Symantec/Broadcom LiveUpdate.** Starts `agentcli.exe lu start --wait` automatically during the scan when the Endpoint Security Agent is installed. The script looks in the Broadcom and legacy Symantec install folders.
- **Dell update blocklist by title.** On every scan, the script looks up the current Software Bundle ID (SWB) for each blocked title in Dell's activity log and applies it with `dcu-cli.exe /configure -localblockedswb=...`. Looking the ID up each time keeps the block working when Dell reissues an update under a new SWB. Blocked titles are also hidden from the grid. The default blocked titles are "SupportAssist OS Recovery Plugin" and "SupportAssist Remediation", set in `$script:BlockedUpdateTitleMatches`. This needs DCU 5.7 or later, and the tool warns if DCU is older.
- **Dell selection warning.** Dell's CLI can't install individual updates. If any Dell row is checked, the tool lists every Dell update that will be installed and asks for confirmation before continuing. Windows Updates install exactly the ones that are checked.
- **Restore point.** Creates a System Restore point before installing.
- **Install results.** Reports Dell and Windows results and exit codes, and tells the user if a restart is required.
- **Recent Installs panel.** Reads the tool's own install history. Windows KBs can be selected and uninstalled with `wusa.exe /uninstall /kb:<KB>`. Dell items are listed for reference only.
- **Logging.** Writes `UpdateManagerGUI.log` and `InstallHistory.log`, with buttons to open the tool log and the DCU apply log.
- **Auto-elevation.** Relaunches itself with a UAC prompt if it isn't running as Administrator.

## Screenshots

<!-- Add screenshots here, for example: -->
<!-- ![Main window](docs/screenshots/main-window.png) -->
<!-- ![Recent Installs panel](docs/screenshots/recent-installs.png) -->

_Screenshots to be added._

## Requirements

- Windows 10 or Windows 11 with Windows PowerShell 5.1
- Administrator rights. The logged-in user must be able to approve the UAC prompt.
- Dell Command | Update with `dcu-cli.exe`, for Dell updates. Version 5.7 or later is needed for the blocklist.
- Symantec Endpoint Security Agent (Broadcom), for LiveUpdate. This is optional; the step is skipped if the agent isn't found.
- An internet connection to the configured Windows Update source

The tool still works if Dell Command | Update or the Symantec agent is missing. The matching section just reports that it wasn't found.

## Deployment notes

- **Run in the user's session.** This is an interactive GUI. If an MDM or software deployment tool such as IBM MaaS360 starts it as SYSTEM in Session 0, the user will never see the window. Deploy it so it runs as the logged-on user, for example with an MDM "run as logged-on user" option, a scheduled task with an interactive logon type, or a shortcut or self-service action the user launches.
- The script elevates itself through UAC, so it doesn't need to be started with "Run as administrator". The user does need rights to approve that prompt.
- The script can be packaged as an `.exe` (for example with ps2exe). The elevation logic handles that case.
- **Log location.** Logs are written to `C:\ProgramData\MaaS360\` (`$LogDir` near the top of the script). Change `$LogDir` if you deploy with a different management tool or prefer another folder. Dell scan reports are written under `C:\ProgramData\Dell\UpdateManagerGUI\`, because `dcu-cli.exe` rejects report paths under other `C:\ProgramData` folders.
- **Blocklist.** Edit `$script:BlockedUpdateTitleMatches` to change which Dell updates are blocked. Titles are matched as case-insensitive substrings.
- **Older Symantec clients.** The LiveUpdate step targets the cloud-managed Endpoint Security Agent and its `agentcli.exe`. The older SEPM-managed Symantec Endpoint Protection client uses a different LiveUpdate trigger, so `Find-SymantecAgentCli` would need adjusting for it.

## Safety notes

- Installs change drivers, firmware and OS components. Review the list before clicking **Install Selected**.
- Checking any Dell update installs **all** applicable Dell updates, which can include BIOS or firmware updates. BIOS and firmware updates can't be rolled back in software, and a System Restore point doesn't cover them.
- Dell driver problems can sometimes be undone with "Roll Back Driver" in Device Manager. The Recent Installs panel can uninstall Windows KBs, but some updates can't be removed.
- Don't close the tool or power off the PC while updates are installing.
- A restart may be required after installing or uninstalling.

## Usage

1. Start `UpdateManagerGUI.ps1` and approve the UAC prompt:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\UpdateManagerGUI.ps1
   ```

2. Click **Scan for Updates**. The Dell scan, Windows Update search and Symantec LiveUpdate run, and the Dell blocklist is checked.
3. Review the list and check the updates to install. **Check All** selects every row.
4. Click **Install Selected** and confirm. If Dell updates are included, confirm the full Dell list shown in the warning.
5. Restart if prompted.
6. To remove a Windows update later, open **Recent Installs**, check the KB and click **Uninstall Selected (Windows only)**.

Use **View Log** and **View DCU Log** to troubleshoot.

## Project structure

```
.
├── UpdateManagerGUI.ps1
├── LICENSE
└── README.md
```

## Skills demonstrated

- PowerShell scripting and Windows Forms GUI development
- Running long operations in background runspaces with synchronized hashtables and UI timers
- Automating Dell Command | Update through `dcu-cli.exe`, including XML scan reports and the SWB blocklist
- Querying and installing Windows Updates through the Windows Update Agent COM API
- Triggering Symantec/Broadcom Endpoint Security LiveUpdate from the command line
- Endpoint patch management, including restore points, reboot detection and KB uninstall with `wusa.exe`
- UAC self-elevation and deployment considerations for MDM-managed devices

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
