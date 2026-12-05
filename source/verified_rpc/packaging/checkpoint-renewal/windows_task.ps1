# TUNABLE PARAMETERS
$IntervalHours = 4                                   # owner decision, 4 December 2026 (initial value)
$TaskName = "Iceberg verified RPC checkpoint renewal"
$TimeLimitMinutes = 10                               # one renewal takes seconds; a hung one is stopped
$HandlerProfile = "config.verified.sepolia.toml"
$HandlerRpcPort = 8020                               # the profile's rpc_listen_addr: answering means the handler runs
$WslUser = "root"                                    # only with ICEBERG_RENEWAL_WSL_BIN: the WSL user that runs it
$Torrc = "packaging\tor\torrc"                       # this section's own Tor client (never the core flow's 9150/9151)
$TorSocksPort = 9160                                 # the torrc's SocksPort and the profile's tor_socks_addr
$TorWaitSeconds = 240                                # Tor must reach "Bootstrapped 100%" within this time
$TorStopSeconds = 5
$StateDir = ".state\verified-sepolia"                # holds Tor's data folder (tor), its log and the marker
$TorLog = "tor.renewal.log"                          # under StateDir, replaced at each renewal
$Marker = "tor.renewal"                              # under StateDir: the page waits while it exists (vrpc.py)

<#
Background renewal of the Verified RPC demo's consensus checkpoint (verified_rpc/, a separate section of Iceberg;
the core flow's handler in rpc-handler/ and its Tor client are not touched) while Iceberg is closed. Windows Task
Scheduler.

Every $IntervalHours hours, while you are logged in, it runs this script's "run" without a console window
(conhost --headless). "run" starts this section's own Tor client ($Torrc, port $TorSocksPort, data folder
$StateDir\tor), waits for it to connect, runs
    eth-p2p-crawler --config-path config.verified.sepolia.toml --renew-checkpoint
in the verified_rpc folder, and stops that Tor again. The handler renews the saved checkpoint once under the light
client's own rules and exits: a checkpoint older than 256 epochs is refused, never replaced, and no endpoint is
trusted on first use. Its requests go through Tor only (the profile has no direct fallback); when Tor does not
connect the renewal is recorded as failed. Nothing happens while this section's handler is running (that one renews
itself, through the page's Tor). The outcome is written next to the checkpoint and shown on the app's
"Verified RPC · demo" page.

    powershell -ExecutionPolicy Bypass -File verified_rpc\packaging\checkpoint-renewal\windows_task.ps1 install|remove|status|run

Optional environment, read at install time (the task stores the paths it was installed with):
  ICEBERG_VERIFIED_RPC_DIR      the verified_rpc folder (default: ..\.. from this script)
  ICEBERG_VERIFIED_RPC_WORK_DIR where the renewal runs and writes $StateDir (default: the verified_rpc folder; the
                                installed app sets its data folder, because its install folder is read only)
  ICEBERG_VERIFIED_RPC_BIN      the Windows binary (default: <dir>\target\release\eth-p2p-crawler.exe)
  ICEBERG_VERIFIED_RPC_TOR_BIN  tor.exe (default: ICEBERG_TOR_BIN, then tor\tor\tor.exe or tor\tor.exe in the
                                Iceberg folder, then tor.exe on PATH): only the executable, never another Tor process
  ICEBERG_RENEWAL_WSL_BIN       a Linux path: run a WSL build instead (for a machine without a Windows build). It
                                renews the same checkpoint file, in the same verified_rpc folder, through /mnt/<drive>.
                                It cannot reach a Tor client on Windows, so it runs with Tor off: the Beacon API sees
                                this computer's IP address. Its "is the handler running" check looks at WSL's
                                127.0.0.1, which does not see a handler running on Windows; both then renew the same
                                file, each with a verified root.
"run" also takes the binary, tor.exe, the folder and the work folder as arguments (that is how the task calls it).
#>
$ErrorActionPreference = "Stop"
$Action = "$($args[0])"
$BinaryArg, $TorArg, $DirArg, $WorkArg = $args[1], $args[2], $args[3], $args[4]
if ($Action -notin @("install", "remove", "status", "run")) { Write-Error "usage: windows_task.ps1 install|remove|status|run"; exit 2 }

$HandlerDir = if ($DirArg) { $DirArg } elseif ($env:ICEBERG_VERIFIED_RPC_DIR) { $env:ICEBERG_VERIFIED_RPC_DIR } else { Join-Path $PSScriptRoot "..\.." }
$HandlerDir = (Resolve-Path $HandlerDir).Path
$WorkDir = if ($WorkArg) { $WorkArg } elseif ($env:ICEBERG_VERIFIED_RPC_WORK_DIR) { $env:ICEBERG_VERIFIED_RPC_WORK_DIR } else { $HandlerDir }
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
# The handler runs in $WorkDir (its profile's .state\ paths are relative), so it gets the profile by its full path.
$ProfilePath = Join-Path $HandlerDir $HandlerProfile
$WslBinary = $env:ICEBERG_RENEWAL_WSL_BIN
$Binary = if ($BinaryArg) { $BinaryArg } elseif ($env:ICEBERG_VERIFIED_RPC_BIN) { $env:ICEBERG_VERIFIED_RPC_BIN } else { Join-Path $HandlerDir "target\release\eth-p2p-crawler.exe" }

function Get-WslPath([string]$WindowsPath) {
    # C:\Users\x -> /mnt/c/Users/x (WSL's default automount)
    $drive = $WindowsPath.Substring(0, 1).ToLower()
    return "/mnt/$drive" + ($WindowsPath.Substring(2) -replace "\\", "/")
}

function Find-Tor {
    foreach ($name in @("ICEBERG_VERIFIED_RPC_TOR_BIN", "ICEBERG_TOR_BIN")) {
        $configured = [Environment]::GetEnvironmentVariable($name)
        if ($configured) {
            if (Test-Path $configured -PathType Leaf) { return (Resolve-Path $configured).Path }
            throw "$name points to $configured, which does not exist."
        }
    }
    $iceberg = Split-Path $HandlerDir -Parent
    foreach ($candidate in @("tor\tor\tor.exe", "tor\tor.exe")) {
        $path = Join-Path $iceberg $candidate
        if (Test-Path $path -PathType Leaf) { return $path }
    }
    $onPath = Get-Command tor.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($onPath) { return $onPath.Source }
    throw "No Tor client found: unpack the verified Tor Expert Bundle so tor\tor\tor.exe exists in the Iceberg folder, or set ICEBERG_VERIFIED_RPC_TOR_BIN."
}

function Test-Port([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { return $client.ConnectAsync("127.0.0.1", $Port).Wait(1000) } catch { return $false } finally { $client.Dispose() }
}

function Read-Shared([string]$Path) {
    # Tor holds its log open for writing: read it without asking for exclusive access.
    try {
        $stream = [System.IO.File]::Open($Path, "Open", "Read", "ReadWrite")
        try { return (New-Object System.IO.StreamReader($stream)).ReadToEnd() } finally { $stream.Dispose() }
    } catch { return "" }
}

function Write-Failed([string]$Detail) {
    # The same report the handler writes, so the page shows why this renewal did not happen.
    $report = Join-Path $WorkDir "$StateDir\beacon_checkpoint.renewal.json"
    New-Item -ItemType Directory -Force (Split-Path $report -Parent) | Out-Null
    $at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $json = @{ at_unix = $at; outcome = "failed"; detail = $Detail } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText("$report.tmp", $json)
    Move-Item -Force "$report.tmp" $report
}

switch ($Action) {
    "install" {
        if ($WslBinary) {
            & wsl.exe -u $WslUser -- test -x $WslBinary
            if ($LASTEXITCODE -ne 0) { throw "No executable $WslBinary in WSL." }
            # A WSL build cannot reach a Tor client on Windows: Tor off for the renewal (stated in the help above).
            $Command = "wsl.exe -u $WslUser --cd $(Get-WslPath $HandlerDir) -- $WslBinary --config-path $HandlerProfile --renew-checkpoint --tor-enabled false"
        } else {
            if (-not (Test-Path $Binary)) {
                throw "No binary at $Binary. Build it first (cargo build --release --locked in verified_rpc), or set ICEBERG_RENEWAL_WSL_BIN."
            }
            $TorBinary = Find-Tor
            $Binary = (Resolve-Path $Binary).Path
            # What the task runs: this script's "run", with the paths found now.
            $Command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" run `"$Binary`" `"$TorBinary`" `"$HandlerDir`" `"$WorkDir`""
        }
        if (-not (Test-Path (Join-Path $HandlerDir $HandlerProfile))) { throw "No $HandlerProfile in $HandlerDir." }
        # conhost --headless keeps the console window from appearing every few hours.
        $action = New-ScheduledTaskAction -Execute "conhost.exe" -Argument "--headless $Command" -WorkingDirectory $WorkDir
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours $IntervalHours)
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
            -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeLimitMinutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
            -Description "Renews the Iceberg Verified RPC demo's consensus checkpoint every $IntervalHours h, through its own Tor client. Remove: verified_rpc\packaging\checkpoint-renewal\windows_task.ps1 remove" -Force | Out-Null
        Write-Output "Installed '$TaskName': every $IntervalHours h, first in 5 minutes: $Command (in $WorkDir)."
    }
    "remove" {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Output "Removed '$TaskName' (if it existed)."
    }
    "status" {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if (-not $task) { Write-Output "'$TaskName' is not installed." }
        else {
            $info = Get-ScheduledTaskInfo -TaskName $TaskName
            Write-Output "State: $($task.State); last run: $($info.LastRunTime) (result $($info.LastTaskResult)); next: $($info.NextRunTime)"
            Write-Output "Runs: $($task.Actions[0].Execute) $($task.Actions[0].Arguments)"
        }
        $report = Join-Path $WorkDir "$StateDir\beacon_checkpoint.renewal.json"
        if (Test-Path $report) { Write-Output "Last renewal: $(Get-Content $report -Raw)" }
    }
    "run" {
        # Only the profile configures the handler: no CRAWLER_* variable from this environment.
        Get-ChildItem Env: | Where-Object { $_.Name -like "CRAWLER_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
        $code = 1
        $tor = $null
        $marked = $false
        $state = Join-Path $WorkDir $StateDir
        $markerPath = Join-Path $state $Marker
        Push-Location $WorkDir
        try {
            if ($WslBinary) {
                & wsl.exe -u $WslUser --cd (Get-WslPath $HandlerDir) -- $WslBinary --config-path $HandlerProfile --renew-checkpoint --tor-enabled false
                $code = $LASTEXITCODE
            } elseif ((Test-Port $HandlerRpcPort) -or (Test-Port $TorSocksPort)) {
                # The handler runs (it records "skipped"), or this section's Tor is already up (the page's, or one
                # started by hand for this section): no second Tor on the same ports and data folder.
                & $Binary --config-path $ProfilePath --renew-checkpoint
                $code = $LASTEXITCODE
            } else {
                $TorBinary = if ($TorArg) { $TorArg } else { Find-Tor }
                $log = Join-Path $state $TorLog
                New-Item -ItemType Directory -Force (Join-Path $state "tor") | Out-Null
                Set-Content -Path $markerPath -Value $PID
                $marked = $true
                $torArgs = @("-f", "`"$(Join-Path $HandlerDir $Torrc)`"", "--DataDirectory", "`"$(Join-Path $state "tor")`"",
                    "--__OwningControllerProcess", "$PID")   # Tor exits if this script is stopped (task time limit)
                $tor = Start-Process -FilePath $TorBinary -ArgumentList $torArgs -RedirectStandardOutput $log -WindowStyle Hidden -PassThru
                $deadline = (Get-Date).AddSeconds($TorWaitSeconds)
                $ready = $false
                while (-not $ready -and -not $tor.HasExited -and (Get-Date) -lt $deadline) {
                    Start-Sleep -Milliseconds 500
                    $ready = (Read-Shared $log) -match "Bootstrapped 100%"
                }
                if ($ready) {
                    & $Binary --config-path $ProfilePath --renew-checkpoint
                    $code = $LASTEXITCODE
                } else {
                    $why = if ($tor.HasExited) { "Tor exited" } else { "Tor did not connect within $TorWaitSeconds s" }
                    $last = ((Read-Shared $log) -split "`r?`n" | Where-Object { $_ -match "\[(err|warn)\]" } | Select-Object -Last 1)
                    $last = if ($last) { "$($last.Trim()) " } else { "" }
                    Write-Failed "$why (this section's own Tor, port $TorSocksPort; nothing was sent). $($last)See $StateDir\$TorLog."
                    Write-Error "$why. See $log." -ErrorAction Continue
                }
            }
        } catch {
            Write-Failed "Could not start this section's own Tor: $($_.Exception.Message)"
            Write-Error "$($_.Exception.Message)" -ErrorAction Continue
        } finally {
            if ($tor -and -not $tor.HasExited) {
                Stop-Process -Id $tor.Id -Force -ErrorAction SilentlyContinue   # by process id: never another Tor
                Wait-Process -Id $tor.Id -Timeout $TorStopSeconds -ErrorAction SilentlyContinue
            }
            # After Tor has stopped: the page then finds the port free and starts its own.
            if ($marked) { Remove-Item $markerPath -Force -ErrorAction SilentlyContinue }
            Pop-Location
        }
        exit $code
    }
}
