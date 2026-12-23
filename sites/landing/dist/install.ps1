param(
    [string]$Version = $env:HBX_VERSION,
    [string]$InstallDir = $env:HBX_INSTALL_DIR,
    [switch]$NoModifyPath
)

# Keep helper functions and error preferences scoped even under Invoke-Expression.
& {
    $ErrorActionPreference = 'Stop'
    $asset = 'hbx-windows-amd64.exe'
    $base = 'https://github.com/SingularityX-Evolution/hybridbox/releases'
    if ($env:HBX_RELEASE_BASE_URL) { $base = $env:HBX_RELEASE_BASE_URL.TrimEnd('/') }
    if ($base -cmatch '[\s?#@\\]' -or $base -cnotmatch '^https://[^/]+|^http://(127\.0\.0\.1|localhost|\[::1\]):[0-9]+(/|$)') {
        throw 'Use HTTPS or a loopback test URL with a port.'
    }
    $origin = [uri]$base

    # Follow redirects explicitly so the release CDN cannot downgrade HTTPS.
    function Get-ReleaseFile([uri]$Url, [string]$Destination) {
        for ($hop = 0; $hop -lt 10; $hop++) {
            if ($Url.Scheme -ne 'https' -and $Url.GetLeftPart('Authority') -ne $origin.GetLeftPart('Authority')) {
                throw 'Refusing insecure release redirect.'
            }
            $request = [Net.HttpWebRequest]::Create($Url)
            $request.AllowAutoRedirect = $false
            $request.UserAgent = 'Hybridbox installer'
            if (!$Destination) { $request.Method = 'HEAD' }
            $response = $request.GetResponse()
            try {
                if ([int]$response.StatusCode -in 301,302,303,307,308) {
                    $Url = [uri]::new($Url, $response.Headers['Location'])
                    continue
                }
                if ([int]$response.StatusCode -ne 200) { throw "Unexpected HTTP status for $Url" }
                if (!$Destination) { return $Url.AbsoluteUri }
                $file = [IO.File]::Open($Destination, 'CreateNew', 'Write')
                try { $response.GetResponseStream().CopyTo($file) } finally { $file.Dispose() }
                return
            } finally { $response.Dispose() }
        }
        throw 'Too many release redirects.'
    }

    function Get-UpdatedPath([string]$Current, [string]$Directory) {
        foreach ($entry in ($Current -split ';')) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"'))
            if ($expanded.Replace('/', '\').TrimEnd('\') -ieq $Directory.TrimEnd('\')) { return $Current }
        }
        if ($Current -and !$Current.EndsWith(';')) { $Current += ';' }
        return "$Current$Directory"
    }

    function Add-UserPath([string]$Directory) {
        $current = [Environment]::GetEnvironmentVariable('Path', 'User')
        # Keep expandable entries such as %USERPROFILE% intact.
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
        $expandable = $false
        if ($key) {
            try {
                $raw = $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
                $expandable = $null -ne $raw -and $key.GetValueKind('Path') -eq 'ExpandString'
                if ($expandable) { $current = $raw }
            } finally { $key.Dispose() }
        }
        $updated = Get-UpdatedPath $current $Directory
        if ($updated -ceq $current) { return }
        if ($expandable) {
            [Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\Environment', 'Path', $updated, 'ExpandString')
            # Trigger .NET's WM_SETTINGCHANGE broadcast after the raw registry write.
            try { [Environment]::SetEnvironmentVariable('HBX_PATH_REFRESH', '1', 'User') }
            finally { [Environment]::SetEnvironmentVariable('HBX_PATH_REFRESH', $null, 'User') }
        } else {
            [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
        }
    }

    try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() }
    catch {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    if ($env:OS -ne 'Windows_NT' -or $arch -notin 'AMD64','X64','x86_64') {
        throw "Unsupported architecture $arch. Use Windows x64 or build from source with Go 1.27.2."
    }
    $previousTls = [Net.ServicePointManager]::SecurityProtocol
    $tempDir = $null
    try {
        # Zero delegates protocol selection to the OS. Keep that policy intact.
        if ([int]$previousTls -ne 0) {
            [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12
        }
        $tag = $Version
        if (!$tag) {
            try { $latest = Get-ReleaseFile "$base/latest" }
            catch { throw "Cannot resolve latest release. Check $base or specify -Version. $_" }
            if (!$latest.StartsWith("$base/tag/", [StringComparison]::Ordinal)) {
                throw "No latest release published. Check $base or specify -Version."
            }
            $tag = $latest.Substring("$base/tag/".Length)
        }
        if ($tag -cmatch '[\r\n]' -or $tag -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$') {
            throw 'Invalid version tag. Expected vX.Y.Z.'
        }
        if (!$InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Hybridbox\bin' }
        $dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
        if ($dir -match '[;\r\n]') { throw 'Directory cannot be used in PATH.' }
        $tempDir = Join-Path $dir ([IO.Path]::GetRandomFileName())
        [void][IO.Directory]::CreateDirectory($tempDir)
        $sums = Join-Path $tempDir 'SHA256SUMS'
        $binary = Join-Path $tempDir $asset
        $url = "$base/download/$tag"
        Get-ReleaseFile "$url/SHA256SUMS" $sums
        $entries = @([IO.File]::ReadAllLines($sums) -cmatch '^[0-9a-fA-F]{64}  hbx-windows-amd64\.exe$')
        if ($entries.Count -ne 1) { throw "Expected one SHA256SUMS entry for $asset" }
        Get-ReleaseFile "$url/$asset" $binary
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash
        if ($hash -ine $entries[0].Substring(0, 64)) { throw "SHA-256 mismatch for $asset" }

        $targetExe = Join-Path $dir 'hbx.exe'
        if ([IO.File]::Exists($targetExe)) {
            [IO.File]::Replace($binary, $targetExe, (Join-Path $tempDir 'previous.exe'))
        } else {
            [IO.File]::Move($binary, $targetExe)
        }
        & $targetExe version
        if ($LASTEXITCODE -ne 0) { throw "Failed to run $targetExe version" }
        Write-Output "Installed hbx $tag to $targetExe"
        Write-Output 'Windows includes the pure-Go client and creator egress (hbx daemon, hbx create, hbx snapshot). Run node and control commands on Linux or macOS.'
        if (!$NoModifyPath -and $env:HBX_NO_MODIFY_PATH -ne '1') {
            Add-UserPath $dir
            $env:Path = Get-UpdatedPath $env:Path $dir
            Write-Output 'Run hbx help now in this session or in a new terminal.'
        } else {
            Write-Output "PATH unchanged. Run $targetExe help."
        }
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousTls
        if ($tempDir -and [IO.Directory]::Exists($tempDir)) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}
