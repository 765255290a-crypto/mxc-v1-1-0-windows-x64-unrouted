# Builds only public Microsoft MXC source on the pinned GitHub-hosted image.
param([switch] $TelemetryProbe)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($TelemetryProbe) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;

public static class NativeTelemetryProbe {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true,
        EntryPoint = "GetEnvironmentVariableW", ExactSpelling = true)]
    public static extern uint Read(string name, StringBuilder value, uint capacity);
}
'@
    $buffer = [Text.StringBuilder]::new(64)
    $count = [NativeTelemetryProbe]::Read('MXC_TELEMETRY_COMPONENT_PATH', $buffer, 64)
    $nativeError = [Runtime.InteropServices.Marshal]::GetLastPInvokeError()
    [ordered]@{ nativeChars = $count; win32Error = $nativeError } | ConvertTo-Json -Compress
    return
}

function Import-MsvcEnvironment([string] $VcVars, [string] $Sdk, [string] $Toolset) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $info.Arguments = '/d /s /c "call "{0}" amd64 {1} -vcvars_ver={2} >nul && set"' -f $VcVars, $Sdk, $Toolset
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $lines = $process.StandardOutput.ReadToEnd() -split '\r?\n'
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "Pinned vcvarsall failed with exit code $($process.ExitCode)." }
        foreach ($line in $lines) {
            if ($line -match '^(Path|Include|Lib|LibPath|VCToolsInstallDir|VCToolsVersion|WindowsSdkDir|WindowsSDKVersion|VSCMD_ARG_HOST_ARCH|VSCMD_ARG_TGT_ARCH)=(.*)$') {
                [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
            }
        }
    } finally {
        $process.Dispose()
    }
}

function Get-TelemetryEnvironment {
    $pwsh = (Get-Process -Id $PID).Path
    $json = & $pwsh -NoProfile -NonInteractive -File $PSCommandPath -TelemetryProbe
    if ($LASTEXITCODE -ne 0) { throw 'Win32 environment probe failed.' }
    $json | ConvertFrom-Json
}

function ConvertTo-LocalToolchainPath([string] $Path) {
    if ($Path -notmatch '^[a-zA-Z]:[\\/][^:;"<>|?*\x00-\x1f]*$') {
        throw 'Toolchain path must be a fully qualified local path.'
    }
    [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
}

function Get-RegisteredSdkRoot {
    $roots = @(foreach ($view in 'Registry32', 'Registry64') {
        $localMachine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            $key = $localMachine.OpenSubKey('SOFTWARE\Microsoft\Windows Kits\Installed Roots')
            if ($null -eq $key) { continue }
            try {
                $value = $key.GetValue('KitsRoot10')
                if ($null -ne $value) { ConvertTo-LocalToolchainPath $value }
            } finally {
                $key.Dispose()
            }
        } finally {
            $localMachine.Dispose()
        }
    })
    if ($roots.Count -eq 0 -or ($roots.Count -eq 2 -and $roots[0] -ne $roots[1])) {
        throw 'Windows SDK registration is missing or ambiguous.'
    }
    $roots[0]
}

function Get-ToolSearchClass([string] $Name, [string] $Expected, [string] $VsRoot, [string] $SdkRoot) {
    $first = Get-Command $Name -CommandType Application -TotalCount 1 -ErrorAction SilentlyContinue
    if ($null -eq $first) { return 'NOT_FOUND' }
    if ($first.Source -eq $Expected) { return 'PINNED' }
    if ($first.Source.StartsWith($SdkRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { return 'OTHER_SDK' }
    if ($first.Source.StartsWith($VsRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { return 'OTHER_MSVC' }
    'OTHER'
}

function Get-PinnedToolVersion([string] $Name, [string] $Path) {
    $image = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($image -isnot [IO.FileInfo]) { throw "Toolchain $Name missing at the pinned location." }
    for ($item = $image; $null -ne $item; $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Toolchain $Name has a reparse point in its pinned location."
        }
    }
    $valid = $false
    try {
        $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
        try {
            if ($reader.BaseStream.Length -ge 64 -and $reader.ReadUInt16() -eq 0x5a4d) {
                $reader.BaseStream.Position = 0x3c
                $offset = $reader.ReadInt32()
                if ($offset -ge 64 -and $offset -le ($reader.BaseStream.Length - 26)) {
                    $reader.BaseStream.Position = $offset
                    $valid = $reader.ReadUInt32() -eq 0x4550 -and $reader.ReadUInt16() -eq 0x8664
                    $reader.BaseStream.Position = $offset + 22
                    $flags = $reader.ReadUInt16()
                    $valid = $valid -and ($flags -band 0x2002) -eq 2 -and $reader.ReadUInt16() -eq 0x20b
                }
            }
        } finally {
            $reader.Dispose()
        }
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    } catch {
        throw "Toolchain $Name could not be read at the pinned location."
    }
    if (-not $valid) { throw "Toolchain $Name is not an AMD64 PE32+ executable." }
    '{0}.{1}.{2}.{3}' -f $version.FileMajorPart, $version.FileMinorPart, $version.FileBuildPart, $version.FilePrivatePart
}

function Set-PinnedToolchain([string] $VsRoot, [string] $RegisteredSdkRoot, [string] $Sdk, [string] $Toolset, [string] $Target) {
    $sdkRoot = ConvertTo-LocalToolchainPath $RegisteredSdkRoot
    $vcRoot = Join-Path $VsRoot "VC\Tools\MSVC\$Toolset"
    if ((ConvertTo-LocalToolchainPath $env:WindowsSdkDir) -ne $sdkRoot) {
        throw 'Windows SDK root differs from the registered installation.'
    }
    if ((ConvertTo-LocalToolchainPath $env:VCToolsInstallDir) -ne $vcRoot) {
        throw 'MSVC root differs from the selected Visual Studio installation and toolset.'
    }
    $vcBin = Join-Path $vcRoot 'bin\Hostx64\x64'
    $sdkBin = Join-Path $sdkRoot "bin\$Sdk\x64"
    $toolFiles = [ordered]@{
        'cl.exe' = (Join-Path $vcBin 'cl.exe')
        'link.exe' = (Join-Path $vcBin 'link.exe')
        'rc.exe' = (Join-Path $sdkBin 'rc.exe')
        'mt.exe' = (Join-Path $sdkBin 'mt.exe')
    }
    $toolVersions = [ordered]@{}
    $priorSearch = @{}
    $relativePaths = @{}
    foreach ($tool in $toolFiles.Keys) {
        $path = $toolFiles[$tool]
        $root = if ($tool -in 'cl.exe', 'link.exe') { $VsRoot } else { $sdkRoot }
        $label = if ($tool -in 'cl.exe', 'link.exe') { 'VS' } else { 'KITS' }
        $relativePaths[$tool] = "<$label>\" + [IO.Path]::GetRelativePath($root, $path)
        $priorSearch[$tool] = Get-ToolSearchClass $tool $path $VsRoot $sdkRoot
        Write-Host "Toolchain $tool expected=$($relativePaths[$tool]) before=$($priorSearch[$tool])"
        $toolVersions[$tool] = Get-PinnedToolVersion $tool $path
    }

    # Direct consumers receive checked absolute paths. Keep both pinned dirs first
    # for native helpers that resolve a tool by name.
    $originalPath = $env:PATH
    $env:PATH = "$vcBin;$sdkBin;$originalPath"
    try {
        foreach ($tool in $toolFiles.Keys) {
            $after = Get-ToolSearchClass $tool $toolFiles[$tool] $VsRoot $sdkRoot
            Write-Host "Toolchain $tool before=$($priorSearch[$tool]) after=$after version=$($toolVersions[$tool])"
            if ($after -ne 'PINNED') { throw "Toolchain $tool search after pinning selected $after." }
        }
    } catch {
        $env:PATH = $originalPath
        throw
    }
    $env:VCINSTALLDIR = (Join-Path $VsRoot 'VC') + '\'
    $env:VSINSTALLDIR = $VsRoot + '\'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $toolFiles['link.exe']
    $env:RC_PATH = $toolFiles['rc.exe']
    [Environment]::SetEnvironmentVariable("CC_$Target", $toolFiles['cl.exe'], 'Process')
    [Environment]::SetEnvironmentVariable("CXX_$Target", $toolFiles['cl.exe'], 'Process')
    $toolVersions
}

$commit = 'c66201839d63cae2239db5e92f1f1d6076cf5181'
$tree = 'a9d1fec57cbd89ffdc4141460fd2c60b42f37de1'
$lockSha = '7E07BE332414A180903765D544A58E4E2DDE41C93D8B8ADBFE5EC9BB3B0AE9FF'
$sdk = '10.0.26100.0'
$msvc = '14.44.35207'
$target = 'x86_64-pc-windows-msvc'
$toolchain = "1.93.0-$target"
$packageName = 'mxc-v1.1.0-windows-x64-unrouted.zip'

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
    $env:GITHUB_RUN_ATTEMPT -ne '1' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or $env:ImageOS -ne 'win22') {
    throw 'The public workflow requires the standard GitHub-hosted Windows Server 2022 x64 image.'
}
if ($PSVersionTable.PSVersion -lt [version]'7.5') { throw 'PowerShell 7.5 or newer is required.' }

$source = Join-Path $env:GITHUB_WORKSPACE 'upstream'
$build = Join-Path $env:RUNNER_TEMP 'mxc-build'
$package = Join-Path $env:RUNNER_TEMP $packageName
$lock = Join-Path $source 'src\Cargo.lock'
if ((git -C $source rev-parse HEAD) -cne $commit -or $LASTEXITCODE -ne 0 -or
    (git -C $source rev-parse 'HEAD^{tree}') -cne $tree -or $LASTEXITCODE -ne 0 -or
    (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash -cne $lockSha) {
    throw 'Public source commit, tree or Cargo.lock digest does not match the approved baseline.'
}
if (Test-Path -LiteralPath $build) { throw 'An existing build directory was found.' }
if (Test-Path -LiteralPath $package) { throw 'An existing package was found.' }

$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
$initialFree = $volume.AvailableFreeSpace
if ($initialFree -lt 8GB) { throw 'The runner has less than 8 GiB free on the build volume.' }

$vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsArgs = @('-latest', '-products', '*', '-version', '[17.14,17.15)', '-requires',
    'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', 'Microsoft.VisualStudio.Component.Windows11SDK.26100',
    '-property', 'installationPath')
$vsInstall = & $vswhere @vsArgs
if ($LASTEXITCODE -ne 0 -or @($vsInstall).Count -ne 1 -or -not $vsInstall) {
    throw 'VS 2022 17.14 with MSVC x64 and Windows SDK 26100 is required.'
}
$vsInstall = ConvertTo-LocalToolchainPath $vsInstall
Import-MsvcEnvironment (Join-Path $vsInstall 'VC\Auxiliary\Build\vcvarsall.bat') $sdk $msvc
if ($env:VCToolsVersion.TrimEnd('\') -cne $msvc -or $env:WindowsSDKVersion.TrimEnd('\') -cne $sdk -or
    $env:VSCMD_ARG_HOST_ARCH -notin 'x64', 'amd64' -or $env:VSCMD_ARG_TGT_ARCH -notin 'x64', 'amd64') {
    throw 'The exact MSVC x64 or SDK pin was not selected.'
}
$toolVersions = Set-PinnedToolchain $vsInstall (Get-RegisteredSdkRoot) $sdk $msvc $target

$rustup = (Get-Command rustup.exe -CommandType Application).Source
$env:RUSTUP_HOME = Join-Path $build 'rustup'
$env:CARGO_HOME = Join-Path $build 'cargo'
$env:CARGO_TARGET_DIR = Join-Path $build 'target'
$env:RUSTUP_DIST_SERVER = 'https://static.rust-lang.org'
$env:CARGO_REGISTRIES_CRATES_IO_PROTOCOL = 'sparse'
$env:CARGO_PROFILE_RELEASE_DEBUG = '0'
$env:CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO = 'off'
$env:CARGO_INCREMENTAL = '0'
$env:RUSTFLAGS = $null
$env:CARGO_ENCODED_RUSTFLAGS = $null
$env:CARGO_BUILD_RUSTFLAGS = $null
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $null
$env:TEMP = Join-Path $build 'tmp'
$env:TMP = $env:TEMP
[void] [IO.Directory]::CreateDirectory($env:TEMP)
& $rustup toolchain install $toolchain --profile minimal
if ($LASTEXITCODE -ne 0) { throw 'The pinned Rust installation failed in the runner.' }
$cargo = & $rustup which --toolchain $toolchain cargo
if ($LASTEXITCODE -ne 0) { throw 'The pinned Cargo executable is unavailable.' }
$env:RUSTC = & $rustup which --toolchain $toolchain rustc
if ($LASTEXITCODE -ne 0) { throw 'The pinned rustc executable is unavailable.' }
$rustVersion = @(& $env:RUSTC -vV)
if ($LASTEXITCODE -ne 0 -or 'release: 1.93.0' -cnotin $rustVersion -or "host: $target" -cnotin $rustVersion) {
    throw 'Unexpected rustc version or architecture.'
}
$cargoVersion = & $cargo -V
if ($LASTEXITCODE -ne 0 -or $cargoVersion -notmatch '^cargo 1\.93\.0 ') { throw 'Unexpected Cargo version.' }

Push-Location -LiteralPath (Join-Path $source 'src')
try {
    & $cargo fetch --locked --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Fetching the locked dependencies failed.' }
    if ($volume.AvailableFreeSpace -lt 5GB) { throw 'The runner has less than 5 GiB free after dependency fetch.' }

    $env:MXC_TELEMETRY_PROVIDER_GROUP_GUID = $null
    $env:MXC_TELEMETRY_CORE_PROVIDER_GROUP_GUID = $null
    $env:MXC_TELEMETRY_TEST_KEYWORDS = $null
    $env:MXC_TELEMETRY_COMPONENT_PATH = $null
    $absent = Get-TelemetryEnvironment
    $env:MXC_TELEMETRY_COMPONENT_PATH = ''
    $empty = Get-TelemetryEnvironment
    if ($absent.nativeChars -ne 0 -or $absent.win32Error -ne 203 -or
        $empty.nativeChars -ne 0 -or $empty.win32Error -ne 0) {
        throw 'The Windows child process did not distinguish an absent value from an inherited empty value.'
    }

    $argsBuild = @('build', '--locked', '--offline', '--release', '--target', $target,
        '-p', 'wxc', '-p', 'mxc_ffi', '--no-default-features')
    & $cargo @argsBuild
    if ($LASTEXITCODE -ne 0) { throw 'The two-package MXC release build failed.' }
} finally {
    $env:MXC_TELEMETRY_COMPONENT_PATH = $null
    Pop-Location
}

$updates = @(git -C $source status --porcelain)
if ($LASTEXITCODE -ne 0 -or $updates.Count -ne 0 -or
    (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash -cne $lockSha) {
    throw 'The public source checkout changed during compilation.'
}
$release = Join-Path $env:CARGO_TARGET_DIR "$target\release"
$providers = @(Get-ChildItem -Path (Join-Path $release 'build\mxc-sdk-*\out\provider_def.rs') -File)
if ($providers.Count -ne 1) { throw 'Expected exactly one generated MXC provider definition.' }
$providerLines = @(Get-Content -LiteralPath $providers[0].FullName)
if ($providerLines.Count -ne 2 -or
    $providerLines[0] -cne 'tracelogging::define_provider!(MXC_PROVIDER, "Microsoft.MXC");' -or
    $providerLines[1] -cne 'pub const IS_UTC_ROUTED: bool = false;') {
    throw 'The generated TraceLogging provider is not the unrouted definition.'
}

$staging = Join-Path $build 'package'
New-Item -ItemType Directory -Path $staging | Out-Null
Copy-Item -LiteralPath (Join-Path $release 'wxc-exec.exe'),(Join-Path $release 'mxc_ffi.dll'),
    $providers[0].FullName,$lock,(Join-Path $source 'LICENSE.md') -Destination $staging
[ordered]@{
    sourceRepository = 'microsoft/mxc'
    sourceCommit = $commit
    sourceTree = $tree
    cargoLockSha256 = $lockSha
    target = $target
    cargoArguments = $argsBuild
    releaseDebug = 0
    splitDebugInfo = 'off'
    rust = $rustVersion
    cargo = $cargoVersion
    msvcToolset = $msvc
    windowsSdk = $sdk
    toolFileVersions = $toolVersions
    runnerImage = $env:ImageOS
    runnerImageVersion = $env:ImageVersion
    workflowCommit = $env:GITHUB_SHA
    runId = $env:GITHUB_RUN_ID
    runAttempt = $env:GITHUB_RUN_ATTEMPT
    telemetryAbsentControl = $absent
    telemetryInheritedEmpty = $empty
    isUtcRouted = $false
    buildVolumeFreeBytesBefore = $initialFree
    buildVolumeFreeBytesAfterCompile = $volume.AvailableFreeSpace
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $staging 'build-receipt.json') -Encoding utf8NoBOM

Get-ChildItem -LiteralPath $staging -File | Sort-Object Name | ForEach-Object {
    '{0} *{1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.Name
} | Set-Content -LiteralPath (Join-Path $staging 'SHA256SUMS.txt') -Encoding ascii
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $package
if ((Get-Item -LiteralPath $package).Length -gt 64MB) { throw 'The package exceeds the 64 MiB publication budget.' }
$packageSha = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
"package_sha256=$packageSha" | Add-Content -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8NoBOM
Write-Host "Package SHA256 $packageSha"
