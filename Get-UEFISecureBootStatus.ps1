# Created by github.com/mjauernig
# License: MIT
# Repository: https://github.com/mjauernig/Get-UEFISecureBootStatus

[CmdletBinding()]
param(
  [switch]$ReportOthers
)

function New-ErrorResult {
  param([string]$Message)
  [PSCustomObject]([ordered]@{
      'UEFI DB - Microsoft Corporation UEFI CA 2011'    = "error: $Message"
      'UEFI DB - Microsoft Option ROM UEFI CA 2023'     = "error: $Message"
      'UEFI DB - Microsoft UEFI CA 2023'                = "error: $Message"
      'UEFI DB - Microsoft Windows Production PCA 2011' = "error: $Message"
      'UEFI DB - Windows UEFI CA 2023'                  = "error: $Message"
      'UEFI DBX - Reference Date'                       = "error: $Message"
      'UEFI DBX - Reference Version'                    = "error: $Message"
      'UEFI DBX - Update Status'                        = "error: $Message"
      'UEFI DBX - Windows Bootmgr SVN'                  = "error: $Message"
      'UEFI DBX - Windows cdboot SVN'                   = "error: $Message"
      'UEFI DBX - Windows wdsmgfw SVN'                  = "error: $Message"
      'UEFI KEK - Microsoft Corporation KEK 2K CA 2023' = "error: $Message"
      'UEFI KEK - Microsoft Corporation KEK CA 2011'    = "error: $Message"
    })
}

# Check for admin
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
  Write-Verbose "Insufficient permissions to run this script. Please run as administrator."
  return New-ErrorResult "insufficient permissions"
}

# Check files
$missingDeps = @()
if (-not (Test-Path -Path "$PSScriptRoot\Check-UEFISecureBootVariables\ps\Check-Dbx-Simplified.ps1" -PathType Leaf)) {
  $missingDeps += 'ps\Check-Dbx-Simplified.ps1'
}
if (-not (Test-Path -Path "$PSScriptRoot\Check-UEFISecureBootVariables\ps\Get-UEFIDatabaseSignatures.psm1" -PathType Leaf)) {
  $missingDeps += 'ps\Get-UEFIDatabaseSignatures.psm1'
}
if (-not (Test-Path -Path "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_bin\*.bin")) {
  $missingDeps += 'dbx_bin\*.bin'
}
if (-not (Test-Path -Path "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_info\*.json")) {
  $missingDeps += 'dbx_info\*.json'
}
if ($missingDeps.Count -gt 0) {
  $depList = $missingDeps -join ', '
  Write-Verbose "Some required files are missing: $depList"
  return New-ErrorResult "missing deps: $depList"
}

Import-Module "$PSScriptRoot\Check-UEFISecureBootVariables\ps\Get-UEFIDatabaseSignatures.psm1" -Force

function Get-UEFICertStatus {
  param (
    [Parameter(Mandatory)]
    [string]$SecureBootUEFIVar,
    [Parameter(Mandatory)]
    [string]$CertName
  )
  try {
    $bytes = (Get-SecureBootUEFI $SecureBootUEFIVar -ErrorAction Stop).bytes
    if ([System.Text.Encoding]::ASCII.GetString($bytes) -match [regex]::Escape($CertName)) {
      return 'exists'
    }
    else {
      return 'missing'
    }
  }
  catch {
    return 'error'
  }
}

$KEKCerts = @(
  'Microsoft Corporation KEK CA 2011'
  'Microsoft Corporation KEK 2K CA 2023'
)

$DBCerts = @(
  'Microsoft Windows Production PCA 2011'
  'Microsoft Corporation UEFI CA 2011'
  'Windows UEFI CA 2023'
  'Microsoft UEFI CA 2023'
  'Microsoft Option ROM UEFI CA 2023'
)

# Detect architecture (needed for DBX bin file selection)
try {
  $cpuArch = (Get-WmiObject Win32_Processor -ErrorAction Stop).Architecture
  $Is64bit = [Environment]::Is64BitOperatingSystem
  $IsArm = $cpuArch -eq 5 -or $cpuArch -eq 12
}
catch {
  $cpuArch = 9; $Is64bit = $true; $IsArm = $false
}
$arch = if ($Is64bit -and $cpuArch -eq 9) { 'x64' }
elseif ($Is64bit -and $cpuArch -eq 12) { 'arm64' }
elseif (-not $Is64bit -and ($cpuArch -eq 0 -or $cpuArch -eq 9)) { 'x86' }
elseif (-not $Is64bit -and $IsArm) { 'arm' }
else { 'unsupported' }

$result = [ordered]@{}

foreach ($cert in $KEKCerts) {
  $result["UEFI KEK - $cert"] = Get-UEFICertStatus -SecureBootUEFIVar kek -CertName $cert
}

foreach ($cert in $DBCerts) {
  $result["UEFI DB - $cert"] = Get-UEFICertStatus -SecureBootUEFIVar db -CertName $cert
}

# DBX SVN versions
function Get-VersionFromHexString {
  param([Parameter(Mandatory)][string]$HexString)
  $byteArray = -split ($HexString -replace '..', '$& ') | ForEach-Object { [System.Convert]::ToByte($_, 16) }
  $svn_ver_minor = [System.BitConverter]::ToInt16($byteArray[17..18], 0)
  $svn_ver_major = [System.BitConverter]::ToInt16($byteArray[19..20], 0)
  return [version]::new($svn_ver_major, $svn_ver_minor)
}

try {
  $dbx_hex = ((Get-SecureBootUEFI dbx -ErrorAction Stop).Bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ''

  $svn_bootmgr = [Regex]::Matches($dbx_hex, '01612B139DD5598843AB1C185C3CB2EB92........0000000000000000000000', 'IgnoreCase').Value
  $result['UEFI DBX - Windows Bootmgr SVN'] = if ($svn_bootmgr.Count) {
    [string](($svn_bootmgr | ForEach-Object { Get-VersionFromHexString $_ } | Measure-Object -Maximum).Maximum)
  }
  else { 'None' }

  $svn_cdboot = [Regex]::Matches($dbx_hex, '019D2EF8E827E15841A4884C18ABE2F284........0000000000000000000000', 'IgnoreCase').Value
  $result['UEFI DBX - Windows cdboot SVN'] = if ($svn_cdboot.Count) {
    [string](($svn_cdboot | ForEach-Object { Get-VersionFromHexString $_ } | Measure-Object -Maximum).Maximum)
  }
  else { 'None' }

  $svn_wdsmgfw = [Regex]::Matches($dbx_hex, '01C2CA99C9FE7F6F4981279E2A8A535976........0000000000000000000000', 'IgnoreCase').Value
  $result['UEFI DBX - Windows wdsmgfw SVN'] = if ($svn_wdsmgfw.Count) {
    [string](($svn_wdsmgfw | ForEach-Object { Get-VersionFromHexString $_ } | Measure-Object -Maximum).Maximum)
  }
  else { 'None' }
}
catch {
  $result['UEFI DBX - Windows Bootmgr SVN'] = 'error'
  $result['UEFI DBX - Windows cdboot SVN'] = 'error'
  $result['UEFI DBX - Windows wdsmgfw SVN'] = 'error'
}

# DBX Update Status
$dbxBinInfo = switch ($arch) {
  'x64' { @{ File = "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_bin\x64_DBXUpdate_2025-10-14.bin"; Date = '2025-10-14'; Version = 'v1.6.0' } }
  'arm64' { @{ File = "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_bin\arm64_DBXUpdate_2025-02-25.bin"; Date = '2025-02-25'; Version = 'v1.4.0' } }
  'x86' { @{ File = "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_bin\x86_DBXUpdate_2025-10-14.bin"; Date = '2025-10-14'; Version = 'v1.6.0' } }
  'arm' { @{ File = "$PSScriptRoot\Check-UEFISecureBootVariables\dbx_bin\arm_DBXUpdate_2025-02-25.bin"; Date = '2025-02-25'; Version = 'v1.4.0' } }
  default { $null }
}

if ($dbxBinInfo -and (Test-Path $dbxBinInfo.File)) {
  $result['UEFI DBX - Reference Date'] = $dbxBinInfo.Date
  $result['UEFI DBX - Reference Version'] = $dbxBinInfo.Version
  $dbxOutput = & "$PSScriptRoot\Check-UEFISecureBootVariables\ps\Check-Dbx-Simplified.ps1" $dbxBinInfo.File 6>&1 2>&1
  $dbxStatus = $dbxOutput | Where-Object { $_ -match '^(SUCCESS|FAIL|!!!)' } | Select-Object -First 1
  $result['UEFI DBX - Update Status'] = if ($dbxStatus) { $dbxStatus.ToString().Trim() } else { 'unknown' }
}
else {
  $result['UEFI DBX - Reference Date'] = 'unknown'
  $result['UEFI DBX - Reference Version'] = 'unknown'
  $result['UEFI DBX - Update Status'] = "unsupported arch: $arch"
}

if ($ReportOthers) {
  foreach ($var in @('kek', 'db')) {
    $prefix = if ($var -eq 'kek') { 'UEFI KEK' } else { 'UEFI DB' }
    $knownCerts = if ($var -eq 'kek') { $KEKCerts } else { $DBCerts }
    try {
      $certs = Get-SecureBootUEFI -Name $var | Get-UEFIDatabaseSignatures
      $certs.SignatureList.SignatureData.Subject | ForEach-Object {
        $name = [regex]::Match($_, 'CN=([^,]+)').Groups[1].Value
        $key = "$prefix - $name"
        if ($name -and $knownCerts -notcontains $name -and -not $result.Contains($key)) {
          $result[$key] = 'exists'
        }
      }
    }
    catch {
      Write-Verbose "ReportOthers failed for '$var': $_"
    }
  }
}

$sorted = [ordered]@{}
$result.Keys | Sort-Object | ForEach-Object { $sorted[$_] = $result[$_] }
[PSCustomObject]$sorted


# SIG # Begin signature block
# MII6LAYJKoZIhvcNAQcCoII6HTCCOhkCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC+ANp5FCoTAfLz
# FmYDlUP2XJrrVasYfC4B4K29/HEBjaCCIlIwggXMMIIDtKADAgECAhBUmNLR1FsZ
# lUgTecgRwIeZMA0GCSqGSIb3DQEBDAUAMHcxCzAJBgNVBAYTAlVTMR4wHAYDVQQK
# ExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xSDBGBgNVBAMTP01pY3Jvc29mdCBJZGVu
# dGl0eSBWZXJpZmljYXRpb24gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAy
# MDAeFw0yMDA0MTYxODM2MTZaFw00NTA0MTYxODQ0NDBaMHcxCzAJBgNVBAYTAlVT
# MR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xSDBGBgNVBAMTP01pY3Jv
# c29mdCBJZGVudGl0eSBWZXJpZmljYXRpb24gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRo
# b3JpdHkgMjAyMDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALORKgeD
# Bmf9np3gx8C3pOZCBH8Ppttf+9Va10Wg+3cL8IDzpm1aTXlT2KCGhFdFIMeiVPvH
# or+Kx24186IVxC9O40qFlkkN/76Z2BT2vCcH7kKbK/ULkgbk/WkTZaiRcvKYhOuD
# PQ7k13ESSCHLDe32R0m3m/nJxxe2hE//uKya13NnSYXjhr03QNAlhtTetcJtYmrV
# qXi8LW9J+eVsFBT9FMfTZRY33stuvF4pjf1imxUs1gXmuYkyM6Nix9fWUmcIxC70
# ViueC4fM7Ke0pqrrBc0ZV6U6CwQnHJFnni1iLS8evtrAIMsEGcoz+4m+mOJyoHI1
# vnnhnINv5G0Xb5DzPQCGdTiO0OBJmrvb0/gwytVXiGhNctO/bX9x2P29Da6SZEi3
# W295JrXNm5UhhNHvDzI9e1eM80UHTHzgXhgONXaLbZ7LNnSrBfjgc10yVpRnlyUK
# xjU9lJfnwUSLgP3B+PR0GeUw9gb7IVc+BhyLaxWGJ0l7gpPKWeh1R+g/OPTHU3mg
# trTiXFHvvV84wRPmeAyVWi7FQFkozA8kwOy6CXcjmTimthzax7ogttc32H83rwjj
# O3HbbnMbfZlysOSGM1l0tRYAe1BtxoYT2v3EOYI9JACaYNq6lMAFUSw0rFCZE4e7
# swWAsk0wAly4JoNdtGNz764jlU9gKL431VulAgMBAAGjVDBSMA4GA1UdDwEB/wQE
# AwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTIftJqhSobyhmYBAcnz1AQ
# T2ioojAQBgkrBgEEAYI3FQEEAwIBADANBgkqhkiG9w0BAQwFAAOCAgEAr2rd5hnn
# LZRDGU7L6VCVZKUDkQKL4jaAOxWiUsIWGbZqWl10QzD0m/9gdAmxIR6QFm3FJI9c
# Zohj9E/MffISTEAQiwGf2qnIrvKVG8+dBetJPnSgaFvlVixlHIJ+U9pW2UYXeZJF
# xBA2CFIpF8svpvJ+1Gkkih6PsHMNzBxKq7Kq7aeRYwFkIqgyuH4yKLNncy2RtNwx
# AQv3Rwqm8ddK7VZgxCwIo3tAsLx0J1KH1r6I3TeKiW5niB31yV2g/rarOoDXGpc8
# FzYiQR6sTdWD5jw4vU8w6VSp07YEwzJ2YbuwGMUrGLPAgNW3lbBeUU0i/OxYqujY
# lLSlLu2S3ucYfCFX3VVj979tzR/SpncocMfiWzpbCNJbTsgAlrPhgzavhgplXHT2
# 6ux6anSg8Evu75SjrFDyh+3XOjCDyft9V77l4/hByuVkrrOj7FjshZrM77nq81YY
# uVxzmq/FdxeDWds3GhhyVKVB0rYjdaNDmuV3fJZ5t0GNv+zcgKCf0Xd1WF81E+Al
# GmcLfc4l+gcK5GEh2NQc5QfGNpn0ltDGFf5Ozdeui53bFv0ExpK91IjmqaOqu/dk
# ODtfzAzQNb50GQOmxapMomE2gj4d8yu8l13bS3g7LfU772Aj6PXsCyM2la+YZr9T
# 03u4aUoqlmZpxJTG9F9urJh4iIAGXKKy7aIwggbWMIIEvqADAgECAhMzAAAbq11f
# HfeIagwbAAAAABurMA0GCSqGSIb3DQEBDAUAMFoxCzAJBgNVBAYTAlVTMR4wHAYD
# VQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xKzApBgNVBAMTIk1pY3Jvc29mdCBJ
# RCBWZXJpZmllZCBDUyBBT0MgQ0EgMDQwHhcNMjYwNDE1MTk1NTE2WhcNMjYwNDE4
# MTk1NTE2WjCBmDEOMAwGA1UEERMFNjMwNjcxCzAJBgNVBAYTAkRFMQ8wDQYDVQQI
# EwZIZXNzZW4xGjAYBgNVBAcTEU9mZmVuYmFjaCBhbSBNYWluMRowGAYDVQQJExFM
# b2V3ZW5zdHJhc3NlIDQtODEXMBUGA1UEChMOZGV2ZWxvYml0IEdtYkgxFzAVBgNV
# BAMTDmRldmVsb2JpdCBHbWJIMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKC
# AYEA3ILn8d72RaPubVOX1ofO1Ipu3w83rvqRCzJkVfoJJr9wAwPIxOu8bh2KvxFU
# jRoRnJ2zlAyPmYK0KSKQCPqOtadid3DrpiaBKq8CSkUNmlNxL/MgBohM3Ytz3GeW
# D3FZBVD7hAlqQnT7+RVHqnSbF0vpMRks/8L0jxkZ3SY0n0/GY1MvC5vue4XRCuO0
# N6eU0gGcppenXN99KNzgIP2bUOsiPnUXScEAlqCTKmQuXT4L/FAz65GtSnY+zg/W
# RNWin7Q8bDdlCPXOKuocKUHPRRXdajrdNhix7z6YFoZ47+/KR9XC/tJxKrLuYFIr
# DPPUlae+mK0OmX7R4Eivtp96YBCi/QHQyAK+HkpAsYE63BMS0fx21M/MZwpELy3n
# yUr2eN57oGALmdwXeDaUs+J5nv/MK/uwEQYnlLKkVfBguNX12+7sHn661As8rxjE
# XYlcZph9QLVJbuPVewI/rxuOURsy30B/EYvhgf3HExiyqyUSK7eDq2H+XJ5UdOSo
# N2yHAgMBAAGjggHUMIIB0DAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDA7
# BgNVHSUENDAyBgorBgEEAYI3YQEABggrBgEFBQcDAwYaKwYBBAGCN2GCj+qUC4OP
# 59M6pIfSe9L1xHcwHQYDVR0OBBYEFCFaVIMA7EDNhGTu2pX10C9FQb6DMB8GA1Ud
# IwQYMBaAFGslQd77a3z9GIAKLX+Pdl2qcz24MGcGA1UdHwRgMF4wXKBaoFiGVmh0
# dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY3JsL01pY3Jvc29mdCUyMElE
# JTIwVmVyaWZpZWQlMjBDUyUyMEFPQyUyMENBJTIwMDQuY3JsMHQGCCsGAQUFBwEB
# BGgwZjBkBggrBgEFBQcwAoZYaHR0cDovL3d3dy5taWNyb3NvZnQuY29tL3BraW9w
# cy9jZXJ0cy9NaWNyb3NvZnQlMjBJRCUyMFZlcmlmaWVkJTIwQ1MlMjBBT0MlMjBD
# QSUyMDA0LmNydDBUBgNVHSAETTBLMEkGBFUdIAAwQTA/BggrBgEFBQcCARYzaHR0
# cDovL3d3dy5taWNyb3NvZnQuY29tL3BraW9wcy9Eb2NzL1JlcG9zaXRvcnkuaHRt
# MA0GCSqGSIb3DQEBDAUAA4ICAQCJ2vdgbs9uqgS6pK0TjWKFzjCwowly9rQPSYkz
# kOOJZcjX1Lu4pwNhTs0Qv+BVTMf4Xf8yIQOxVghmAR645zvkQwyobMWFBGrTJscn
# yv4Vwnvi82wlsOdbsiVUOaldany+iiyVbXe2tVcKX041WjCNC5U/XlG3IobGJSTP
# X60rMTaWr+JUOQK2umBtJ2gsYNfwYt66+Rfb9zlP/1o+8joEWGEPJKMtKxpdJaBW
# IUpet5BYk3NkYHvCJvcgkj1ctMy7pSFFpbI0twwtnRbkgogfw48kwMsG8335pdDM
# VI4vQDJ76oje5j7eY740GtgQlDZxG7FIwsmkYCvttStpRVNfpAHm9GHZjdaEbDct
# qOON4tqv77JdyVlBRlxw5bWQn0KBY0Vq1DJH0Y5pLqwzg5ljxy41q6Ky7FRPBeAq
# sHkfLy/s+O7Rl95w4tQQ8ylJMDVP8zaBtXjeISzmNMhxpzDhVvp+ZSDD10I7UohT
# 8zbOgfi9kWdQBqkxxdPJ4B93i2QWpnUBbCkmeB//wW9aBxwdm8mz8/0Uw/mtGd/I
# W7OCxf4mWpDRRCdGEqP3l5p6fNjsLA/yBWmSbLEYdbBzwr+Lpai8P6Wy4U6w4BIA
# vWp5VW7uZKQd8x+iU12L6G16BgtZejRTSOqUf65lKrfnwICj3pXGTuIp7Zg+6pGw
# gGw+GjCCBtYwggS+oAMCAQICEzMAABurXV8d94hqDBsAAAAAG6swDQYJKoZIhvcN
# AQEMBQAwWjELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3Jh
# dGlvbjErMCkGA1UEAxMiTWljcm9zb2Z0IElEIFZlcmlmaWVkIENTIEFPQyBDQSAw
# NDAeFw0yNjA0MTUxOTU1MTZaFw0yNjA0MTgxOTU1MTZaMIGYMQ4wDAYDVQQREwU2
# MzA2NzELMAkGA1UEBhMCREUxDzANBgNVBAgTBkhlc3NlbjEaMBgGA1UEBxMRT2Zm
# ZW5iYWNoIGFtIE1haW4xGjAYBgNVBAkTEUxvZXdlbnN0cmFzc2UgNC04MRcwFQYD
# VQQKEw5kZXZlbG9iaXQgR21iSDEXMBUGA1UEAxMOZGV2ZWxvYml0IEdtYkgwggGi
# MA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQDcgufx3vZFo+5tU5fWh87Uim7f
# Dzeu+pELMmRV+gkmv3ADA8jE67xuHYq/EVSNGhGcnbOUDI+ZgrQpIpAI+o61p2J3
# cOumJoEqrwJKRQ2aU3Ev8yAGiEzdi3PcZ5YPcVkFUPuECWpCdPv5FUeqdJsXS+kx
# GSz/wvSPGRndJjSfT8ZjUy8Lm+57hdEK47Q3p5TSAZyml6dc330o3OAg/ZtQ6yI+
# dRdJwQCWoJMqZC5dPgv8UDPrka1Kdj7OD9ZE1aKftDxsN2UI9c4q6hwpQc9FFd1q
# Ot02GLHvPpgWhnjv78pH1cL+0nEqsu5gUisM89SVp76YrQ6ZftHgSK+2n3pgEKL9
# AdDIAr4eSkCxgTrcExLR/HbUz8xnCkQvLefJSvZ43nugYAuZ3Bd4NpSz4nme/8wr
# +7ARBieUsqRV8GC41fXb7uwefrrUCzyvGMRdiVxmmH1AtUlu49V7Aj+vG45RGzLf
# QH8Ri+GB/ccTGLKrJRIrt4OrYf5cnlR05Kg3bIcCAwEAAaOCAdQwggHQMAwGA1Ud
# EwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMDsGA1UdJQQ0MDIGCisGAQQBgjdhAQAG
# CCsGAQUFBwMDBhorBgEEAYI3YYKP6pQLg4/n0zqkh9J70vXEdzAdBgNVHQ4EFgQU
# IVpUgwDsQM2EZO7alfXQL0VBvoMwHwYDVR0jBBgwFoAUayVB3vtrfP0YgAotf492
# XapzPbgwZwYDVR0fBGAwXjBcoFqgWIZWaHR0cDovL3d3dy5taWNyb3NvZnQuY29t
# L3BraW9wcy9jcmwvTWljcm9zb2Z0JTIwSUQlMjBWZXJpZmllZCUyMENTJTIwQU9D
# JTIwQ0ElMjAwNC5jcmwwdAYIKwYBBQUHAQEEaDBmMGQGCCsGAQUFBzAChlhodHRw
# Oi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NlcnRzL01pY3Jvc29mdCUyMElE
# JTIwVmVyaWZpZWQlMjBDUyUyMEFPQyUyMENBJTIwMDQuY3J0MFQGA1UdIARNMEsw
# SQYEVR0gADBBMD8GCCsGAQUFBwIBFjNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v
# cGtpb3BzL0RvY3MvUmVwb3NpdG9yeS5odG0wDQYJKoZIhvcNAQEMBQADggIBAIna
# 92Buz26qBLqkrRONYoXOMLCjCXL2tA9JiTOQ44llyNfUu7inA2FOzRC/4FVMx/hd
# /zIhA7FWCGYBHrjnO+RDDKhsxYUEatMmxyfK/hXCe+LzbCWw51uyJVQ5qV1qfL6K
# LJVtd7a1VwpfTjVaMI0LlT9eUbcihsYlJM9frSsxNpav4lQ5Ara6YG0naCxg1/Bi
# 3rr5F9v3OU//Wj7yOgRYYQ8koy0rGl0loFYhSl63kFiTc2Rge8Im9yCSPVy0zLul
# IUWlsjS3DC2dFuSCiB/DjyTAywbzffml0MxUji9AMnvqiN7mPt5jvjQa2BCUNnEb
# sUjCyaRgK+21K2lFU1+kAeb0YdmN1oRsNy2o443i2q/vsl3JWUFGXHDltZCfQoFj
# RWrUMkfRjmkurDODmWPHLjWrorLsVE8F4CqweR8vL+z47tGX3nDi1BDzKUkwNU/z
# NoG1eN4hLOY0yHGnMOFW+n5lIMPXQjtSiFPzNs6B+L2RZ1AGqTHF08ngH3eLZBam
# dQFsKSZ4H//Bb1oHHB2bybPz/RTD+a0Z38hbs4LF/iZakNFEJ0YSo/eXmnp82Ows
# D/IFaZJssRh1sHPCv4ulqLw/pbLhTrDgEgC9anlVbu5kpB3zH6JTXYvobXoGC1l6
# NFNI6pR/rmUqt+fAgKPelcZO4intmD7qkbCAbD4aMIIHKDCCBRCgAwIBAgITMwAA
# ABYxko2SAmV7mgAAAAAAFjANBgkqhkiG9w0BAQwFADBjMQswCQYDVQQGEwJVUzEe
# MBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMTQwMgYDVQQDEytNaWNyb3Nv
# ZnQgSUQgVmVyaWZpZWQgQ29kZSBTaWduaW5nIFBDQSAyMDIxMB4XDTI2MDMyNjE4
# MTEyOVoXDTMxMDMyNjE4MTEyOVowWjELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1p
# Y3Jvc29mdCBDb3Jwb3JhdGlvbjErMCkGA1UEAxMiTWljcm9zb2Z0IElEIFZlcmlm
# aWVkIENTIEFPQyBDQSAwNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIB
# AMpV+sjb6Akwz/RtDk5Uo1284BLMttRQy9e5/5WXtga6h89pkdWjeAwcXmKdP4Yx
# Kkhx8hn2q1dTVQbryvLy81tC04vg2bfSJ9emojX4HKIBYs7VhPRafMbtc866hN55
# aw1m/kWaPEKxF4Fm/LPLMLJdlu7URB8nFZMfh5tTC0CJb2uox/14OP/BiGIR8214
# lXdkV6JsPbO0Iev0mEV133tducIeBChMipzTZfnGVEq1QYFr7460cEGOIn+7AGfN
# OSq7gWOlmNB4m2uZ1r66vUJPaN+VYgH/Kmfu7tX229b3Alsli38fYS0nQY41bEln
# tMS7yNY+Kd047eXM8/tS3NL+ZUNX3ge5xZqW2aytrrNIbwGgQnzsgzxBJvu9+b87
# jUWFiRS/z1YiPkRLY7iTHKIxJ973kIyK8K5itE/aEq/Ht6A8ytaAMMGTEwuCspk7
# 2FE1Qyby+TfDlv1KiAc7IlWHHIWbxoVd8jGCoMXhLSDhuFuGfOWOZKUIuW6Yxlxc
# UYOOkXa02gC7dUYUZi0e1NI1Uq9mmAHdvjKdqgORs9/5aDjnbeO3hWd5qwGBmELW
# ytkjY0KcIEF+CMurTimoQoBYSiHJbYrb0pKSQe+3lVoTVpzdi36jKI7MxLnu1fBA
# Mksa8uD85cU7RU29zMOd18h9dgTEH9pvY+4xLB3lUgE7AgMBAAGjggHcMIIB2DAO
# BgNVHQ8BAf8EBAMCAYYwEAYJKwYBBAGCNxUBBAMCAQAwHQYDVR0OBBYEFGslQd77
# a3z9GIAKLX+Pdl2qcz24MFQGA1UdIARNMEswSQYEVR0gADBBMD8GCCsGAQUFBwIB
# FjNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL0RvY3MvUmVwb3NpdG9y
# eS5odG0wGQYJKwYBBAGCNxQCBAweCgBTAHUAYgBDAEEwEgYDVR0TAQH/BAgwBgEB
# /wIBADAfBgNVHSMEGDAWgBTZQSmwDw9jbO9p1/XNKZ6kSGow5jBwBgNVHR8EaTBn
# MGWgY6Bhhl9odHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NybC9NaWNy
# b3NvZnQlMjBJRCUyMFZlcmlmaWVkJTIwQ29kZSUyMFNpZ25pbmclMjBQQ0ElMjAy
# MDIxLmNybDB9BggrBgEFBQcBAQRxMG8wbQYIKwYBBQUHMAKGYWh0dHA6Ly93d3cu
# bWljcm9zb2Z0LmNvbS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0JTIwSUQlMjBWZXJp
# ZmllZCUyMENvZGUlMjBTaWduaW5nJTIwUENBJTIwMjAyMS5jcnQwDQYJKoZIhvcN
# AQEMBQADggIBAAbVUF5UdNVEGWOVxkPciIzHA/IyNDIs1oSdW7mY4ObaFEEl8fwa
# wEsBOascBzwXjuOaTkKelQ+IiC4JvDpn8pWPgOyiKrbbw1Iswt7AV8YyuLu7A0Ys
# hILlxyny9R0AMMQixLZ0T5Aj07CQOm/de5QPt36ECBwtVww6XUCx8Rm2xl6eEa9J
# hSub8W4urQGoQYv0Zczlz4ej2ryj5Wf9L4ZZA3bL6CRE7XmzSQjTmdSmr904PiuL
# 2uBWzq2KkR3RhmoaAP4Jk2JplasNM5Bs0+dx3YX2o6xRrbSaJiu6hPk/AkBoj5BC
# JMTZkl4wk6Q6nOFNSCpUxnBmJ0RRkoKq51p5ADTxbCeRAx8rIfNpTyPjxQtxTiFT
# C8yy/t9K6s570YB1FAI+8XxZxIrmgMd7xVUkzi2/oooKb3UeovH0lqYGBEjpHZJ9
# jee7boQbOe7SsKD/vr3PzFabg9VwLZlovpWUpWoWnU2w3xiozJ/m35tsZVvT2egU
# pwkb9TDIaXFGZAGV94FRDHn/K2XNnOwSeGskX19MB+N7yPc51fmUSd49MVAtGW/N
# kUGpRech5Aq/d8dCML2bZ+j9nTUMgj+qnd3wuEZVRbQEIbTh9HAck0fyKqoIb+qh
# 8y/6TKbYDEEOcfM2BGMvrQk4WIGCK6u8uFhA2EH3kpaiMUDqyFCeCCQxMIIHnjCC
# BYagAwIBAgITMwAAAAeHozSje6WOHAAAAAAABzANBgkqhkiG9w0BAQwFADB3MQsw
# CQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMUgwRgYD
# VQQDEz9NaWNyb3NvZnQgSWRlbnRpdHkgVmVyaWZpY2F0aW9uIFJvb3QgQ2VydGlm
# aWNhdGUgQXV0aG9yaXR5IDIwMjAwHhcNMjEwNDAxMjAwNTIwWhcNMzYwNDAxMjAx
# NTIwWjBjMQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0
# aW9uMTQwMgYDVQQDEytNaWNyb3NvZnQgSUQgVmVyaWZpZWQgQ29kZSBTaWduaW5n
# IFBDQSAyMDIxMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAsvDArxmI
# KOLdVHpMSWxpCFUJtFL/ekr4weslKPdnF3cpTeuV8veqtmKVgok2rO0D05BpyvUD
# Cg1wdsoEtuxACEGcgHfjPF/nZsOkg7c0mV8hpMT/GvB4uhDvWXMIeQPsDgCzUGzT
# voi76YDpxDOxhgf8JuXWJzBDoLrmtThX01CE1TCCvH2sZD/+Hz3RDwl2MsvDSdX5
# rJDYVuR3bjaj2QfzZFmwfccTKqMAHlrz4B7ac8g9zyxlTpkTuJGtFnLBGasoOnn5
# NyYlf0xF9/bjVRo4Gzg2Yc7KR7yhTVNiuTGH5h4eB9ajm1OCShIyhrKqgOkc4smz
# 6obxO+HxKeJ9bYmPf6KLXVNLz8UaeARo0BatvJ82sLr2gqlFBdj1sYfqOf00Qm/3
# B4XGFPDK/H04kteZEZsBRc3VT2d/iVd7OTLpSH9yCORV3oIZQB/Qr4nD4YT/lWkh
# Vtw2v2s0TnRJubL/hFMIQa86rcaGMhNsJrhysLNNMeBhiMezU1s5zpusf54qlYu2
# v5sZ5zL0KvBDLHtL8F9gn6jOy3v7Jm0bbBHjrW5yQW7S36ALAt03QDpwW1JG1Hxu
# /FUXJbBO2AwwVG4Fre+ZQ5Od8ouwt59FpBxVOBGfN4vN2m3fZx1gqn52GvaiBz6o
# zorgIEjn+PhUXILhAV5Q/ZgCJ0u2+ldFGjcCAwEAAaOCAjUwggIxMA4GA1UdDwEB
# /wQEAwIBhjAQBgkrBgEEAYI3FQEEAwIBADAdBgNVHQ4EFgQU2UEpsA8PY2zvadf1
# zSmepEhqMOYwVAYDVR0gBE0wSzBJBgRVHSAAMEEwPwYIKwYBBQUHAgEWM2h0dHA6
# Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvRG9jcy9SZXBvc2l0b3J5Lmh0bTAZ
# BgkrBgEEAYI3FAIEDB4KAFMAdQBiAEMAQTAPBgNVHRMBAf8EBTADAQH/MB8GA1Ud
# IwQYMBaAFMh+0mqFKhvKGZgEByfPUBBPaKiiMIGEBgNVHR8EfTB7MHmgd6B1hnNo
# dHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NybC9NaWNyb3NvZnQlMjBJ
# ZGVudGl0eSUyMFZlcmlmaWNhdGlvbiUyMFJvb3QlMjBDZXJ0aWZpY2F0ZSUyMEF1
# dGhvcml0eSUyMDIwMjAuY3JsMIHDBggrBgEFBQcBAQSBtjCBszCBgQYIKwYBBQUH
# MAKGdWh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY2VydHMvTWljcm9z
# b2Z0JTIwSWRlbnRpdHklMjBWZXJpZmljYXRpb24lMjBSb290JTIwQ2VydGlmaWNh
# dGUlMjBBdXRob3JpdHklMjAyMDIwLmNydDAtBggrBgEFBQcwAYYhaHR0cDovL29u
# ZW9jc3AubWljcm9zb2Z0LmNvbS9vY3NwMA0GCSqGSIb3DQEBDAUAA4ICAQB/JSqe
# /tSr6t1mCttXI0y6XmyQ41uGWzl9xw+WYhvOL47BV09Dgfnm/tU4ieeZ7NAR5bgu
# orTCNr58HOcA1tcsHQqt0wJsdClsu8bpQD9e/al+lUgTUJEV80Xhco7xdgRrehby
# hUf4pkeAhBEjABvIUpD2LKPho5Z4DPCT5/0TlK02nlPwUbv9URREhVYCtsDM+31O
# FU3fDV8BmQXv5hT2RurVsJHZgP4y26dJDVF+3pcbtvh7R6NEDuYHYihfmE2HdQRq
# 5jRvLE1Eb59PYwISFCX2DaLZ+zpU4bX0I16ntKq4poGOFaaKtjIA1vRElItaOKcw
# tc04CBrXSfyL2Op6mvNIxTk4OaswIkTXbFL81ZKGD+24uMCwo/pLNhn7VHLfnxlM
# VzHQVL+bHa9KhTyzwdG/L6uderJQn0cGpLQMStUuNDArxW2wF16QGZ1NtBWgKA8K
# qv48M8HfFqNifN6+zt6J0GwzvU8g0rYGgTZR8zDEIJfeZxwWDHpSxB5FJ1VVU1LI
# AtB7o9PXbjXzGifaIMYTzU4YKt4vMNwwBmetQDHhdAtTPplOXrnI9SI6HeTtjDD3
# iUN/7ygbahmYOHk7VB7fwT4ze+ErCbMh6gHV1UuXPiLciloNxH6K4aMfZN1oLVk6
# YFeIJEokuPgNPa6EnTiOL60cPqfny+Fq8UiuZzGCFzAwghcsAgEBMHEwWjELMAkG
# A1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjErMCkGA1UE
# AxMiTWljcm9zb2Z0IElEIFZlcmlmaWVkIENTIEFPQyBDQSAwNAITMwAAG6tdXx33
# iGoMGwAAAAAbqzANBglghkgBZQMEAgEFAKBeMBAGCisGAQQBgjcCAQwxAjAAMBkG
# CSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMC8GCSqGSIb3DQEJBDEiBCBrhSvEy+3u
# x4hSObPus45aWB0raE8au8GFE82C8zkzXTANBgkqhkiG9w0BAQEFAASCAYAoM+T5
# KOAG87xJl9m/DasP4Xpi025tRndL4Q9y/F+PvAkmkGfA0ialvFCuna24G5gxMjR5
# NEXAabrCuqsZ94BFl2qVSP+WF+l6wI2k1erdRJkPiBxTUwRu+mHpfZAKXU5VdPB2
# ++SSZ3s9AOcNz5sj3idG9xVLf60R5KWMLr6Yn7850xnpDSoh1EeGfxgW0fRQCZ4E
# FLXfQgc65LdFT1KPn32DYzOGXpuIS12sIKbGoHr7Ffi/y7rIW84x9yKWzho8C8Bv
# yVw0Ui+9f4hkMYLGxE7mHHiJR2C1NJ+qhIPWklBYoYStHquSK/9gIIw4udAEduMw
# 4LIF7RrK9rMuCmYT4RhXhu/0l91Y4XI9H8qIom8qQ0dQJvpLwD96JCuM9VxDspN1
# M7G4+u7dgfnHKLowj/Rdk8R+9205ATkICVrZ55aULPxoEyUTQyAYafvjZJGgwiz4
# 9PbOUonR3W/MSCzx8ICr6lZyM6Qb2HN2n1SzKB6Ycj/De5PILfnkBB5GpUmhghSw
# MIIUrAYKKwYBBAGCNwMDATGCFJwwghSYBgkqhkiG9w0BBwKgghSJMIIUhQIBAzEP
# MA0GCWCGSAFlAwQCAQUAMIIBaAYLKoZIhvcNAQkQAQSgggFXBIIBUzCCAU8CAQEG
# CisGAQQBhFkKAwEwMTANBglghkgBZQMEAgEFAAQgtAURRp5op2Yj8oaVrHahtWbs
# 58A8rb/PjaVlUPL+kkoCBmnGaBMMqhgRMjAyNjA0MTYxOTI1MjcuMlowBIACAfSg
# gemkgeYwgeMxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYD
# VQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xLTAr
# BgNVBAsTJE1pY3Jvc29mdCBJcmVsYW5kIE9wZXJhdGlvbnMgTGltaXRlZDEnMCUG
# A1UECxMeblNoaWVsZCBUU1MgRVNOOjdCMUEtMDVFMC1EOTQ3MTUwMwYDVQQDEyxN
# aWNyb3NvZnQgUHVibGljIFJTQSBUaW1lIFN0YW1waW5nIEF1dGhvcml0eaCCDykw
# ggeCMIIFaqADAgECAhMzAAAABeXPD/9mLsmHAAAAAAAFMA0GCSqGSIb3DQEBDAUA
# MHcxCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24x
# SDBGBgNVBAMTP01pY3Jvc29mdCBJZGVudGl0eSBWZXJpZmljYXRpb24gUm9vdCBD
# ZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAyMDAeFw0yMDExMTkyMDMyMzFaFw0zNTEx
# MTkyMDQyMzFaMGExCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29y
# cG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQdWJsaWMgUlNBIFRpbWVzdGFt
# cGluZyBDQSAyMDIwMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAnnzn
# UmP94MWfBX1jtQYioxwe1+eXM9ETBb1lRkd3kcFdcG9/sqtDlwxKoVIcaqDb+omF
# io5DHC4RBcbyQHjXCwMk/l3TOYtgoBjxnG/eViS4sOx8y4gSq8Zg49REAf5huXhI
# kQRKe3Qxs8Sgp02KHAznEa/Ssah8nWo5hJM1xznkRsFPu6rfDHeZeG1Wa1wISvlk
# pOQooTULFm809Z0ZYlQ8Lp7i5F9YciFlyAKwn6yjN/kR4fkquUWfGmMopNq/B8U/
# pdoZkZZQbxNlqJOiBGgCWpx69uKqKhTPVi3gVErnc/qi+dR8A2MiAz0kN0nh7SqI
# NGbmw5OIRC0EsZ31WF3Uxp3GgZwetEKxLms73KG/Z+MkeuaVDQQheangOEMGJ4pQ
# ZH55ngI0Tdy1bi69INBV5Kn2HVJo9XxRYR/JPGAaM6xGl57Ei95HUw9NV/uC3yFj
# rhc087qLJQawSC3xzY/EXzsT4I7sDbxOmM2rl4uKK6eEpurRduOQ2hTkmG1hSuWY
# BunFGNv21Kt4N20AKmbeuSnGnsBCd2cjRKG79+TX+sTehawOoxfeOO/jR7wo3liw
# kGdzPJYHgnJ54UxbckF914AqHOiEV7xTnD1a69w/UTxwjEugpIPMIIE67SFZ2PMo
# 27xjlLAHWW3l1CEAFjLNHd3EQ79PUr8FUXetXr0CAwEAAaOCAhswggIXMA4GA1Ud
# DwEB/wQEAwIBhjAQBgkrBgEEAYI3FQEEAwIBADAdBgNVHQ4EFgQUa2koOjUvSGNA
# z3vYr0npPtk92yEwVAYDVR0gBE0wSzBJBgRVHSAAMEEwPwYIKwYBBQUHAgEWM2h0
# dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvRG9jcy9SZXBvc2l0b3J5Lmh0
# bTATBgNVHSUEDDAKBggrBgEFBQcDCDAZBgkrBgEEAYI3FAIEDB4KAFMAdQBiAEMA
# QTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdIwQYMBaAFMh+0mqFKhvKGZgEByfPUBBP
# aKiiMIGEBgNVHR8EfTB7MHmgd6B1hnNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v
# cGtpb3BzL2NybC9NaWNyb3NvZnQlMjBJZGVudGl0eSUyMFZlcmlmaWNhdGlvbiUy
# MFJvb3QlMjBDZXJ0aWZpY2F0ZSUyMEF1dGhvcml0eSUyMDIwMjAuY3JsMIGUBggr
# BgEFBQcBAQSBhzCBhDCBgQYIKwYBBQUHMAKGdWh0dHA6Ly93d3cubWljcm9zb2Z0
# LmNvbS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0JTIwSWRlbnRpdHklMjBWZXJpZmlj
# YXRpb24lMjBSb290JTIwQ2VydGlmaWNhdGUlMjBBdXRob3JpdHklMjAyMDIwLmNy
# dDANBgkqhkiG9w0BAQwFAAOCAgEAX4h2x35ttVoVdedMeGj6TuHYRJklFaW4sTQ5
# r+k77iB79cSLNe+GzRjv4pVjJviceW6AF6ycWoEYR0LYhaa0ozJLU5Yi+LCmcrdo
# vkl53DNt4EXs87KDogYb9eGEndSpZ5ZM74LNvVzY0/nPISHz0Xva71QjD4h+8z2X
# MOZzY7YQ0Psw+etyNZ1CesufU211rLslLKsO8F2aBs2cIo1k+aHOhrw9xw6JCWON
# NboZ497mwYW5EfN0W3zL5s3ad4Xtm7yFM7Ujrhc0aqy3xL7D5FR2J7x9cLWMq7eb
# 0oYioXhqV2tgFqbKHeDick+P8tHYIFovIP7YG4ZkJWag1H91KlELGWi3SLv10o4K
# Gag42pswjybTi4toQcC/irAodDW8HNtX+cbz0sMptFJK+KObAnDFHEsukxD+7jFf
# EV9Hh/+CSxKRsmnuiovCWIOb+H7DRon9TlxydiFhvu88o0w35JkNbJxTk4MhF/Kg
# aXn0GxdH8elEa2Imq45gaa8D+mTm8LWVydt4ytxYP/bqjN49D9NZ81coE6aQWm88
# TwIf4R4YZbOpMKN0CyejaPNN41LGXHeCUMYmBx3PkP8ADHD1J2Cr/6tjuOOCztfp
# +o9Nc+ZoIAkpUcA/X2gSMkgHAPUvIdtoSAHEUKiBhI6JQivRepyvWcl+JYbYbBh7
# pmgAXVswggefMIIFh6ADAgECAhMzAAAAWXzacemNXvXAAAAAAABZMA0GCSqGSIb3
# DQEBDAUAMGExCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9y
# YXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQdWJsaWMgUlNBIFRpbWVzdGFtcGlu
# ZyBDQSAyMDIwMB4XDTI2MDEwODE4NTkwMVoXDTI3MDEwNzE4NTkwMVowgeMxCzAJ
# BgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25k
# MR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xLTArBgNVBAsTJE1pY3Jv
# c29mdCBJcmVsYW5kIE9wZXJhdGlvbnMgTGltaXRlZDEnMCUGA1UECxMeblNoaWVs
# ZCBUU1MgRVNOOjdCMUEtMDVFMC1EOTQ3MTUwMwYDVQQDEyxNaWNyb3NvZnQgUHVi
# bGljIFJTQSBUaW1lIFN0YW1waW5nIEF1dGhvcml0eTCCAiIwDQYJKoZIhvcNAQEB
# BQADggIPADCCAgoCggIBAKYu5/40eEX+hT+5jFa146bid3dA4LnXYntvkP3CGw4L
# GARFhnvLMSJ/VtsubzDaeFnm7yb2KSM70WmHQprdCVqpvUH7l0uB4jNw7urLoAR9
# kKHLE0VlMlDStDSxUBI3qwsdrjvdmvV0k+9/njuDEiSlzJTf7Dowd1K3bO4beRya
# FhR+Y8tymECOqlOAffYrG2wZdVM51+QSBSe+PEykr8C6OnnqSipuF8fZvCb6/huk
# 0Zm6ZwsaixSHIAT2IEGvS7c63Im8jV3a8R0K6i2yiw0NNlnTSpwy/Zfv7iwsLBwh
# fbjBTn+XOl6mPzDXQQ3V+SRP9xXbGKOsBTxzGid7aKAHw3o4Ahl9UGWLH9kNP3VU
# okE6JYkjlfpuUGZ6gQyqDewfxD4VoYIlopt4HZ0xQvqajuJx+cr8LR/IZ56gLLmw
# yMzde5+vtjBoilry/gSZwVGwgkvkIgpKPBQHGsSB0y3szr7Y7wEb6v0yZal1XUvW
# nnz3inTaSWsCFrLPVwVmXy3ncY5/d25VpOkht+m697GWNbvsNOhAOHRaftE9j/hh
# koM6RsyJfBLnhqMcA/wcavf5oj5NeyRQdGZeLKcls9csKS3sBUzPidxx2iiNH9CP
# aDq/bLJEOXasYohXMnRinu+fUk81s8VO7DQSF6ffn5oqSHoV8lf1Ax6u+kdShb8B
# AgMBAAGjggHLMIIBxzAdBgNVHQ4EFgQUj5bnC18D0vlnSRhCOiODGGuXNnYwHwYD
# VR0jBBgwFoAUa2koOjUvSGNAz3vYr0npPtk92yEwbAYDVR0fBGUwYzBhoF+gXYZb
# aHR0cDovL3d3dy5taWNyb3NvZnQuY29tL3BraW9wcy9jcmwvTWljcm9zb2Z0JTIw
# UHVibGljJTIwUlNBJTIwVGltZXN0YW1waW5nJTIwQ0ElMjAyMDIwLmNybDB5Bggr
# BgEFBQcBAQRtMGswaQYIKwYBBQUHMAKGXWh0dHA6Ly93d3cubWljcm9zb2Z0LmNv
# bS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0JTIwUHVibGljJTIwUlNBJTIwVGltZXN0
# YW1waW5nJTIwQ0ElMjAyMDIwLmNydDAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQM
# MAoGCCsGAQUFBwMIMA4GA1UdDwEB/wQEAwIHgDBmBgNVHSAEXzBdMFEGDCsGAQQB
# gjdMg30BATBBMD8GCCsGAQUFBwIBFjNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v
# cGtpb3BzL0RvY3MvUmVwb3NpdG9yeS5odG0wCAYGZ4EMAQQCMA0GCSqGSIb3DQEB
# DAUAA4ICAQBEMhzC/ZcjpG/zURE7z2Yp5vrUxUjsE5Xa3t/2RGvESwvbmsk3bLHh
# SFAajgo2XQ8xoGDP3sUhKCLPeICSbkVv6V8sSp8fJ8Jos6yrawf2YVis8tcV+OO7
# U9S6JGPQzpmPncfzQc4ne1fqZ4+HiKabIDEoFdddQT2Egkk9fzxCY/EZ52avJ27d
# SfrI/IDmyn9V10O3iQpg2F+C9vNTrk7nVgoDoHa9+Q3pYr0IHGnSmt5irgGT436z
# o5WnXP8FxMhswH1aiyiSZiVzhor10C9C52cP3C8/PEoMKUXstLjoPO0TMkeW/1Fr
# 186KXD45QRgBo0xImgtWTdzWFnlD+p7+iDBIuSrNcRXDRYuq/aYZaDhWSI0SYdPI
# WVh5XvXuWA31a8oQ0SO+oPa3Nk80k0864wiiyJ1KsbSnaaefg9vspeghrpY8ljCw
# xfCUtx5HQRNgAJOI8IKACK4d014Mk0hlRO0lQVRHegqIg29K6Xqkc360W2ZJGUcs
# tlKokkVj6KAHjGyrLRPzepYfiZUJq4gXyxbpvKb1XJ2FN2682aUoNXo9RyRK1ch0
# f66k6+yj88kzvuC7+vJWtNDs/UpIM6Hhm0kU64JUJ7MMEQcAc7kpft7Gm7YeRK+o
# KgqUgYXCfmzbX8nJXJZnPa8ADWVsIqsuNAxCI0CZXkULofqo5Be6zzGCA9QwggPQ
# AgEBMHgwYTELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3Jh
# dGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFB1YmxpYyBSU0EgVGltZXN0YW1waW5n
# IENBIDIwMjACEzMAAABZfNpx6Y1e9cAAAAAAAFkwDQYJYIZIAWUDBAIBBQCgggEt
# MBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAvBgkqhkiG9w0BCQQxIgQgiuFm
# YaC2y2Oj582+yLxyHdQSHNai42bmYbbfegjNgDYwgd0GCyqGSIb3DQEJEAIvMYHN
# MIHKMIHHMIGgBCDLRbqx24bpscXEJ+Hjj9xrcUVw7R8OyyMfSB2YGK3+vDB8MGWk
# YzBhMQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9u
# MTIwMAYDVQQDEylNaWNyb3NvZnQgUHVibGljIFJTQSBUaW1lc3RhbXBpbmcgQ0Eg
# MjAyMAITMwAAAFl82nHpjV71wAAAAAAAWTAiBCC4MVp36pADFI9fgPVll70Lr17W
# hj5HqbYhCWHQzL8ptjANBgkqhkiG9w0BAQsFAASCAgCY53u9cXbBnvxbiAjLBCq1
# TsM4AFwCXtbklq05Ab4FreTAPEyaPB0MajzKlxS/StO8R0PgkLtyfEh4htNIw1wr
# ldsJcVLrBAd5+DMUTdDA/496N48O7FGZxQNPJWOumtIkJl+FLLLJnqwiYgA8Pw5L
# N94FPywNhlT0fUcN9ASVnq0QXun3QEIuTOkGgedBguOqk+vu/ETKFfm0MmaCdBGB
# hYJx1+kDQd+kyy0hRPB+4t1Dq4JFy6YDJyiBENG4aBr0x34mxoleMs6FWR1IZvt2
# 2JfaVxZNs6oPL16tUh5oFQXt5T2Rk1amAuLzcXkcQs3xkcpXo4RwJ+OvNfrHaa8N
# XjKs0zd0h8zDOhU0p/oaTw5VpENnySsWPCptGjDZwVSGG+vymTR9Di1rfnft2ETX
# vsegBo9GDUGrnEx35t19CCOd5QzU/7+8R+gCRYNH0BZ3OzH1idVX9SGEunWJJxH5
# RLmFZZQfWDMqRUmVocgF2Xpo2JdiidmFyK6Xi7ZVmUu7mC2LQyUaEx3qM5x+vVz8
# dQjUWCBXYYyTRpdYJlE3npJXztcpLtnuTGKYc+2qG/lIemXbmS/M51WfRhA8OIIe
# QRR9WPE2O/cYbuVFCM+EVpL0PQ/AmZQJbpx+rMOnv1svc0V7qduTwFJ2NU+7UyzI
# v5UA4f4fIWkR2nDmxWpuog==
# SIG # End signature block
