# Check-UEFISecureBootVariables

Wrapper script for [cjee21/Check-UEFISecureBootVariables](https://github.com/cjee21/Check-UEFISecureBootVariables) that outputs UEFI Secure Boot variable status as a PowerShell object, suitable for use with PDQ Deploy/Inventory.

## Output

Returns a `PSCustomObject` with the following properties:

| Property | Values |
|---|---|
| `UEFI DB - Microsoft Corporation UEFI CA 2011` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI DB - Microsoft Option ROM UEFI CA 2023` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI DB - Microsoft UEFI CA 2023` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI DB - Microsoft Windows Production PCA 2011` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI DB - Windows UEFI CA 2023` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI DBX - Reference Date` | Date of the reference DBX update file / `error: <detail>` |
| `UEFI DBX - Reference Version` | Version of the reference DBX update file / `error: <detail>` |
| `UEFI DBX - Update Status` | `SUCCESS: N successes detected` / `FAIL: ...` / `error: <detail>` |
| `UEFI DBX - Windows Bootmgr SVN` | Version number / `None` / `error` / `error: <detail>` |
| `UEFI DBX - Windows cdboot SVN` | Version number / `None` / `error` / `error: <detail>` |
| `UEFI DBX - Windows wdsmgfw SVN` | Version number / `None` / `error` / `error: <detail>` |
| `UEFI KEK - Microsoft Corporation KEK 2K CA 2023` | `exists` / `missing` / `error` / `error: <detail>` |
| `UEFI KEK - Microsoft Corporation KEK CA 2011` | `exists` / `missing` / `error` / `error: <detail>` |

`error: <detail>` appears on all properties when the script exits early (e.g. `error: insufficient permissions`, `error: missing deps: ...`).

Example output:

```
UEFI DB - Microsoft Corporation UEFI CA 2011    : exists
UEFI DB - Microsoft Option ROM UEFI CA 2023     : exists
UEFI DB - Microsoft UEFI CA 2023                : exists
UEFI DB - Microsoft Windows Production PCA 2011 : exists
UEFI DB - Windows UEFI CA 2023                  : exists
UEFI DBX - Reference Date                       : 2025-10-14
UEFI DBX - Reference Version                    : v1.6.0
UEFI DBX - Update Status                        : SUCCESS: 431 successes detected
UEFI DBX - Windows Bootmgr SVN                  : None
UEFI DBX - Windows cdboot SVN                   : None
UEFI DBX - Windows wdsmgfw SVN                  : None
UEFI KEK - Microsoft Corporation KEK 2K CA 2023 : exists
UEFI KEK - Microsoft Corporation KEK CA 2011    : exists
```

With `-ReportOthers` (HP example):

```
UEFI DB - HP UEFI Secure Boot DB 2017           : exists
UEFI KEK - HP UEFI Secure Boot KEK 2017         : exists
```

## Usage

```powershell
# Basic usage
.\Get-UEFISecureBootStatus.ps1

# Include vendor-specific certificates (e.g. HP, Dell)
.\Get-UEFISecureBootStatus.ps1 -ReportOthers
```

Requires administrator privileges.

## Installation

1. Copy `Get-UEFISecureBootStatus.ps1` to your target folder.
2. Download the original script package from [cjee21/Check-UEFISecureBootVariables](https://github.com/cjee21/Check-UEFISecureBootVariables) and extract it into a subfolder named `Check-UEFISecureBootVariables` alongside the script.

Expected folder structure:

```
<target folder>/
├── Get-UEFISecureBootStatus.ps1
└── Check-UEFISecureBootVariables/
    ├── ps/
    ├── dbx_bin/
    ├── dbx_info/
    └── ...
```
