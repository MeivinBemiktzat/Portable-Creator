# Short check on real Windows: capture a few installers, start the result, look for leaks.
$ErrorActionPreference = 'Continue'
New-Item -Force -ItemType Directory out-logs, C:\t | Out-Null
$sets = @(
  @{ n='npp32'; u='https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.Installer.exe'; a='/S'; e='ProgramFilesX86\Notepad++\notepad++.exe' },
  @{ n='npp64'; u='https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.Installer.x64.exe'; a='/S'; e='ProgramFiles\Notepad++\notepad++.exe' },
  @{ n='winmerge'; u='https://github.com/WinMerge/winmerge/releases/download/v2.16.44/WinMerge-2.16.44-x64-Setup.exe'; a='/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'; e='ProgramFiles\WinMerge\WinMergeU.exe' }
)
function Snap { @(Get-ChildItem 'C:\Program Files','C:\Program Files (x86)',$env:APPDATA,$env:LOCALAPPDATA,$env:ProgramData -Name -EA 0) + @(Get-ChildItem HKCU:\Software,HKLM:\Software,HKLM:\Software\WOW6432Node -Name -EA 0) }
foreach ($s in $sets) {
  $log = "out-logs\$($s.n).txt"; $r = "C:\t\$($s.n)"
  Invoke-WebRequest $s.u -OutFile "C:\t\$($s.n).exe"
  New-Item -Force -ItemType Directory "$r\Runtime" | Out-Null; Copy-Item build\pc* "$r\Runtime"
  $b = Snap; $t = Get-Date
  $p = Start-Process "$r\Runtime\pc32.exe" "/capture `"C:\t\$($s.n).exe`" $($s.a)" -PassThru
  if (-not $p.WaitForExit(90000)) { "TIMEOUT capture" | Add-Content $log; Get-Process | ? { $_.StartTime -gt $t } | Out-String | Add-Content $log; $p.Kill() }
  "capture rc=$($p.ExitCode) sec=$([int]((Get-Date)-$t).TotalSeconds)" | Add-Content $log
  "leaks: " + ((Compare-Object $b (Snap)).InputObject -join '; ') | Add-Content $log
  Get-Content "$r\Data\capture.log" -EA 0 | Group-Object | % { "$($_.Count) $($_.Name)" } | Add-Content $log
  Get-ChildItem "$r\Files" -Recurse -File -Name -EA 0 | Select-Object -First 60 | Add-Content $log
  "[App]`r`nExe=Files\$($s.e)`r`nLevel=3`r`nProfile=$env:USERPROFILE" | Set-Content "$r\Runtime\app.ini" -Encoding ascii
  $p = Start-Process "$r\Runtime\pc32.exe" "/verify 25 `"C:\t\$($s.n)-v.txt`"" -PassThru
  if (-not $p.WaitForExit(60000)) { "TIMEOUT verify" | Add-Content $log; $p.Kill() }
  "--- verify rc=$($p.ExitCode)" | Add-Content $log; Get-Content "C:\t\$($s.n)-v.txt" -EA 0 | Add-Content $log
  "leaks: " + ((Compare-Object $b (Snap)).InputObject -join '; ') | Add-Content $log
  Get-Content "$r\Data\verify.log" -EA 0 | ? { $_ -notmatch 'WINDOWS\\S' } | Select-Object -First 60 | Add-Content $log
  Get-ChildItem "$r\Files\AppData","$r\Files\LocalAppData" -Recurse -Name -EA 0 | Select-Object -First 30 | Add-Content $log
}
Get-Content out-logs\*.txt
