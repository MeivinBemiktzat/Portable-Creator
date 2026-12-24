# Starts portable folders that were made on another computer. Nothing is installed or prepared here.
New-Item -Force -ItemType Directory out-logs, 'D:\my usb' | Out-Null
Get-ChildItem zips -Recurse -Filter *.zip | % { tar -xf $_.FullName -C 'D:\my usb' }
function Snap { @(Get-ChildItem 'C:\', 'C:\Program Files', 'C:\Program Files (x86)', $env:APPDATA, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\CrashDumps", $env:ProgramData -EA 0 | % FullName) + @(Get-ChildItem HKCU:\Software, HKLM:\Software, HKLM:\Software\WOW6432Node -Name -EA 0) }
$b = Snap; $fail = 0; $log = 'out-logs\zz-other-computer.txt'
"$((Get-CimInstance Win32_OperatingSystem).Caption)" | Set-Content $log
foreach ($d in Get-ChildItem 'D:\my usb' -Directory) {
  $o = "$env:TEMP\v-$([guid]::NewGuid().ToString('N')).txt"
  $p = Start-Process "$($d.FullName)\Runtime\pc32.exe" "/verify 40 `"$o`"" -PassThru; $null = $p.WaitForExit(70000)
  $r = @(Get-Content $o -EA 0); if (-not ($r -match '^class')) { $fail++ }
  "$($d.Name): $($r -join ' | ' -replace "`t", '=')" | Add-Content $log
}
"changes on this computer: " + ((Compare-Object $b (Snap)).InputObject -join '; ') | Add-Content $log
Get-Content $log; exit $fail
