# Starts portable folders that were made on another computer. Nothing is installed or prepared here.
New-Item -Force -ItemType Directory out-logs, 'D:\unpack' | Out-Null
Get-ChildItem zips -Recurse -Filter *.zip | % { tar -xf $_.FullName -C 'D:\unpack' }      # tar cannot write to a Hebrew path, so rename afterwards
Rename-Item 'D:\unpack' 'התוכנות שלי'
# a removable disk has no permissions of its own
icacls 'D:\התוכנות שלי' /grant '*S-1-5-32-545:(OI)(CI)M' /T /Q | Out-Null
function Snap { @(Get-ChildItem 'C:\', 'C:\Program Files', 'C:\Program Files (x86)', $env:APPDATA, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\CrashDumps", $env:ProgramData -EA 0 | % FullName) + @(Get-ChildItem HKCU:\Software, HKLM:\Software, HKLM:\Software\WOW6432Node -Name -EA 0) }
$b = Snap; $fail = 0; $log = 'out-logs\zz-other-computer.txt'
"$((Get-CimInstance Win32_OperatingSystem).Caption)" | Set-Content $log
function Shot($name) {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing; $s = [Windows.Forms.Screen]::PrimaryScreen.Bounds
  $i = New-Object Drawing.Bitmap $s.Width, $s.Height; [Drawing.Graphics]::FromImage($i).CopyFromScreen(0, 0, 0, 0, $i.Size); $i.Save("$PWD\out-logs\$name.png")
}
$k = 0
# JabRef did not start from a Hebrew folder on English Windows, so it is checked from an English one
Move-Item 'D:\התוכנות שלי\JabRef Portable' 'D:\' -EA 0
$jobs = foreach ($d in @(Get-ChildItem 'D:\התוכנות שלי' -Directory) + @(Get-Item 'D:\JabRef Portable' -EA 0)) {
  if ($d.Name -like '*(2)') { while (Get-Process pc32 -EA 0) { Start-Sleep 1 } }   # the same program is still open
  $o = "$env:TEMP\v-$([guid]::NewGuid().ToString('N')).txt"
  $p = Start-Process "$($d.FullName)\Runtime\pc32.exe" "/verify 40 `"$o`"" -PassThru; $null = $p.Handle
  @{ n = $d.Name; o = $o; p = $p }; Start-Sleep 6; Shot "other-$k"; $k++; if (@(Get-Process pc32 -EA 0).Count -ge 3) { $null = $p.WaitForExit(70000) }
}
if (-not $jobs) { 'no portable programs arrived' | Add-Content $log; $fail++ }
foreach ($j in $jobs) {
  $null = $j.p.WaitForExit(70000); $r = @(Get-Content $j.o -EA 0); if (-not ($r -match '^class') -or ($r -match '^(window|dialog)\t.*\berror\b')) { $fail++ }
  "$($j.n): $($r -join ' | ' -replace "`t", '=')" | Add-Content $log
}
$new = (Compare-Object $b (Snap)).InputObject
"changes on this computer: " + ($new -join '; ') | Add-Content $log
Get-Content $log; if ($new) { $fail++ }; exit $fail
