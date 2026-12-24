# Short check on real Windows: converts a few installers with the finished program and records what happened.
param([string]$Set = 'nsis')
$ErrorActionPreference = 'Continue'
New-Item -Force -ItemType Directory out-logs, C:\t\out | Out-Null
$gh = 'https://github.com'
$all = @{
  inno = @(@('winmerge.exe', "$gh/WinMerge/winmerge/releases/download/v2.16.44/WinMerge-2.16.44-x64-Setup.exe"), @('audacity.exe', "$gh/audacity/audacity/releases/download/Audacity-3.7.0/audacity-win-3.7.0-64bit.exe"))
  nsis = @(@('npp32.exe', "$gh/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.Installer.exe"), @('npp64.exe', "$gh/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.Installer.x64.exe"))
  msi  = @(@('7z.msi', "$gh/ip7z/7zip/releases/download/25.01/7z2501-x64.msi"), @('keepassxc.msi', "$gh/keepassxreboot/keepassxc/releases/download/2.7.9/KeePassXC-2.7.9-Win64.msi"))
  net  = @(@('handbrake.exe', "$gh/HandBrake/HandBrake/releases/download/1.8.2/HandBrake-1.8.2-x86_64-Win_GUI.exe"), @('sharex.exe', "$gh/ShareX/ShareX/releases/download/v16.1.0/ShareX-16.1.0-setup.exe"))
}
function Snap { @(Get-ChildItem 'C:\', 'C:\Program Files', 'C:\Program Files (x86)', $env:APPDATA, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\CrashDumps", $env:ProgramData -EA 0 | % FullName) + @(Get-ChildItem HKCU:\Software, HKLM:\Software, HKLM:\Software\WOW6432Node -Name -EA 0) }
function Shot($name) {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $i = New-Object Drawing.Bitmap $b.Width, $b.Height
  [Drawing.Graphics]::FromImage($i).CopyFromScreen(0, 0, 0, 0, $i.Size); $i.Save("$PWD\out-logs\$name.png")
}
$exe = "$PWD\dist\PortableCreator.exe"; $bad = 0
foreach ($i in $all[$Set]) {
  $n = $i[0]; $f = "C:\t\$n"; $log = "out-logs\$n.txt"
  Invoke-WebRequest $i[1] -OutFile $f
  if (-not (Test-Path $f)) { "download failed" | Set-Content $log; continue }
  $b = Snap; $t = Get-Date
  $p = Start-Process $exe "--convert $f --out C:\t\out --report C:\t\$n.report" -PassThru; $null = $p.Handle
  for ($k = 0; $k -lt 6 -and -not $p.WaitForExit(9000); $k++) { if ($n -like 'aud*' -or $n -like 'sharex*') { Shot "$n-$k" } }
  if (-not $p.WaitForExit(150000)) { "TIMEOUT" | Set-Content $log; Shot "$n-timeout"; Get-Process | ? { $_.StartTime -gt $t } | Out-String | Add-Content $log; $p.Kill() }
  Get-Content "C:\t\$n.report" -EA 0 | Add-Content $log
  "ci: exit=$($p.ExitCode); changes on the computer: " + ((Compare-Object $b (Snap)).InputObject -join '; ') | Add-Content $log
  if ($p.ExitCode -eq 2 -or $p.ExitCode -eq $null) { $bad++ }
}
if ($Set -eq 'nsis') {   # the finished launcher, started the way a person would, and the window itself
  $l = Get-ChildItem C:\t\out -Directory | Select-Object -First 1; $e = Get-ChildItem $l.FullName -Filter *.exe | Select-Object -First 1
  if ($e) { $p = Start-Process $e.FullName -PassThru; Start-Sleep 6; Shot 'launcher'; Get-Process notepad* -EA 0 | % { $_.CloseMainWindow() } | Out-Null; $done = $p.WaitForExit(20000); "launcher ended with the program: $done" | Set-Content out-logs\launcher.txt }
  $p = Start-Process $exe C:\t\npp64.exe -PassThru; Start-Sleep 4; Shot 'window'; $p.CloseMainWindow() | Out-Null
}
$dmp = Get-ChildItem "$env:LOCALAPPDATA\CrashDumps\*.dmp" -EA 0
$cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe'
foreach ($d in $dmp) { "== $($d.Name)" | Add-Content out-logs\crash-$Set.log; if (Test-Path $cdb) { & $cdb -z $d.FullName -c '.lastevent;r;kb 40;lm;q' 2>&1 | Out-String | Add-Content out-logs\crash-$Set.log } else { 'no debugger' | Add-Content out-logs\crash-$Set.log } }
Get-Content out-logs\*.txt
exit $bad
