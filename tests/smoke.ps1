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
  more1 = @(@('atom.exe', "$gh/atom/atom/releases/download/v1.60.0/AtomSetup-x64.exe"), @('jabref.msi', "$gh/JabRef/jabref/releases/download/v5.15/JabRef-5.15.msi"))
  more2 = @(@('greenshot.exe', "$gh/greenshot/greenshot/releases/download/Greenshot-RELEASE-1.2.10.6/Greenshot-INSTALLER-1.2.10.6-RELEASE.exe"), @('nnext.exe', "$gh/dail8859/NotepadNext/releases/download/v0.9/NotepadNext-v0.9-Installer.exe"))
  more4 = @(@('python.exe', 'https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe'), @('vlc-setup.exe', 'https://download.videolan.org/pub/videolan/vlc/3.0.21/win64/vlc-3.0.21-win64.exe'))
  more5 = @(@('vscode.exe', 'https://update.code.visualstudio.com/1.95.3/win32-x64-user/stable'), @('libre.msi', 'https://downloadarchive.documentfoundation.org/libreoffice/old/24.8.3.2/win/x86_64/LibreOffice_24.8.3.2_Win_x86-64.msi'))
  more6 = @(@('firefox.exe', 'https://ftp.mozilla.org/pub/firefox/releases/128.5.0esr/win64/en-US/Firefox%20Setup%20128.5.0esr.exe'), @('gimp.exe', 'https://download.gimp.org/gimp/v2.10/windows/gimp-2.10.38-setup.exe'))
  more3 = @(@('obsidian.exe', "$gh/obsidianmd/obsidian-releases/releases/download/v1.7.7/Obsidian-1.7.7.exe"), @('pwsh.msi', "$gh/PowerShell/PowerShell/releases/download/v7.4.6/PowerShell-7.4.6-win-x64.msi"))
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
  (Compare-Object $b (Snap)).InputObject | ? { $_ -like 'C:*' } | % { Get-ChildItem $_ -Recurse -File -EA 0 | Select-Object -First 12 -Expand FullName } | % { "left: $_" } | Add-Content $log
  if ($p.ExitCode -eq 2 -or $p.ExitCode -eq $null) { $bad++ }
}
if ($Set -eq 'nsis') {   # the finished launcher, started the way a person would, and the window itself
  $l = Get-ChildItem C:\t\out -Directory | Select-Object -First 1; $e = Get-ChildItem $l.FullName -Filter *.exe | Select-Object -First 1
  if ($e) { $p = Start-Process $e.FullName -PassThru; Start-Sleep 6; Shot 'launcher'; Get-Process notepad* -EA 0 | % { $_.CloseMainWindow() } | Out-Null; $done = $p.WaitForExit(20000); "launcher ended with the program: $done" | Set-Content out-logs\launcher.txt }
  $p = Start-Process $exe C:\t\npp64.exe -PassThru; Start-Sleep 4; Shot 'window'; $p.CloseMainWindow() | Out-Null
}
if ($Set -eq 'more5') {   # LibreOffice shows another window first: does the program itself open?
  $e = Get-ChildItem 'C:\t\out\LibreOffice Portable' -Filter *.exe -EA 0 | Select-Object -First 1
  if ($e) { $null = Start-Process $e.FullName -PassThru
    foreach ($k in 1..5) { Start-Sleep 12; Shot "office-$k"; Get-Process soffice*, updater* -EA 0 | % { "$k $($_.Name) $($_.MainWindowTitle)" } | Add-Content out-logs\office.txt }
    Get-Process soffice*, updater* -EA 0 | Stop-Process -Force; Start-Sleep 3 }
}
foreach ($d in Get-ChildItem C:\t\out -Directory) {   # settings kept in the private registry
  $null = reg load HKU\PCT "$($d.FullName)\Data\registry.dat" 2>&1
  "$($d.Name): " + ((Get-ChildItem Registry::HKU\PCT\HKCU\Software, Registry::HKU\PCT\HKLM\Software -Name -EA 0) -join ', ') | Add-Content out-logs\registry-$Set.log
  [gc]::Collect(); $null = reg unload HKU\PCT 2>&1
}
if (Get-ChildItem C:\t\out) { tar -a -cf C:\t\out.zip -C C:\t\out . }
$dmp = Get-ChildItem "$env:LOCALAPPDATA\CrashDumps\*.dmp" -EA 0
$cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe'
foreach ($d in $dmp) { "== $($d.Name)" | Add-Content out-logs\crash-$Set.log; if (Test-Path $cdb) { & $cdb -z $d.FullName -c '.lastevent;r;kb 40;lm;q' 2>&1 | Out-String | Add-Content out-logs\crash-$Set.log } else { 'no debugger' | Add-Content out-logs\crash-$Set.log } }
Get-Content out-logs\*.txt
exit $bad
