#Requires -Version 5.1
<#
.SYNOPSIS  Dashboard window: what is left to fix on this PC, what is running, and what is done. "Apply all" or "Apply
           selected" runs Backup-State.ps1, then Set-Hardening.ps1 / Update-Apps.ps1 one item at a time, after you
           confirm the list. Manual fixes show their steps (Runbook.ps1) and you mark their progress. Needs admin.
.EXAMPLE   .\Show-Dashboard.ps1
.EXAMPLE   .\Show-Dashboard.ps1 -SelfTest     # checks the dashboard with made-up data; changes nothing on the PC
#>
[CmdletBinding()]
param([string]$OutDir, [switch]$SelfTest)
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $SelfTest) { throw 'Run elevated (Start > PowerShell > Run as administrator).' }
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') { throw 'Run it in Windows PowerShell (powershell.exe), without -MTA.' }
if ($SelfTest) { $OutDir = Join-Path $env:TEMP "pss-dash-$([guid]::NewGuid().ToString('N'))" }
elseif (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }
$OutDir = (New-Item -ItemType Directory -Path $OutDir -Force).FullName
. (Join-Path $PSScriptRoot 'Runbook.ps1') -OutDir $OutDir
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$stateFile = Join-Path $OutDir 'dashboard-state.json'
$logFile   = Join-Path $OutDir "dashboard-$(Get-Date -Format 'yyyy-MM-dd').log"
# never part of "Apply all": they change how the PC is used, or need something closed first (TRIAGE.md)
$YourCall  = @{
    RdpOff = 'Nobody can connect to this PC with Remote Desktop any more.'
    UacAlwaysNotify = 'Windows asks more often, mainly when you change its settings.'
    ScriptHostOff = 'Programs and startup items that use .vbs or .js scripts stop working.'
    WritablePath = 'Changes folder permissions: only administrators can change the folder afterwards.'
}
$UpdateCall = '^(OpenJS\.NodeJS|Microsoft\.WSL|Microsoft\.VisualStudio)'
$HardeningText = @{
    StaleFirewall = 'Remove firewall rules for missing programs'; WritablePath = 'Lock writable folders in the system PATH'; SmbSigning = 'Require SMB signing'
    Llmnr = 'Turn off LLMNR'; AutoRun = 'Turn off AutoRun'; ProcessAudit = 'Log program starts'; ScriptBlockLogging = 'Log PowerShell scripts'
    LogSizes = 'Enlarge the security logs'; RdpOff = 'Turn off Remote Desktop'; UacAlwaysNotify = 'Set UAC to Always notify'; ScriptHostOff = 'Turn off Windows Script Host'
}

# ---------- data: a DataTable, because WPF binds to it both ways without extra classes
$table = New-Object System.Data.DataTable
foreach ($c in 'Kind', 'Key', 'Priority', 'Task', 'Now', 'Steps', 'Status', 'Command', 'AclPath') { [void]$table.Columns.Add($c) }
foreach ($c in 'Pick', 'CanPick', 'YourCall') { $table.Columns.Add($c, [bool]).DefaultValue = $false }
$AUTO = 'Automatic fixes'; $MAN = 'Manual fixes'

function ConvertTo-Quoted([string]$s) { "'" + $s.Replace("'", "''") + "'" }
function Get-ScriptCall([string]$Name, [string]$Arguments) { "& $(ConvertTo-Quoted (Join-Path $PSScriptRoot $Name)) $Arguments -OutDir $(ConvertTo-Quoted $OutDir)" }
function Read-State { $h = @{}; if (Test-Path -LiteralPath $stateFile) { try { (Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = $_.Value } } catch { Write-Warning "Saved progress is unreadable, starting fresh: $stateFile" } }; $h }
function Save-State([string]$Key, [string]$Status) {
    $h = Read-State
    if ($Status -in 'Ongoing', 'Done') { $h[$Key] = @{ Status = $Status; Time = (Get-Date).ToString('o') } } else { $h.Remove($Key) }
    $h | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
}
function Add-Row([hashtable]$v) {
    $r = $table.NewRow(); $v.Status = 'To fix'
    # a newer scan that still lists the item overrules an older "Done"
    $s = $script:state[$v.Key]; if ($s -and ($s.Status -eq 'Ongoing' -or [datetime]$s.Time -gt $script:scan.Time)) { $v.Status = $s.Status }
    $v.CanPick = $v.Kind -eq $AUTO -and $v.Status -eq 'To fix'
    foreach ($k in $v.Keys) { $r[$k] = $v[$k] }
    $table.Rows.Add($r)
}
function Import-Scan {
    $table.Clear(); $script:state = Read-State; $script:scan = Get-LatestScan $OutDir
    if (-not $script:scan) { return }
    foreach ($u in $script:scan.updates) {
        if ($u.Id -notmatch '^[\w.+-]+$') { continue }   # winget shortens long ids in its table: those cannot be used
        if ($u.Id -eq 'Google.CloudSDK') { continue }   # a manual item: see Runbook.ps1
        $call = $u.Id -match $UpdateCall
        $warn = if ($call) { "`n`nYour call: this one is large, or needs its programs (such as VS Code) closed first. Tick it yourself when ready." }
        Add-Row @{ Kind = $AUTO; Key = "update:$($u.Id)"; Priority = 'Should'; Task = "Update $($u.Name)"; Now = "$($u.Installed) -> $($u.Available)"; YourCall = $call
                   Steps = "Runs: winget upgrade --id $($u.Id)`nClose the app first if it is open.$warn"; Command = Get-ScriptCall 'Update-Apps.ps1' "-Id $(ConvertTo-Quoted $u.Id) -Apply" }
    }
    $items = Get-ManualItems $script:scan $script:facts
    foreach ($m in $items) {
        $n = 0; $steps = ($m.Steps | ForEach-Object { $n++; "$n.  $_" }) -join "`n`n"
        Add-Row @{ Kind = $MAN; Key = $m.Key; Priority = $m.Priority; Task = $m.Task; Now = $m.Now; Steps = $steps }
    }
    $script:runbook = Join-Path $OutDir "Manual-Fix-Runbook-$($script:facts.PC).md"
    Write-Runbook $script:scan $script:facts $items $script:runbook
}
function Import-HardeningReport([string]$Text) {
    foreach ($l in ($Text -split '\r?\n')) {
        if ($l -match '^OK\s+WritablePath\s+(.*\[MANUAL: .*)$') { Add-Row @{ Kind = $MAN; Key = 'WritablePath'; Priority = 'Should'; Task = 'Fix writable folders in the system PATH'; Now = $Matches[1]; Steps = 'Settings > System > About > Advanced system settings > Environment Variables. Move each folder marked MANUAL from the system Path to your user Path.' } }
        if ($l -notmatch '^TODO\s+(\w+)\s+(.*)$') { continue }
        $n = $Matches[1]; $now = $Matches[2]
        $acl = if ($n -eq 'WritablePath') { @([regex]::Matches($now, '-> lock (.+?) \((?:owned by|[^()]* has )') | ForEach-Object { $_.Groups[1].Value }) -join '|' }
        Add-Row @{ Kind = $AUTO; Key = $n; Priority = 'Should'; Task = $HardeningText[$n]; Now = $now; YourCall = $YourCall.ContainsKey($n); AclPath = "$acl"
                   Steps = "Runs: Set-Hardening.ps1 -Apply -Only $n$(if ($YourCall[$n]) { "`n`nYour call: $($YourCall[$n])" })"; Command = Get-ScriptCall 'Set-Hardening.ps1' "-Apply -Only $n" }
    }
}

# ---------- one job at a time, each in its own hidden PowerShell
$queue = New-Object System.Collections.Queue; $script:cur = $null; $script:backedUp = $false
function Read-Shared([string]$Path) {
    try { $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite'); try { [IO.StreamReader]::new($fs, [Console]::OutputEncoding).ReadToEnd() } finally { $fs.Dispose() } } catch { '' }
}
function Write-Log([string]$m) { Add-Content -LiteralPath $logFile -Value "$(Get-Date -Format HH:mm:ss) $m" -Encoding UTF8 }
function Add-Job([string]$Name, [string]$Type, [string]$Command, $Row) { $queue.Enqueue(@{ Name = $Name; Type = $Type; Command = $Command; Row = $Row }); if ($Row) { $Row.Status = 'Waiting'; $Row.CanPick = $false; $Row.Pick = $false } }
function Start-NextJob {
    if ($script:cur -or -not $queue.Count) { return }
    $j = $queue.Dequeue(); $j.Out = Join-Path $env:TEMP "pss-job-$([guid]::NewGuid().ToString('N')).txt"
    if ($j.Row) { $j.Row.Status = 'Running' }
    Write-Log "START $($j.Name)"
    $j.Proc = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command ""$($j.Command)""" -WindowStyle Hidden -PassThru -RedirectStandardOutput $j.Out -RedirectStandardError "$($j.Out).err"
    $null = $j.Proc.Handle   # makes ExitCode available
    $script:cur = $j
}
function Get-JobResult($Type, [string]$Text, [int]$Code) {
    switch ($Type) {
        'harden' { if ($Code -eq 0 -and $Text -match '(?m)^(FIXED|OK)\s') { 'Done' } else { 'Failed' } }
        'update' { if ($Text -match '(?m)^\d\d:\d\d:\d\d OK\s') { 'Done' } elseif ($Text -match '(?m)^\d\d:\d\d:\d\d SKIP\s') { 'Skipped' } else { 'Failed' } }
        'backup' { $last = @($Text.Trim() -split '\r?\n')[-1].Trim(); if ($Code -eq 0 -and $last -and (Test-Path -LiteralPath $last -PathType Container)) { 'Done' } else { 'Failed' } }
        default  { if ($Code -eq 0) { 'Done' } else { 'Failed' } }
    }
}
function Clear-Waiting { while ($queue.Count) { $r = $queue.Dequeue().Row; if ($r) { $r.Status = 'To fix'; $r.CanPick = $true } } }
function Complete-Job {
    $j = $script:cur; $text = Read-Shared $j.Out; $err = Read-Shared "$($j.Out).err"
    $res = Get-JobResult $j.Type $text $j.Proc.ExitCode
    Remove-Item -LiteralPath $j.Out, "$($j.Out).err" -Force -ErrorAction SilentlyContinue
    Write-Log "$($res.ToUpper()) $($j.Name)`r`n$text$err"
    $script:cur = $null; $script:lastText = "$($j.Name): $res`n$text$err"
    if ($j.Row) {
        $j.Row.Status = $res; $j.Row.CanPick = $res -eq 'Failed'
        if ($res -eq 'Done' -and $j.Type -eq 'update') { Save-State $j.Row.Key 'Done' }
    }
    if ($j.Type -eq 'backup') { if ($res -eq 'Done') { $script:backedUp = $true } else { Clear-Waiting; $script:lastText = "The backup failed, so nothing was changed.`n$text$err" } }
    if ($j.Type -eq 'check' -and $res -eq 'Done') { Import-HardeningReport $text }
    if ($j.Type -eq 'scan' -and $res -eq 'Done') { Import-Scan; Add-CheckJob }
}
function Add-CheckJob { Add-Job 'Check Windows settings' 'check' (Get-ScriptCall 'Set-Hardening.ps1' '') $null }
function Add-Fixes($Rows) {
    # folder permissions are saved for exactly the folders about to be locked, so that needs its own backup
    $acl = @($Rows | ForEach-Object { "$($_.AclPath)" -split '\|' } | Where-Object { $_ })
    if (-not $script:backedUp -or $acl) { Add-Job 'Back up settings' 'backup' (Get-ScriptCall 'Backup-State.ps1' $(if ($acl) { "-AclPaths $(($acl | ForEach-Object { ConvertTo-Quoted $_ }) -join ',')" })) $null }
    foreach ($r in $Rows) { Add-Job $r.Task $(if ($r.Key -like 'update:*') { 'update' } else { 'harden' }) $r.Command $r }
}
function Get-Open([string]$Filter) { @($table.Select("Kind = '$AUTO' AND CanPick = true$Filter")) }

# ---------- window
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="PC security fixes" Width="1180" Height="780" MinWidth="900" MinHeight="600" WindowStartupLocation="CenterScreen"
        Background="#F4F5F7" Foreground="#1B2330" FontFamily="Segoe UI" FontSize="14">
  <Window.Resources>
    <Style TargetType="Button"><Setter Property="Padding" Value="14,7"/><Setter Property="Margin" Value="0,0,8,0"/></Style>
    <Style x:Key="Card" TargetType="Border"><Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="#D5D9E0"/><Setter Property="BorderThickness" Value="1"/><Setter Property="CornerRadius" Value="6"/><Setter Property="Padding" Value="14"/></Style>
    <Style x:Key="Num" TargetType="TextBlock"><Setter Property="FontSize" Value="26"/><Setter Property="FontWeight" Value="SemiBold"/></Style>
    <Style x:Key="Status" TargetType="TextBlock"><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#4A5568"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="Running"><Setter Property="Foreground" Value="#1D4ED8"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Waiting"><Setter Property="Foreground" Value="#1D4ED8"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Ongoing"><Setter Property="Foreground" Value="#1D4ED8"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Done"><Setter Property="Foreground" Value="#15703A"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Failed"><Setter Property="Foreground" Value="#B42318"/></DataTrigger>
      </Style.Triggers></Style>
  </Window.Resources>
  <Grid Margin="18">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Grid.ColumnDefinitions><ColumnDefinition Width="3*"/><ColumnDefinition Width="14"/><ColumnDefinition Width="2*"/></Grid.ColumnDefinitions>
    <DockPanel Grid.ColumnSpan="3" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
        <Button x:Name="BtnRunbook" Content="Open runbook"/><Button x:Name="BtnReport" Content="Open scan report"/><Button x:Name="BtnScan" Content="Scan again" Margin="0"/>
      </StackPanel>
      <StackPanel><TextBlock x:Name="Head" FontSize="22" FontWeight="SemiBold"/><TextBlock x:Name="Sub" Foreground="#4A5568" TextTrimming="CharacterEllipsis"/></StackPanel>
    </DockPanel>
    <UniformGrid Grid.Row="1" Grid.ColumnSpan="3" Columns="4" Margin="-5,0,-5,12">
      <Border Style="{StaticResource Card}" Margin="5,0"><StackPanel><TextBlock x:Name="NFix" Style="{StaticResource Num}"/><TextBlock Text="To fix"/></StackPanel></Border>
      <Border Style="{StaticResource Card}" Margin="5,0"><StackPanel><TextBlock x:Name="NGo" Style="{StaticResource Num}" Foreground="#1D4ED8"/><TextBlock Text="Ongoing"/></StackPanel></Border>
      <Border Style="{StaticResource Card}" Margin="5,0"><StackPanel><TextBlock x:Name="NDone" Style="{StaticResource Num}" Foreground="#15703A"/><TextBlock Text="Done"/></StackPanel></Border>
      <Border Style="{StaticResource Card}" Margin="5,0"><StackPanel><TextBlock x:Name="NFail" Style="{StaticResource Num}" Foreground="#B42318"/><TextBlock Text="Failed or skipped"/></StackPanel></Border>
    </UniformGrid>
    <Border Grid.Row="2" Style="{StaticResource Card}" Padding="0">
      <ListView x:Name="List" BorderThickness="0" Background="Transparent" SelectionMode="Single" AutomationProperties.Name="Fixes">
        <ListView.ItemContainerStyle><Style TargetType="ListViewItem"><Setter Property="Foreground" Value="#1B2330"/></Style></ListView.ItemContainerStyle>
        <ListView.GroupStyle><GroupStyle><GroupStyle.HeaderTemplate><DataTemplate>
          <TextBlock Margin="8,14,0,6" FontSize="16" FontWeight="SemiBold"><Run Text="{Binding Name, Mode=OneWay}"/><Run Text=" ("/><Run Text="{Binding ItemCount, Mode=OneWay}"/><Run Text=")"/></TextBlock>
        </DataTemplate></GroupStyle.HeaderTemplate></GroupStyle></ListView.GroupStyle>
        <ListView.View><GridView>
          <GridViewColumn Width="36"><GridViewColumn.CellTemplate><DataTemplate>
            <CheckBox IsChecked="{Binding Pick, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsEnabled="{Binding CanPick}" AutomationProperties.Name="{Binding Task}">
              <CheckBox.Style><Style TargetType="CheckBox"><Style.Triggers><DataTrigger Binding="{Binding Kind}" Value="Manual fixes"><Setter Property="Visibility" Value="Hidden"/></DataTrigger></Style.Triggers></Style></CheckBox.Style>
            </CheckBox></DataTemplate></GridViewColumn.CellTemplate></GridViewColumn>
          <GridViewColumn Header="Priority" Width="72" DisplayMemberBinding="{Binding Priority}"/>
          <GridViewColumn Header="Fix" Width="450"><GridViewColumn.CellTemplate><DataTemplate>
            <StackPanel Orientation="Horizontal"><TextBlock Text="{Binding Task}" ToolTip="{Binding Task}" TextTrimming="CharacterEllipsis" MaxWidth="365"/>
              <TextBlock Text="  your call" Foreground="#8A4B08"><TextBlock.Style><Style TargetType="TextBlock"><Setter Property="Visibility" Value="Collapsed"/><Style.Triggers><DataTrigger Binding="{Binding YourCall}" Value="True"><Setter Property="Visibility" Value="Visible"/></DataTrigger></Style.Triggers></Style></TextBlock.Style></TextBlock>
            </StackPanel></DataTemplate></GridViewColumn.CellTemplate></GridViewColumn>
          <GridViewColumn Header="Status" Width="76"><GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Status}" Style="{StaticResource Status}"/></DataTemplate></GridViewColumn.CellTemplate></GridViewColumn>
        </GridView></ListView.View>
      </ListView>
    </Border>
    <Grid Grid.Row="2" Grid.Column="2">
      <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="12"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
      <Border Style="{StaticResource Card}"><DockPanel>
        <TextBlock x:Name="DTask" DockPanel.Dock="Top" FontSize="17" FontWeight="SemiBold" TextWrapping="Wrap"/>
        <TextBlock x:Name="DNow" DockPanel.Dock="Top" Foreground="#4A5568" TextWrapping="Wrap" MaxHeight="80" TextTrimming="CharacterEllipsis" Margin="0,4,0,10"/>
        <StackPanel x:Name="ManualBar" DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,10,0,0">
          <Button x:Name="BtnStart" Content="Start"/><Button x:Name="BtnDone" Content="Mark done"/><Button x:Name="BtnReset" Content="Reset"/>
        </StackPanel>
        <TextBox x:Name="DSteps" IsReadOnly="True" BorderThickness="0" Background="Transparent" Foreground="#1B2330" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" AutomationProperties.Name="Steps"/>
      </DockPanel></Border>
      <Border Grid.Row="2" Style="{StaticResource Card}"><StackPanel>
        <TextBlock Text="Ongoing now" FontSize="16" FontWeight="SemiBold"/>
        <TextBlock x:Name="GoText" TextWrapping="Wrap" MaxHeight="110" TextTrimming="CharacterEllipsis" Margin="0,4,0,6"/>
        <ProgressBar x:Name="Bar" Height="6" AutomationProperties.Name="Progress"/>
        <TextBox x:Name="Out" IsReadOnly="True" Height="96" Margin="0,8,0,0" FontFamily="Consolas" FontSize="12" BorderBrush="#D5D9E0" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" AutomationProperties.Name="Output"/>
      </StackPanel></Border>
    </Grid>
    <StackPanel Grid.Row="3" Grid.ColumnSpan="3" Orientation="Horizontal" Margin="0,14,0,0">
      <Button x:Name="BtnAll" FontWeight="SemiBold"/><Button x:Name="BtnSel"/><Button x:Name="BtnStop" Content="Stop after this one"/>
      <TextBlock x:Name="Hint" VerticalAlignment="Center" Foreground="#4A5568"/>
    </StackPanel>
  </Grid>
</Window>
'@
$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}; $xaml.SelectNodes('//*[@*[local-name()="Name" and namespace-uri()="http://schemas.microsoft.com/winfx/2006/xaml"]]') | ForEach-Object { $n = $_.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml'); $ui[$n] = $win.FindName($n) }
$view = [Windows.Data.CollectionViewSource]::GetDefaultView($table.DefaultView)
$view.GroupDescriptions.Add((New-Object Windows.Data.PropertyGroupDescription 'Kind'))
$ui.List.ItemsSource = $view

function Set-Text($Box, [string]$Text) { if ($Box.Text -ne $Text) { $Box.Text = $Text; return $true } }
function Update-Ui {
    $n = @{}; foreach ($r in $table.Rows) { $n[$r.Status]++ }
    $ui.NFix.Text = [int]$n['To fix']; $ui.NGo.Text = $n['Running'] + $n['Waiting'] + $n['Ongoing'] + 0; $ui.NDone.Text = [int]$n['Done']; $ui.NFail.Text = $n['Failed'] + $n['Skipped'] + 0
    $busy = [bool]$script:cur -or $queue.Count -gt 0
    $all = Get-Open ' AND YourCall = false'; $sel = Get-Open ' AND Pick = true'
    $ui.BtnAll.Content = "Apply all ($($all.Count))"; $ui.BtnAll.IsEnabled = -not $busy -and $all.Count
    $ui.BtnSel.Content = "Apply selected ($($sel.Count))"; $ui.BtnSel.IsEnabled = -not $busy -and $sel.Count
    $ui.Hint.Text = if (Get-Open) { 'Apply all leaves out "your call" items: tick those yourself.' } elseif (-not $busy -and $script:scan) { 'Nothing left to apply automatically. Select a manual fix to see its steps.' } else { '' }
    $ui.BtnStop.IsEnabled = $queue.Count -gt 0; $ui.BtnScan.IsEnabled = -not $busy
    $ui.BtnReport.IsEnabled = $ui.BtnRunbook.IsEnabled = [bool]$script:scan
    $ui.Head.Text = "Security fixes for $($script:facts.PC)"
    $ui.Sub.Text = if ($script:scan) { "Last scan $($script:scan.Time.ToString('d MMM yyyy, HH:mm')). $($script:facts.Edition) $($script:facts.Version), $($script:facts.Board)" } else { 'No scan yet: choose Scan again to start.' }
    $go = @(); if ($script:cur) { $go += "Running: $($script:cur.Name)" }; if ($queue.Count) { $go += "Waiting: $($queue.Count) more" }
    $go += @($table.Select("Status = 'Ongoing'") | ForEach-Object { "By you: $($_.Task)" })
    $ui.GoText.Text = if ($go) { $go -join "`n" } else { 'Nothing is running.' }
    $ui.Bar.IsIndeterminate = [bool]$script:cur
    if (Set-Text $ui.Out $(if ($script:cur) { Read-Shared $script:cur.Out } else { "$script:lastText" })) { $ui.Out.ScrollToEnd() }
    $r = $ui.List.SelectedItem
    [void](Set-Text $ui.DTask $(if ($r) { $r['Task'] } else { 'Select a fix to see its steps' }))
    [void](Set-Text $ui.DNow $(if ($r) { "Now: $($r['Now'])" })); [void](Set-Text $ui.DSteps $(if ($r) { $r['Steps'] }))
    $ui.ManualBar.Visibility = if ($r -and $r['Kind'] -eq $MAN) { 'Visible' } else { 'Collapsed' }
}
function Set-Manual([string]$Status) { $r = $ui.List.SelectedItem; if ($r) { Save-State $r['Key'] $Status; $r.Row.Status = $Status; Update-Ui } }
function Invoke-Tick {
    try { if ($script:cur -and $script:cur.Proc.HasExited) { Complete-Job }; Start-NextJob }
    catch { $script:lastText = "Error: $($_.Exception.Message)"; $script:cur = $null; Clear-Waiting }
    Update-Ui
}
function Confirm-Fixes($Rows) {
    if (-not $Rows) { return }
    $max = 25; $list = @($Rows | Select-Object -First $max | ForEach-Object { "- $($_.Task)$(if ($_.YourCall) { '  (your call)' })" }); if ($Rows.Count -gt $max) { $list += "... and $($Rows.Count - $max) more" }
    $rdp = if (@($Rows | Where-Object Key -eq 'RdpOff') -and [Windows.Forms.SystemInformation]::TerminalServerSession) { "`n`nYou are connected over Remote Desktop: turning it off locks you out." }
    $msg = "Apply these $($Rows.Count) fix(es)?`n`n$($list -join "`n")`n`nYour settings are backed up first, with a restore point. Restore point storage is capped at 10 GB, so Windows may delete older ones. App updates cannot be undone from the backup, and may close open apps.$rdp"
    if ([Windows.MessageBox]::Show($win, $msg, 'Apply fixes', 'OKCancel', 'Question', 'Cancel') -eq 'OK') { Add-Fixes $Rows; Invoke-Tick }
}
$ui.BtnAll.Add_Click({ Confirm-Fixes (Get-Open ' AND YourCall = false') })
$ui.BtnSel.Add_Click({ Confirm-Fixes (Get-Open ' AND Pick = true') })
$ui.BtnStop.Add_Click({ Clear-Waiting; Update-Ui })
$ui.BtnScan.Add_Click({
    $a = [Windows.MessageBox]::Show($win, "Look up known flaws in your apps too?`n`nYes: sends app names and versions to nvd.nist.gov, and takes longer.`nNo: skips that lookup.", 'Scan again', 'YesNoCancel', 'Question')
    if ($a -ne 'Cancel') { Add-Job 'Scan this PC' 'scan' (Get-ScriptCall 'Invoke-Scan.ps1' $(if ($a -eq 'No') { '-SkipCveLookup' })) $null; Invoke-Tick }
})
$ui.BtnReport.Add_Click({ Invoke-Item -LiteralPath $script:scan.Html })
$ui.BtnRunbook.Add_Click({ Start-Process notepad.exe """$script:runbook""" })
$ui.BtnStart.Add_Click({ Set-Manual 'Ongoing' }); $ui.BtnDone.Add_Click({ Set-Manual 'Done' }); $ui.BtnReset.Add_Click({ Set-Manual 'To fix' })
$ui.List.Add_SelectionChanged({ Update-Ui; $ui.DSteps.ScrollToHome() })
$win.Add_Closing({ param($s, $e)
    if ($script:cur -and [Windows.MessageBox]::Show($win, "$($script:cur.Name) is still running. If you close now it finishes in the background, but the waiting items are not started.", 'Close the dashboard?', 'OKCancel', 'Warning', 'Cancel') -ne 'OK') { $e.Cancel = $true }
})
Add-Type -AssemblyName System.Windows.Forms

$script:facts = Get-SystemFacts

if ($SelfTest) {
    function Assert([bool]$Ok, [string]$What) { if (-not $Ok) { throw "SELF-TEST FAILED: $What" }; "ok  $What" }
    function Wait-Jobs { $end = (Get-Date).AddSeconds(60); do { Invoke-Tick; Start-Sleep -Milliseconds 100 } while (($script:cur -or $queue.Count) -and (Get-Date) -lt $end); Assert (-not $script:cur) 'jobs finished' }
    try {
        $stem = Join-Path $OutDir 'AttackSurface-TEST-2026-01-01_00-00'
        @([pscustomobject]@{ Priority = 'Should'; Status = 'Fail'; Control = 'TPM 2.0 on'; Current = 'none'; Fix = 'x'; Task = 'Turn on the TPM' }, [pscustomobject]@{ Priority = 'Must'; Status = 'Fail'; Control = 'Drive encryption'; Current = 'Off'; Fix = 'x'; Task = 'Encrypt' },
          [pscustomobject]@{ Priority = 'Should'; Status = 'Fail'; Control = 'LLMNR disabled'; Current = ''; Fix = 'x'; Task = 'LLMNR' }, [pscustomobject]@{ Priority = 'Must'; Status = 'Pass'; Control = 'SmartScreen'; Current = ''; Fix = 'x'; Task = 'SS' }) | Export-Csv "$stem-hardening.csv" -NoTypeInformation
        @([pscustomobject]@{ Name = 'Demo'; Id = 'Demo.App'; Installed = '1'; Available = '2' }, [pscustomobject]@{ Name = 'Node'; Id = 'OpenJS.NodeJS'; Installed = '1'; Available = '2' }, [pscustomobject]@{ Name = 'Bad'; Id = "x'; bad"; Installed = '1'; Available = '2' }) | Export-Csv "$stem-updates.csv" -NoTypeInformation
        Import-Scan
        Import-HardeningReport "TODO  Llmnr               EnableMulticast=`r`nOK    AutoRun             x`r`nTODO  RdpOff              on`r`nTODO  WritablePath        C:\Program Files (x86)\A -> lock C:\Program Files (x86)\A (BUILTIN\Users has Modify, Synchronize); E:\b\bin -> lock E:\b (owned by PC\me)"
        Assert ((@($table.Select("Kind = '$MAN'") | ForEach-Object Key) -join ',') -eq 'TPM 2.0 on,Drive encryption') 'manual list: right items, TPM before encryption'
        Assert (@($table.Select("Kind = '$AUTO'")).Count -eq 5) 'automatic list: updates + settings, unusable id left out'
        Assert ((@(Get-Open ' AND YourCall = false' | ForEach-Object Key) -join ',') -eq 'update:Demo.App,Llmnr') 'Apply all leaves out your-call items'
        Assert ($table.Select("Key = 'WritablePath'")[0].AclPath -eq 'C:\Program Files (x86)\A|E:\b') 'folders to back up'
        Assert ((Get-JobResult 'update' "10:00:00 FAIL  Demo (1 -> 2) : x" 0) -eq 'Failed' -and (Get-JobResult 'update' "10:00:00 OK    Demo" 0) -eq 'Done' -and (Get-JobResult 'harden' 'CHECK Llmnr' 0) -eq 'Failed') 'results are read from the output'
        # the same queue and process code as a real run, with harmless commands
        $u = $table.Select("Key = 'update:Demo.App'")[0]; $l = $table.Select("Key = 'Llmnr'")[0]
        Add-Job 'backup' 'backup' "throw 'no'" $null; Add-Job 'a' 'update' "'10:00:00 OK    Demo'" $u; Wait-Jobs
        Assert ($u.Status -eq 'To fix' -and $u.CanPick) 'a failed backup stops the fixes'
        Add-Job 'backup' 'backup' (ConvertTo-Quoted $OutDir) $null; Add-Job 'a' 'update' "'10:00:00 OK    Demo'" $u; Add-Job 'b' 'harden' "'ERROR Llmnr x'" $l; Wait-Jobs
        Assert ($u.Status -eq 'Done' -and $l.Status -eq 'Failed' -and $l.CanPick) 'jobs run in turn; a failed one can be retried'
        Save-State 'Drive encryption' 'Ongoing'; Import-Scan
        Assert ($table.Select("Key = 'Drive encryption'")[0].Status -eq 'Ongoing' -and $table.Select("Key = 'update:Demo.App'")[0].Status -eq 'Done') 'progress is kept after a restart'
        (Get-Item "$stem-hardening.csv").LastWriteTime = (Get-Date).AddMinutes(5); Import-Scan
        Assert ($table.Select("Key = 'update:Demo.App'")[0].Status -eq 'To fix') 'a newer scan overrules Done'
        'SELF-TEST PASSED'
    } finally { Remove-Item -LiteralPath $OutDir -Recurse -Force }
    return
}

Import-Scan; if ($table.Rows.Count) { $ui.List.SelectedIndex = 0 }
Add-CheckJob
$timer = New-Object Windows.Threading.DispatcherTimer; $timer.Interval = [timespan]::FromMilliseconds(700); $timer.Add_Tick({ Invoke-Tick }); $timer.Start()
Invoke-Tick
[void]$win.ShowDialog()
$timer.Stop()
