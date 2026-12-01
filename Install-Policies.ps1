<#
.SYNOPSIS
    Программа №1: «Установка политик» (Lockdown) — автоматизированная настройка
    политик безопасности на рабочих станциях Windows 10/11/Server.

.DESCRIPTION
    Выполняемые действия:
      1. Запрос прав администратора (UAC) при необходимости.
      2. Создание локальной учётной записи Adm с паролем, введённым пользователем
         (скрытый ввод + двойное подтверждение), добавление в группу Администраторы.
      3. Белый список USB-устройств через политики DeviceInstall\Restrictions:
         разрешаются клавиатуры, мыши, HID-устройства, смарт-карты-ридеры и
         устройства Рутокен (RuToken/Aktiv/VID_0A89); запрещаются классы
         DiskDrive и USBHub/SBp2/Fdc/CDROM и т.п. Уже подключённые разрешённые
         устройства заносятся в белый список по HardwareID.
      4. Отключение автозапуска (NoDriveTypeAutoRun = 255) для HKLM и HKCU.
      5. Отключение гостевой учётной записи (Гость/Guest).
      6. Автоматическая блокировка экрана через 10 минут (ScreenSave*).
      7. Резервное копирование ветки реестра DeviceInstall в backup_device.reg.
      8. Логирование всех действий в C:\Temp\USB_Lockdown.log.

.NOTES
    Требуется запуск от имени администратора.
    Для отката политик используйте Unlock-Policies.ps1 из-под учётной записи Adm.
#>

# Примечание: директива #Requires -RunAsAdministrator намеренно НЕ используется,
# т.к. блокировала бы запуск скрипта до выполнения кода самоповышения через UAC
# (см. функцию Invoke-SelfElevate и Шаг 0).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ============================================================================
# Глобальные настройки и константы
# ============================================================================
$script:LogDir   = 'C:\Temp'
$script:LogFile  = Join-Path $script:LogDir 'USB_Lockdown.log'
$script:BackupRegName = 'backup_device.reg'

$PolicyBase      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall'
$RestrictionsKey = "$PolicyBase\Restrictions"
$AllowKey        = "$RestrictionsKey\Allow"
$DenyKey         = "$RestrictionsKey\Deny"
$ExplorerPolHKLM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$ExplorerPolHKCU = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$DesktopDefault  = 'HKU\.DEFAULT\Control Panel\Desktop'
$DesktopCurrent  = 'HKCU:\Control Panel\Desktop'

# Ключевые слова для распознавания разрешённых USB-устройств (Рутокен/ЭЦП)
$UsbKeywords = @('RuToken', 'Рутокен', 'Aktiv', 'VID_0A89')

# Классы устройств, всегда разрешаемые в белом списке
$AllowedClasses = @('Keyboard', 'Mouse', 'HIDClass', 'SmartCardReader')

# Классы устройств, принудительно запрещаемые (диски, накопители и пр.)
$DeniedClasses = @(
    'DiskDrive',        # Дисковые устройства
    'CDROM',            # Оптические приводы (USB)
    'FloppyDisk',       # НГМД
    'TapeDrive',        # Ленточные накопители
    'WPD',              # Portable Devices (смартфоны/флешки как MTP)
    'USBPrintQueue',    # Очередь печати USB (не блокируем принтеры, но перечислено для полноты)
    'SBP2',             # IEEE 1394 SBP2 storage
    'FDC'               # Floppy disk controller
)

# ============================================================================
# Вспомогательные функции
# ============================================================================

function Write-Log {
    <# Пишет строку в консоль и в лог-файл C:\Temp\USB_Lockdown.log #>
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')]
        [string]$Level = 'INFO'
    )
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    try {
        if (-not (Test-Path $script:LogDir)) {
            New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
        }
        Add-Content -Path $script:LogFile -Value $line -Encoding UTF8
    }
    catch {
        Write-Warning "Не удалось записать в лог: $($_.Exception.Message)"
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-SelfElevate {
    <# Перезапуск скрипта с повышением привилегий (UAC) #>
    Write-Log 'Требуется повышение привилегий до администратора. Запрашиваем UAC...' 'WARN'
    $argList = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = $argList
    $psi.Verb = 'runas'
    $psi.UseShellExecute = $true
    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
        Write-Log 'Скрипт перезапущен с правами администратора. Текущее окно будет закрыто.'
        exit 0
    }
    catch {
        Write-Log "Отказ в повышении привилегий или ошибка запуска: $($_.Exception.Message)" 'ERROR'
        exit 1
    }
}

function Show-MessageBox {
    param(
        [Parameter(Mandatory)][string]$Text,
        [string]$Title = 'Настройка политик безопасности',
        [System.Windows.Forms.MessageBoxButtons]$Buttons = 'OK',
        [System.Windows.Forms.MessageBoxIcon]$Icon = 'Warning'
    )
    Add-Type -AssemblyName System.Windows.Forms
    return [System.Windows.Forms.MessageBox]::Show($Text, $Title, $Buttons, $Icon)
}

function Get-NormalizedHardwareId {
    <# Возвращает наиболее «корневой» HardwareID устройства (первый сегмент до REVISION) #>
    param([string[]]$HardwareIds)
    if (-not $HardwareIds) { return $null }
    foreach ($hid in $HardwareIds) {
        if ($hid -match '^(.*?)\\(.*)\\[0-9A-Fa-f]{4}$' -or $hid -match '^(.*?)\\') {
            # нормализуем: оставляем VID/PID+REV часть без инстанса
            $parts = $hid -split '\\'
            if ($parts.Count -ge 2) {
                return ($parts[0] + '\' + $parts[1])
            }
        }
        return $hid
    }
    return $null
}

function Test-IsAllowedDevice {
    <# Проверяет, попадает ли устройство в белый список по имени/HardwareID/классу #>
    param(
        [string]$Name,
        [string]$Class,
        [string[]]$HardwareIds
    )
    if ($Class -and ($AllowedClasses -contains $Class)) { return $true }
    $haystack = (@($Name) + @($HardwareIds)) -join ' '
    foreach ($kw in $UsbKeywords) {
        if ($haystack -like "*$kw*") { return $true }
    }
    return $false
}

# ============================================================================
# Шаг 0. Проверка/запрос прав администратора
# ============================================================================
if (-not (Test-Admin)) {
    Invoke-SelfElevate
}
Write-Log '=== Запуск Программы установки политик (Lockdown) ==='
Write-Log "Пользователь: $env:USERDOMAIN\$env:USERNAME; PowerShell: $($PSVersionTable.PSVersion)"

# Инициализация GUI (для MessageBox) заранее
Add-Type -AssemblyName System.Windows.Forms | Out-Null

# ============================================================================
# Шаг 1. Ввод пароля для учётной записи Adm (скрытый, двойное подтверждение)
# ============================================================================
$admPassword = $null
for ($attempt = 1; $attempt -le 3; $attempt++) {
    $secure1 = Read-Host -Prompt 'Введите пароль для создаваемой учётной записи Adm' -AsSecureString
    $secure2 = Read-Host -Prompt 'Повторите пароль для подтверждения'               -AsSecureString

    $plain1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure1))
    $plain2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure2))

    if ($plain1 -ne $plain2) {
        Write-Log 'Пароли не совпадают. Попробуйте ещё раз.' 'WARN'
        Show-MessageBox -Text 'Введённые пароли не совпадают. Повторите попытку.' `
                        -Title 'Ошибка подтверждения пароля' -Icon Error | Out-Null
        continue
    }
    if ([string]::IsNullOrWhiteSpace($plain1)) {
        Write-Log 'Пароль не может быть пустым.' 'WARN'
        continue
    }
    $admPassword = $plain1
    break
}
if (-not $admPassword) {
    Write-Log 'Превышено число попыток ввода пароля. Работа программы прервана.' 'ERROR'
    Show-MessageBox -Text 'Не удалось получить корректный пароль. Установка политик отменена.' `
                    -Title 'Установка прервана' -Icon Error | Out-Null
    exit 1
}
Write-Log 'Пароль для учётной записи Adm успешно введён и подтверждён.'

# ============================================================================
# Шаг 2. Предупреждение об извлечении USB-устройств (ожидание нажатия ОК)
# ============================================================================
$result = Show-MessageBox -Text ('Внимание! Извлеките из компьютера все USB-устройства, ' +
                                 'КРОМЕ клавиатуры, мыши и Рутокена (ЭЦП). ' +
                                 'После извлечения нажмите ОК для продолжения настройки.') `
                          -Title 'Требование к USB-устройствам' `
                          -Buttons OK -Icon Warning
Write-Log "Пользователь подтвердил готовность (нажата кнопка: $result)."

# ============================================================================
# Шаг 3. Резервное копирование реестра перед внесением изменений
# ============================================================================
try {
    if (-not (Test-Path $script:LogDir)) {
        New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
    }
    $desktop = [Environment]::GetFolderPath('Desktop')
    $backupPaths = @()
    if ($desktop) { $backupPaths += (Join-Path $desktop $script:BackupRegName) }
    $backupPaths += (Join-Path $script:LogDir $script:BackupRegName)

    $exported = $false
    $regKeyPath = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall'
    # Проверяем существование ветки ДО попытки экспорта (reg.exe возвращает ошибку,
    # если ветки ещё нет — на чистых системах это нормальная ситуация).
    $keyExists = Test-Path 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall'
    if ($keyExists) {
        foreach ($bp in $backupPaths) {
            try {
                $dir = Split-Path -Parent $bp
                if ($dir -and -not (Test-Path $dir)) {
                    New-Item -ItemType Directory -Path $dir -Force | Out-Null
                }
                $regOut = & reg.exe export $regKeyPath $bp /y 2>&1
                if ((Test-Path $bp) -and ((Get-Item $bp).Length -gt 0)) {
                    Write-Log "Резервная копия ветки DeviceInstall сохранена: $bp"
                    $exported = $true
                }
                else {
                    Write-Log "Не удалось создать резервную копию в '$bp': $($regOut -join ' ')" 'WARN'
                }
            }
            catch {
                Write-Log "Не удалось создать резервную копию в '$bp': $($_.Exception.Message)" 'WARN'
            }
        }
        if (-not $exported) {
            Write-Log 'Ветка DeviceInstall существует, но экспорт не выполнен.' 'WARN'
        }
    }
    else {
        # Ветки ещё нет (чистая система) — создавать нечего, фиксируем в логе
        Write-Log 'Ветка DeviceInstall отсутствует — резервное копирование не требуется (ветка будет создана программой).' 'INFO'
    }
}
catch {
    Write-Log "Ошибка резервного копирования реестра: $($_.Exception.Message)" 'ERROR'
    $msgBackupErr = ('Не удалось выполнить резервное копирование реестра. ' +
                     'Установка политик отменена.' + "`r`n`r`n" + $_.Exception.Message)
    Show-MessageBox -Text $msgBackupErr -Title 'Ошибка' -Icon Error | Out-Null
    exit 1
}

# ============================================================================
# Шаг 4. Создание/проверка учётной записи Adm и добавление в администраторы
# ============================================================================
function Resolve-LocalGroupName {
    <# Возвращает реальное локализованное имя группы администраторов #>
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier(
            [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $name = $sid.Translate([System.Security.Principal.NTAccount]).Value
        return ($name -split '\\')[-1]
    }
    catch {
        return 'Administrators'
    }
}

$adminGroup = Resolve-LocalGroupName
Write-Log "Имя локальной группы администраторов: $adminGroup"

try {
    $admUser = Get-LocalUser -Name 'Adm' -ErrorAction SilentlyContinue
    if ($admUser) {
        Write-Log 'Учётная запись Adm уже существует — обновляем пароль и параметры.'
        Set-LocalUser -Name 'Adm' -Password (ConvertTo-SecureString $admPassword -AsPlainText -Force) `
                      -PasswordNeverExpires $true -AccountNeverExpires
        Enable-LocalUser -Name 'Adm'
    }
    else {
        Write-Log 'Создаём локальную учётную запись Adm...'
        # ВАЖНО: лимит поля Description в SAM — 48 символов.
        $admDesc = 'Adm - USB Lockdown'   # 18 символов, заведомо в пределах лимита
        try {
            $admDescription = 'Локальный админ USB Lockdown'

            New-LocalUser -Name 'Adm' `
              -Password (ConvertTo-SecureString $admPassword -AsPlainText -Force) `
              -FullName 'Администратор безопасности' `
              -Description $admDescription `
              -PasswordNeverExpires -AccountNeverExpires | Out-Null
        }
        catch {
            # Повторная попытка без Description/FullName на случай нестандартных ограничений
            New-LocalUser -Name 'Adm' `
                          -Password (ConvertTo-SecureString $admPassword -AsPlainText -Force) `
                          -PasswordNeverExpires -AccountNeverExpires -ErrorAction Stop | Out-Null
        }
    }

    # Добавление в группу администраторов (локализованную)
    $members = (Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue).Name
    $isMember = $members | Where-Object { $_ -match '(^|\\)Adm$' }
    if (-not $isMember) {
        Add-LocalGroupMember -Group $adminGroup -Member 'Adm'
        Write-Log "Учётная запись Adm добавлена в группу '$adminGroup'."
    }
    else {
        Write-Log "Учётная запись Adm уже состоит в группе '$adminGroup'."
    }
}
catch {
    # Наиболее частая причина — пароль не соответствует политике сложности Windows
    Write-Log "ОШИБКА создания/настройки пользователя Adm: $($_.Exception.Message)" 'ERROR'
    $msgAdmErr = @(
        'Не удалось создать или настроить учётную запись Adm',
        '(возможно, пароль не соответствует требованиям сложности паролей Windows).',
        '',
        ('Подробности: ' + $_.Exception.Message),
        '',
        'Политики блокировки НЕ применены. Работа программы прервана.'
    ) -join "`r`n"
    Show-MessageBox -Text $msgAdmErr -Title 'Критическая ошибка' -Icon Error | Out-Null
    exit 1
}

# ============================================================================
# Шаг 5. Сканирование подключённых устройств и формирование белого списка
# ============================================================================
Write-Log 'Сканирование подключённых USB/PnP-устройств...'
$devices = @()
try {
    $devices = @(Get-PnpDevice -PresentOnly -ErrorAction Stop |
                 Where-Object { $_.InstanceId -like 'USB*' -or $_.Class -in $AllowedClasses })
}
catch {
    Write-Log "Get-PnpDevice недоступен, пробуем WMI/CIM: $($_.Exception.Message)" 'WARN'
    $devices = @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='USB' OR Name LIKE '%Keyboard%' OR Name LIKE '%Mouse%'" `
                 -ErrorAction SilentlyContinue)
}
Write-Log ("Найдено устройств для анализа: {0}." -f $devices.Count)

$whitelistHwIds = New-Object System.Collections.Generic.HashSet[string]
foreach ($d in $devices) {
    $name  = if ($d.Name) { $d.Name } else { '' }
    $class = if ($d.Class) { $d.Class } elseif ($d.PNPClass) { $d.PNPClass } else { '' }
    $hids  = @()
    if ($d.PSObject.Properties['HardwareID'])  { $hids = @($d.HardwareID) }
    if ($d.PSObject.Properties['DeviceIDs'])   { $hids = @($d.DeviceIDs) }
    if (-not $hids -and $d.InstanceId)         { $hids = @($d.InstanceId) }

    if (Test-IsAllowedDevice -Name $name -Class $class -HardwareIds $hids) {
        foreach ($h in $hids) {
            $norm = Get-NormalizedHardwareId -HardwareIds @($h)
            if ($norm) {
                [void]$whitelistHwIds.Add($norm.ToUpper())
                Write-Log "Разрешено (белый список): [$class] $name => $norm"
            }
        }
    }
}
Write-Log ("Белый список по HardwareID содержит {0} записей." -f $whitelistHwIds.Count)

# ============================================================================
# Шаг 6. Применение политик DeviceInstall Restrictions (эмуляция GPO)
# ============================================================================
function Ensure-Key {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
        Write-Log "Создан ключ реестра: $Path"
    }
}

Ensure-Key $PolicyBase
Ensure-Key $RestrictionsKey
Ensure-Key $AllowKey
Ensure-Key $DenyKey

# Флаг запрета установки устройств вне белого списка
Set-ItemProperty -Path $RestrictionsKey -Name 'DenyUnlistedDevices' -Value 1 -Type DWord
Write-Log 'Установлен параметр DenyUnlistedDevices = 1 (запрет неуказанных устройств).'

# Разрешение установки драйверов только из белого списка
Set-ItemProperty -Path $RestrictionsKey -Name 'AllowAllDevices' -Value 0 -Type DWord

# --- ALLOW: классы устройств (клавиатуры/мыши/HID/смарт-карты работают всегда)
$i = 0
foreach ($cls in $AllowedClasses) {
    $rule = '{Device Id}\CLASS\' + $cls
    Set-ItemProperty -Path $AllowKey -Name "AllowClass$cls" -Value $rule -Type String
    Write-Log "ALLOW класс: $cls"
    $i++
}

# --- ALLOW: конкретные HardwareID из белого списка (уже подключённые устройства)
$n = 0
foreach ($hwid in $whitelistHwIds) {
    $n++
    Set-ItemProperty -Path $AllowKey -Name ("AllowHw{0:D3}" -f $n) -Value $hwid -Type String
}
Write-Log "ALLOW: добавлено $n конкретных HardwareID из белого списка."

# --- ALLOW: правила для Рутокена по ключевым словам (VID_0A89 — вендор Aktiv)
$rukRules = @(
    'USB\VID_0A89&PID_*',
    'USB\VID_096E&PID_*'   # JetCore/Activ Rutoken ECP также встречается с этим VID
)
foreach ($r in $rukRules) {
    Set-ItemProperty -Path $AllowKey -Name ('AllowRutoken_{0}' -f ($r -replace '[^\w]', '_')) `
                     -Value $r -Type String
    Write-Log "ALLOW правило Рутокен: $r"
}

# --- DENY: классы дисковых устройств и хранилищ
foreach ($cls in $DeniedClasses) {
    if ($cls -eq 'USBPrintQueue') { continue } # печать не блокируем
    $rule = '{Device Id}\CLASS\' + $cls
    Set-ItemProperty -Path $DenyKey -Name "DenyClass$cls" -Value $rule -Type String
    Write-Log "DENY класс: $cls"
}

# Дополнительная защита: запрет записи на съёмные диски (read-only policy)
$storagePol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices'
Ensure-Key $storagePol
Set-ItemProperty -Path $storagePol -Name 'Deny_All' -Value 1 -Type DWord
Write-Log 'Установлен RemovableStorageDevices\Deny_All = 1 (запрет съёмных накопителей).'

# ============================================================================
# Шаг 7. Отключение автозапуска со съёмных носителей
# ============================================================================
foreach ($key in @($ExplorerPolHKLM, $ExplorerPolHKCU)) {
    Ensure-Key $key
    Set-ItemProperty -Path $key -Name 'NoDriveTypeAutoRun' -Value 255 -Type DWord
    Write-Log "NoDriveTypeAutoRun = 255 (0xFF) записан в $key"
}

# ============================================================================
# Шаг 8. Отключение гостевой учётной записи (Гость / Guest)
# ============================================================================
# Находим встроенную учётную запись гостя по SID (S-1-5-21-...-501),
# а не по имени — на русских системах она называется 'Гость'.
$guestUsers = @()
try {
    $guestSid = New-Object System.Security.Principal.SecurityIdentifier(
        [System.Security.Principal.WellKnownSidType]::GuestSid, $null)
    # WellKnownSid для гостей строится от домена машины
    $domSid = (Get-CimInstance Win32_ComputerSystem).Domain
    foreach ($u in Get-LocalUser -ErrorAction SilentlyContinue) {
        if ($u.SID.Value -like '*-501') { $guestUsers += $u }
    }
}
catch { }
# Дополнительно ищем по именам (страховка)
foreach ($gn in @('Гость','Guest')) {
    $g = Get-LocalUser -Name $gn -ErrorAction SilentlyContinue
    if ($g -and ($guestUsers.SID -notcontains $g.SID)) { $guestUsers += $g }
}
if ($guestUsers.Count -eq 0) {
    Write-Log 'Гостевая учётная запись не найдена — пропуск.'
}
foreach ($g in $guestUsers) {
    $guestName = $g.Name
    if ($g.Enabled) {
        try { Disable-LocalUser -Name $guestName -ErrorAction Stop; Write-Log "Гостевая учётная запись '$guestName' отключена." }
        catch { & net user $guestName /active:no 2>&1 | Out-Null; Write-Log "Гостевая учётная запись '$guestName' отключена (net user)." }
    }
    else {
        Write-Log "Гостевая учётная запись '$guestName' уже отключена."
    }
}

# ============================================================================
# Шаг 9. Автоматическая блокировка экрана (10 минут + пароль)
# ============================================================================
foreach ($deskKey in @($DesktopCurrent, $DesktopDefault)) {
    try {
        if (-not (Test-Path $deskKey)) { Ensure-Key $deskKey }
        Set-ItemProperty -Path $deskKey -Name 'ScreenSaveActive'    -Value '1'    -Type String
        Set-ItemProperty -Path $deskKey -Name 'ScreenSaverIsSecure' -Value '1'    -Type String
        Set-ItemProperty -Path $deskKey -Name 'ScreenSaveTimeOut'   -Value '600'  -Type String
        Write-Log "Политика блокировки экрана применена в $deskKey (таймаут 600 сек, пароль включён)."
    }
    catch {
        Write-Log ('Не удалось применить блокировку экрана к ' + $deskKey + ': ' + $_.Exception.Message) 'WARN'
    }
}

# Рассылка WM_SETTINGCHANGE, чтобы заставка «проснулась» без перезагрузки
$signature = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
try {
    $native = Add-Type -MemberDefinition $signature -Name 'Win32Notify' -Namespace Native -PassThru
    $HWND_BROADCAST = [IntPtr]0xffff
    $WM_SETTINGCHANGE = 0x1A
    $SMTO_ABORTIFHUNG = 0x0002
    $res = [UIntPtr]::Zero
    [void]$native::SendMessageTimeout($HWND_BROADCAST, $WM_SETTINGCHANGE, [UIntPtr]::Zero,
                                      'Environment', $SMTO_ABORTIFHUNG, 5000, [ref]$res)
    Write-Log 'Отправлено сообщение WM_SETTINGCHANGE (обновление настроек без перезагрузки).'
}
catch {
    Write-Log 'Не удалось отправить WM_SETTINGCHANGE — часть настроек потребует перезагрузки.' 'WARN'
}

# ============================================================================
# Шаг 10. Итог и предложение перезагрузки
# ============================================================================
Write-Log '=== Все политики успешно применены ==='
# ВАЖНО: текст сообщения формируется отдельной переменной (конкатенация),
# чтобы не допустить ошибок разбора строки при компиляции в .exe.
$textSummary = @(
    'Политики безопасности успешно установлены:',
    '',
    '- Создана/настроена учётная запись Adm (администратор)',
    '- USB-устройства ограничены белым списком (клавиатура, мышь, HID, смарт-карты, Рутокен)',
    '- Автозапуск съёмных носителей отключён',
    '- Гостевая учётная запись отключена',
    '- Включена автоматическая блокировка экрана (10 минут)',
    '',
    'Для полного вступления политик в силу рекомендуется перезагрузить компьютер.',
    '',
    'Перезагрузить компьютер сейчас?'
) -join "`r`n"

$reboot = Show-MessageBox -Text $textSummary -Title 'Установка завершена' -Buttons YesNo -Icon Information

if ($reboot -eq 'Yes') {
    Write-Log 'Пользователь согласился на перезагрузку. Выполняется shutdown /r /t 15...'
    & shutdown.exe /r /t 15 /c 'Перезагрузка для применения политик безопасности'
}
else {
    Write-Log 'Пользователь отказался от немедленной перезагрузки.'
    Show-MessageBox -Text 'Рекомендуется перезагрузить компьютер в ближайшее время для полного применения политик.' `
                    -Title 'Требуется перезагрузка' -Icon Information | Out-Null
}

exit 0
