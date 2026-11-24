<#
.SYNOPSIS
    Программа №2: «Откат политик» (Unlock) — возврат настроек безопасности,
    установленных Программой №1 (Install-Policies.ps1), в исходное состояние.

.DESCRIPTION
    Выполняемые действия:
      1. Проверка прав администратора; при необходимости — запрос повышения (UAC).
         Программа рассчитана на запуск из-под учётной записи Adm.
      2. Полное удаление ключей политик USB из ветки
         HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall (Restrictions,
         Allow, Deny) — система снова свободно устанавливает любые устройства.
      3. Удаление параметра NoDriveTypeAutoRun (HKLM и HKCU Explorer Policies) —
         восстановление стандартного поведения автозапуска ОС.
      4. Удаление принудительно созданных параметров блокировки экрана
         (ScreenSaveActive, ScreenSaverIsSecure, ScreenSaveTimeOut) из текущего
         пользователя и HKU\.DEFAULT.
      5. Гостевая учётная запись НЕ включается (в целях безопасности).
      6. Учётная запись Adm НЕ удаляется.
      7. Логирование действий в C:\Temp\USB_Lockdown.log.

.NOTES
    Если установка политик завершилась сбоем, можно вручную импортировать
    резервную копию backup_device.reg (Рабочий стол или C:\Temp).
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ============================================================================
# Глобальные настройки
# ============================================================================
$script:LogDir  = 'C:\Temp'
$script:LogFile = Join-Path $script:LogDir 'USB_Lockdown.log'

$DeviceInstallBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall'
$ExplorerPolHKLM   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$ExplorerPolHKCU   = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$DesktopDefault    = 'HKU\.DEFAULT\Control Panel\Desktop'
$DesktopCurrent    = 'HKCU:\Control Panel\Desktop'
$StoragePol        = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices'

# ============================================================================
# Вспомогательные функции
# ============================================================================

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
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
    Write-Log 'Текущая сессия не имеет прав администратора. Запрашиваем повышение (UAC)...' 'WARN'
    $argList = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = $argList
    $psi.Verb = 'runas'
    $psi.UseShellExecute = $true
    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
        Write-Log 'Скрипт перезапущен с правами администратора.'
        exit 0
    }
    catch {
        Write-Log "Отказ в повышении привилегий: $($_.Exception.Message)" 'ERROR'
        exit 1
    }
}

function Show-MessageBox {
    param(
        [Parameter(Mandatory)][string]$Text,
        [string]$Title = 'Откат политик безопасности',
        [System.Windows.Forms.MessageBoxButtons]$Buttons = 'OK',
        [System.Windows.Forms.MessageBoxIcon]$Icon = 'Information'
    )
    Add-Type -AssemblyName System.Windows.Forms
    return [System.Windows.Forms.MessageBox]::Show($Text, $Title, $Buttons, $Icon)
}

function Remove-KeyIfExists {
    <# Рекурсивно удаляет ключ реестра, если существует #>
    param([string]$Path)
    if (Test-Path $Path) {
        try {
            Remove-Item -Path $Path -Recurse -Force
            Write-Log "Удалён ключ реестра: $Path"
            return $true
        }
        catch {
            Write-Log "Не удалось удалить ключ '$Path': $($_.Exception.Message)" 'ERROR'
            return $false
        }
    }
    else {
        Write-Log "Ключ не найден (уже удалён): $Path"
        return $false
    }
}

function Remove-PropertyIfExists {
    param([string]$Path, [string]$Name)
    if (Test-Path $Path) {
        $prop = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            try {
                Remove-ItemProperty -Path $Path -Name $Name -Force
                Write-Log "Удалён параметр '$Name' из $Path"
            }
            catch {
                Write-Log "Не удалось удалить параметр '$Name' из '$Path': $($_.Exception.Message)" 'ERROR'
            }
        }
        else {
            Write-Log "Параметр '$Name' отсутствует в $Path — пропуск."
        }
    }
    else {
        Write-Log "Ключ $Path отсутствует — пропуск удаления параметра '$Name'."
    }
}

# ============================================================================
# Шаг 0. Проверка прав администратора
# ============================================================================
if (-not (Test-Admin)) {
    Invoke-SelfElevate
}
Write-Log '=== Запуск Программы отката политик (Unlock) ==='
Write-Log "Пользователь: $env:USERDOMAIN\$env:USERNAME"

# Информация о текущей учётной записи (программа рассчитана на запуск из-под Adm)
if ($env:USERNAME -notmatch '^Adm$') {
    Write-Log ("ВНИМАНИЕ: программа запущена не из-под учётной записи Adm " +
               '(текущий пользователь: {0}). Продолжаем работу от имени администратора.' -f $env:USERNAME) 'WARN'
}

# ============================================================================
# Шаг 1. Подтверждение действия пользователем
# ============================================================================
# ВАЖНО: текст сообщения формируется отдельной переменной (конкатенация),
# чтобы не допустить ошибок разбора строки при компиляции в .exe.
$textConfirm = @(
    'Программа вернет настройки безопасности в исходное состояние:',
    '',
    '- Будут сняты ограничения на установку USB-устройств',
    '- Будет восстановлено стандартное поведение автозапуска',
    '- Будут сняты принудительные настройки блокировки экрана',
    '',
    'Гостевая учётная запись останется ОТКЛЮЧЕННОЙ, учётная запись Adm удалена НЕ БУДЕТ.',
    '',
    'Продолжить?'
) -join "`r`n"

$confirm = Show-MessageBox -Text $textConfirm -Title 'Подтверждение отката' -Buttons YesNo -Icon Question

if ($confirm -ne 'Yes') {
    Write-Log 'Пользователь отменил операцию отката. Работа программы завершена.'
    exit 0
}

# ============================================================================
# Шаг 2. Удаление политик USB (DeviceInstall Restrictions)
# ============================================================================
Write-Log 'Удаляем политики ограничения установки устройств...'

# Удаляем подключи Restrictions целиком (Allow/Deny внутри)
Remove-KeyIfExists "$DeviceInstallBase\Restrictions" | Out-Null

# Удаляем связанные параметры из корня DeviceInstall, если они там остались
foreach ($v in @('DenyUnlistedDevices', 'AllowAllDevices')) {
    Remove-PropertyIfExists -Path $DeviceInstallBase -Name $v
}

# Если после очистки ключ DeviceInstall пуст — удаляем и его
try {
    if (Test-Path $DeviceInstallBase) {
        $subKeys    = @(Get-ChildItem -Path $DeviceInstallBase -ErrorAction SilentlyContinue)
        $valueNames = (@(Get-Item $DeviceInstallBase).GetValueNames())
        if ($subKeys.Count -eq 0 -and $valueNames.Count -eq 0) {
            Remove-Item -Path $DeviceInstallBase -Force
            Write-Log "Пустой ключ удалён: $DeviceInstallBase"
        }
    }
}
catch {
    Write-Log "Не удалось проверить/удалить корневой ключ DeviceInstall: $($_.Exception.Message)" 'WARN'
}

# Снятие запрета съёмных накопителей
Remove-PropertyIfExists -Path $StoragePol -Name 'Deny_All'
try {
    if ((Test-Path $StoragePol) -and
        (@(Get-Item $StoragePol).GetValueNames()).Count -eq 0 -and
        @(Get-ChildItem $StoragePol -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -Path $StoragePol -Force
        Write-Log "Пустой ключ удалён: $StoragePol"
    }
}
catch {
    Write-Log ('Не удалось удалить ключ ' + $StoragePol + ': ' + $_.Exception.Message) 'WARN'
}

# ============================================================================
# Шаг 3. Восстановление автозапуска (удаление NoDriveTypeAutoRun)
# ============================================================================
Write-Log 'Восстанавливаем стандартное поведение автозапуска...'
foreach ($key in @($ExplorerPolHKLM, $ExplorerPolHKCU)) {
    Remove-PropertyIfExists -Path $key -Name 'NoDriveTypeAutoRun'
}

# ============================================================================
# Шаг 4. Восстановление настроек блокировки экрана
# ============================================================================
Write-Log 'Удаляем принудительные параметры блокировки экрана...'
foreach ($deskKey in @($DesktopCurrent, $DesktopDefault)) {
    foreach ($v in @('ScreenSaveActive', 'ScreenSaverIsSecure', 'ScreenSaveTimeOut')) {
        Remove-PropertyIfExists -Path $deskKey -Name $v
    }
}

# Уведомление системе об изменении настроек (без перезагрузки часть применится сразу)
$signature = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
try {
    Add-Type -MemberDefinition $signature -Name 'Win32Notify' -Namespace Native -PassThru | Out-Null
    $HWND_BROADCAST = [IntPtr]0xffff
    $WM_SETTINGCHANGE = 0x1A
    $SMTO_ABORTIFHUNG = 0x0002
    $res = [UIntPtr]::Zero
    [void][Native.Win32Notify]::SendMessageTimeout($HWND_BROADCAST, $WM_SETTINGCHANGE,
        [UIntPtr]::Zero, 'Environment', $SMTO_ABORTIFHUNG, 5000, [ref]$res)
    Write-Log 'Отправлено сообщение WM_SETTINGCHANGE.'
}
catch {
    Write-Log "Не удалось отправить WM_SETTINGCHANGE: $($_.Exception.Message)" 'WARN'
}

# ============================================================================
# Шаг 5. Гостевая учётная запись и Adm — БЕЗ ИЗМЕНЕНИЙ (по требованиям ТЗ)
# ============================================================================
Write-Log 'Гостевая учётная запись остаётся отключённой (намеренно, в целях безопасности).'
Write-Log 'Учётная запись Adm не удаляется — она остаётся в системе для дальнейшего использования.'

# ============================================================================
# Шаг 6. Итог
# ============================================================================
Write-Log '=== Откат политик завершён ==='
Show-MessageBox -Text 'Настройки успешно возвращены в исходное состояние. Рекомендуется перезагрузка.' `
                -Title 'Откат завершён' -Buttons OK -Icon Information | Out-Null

exit 0
