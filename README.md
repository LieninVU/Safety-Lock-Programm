# USB Lockdown — набор скриптов настройки политик безопасности Windows

Пара PowerShell-скриптов для автоматизированной настройки политик безопасности
на рабочих станциях **Windows 10 / Windows 11 / Windows Server**:

| Файл | Назначение |
|---|---|
| `Install-Policies.ps1` | **Программа №1 «Установка политик» (Lockdown)** — создаёт учётную запись `Adm`, настраивает белый список USB, отключает автозапуск и гостя, включает блокировку экрана. |
| `Unlock-Policies.ps1`  | **Программа №2 «Откат политик» (Unlock)** — снимает все применённые ограничения (учётная запись `Adm` и отключённый гость сохраняются). |

Обе программы пишут лог действий в `C:\Temp\USB_Lockdown.log`.

---

## Быстрый старт

```powershell
# Установка политик (запросит UAC, пароль Adm дважды, подтверждение ОК)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-Policies.ps1

# Откат политик (запускать из-под Adm; при отсутствии прав запросит UAC)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Unlock-Policies.ps1
```

Компиляция в `.exe` (опционально, через [PS2EXE](https://github.com/MScholtes/PS2EXE)):

```powershell
ps2exe .\Install-Policies.ps1 .\Install-Policies.exe /NET48 /NO_CONSOLE
ps2exe .\Unlock-Policies.ps1  .\Unlock-Policies.exe  /NET48 /NO_CONSOLE
```

---

## Программа №1 — что делает по шагам

1. **Права администратора.** При запуске без прав выполняется самоповышение через UAC.
2. **Пароль Adm.** Скрытый ввод (`Read-Host -AsSecureString`) с двойным подтверждением
   (до 3 попыток). Пустой пароль / несовпадение — понятная ошибка и выход.
3. **Модальное окно:** «Внимание! Извлеките из компьютера все USB-устройства, КРОМЕ
   клавиатуры, мыши и Рутокена (ЭЦП). После извлечения нажмите ОК…». Скрипт ждёт ОК.
4. **Резервное копирование реестра** до изменений:
   `reg export HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall` →
   `backup_device.reg` на Рабочий стол **и** в `C:\Temp`.
5. **Учётная запись Adm**: создание (или обновление пароля), `PasswordNeverExpires`,
   добавление в локализованную группу администраторов («Администраторы»/«Administrators»
   определяется по SID). **При ошибке создания (например, слабый пароль по политике
   сложности) политики блокировки НЕ применяются — программа прерывается.**
6. **Белый список USB** (эмуляция GPO через реестр
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`):
   * сканирование подключённых устройств (`Get-PnpDevice`, резервный путь — CIM
     `Win32_PnPEntity`);
   * разрешение по ключевым словам имени/HardwareID: `RuToken`, `Рутокен`, `Aktiv`,
     `VID_0A89`;
   * разрешение классов `Keyboard`, `Mouse`, `HIDClass`, `SmartCardReader`;
   * занесение HardwareID уже подключённых разрешённых устройств в `Allow`
     (уже работающие устройства не затрагиваются);
   * запрет установки устройств вне списка + `DENY` классов `DiskDrive`, `CDROM`,
     `TapeDrive`, `WPD`, `SBP2`, `FDC`;
   * дополнительно `RemovableStorageDevices\Deny_All = 1`.
7. **Автозапуск:** `NoDriveTypeAutoRun = 255 (0xFF)` в HKLM и HKCU
   `...\CurrentVersion\Policies\Explorer`.
8. **Гость:** отключение `Гость`/`Guest` (`Disable-LocalUser` + страховка `net user`).
9. **Блокировка экрана (10 мин):** `ScreenSaveActive=1`, `ScreenSaverIsSecure=1`,
   `ScreenSaveTimeOut=600` в HKCU и `HKU\.DEFAULT\Control Panel\Desktop`,
   рассылка `WM_SETTINGCHANGE`.
10. **Предложение перезагрузки** (Yes/No, `shutdown /r /t 15`).

## Программа №2 — что делает

* Самоповышение через UAC при необходимости; предупреждение, если запущена не из-под `Adm`.
* Полное удаление ключа `...\DeviceInstall\Restrictions` (+ пустого корневого
  `DeviceInstall`) — система снова свободно устанавливает любые устройства.
* Удаление `Deny_All` из `RemovableStorageDevices`.
* Удаление `NoDriveTypeAutoRun` (HKLM/HKCU) — стандартное поведение автозапуска.
* Удаление `ScreenSaveActive`, `ScreenSaverIsSecure`, `ScreenSaveTimeOut`
  (HKCU и `HKU\.DEFAULT`) — настройки возвращаются к пользовательским.
* **Гостевая запись НЕ включается** (безопасность по умолчанию).
* **Учётная запись Adm НЕ удаляется.**
* Финальное сообщение: *«Настройки успешно возвращены в исходное состояние.
  Рекомендуется перезагрузка.»*

---

## Безопасность и отказоустойчивость

* **Лог:** `C:\Temp\USB_Lockdown.log` (метка времени + уровень + действие) — обе программы.
* **Ручной аварийный откат:** импортировать `backup_device.reg` (двойной клик или
  `reg import backup_device.reg`), затем перезагрузиться.
* Скрипты идемпотентны: повторный запуск `Install-Policies.ps1` обновляет пароль Adm
  и перезаписывает политики; `Unlock-Policies.ps1` корректно работает, если политик уже нет.

## Известные особенности

* Имена параметров `Allow`/`Deny` в `Restrictions` произвольны — Windows использует
  значения (строки правил DeviceID/CLASS), а не имена параметров.
* Для полноценного применения DeviceInstall-политик может потребоваться перезагрузка.
* На русскоязычной Windows имя группы администраторов («Администраторы») определяется
  программно через WellKnown SID, поэтому скрипт одинаково работает на RU/EN системах.
