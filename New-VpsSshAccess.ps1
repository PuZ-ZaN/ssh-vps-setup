<#
.SYNOPSIS
    Готовит новый VPS: отдельный sudo-пользователь, беспарольный вход по ключу,
    hardening sshd (смена порта, запрет root и паролей) и установка AmneziaWG.

.DESCRIPTION
    Скрипт делает всю рутину, которую обычно выполняют руками при аренде сервера:

      1. проверяет, что на месте Windows OpenSSH (ssh, ssh-keygen);
      2. читает параметры из аргументов, файла конфигурации или спрашивает их;
      3. генерирует отдельную пару ключей ed25519 под этот сервер;
      4. открывает первичный доступ: заливает публичный ключ временному
         администратору (по умолчанию root) через пароль, который спрашивает
         сам ssh — сам скрипт этот пароль не хранит. Серверный скрипт едет на
         сервер без scp: по stdin в base64 и сверяется по SHA-256; если на
         сервере нет base64/openssl или задан -PasteInNano, скрипт открывает
         nano (пакет nano-full, при отсутствии — nano) и просит вставить текст
         из буфера обмена, после чего тоже сверяет хеш;
      5. на сервере создаёт нового пользователя, задаёт ему пароль, добавляет
         в группу sudo и кладёт ключ ИМЕННО в его ~/.ssh/authorized_keys;
      6. удаляет все файлы из /etc/ssh/sshd_config.d/ и записывает параметры
         прямо в /etc/ssh/sshd_config и /etc/ssh/sshd_config.ucf-dist:
         новый порт, PermitRootLogin no, PasswordAuthentication no,
         PubkeyAuthentication yes, UsePAM yes. Сначала порт открывается рядом
         со старым и проверяется вход, затем старый порт закрывается —
         в итоге sshd слушает ТОЛЬКО новый порт;
      7. открывает ВТОРУЮ (резервную) SSH-сессию — она переживает перезапуск
         sshd, и через неё можно мгновенно откатиться, если новый конфиг плохой;
      8. проверяет вход новым пользователем на новом порту и только потом
         подтверждает успех (иначе резервная сессия откатит sshd-конфиг);
      9. запускает установщик AmneziaWG от имени нового пользователя через sudo;
     10. прописывает блок Host в ~/.ssh/config и печатает итог.

    Скрипт можно запускать повторно: перед работой он опрашивает сервер и
    проверяет, что уже сделано (пользователь, sudo, ключ, порты и hardening,
    установлен и запущен ли AmneziaWG), после чего выполняет только недостающее.
    Если сервер уже настроен, вход идёт новым пользователем на новом порту
    через sudo с паролем из аргументов/конфига.

    Дополнительно на сервере остаётся сторожевой таймер: если скрипт оборвётся
    между перезапуском sshd и подтверждением успеха, конфиг автоматически
    вернётся к состоянию «старый порт открыт», и вы не закроете себе доступ.

    Работает на штатном Windows OpenSSH, сторонние утилиты (PuTTY, sshpass) не
    нужны. Совместим с Windows PowerShell 5.1 и PowerShell 7+.

.PARAMETER IP
    IP-адрес или домен сервера. Если не задан — скрипт спросит.

.PARAMETER Alias
    Короткое имя для ~/.ssh/config, чтобы ходить как `ssh vps`. По умолчанию
    спросит (подсказка: vps).

.PARAMETER User
    Временный администратор, под которым скрипт заходит на сервер, пока нового
    пользователя ещё нет. По умолчанию root. Для не-root пользователя на сервере
    должен быть sudo без пароля.

.PARAMETER Port
    Текущий SSH-порт сервера (до настройки). По умолчанию 22.

.PARAMETER NewUser
    Имя нового пользователя. Если не задано — спросит (по умолчанию deploy).

.PARAMETER NewUserPassword
    Пароль нового пользователя. Нужен для sudo (вход по паролю после hardening
    выключен). Если не задан — скрипт спросит его дважды, не показывая на экране.

.PARAMETER KeyPassphrase
    Кодовая фраза приватного ключа, если он зашифрован. Позволяет снять фразу
    с временной копии без интерактивного ввода — удобно, если в консоли не
    набираются заглавные буквы или ввод в терминале урезан. Можно задать в
    конфиге как KeyPassphrase. Учтите: значение из аргумента командной строки
    на время запуска видно в списке процессов.

.PARAMETER SshPort
    Новый SSH-порт. По умолчанию 2222. Если совпадает с -Port, порт не меняется.

.PARAMETER KeyName
    Имя файла ключа в папке .ssh. По умолчанию id_ed25519_<алиас>.

.PARAMETER NoPassphrase
    Не спрашивать кодовую фразу вообще — сразу создать ключ без неё.
    По умолчанию фразу спрашивает сам ssh-keygen: хочешь — вводишь, не хочешь — жмёшь Enter.

.PARAMETER SkipUpload
    Не заливать ключ временному администратору. Нужно, когда хостер уже вставил
    публичный ключ в панели при создании сервера.

.PARAMETER Regenerate
    Пересоздать ключ, даже если файл с таким именем уже есть (старая пара будет удалена).
    Без этого флага существующий ключ переиспользуется — так нельзя случайно снести рабочий доступ.

.PARAMETER Force
    Не задавать уточняющих вопросов (продолжать, даже если сервер не ответил на пинг порта,
    и молча чистить устаревший отпечаток в known_hosts). Ключи этот флаг не удаляет.

.PARAMETER SkipAmnezia
    Не устанавливать AmneziaWG. Тогда скрипт ограничится доступом и hardening.

.PARAMETER PasteInNano
    Не передавать серверный скрипт автоматически, а открыть nano и попросить
    вставить текст из буфера обмена (Ctrl+V). Запасной путь: нужен, если на
    сервере нет ни base64, ни openssl, либо если хочется вставить руками.

.PARAMETER RollbackTimeout
    Сколько секунд сторожевой таймер ждёт подтверждения успеха, прежде чем
    вернуть старый sshd-конфиг. По умолчанию 180.

.PARAMETER ConfigPath
    Файл конфигурации. Если не указан, берётся vps-access.conf рядом со скриптом
    (если он есть). Аргументы командной строки важнее конфига, конфиг важнее
    вопросов.

.PARAMETER SshDir
    Папка .ssh. Менять нужно только для тестов, по умолчанию C:\Users\<ты>\.ssh.

.EXAMPLE
    .\New-VpsSshAccess.ps1
    Интерактивный режим: спросит IP, алиас, имя и пароль нового пользователя.

.EXAMPLE
    .\New-VpsSshAccess.ps1 -IP 203.0.113.10 -Alias prod -NewUser deploy -SshPort 2222
    Всё задано аргументами, вручную вводится только пароль нового пользователя
    и пароль root для первичного входа.

.EXAMPLE
    .\New-VpsSshAccess.ps1 -ConfigPath .\prod.conf
    Всё берётся из конфига; чего в нём нет — спросит.

.NOTES
    Формат файла конфигурации (vps-access.conf) — простые пары «ключ = значение».
    Комментарии — только отдельной строкой, начиная с # или ; (внутри строки они
    не отрезаются: иначе нельзя было бы задать пароль со знаком ;). Регистр
    ключей не важен.

        # временный администратор, под которым идёт первичный вход
        User            = root
        # текущий порт сервера
        Port            = 22
        IP              = 203.0.113.10
        Alias           = prod
        NewUser         = deploy
        NewUserPassword = Pr1vatny-Parol-2026
        # если приватный ключ защищён кодовой фразой — можно задать её здесь,
        # чтобы скрипт не спрашивал ввод (удобно, когда в консоли не набираются
        # заглавные буквы). Значение — секрет, держи файл закрытым.
        KeyPassphrase   = Fraza-Klyucha-2026
        SshPort         = 2222
        SkipAmnezia     = no
        RollbackTimeout = 180

    Пароль нового пользователя — только латиница, цифры и знаки: при передаче
    на сервер другие символы могут исказиться. Пароль в открытом файле — это
    удобно, но небезопасно: держи файл в папке, куда не ходят другие, либо не
    записывай пароль вовсе и вводи его на вопрос.

    После hardening вход root и вход по паролю выключены: остаётся только ключ
    нового пользователя. Пароль нового пользователя нужен для sudo.
    Откат на сервере (если что-то пошло не так): sudo bash /root/vps-setup.sh rollback

    Автор: vihrea1337. Лицензия MIT.
#>

[CmdletBinding()]
param(
    [string] $IP,
    [string] $Alias,
    [string] $User,
    [int]    $Port = 0,
    [string] $NewUser,
    [string] $NewUserPassword,
    [string] $KeyPassphrase,
    [int]    $SshPort = 0,
    [string] $KeyName,
    [switch] $NoPassphrase,
    [switch] $SkipUpload,
    [switch] $Regenerate,
    [switch] $Force,
    [switch] $SkipAmnezia,
    [switch] $PasteInNano,
    [int]    $RollbackTimeout = 180,
    [string] $ConfigPath,
    [string] $SshDir = (Join-Path $env:USERPROFILE '.ssh')
)

$ErrorActionPreference = 'Stop'

# Вывод сервера приходит в UTF-8: без этого в консоли Windows будет каша.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

# ---------------------------------------------------------------------------
# Вывод: каждый шаг печатается в консоль, чтобы было видно, что происходит
# ---------------------------------------------------------------------------

$script:StepNo = 0

function Write-Step {
    param([string] $Text)
    $script:StepNo++
    Write-Host ''
    Write-Host ("[{0}] {1}" -f $script:StepNo, $Text) -ForegroundColor Cyan
}

function Write-Info { param([string] $Text) Write-Host "    $Text" -ForegroundColor Gray }
function Write-Ok   { param([string] $Text) Write-Host "    OK  $Text" -ForegroundColor Green }
function Write-Note { param([string] $Text) Write-Host "    !   $Text" -ForegroundColor Yellow }

function Write-Cmd {
    # Печатаем команду перед запуском — чтобы можно было повторить её руками
    param([string] $Text)
    Write-Host "    > $Text" -ForegroundColor DarkGray
}

function Stop-WithError {
    param([string] $Text)
    Write-Host ''
    Write-Host "ОШИБКА: $Text" -ForegroundColor Red
    # Не оставляем наш ключ в root, если до hardening дело не дошло
    try { Remove-TempRootKey } catch { }
    # И не оставляем расшифрованную копию ключа
    try { Remove-TempAuthKey } catch { }
    # И не оставляем висящую резервную сессию
    try { Stop-BackupSession } catch { }
    exit 1
}

$script:TempRootKey = $false
$script:FinalStage = $false

function Remove-TempRootKey {
    <#
        Убирает НАШ ключ из /root/.ssh/authorized_keys, если он был добавлен
        только для первичного входа и hardening ещё не начался. На финальной
        стадии не трогаем: там ключ из root убирает уже серверный confirm,
        а до подтверждения успеха он нужен как аварийный вход.
    #>
    if (-not $script:TempRootKey -or $script:FinalStage) { return }
    $script:TempRootKey = $false
    if (-not $publicKey -or -not $keyPath -or -not $destination) { return }

    $safe = $publicKey.Replace("'", "'\''")
    $cmd = "if [ ! -f ~/.ssh/authorized_keys ]; then echo KEY_NONE; elif ! grep -qxF '$safe' ~/.ssh/authorized_keys; then echo KEY_ABSENT; else grep -vxF '$safe' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.vpstmp; mv ~/.ssh/authorized_keys.vpstmp ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; echo KEY_REMOVED; fi"
    $res = Invoke-Capture 'ssh' @(
        '-p', "$Port", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
        '-o', 'StrictHostKeyChecking=accept-new', $destination, $cmd
    )
    $txt = ($res.Lines -join ' ')
    if ($txt -match 'KEY_REMOVED') {
        Write-Info 'временный ключ убран из /root/.ssh/authorized_keys'
    } elseif ($txt -match 'KEY_ABSENT|KEY_NONE') {
        Write-Info 'временного ключа в root уже нет'
    } else {
        Write-Note 'не удалось убрать временный ключ из root — убери его вручную'
    }
}

function Confirm-Action {
    param([string] $Question, [switch] $DefaultYes)
    if ($Force) { return $true }
    $suffix = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $answer = (Read-Host "    $Question $suffix").Trim().ToLower()
    if ($answer -eq '') { return [bool]$DefaultYes }
    return ($answer -eq 'y' -or $answer -eq 'yes' -or $answer -eq 'д' -or $answer -eq 'да')
}

function Test-KeyEncrypted {
    <#
        Зашифрован ли приватный ключ кодовой фразой.
        В формате openssh-key-v1 имя шифра лежит в самом начале тела base64:
        у ключа без фразы это "none", и вторая строка файла начинается
        с характерного префикса. Так можно узнать это, ничего не спрашивая.
    #>
    param([string] $Path)

    $lines = @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)
    if ($lines.Count -lt 2) { return $true }   # непонятный формат — считаем, что фраза есть
    return -not $lines[1].StartsWith('b3BlbnNzaC1rZXktdjEAAAAABG5vbmU')
}

function Read-SecretText {
    <# Спрашивает строку, не показывая её на экране, и возвращает обычной строкой. #>
    param([string] $Prompt)
    $secure = Read-Host "    $Prompt" -AsSecureString
    $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
}

# ---------------------------------------------------------------------------
# Файл конфигурации
# ---------------------------------------------------------------------------

function Read-VpsConfigFile {
    param([string] $Path)

    $cfg = @{}
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $cfg }

    # UTF8 читаем явно: иначе PowerShell 5.1 разберёт русские комментарии как ANSI
    foreach ($raw in @(Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $line = $raw.Trim()
        if (-not $line) { continue }
        if ($line.StartsWith('#') -or $line.StartsWith(';') -or $line.StartsWith('[')) { continue }
        $eq = $line.IndexOf('=')
        if ($eq -lt 1) { continue }
        $key = $line.Substring(0, $eq).Trim().ToLowerInvariant()
        $val = $line.Substring($eq + 1).Trim()
        # Снимаем обрамляющие кавычки, если они есть
        if ($val.Length -ge 2) {
            $first = $val.Substring(0, 1); $last = $val.Substring($val.Length - 1, 1)
            if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        $cfg[$key] = $val
    }
    return $cfg
}

function Get-CfgValue {
    param([hashtable] $Config, [string[]] $Names)
    foreach ($n in $Names) {
        $k = $n.ToLowerInvariant()
        if ($Config.ContainsKey($k) -and -not [string]::IsNullOrWhiteSpace($Config[$k])) {
            return $Config[$k]
        }
    }
    return $null
}

function ConvertTo-ConfigInt {
    param([string] $Value, [string] $Name)
    $n = 0
    if ([int]::TryParse($Value, [ref] $n) -and $n -gt 0 -and $n -le 65535) { return $n }
    Stop-WithError "в конфиге $Name = '$Value' — это не номер порта"
}

function ConvertTo-ConfigBool {
    param([string] $Value)
    if (-not $Value) { return $false }
    return (@('1', 'true', 'yes', 'y', 'on', 'да', 'д') -contains $Value.Trim().ToLowerInvariant())
}

# ---------------------------------------------------------------------------
# Вспомогательное
# ---------------------------------------------------------------------------

function Test-TcpPort {
    param([string] $Target, [int] $TcpPort, [int] $TimeoutMs = 5000)

    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($Target, $TcpPort, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($client) { $client.Close() }
    }
}

function Invoke-Capture {
    <#
        Запускает внешнюю программу и забирает ТОЛЬКО её stdout.
        Важно: stderr не перенаправляем. В Windows PowerShell 5.1 при
        $ErrorActionPreference = 'Stop' любой redirect stderr (2>$null, 2>&1)
        превращает безобидное предупреждение ssh в terminating error и роняет
        скрипт. Поэтому stdout читаем присваиванием, а stderr пусть идёт в консоль.
    #>
    param([string] $Exe, [string[]] $Arguments)

    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments
        return [pscustomobject]@{
            Code  = $LASTEXITCODE
            Lines = @($out | ForEach-Object { [string] $_ })
        }
    } finally {
        $ErrorActionPreference = $old
    }
}

function Test-KeyLogin {
    param([string] $Destination, [int] $SshPort, [string] $KeyFile, [string] $Probe = 'true')

    $r = Invoke-Capture 'ssh' @(
        '-p', "$SshPort", '-i', $KeyFile, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
        '-o', 'StrictHostKeyChecking=accept-new', $Destination, $Probe
    )
    return ($r.Code -eq 0)
}

function Get-RemoteHash {
    <# Хеш файла на сервере тем алгоритмом, который там есть (sha256sum/md5sum). #>
    param([string[]] $SshBase, [string] $Destination, [string] $Hasher, [string] $Path)

    if (-not $Hasher -or $Hasher -eq 'none') { return $null }
    $r = Invoke-Capture 'ssh' ($SshBase + @($Destination, "$Hasher $Path"))
    foreach ($line in $r.Lines) {
        if ($line -match '^([0-9a-fA-F]{32,64})\s') { return $Matches[1].ToLowerInvariant() }
    }
    return $null
}

$script:TempAuthKey = $null

function Initialize-AuthKey {
    <#
        Возвращает путь к ключу, которым можно ходить по ssh без интерактивных
        вопросов. Если ключ защищён кодовой фразой:
          1) пробуем ssh-agent — фраза спросится один раз при ssh-add;
          2) если агент недоступен (служба не запускается без админа) — делаем
             временную копию без фразы. Оригинал не меняется, копия удаляется
             в конце работы скрипта.
        Возвращает $null, если ни один способ не сработал.
    #>
    param([string] $KeyFile, [string] $Passphrase)

    Write-Note 'ключ защищён кодовой фразой — для автонастройки нужен вход без вопросов'

    # 1) ssh-agent — только если фразу не передали: ssh-add не умеет брать её
    #    из аргумента и спрашивает в консоли
    if (-not $Passphrase) {
        $service = Get-Service -Name 'ssh-agent' -ErrorAction SilentlyContinue
        if ($service) {
            if ($service.Status -ne 'Running') {
                try {
                    Start-Service -Name 'ssh-agent' -ErrorAction Stop
                    Write-Info 'служба ssh-agent запущена'
                } catch {
                    Write-Info 'ssh-agent запустить не удалось (нужны права администратора)'
                }
            }
            $add = Invoke-Capture 'ssh-add' @($KeyFile)
            if ($add.Code -eq 0) {
                Write-Ok 'ключ загружен в ssh-agent — дальше вход пойдёт без вопросов'
                return $KeyFile
            }
        }
    }

    # 2) временная копия без фразы
    Write-Note 'делаю временную копию ключа без фразы (оригинал не меняется)'
    $tmp = Join-Path (Split-Path -Parent $KeyFile) ('.vps-tmp-' + (Split-Path -Leaf $KeyFile))
    try {
        Copy-Item -LiteralPath $KeyFile -Destination $tmp -Force -ErrorAction Stop
    } catch {
        Write-Note "не удалось скопировать ключ: $($_.Exception.Message)"
        return $null
    }

    if ($Passphrase) {
        Write-Info 'фраза взята из аргумента/конфига — снимаю её с копии без ввода'
        & ssh-keygen -p -f $tmp -P $Passphrase -N '""' -q
    } else {
        Write-Info 'ssh-keygen сейчас спросит кодовую фразу ОДИН раз — только чтобы снять её с копии'
        & ssh-keygen -p -f $tmp -N '""'
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tmp)) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        if ($Passphrase) {
            Write-Note 'фраза не подошла — проверь KeyPassphrase'
        } else {
            Write-Note 'снять фразу с копии не удалось'
        }
        return $null
    }
    $script:TempAuthKey = $tmp
    Write-Ok "временная копия без фразы готова: $tmp"
    return $tmp
}

function Remove-TempAuthKey {
    if ($script:TempAuthKey -and (Test-Path -LiteralPath $script:TempAuthKey)) {
        Remove-Item -LiteralPath $script:TempAuthKey -Force -ErrorAction SilentlyContinue
    }
    $script:TempAuthKey = $null
}

# ---------------------------------------------------------------------------
# Серверный скрипт (bash). Кладётся на сервер один раз и вызывается командами:
#   prepare | finalize | rollback | watchdog <сек> | confirm | status
# Подстановки @@...@@ заменяются ниже на реальные значения.
# ---------------------------------------------------------------------------

$RemoteTemplate = @'
#!/usr/bin/env bash
# ============================================================================
#  vps-setup.sh — серверная часть New-VpsSshAccess.ps1
#
#  Подкоманды:
#    survey       показать, что уже сделано (ничего не меняет)
#    ensure-user  создать/донастроить пользователя, sudo и ключ
#    bridge       sshd слушает старый И новый порт (переходное состояние)
#    final        sshd слушает ТОЛЬКО новый порт + hardening
#    rollback     вернуть конфиг sshd из снимка
#    watchdog     аварийный откат через N секунд без подтверждения
#    confirm      отметить успех и убрать ключ из root
# ============================================================================
set -uo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

NEW_USER='@@NEW_USER@@'
SSH_PORT='@@SSH_PORT@@'
OLD_PORT='@@OLD_PORT@@'
PUBKEY='@@PUBKEY@@'

STATE_DIR='/root/.vps-setup'
LOG_FILE='/var/log/vps-setup.log'
SSHD_MAIN='/etc/ssh/sshd_config'
SSHD_UCF='/etc/ssh/sshd_config.ucf-dist'
SSHD_DIR='/etc/ssh/sshd_config.d'
SOCKET_DROPIN='/etc/systemd/system/ssh.socket.d/10-vps-port.conf'
OK_FILE="/home/${NEW_USER}/.vps-setup.ok"
BEGIN_MARK='# ==== VpsSshAccess BEGIN ===='
END_MARK='# ==== VpsSshAccess END ===='

mkdir -p "$STATE_DIR" 2>/dev/null || true
chmod 700 "$STATE_DIR" 2>/dev/null || true
touch "$LOG_FILE" 2>/dev/null || LOG_FILE=/dev/null

log()  { local m; m="$(date '+%F %T') $*"; printf '%s\n' "$m" >>"$LOG_FILE" 2>/dev/null || true; printf '%s\n' "$m"; }
ok()   { log "  OK    $*"; }
warn() { log "  !!!   $*"; }
die()  { log "  ОШИБКА: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "нужен root"; }

# ---------------------------------------------------------------------------
# systemd / порты
# ---------------------------------------------------------------------------

service_unit() {
  local units=""
  if have systemctl; then
    units=$(systemctl list-unit-files --no-legend --type=service 2>/dev/null | awk '{print $1}')
  fi
  case $'\n'"$units"$'\n' in
    *$'\n'ssh.service$'\n'*)  printf 'ssh\n';  return ;;
    *$'\n'sshd.service$'\n'*) printf 'sshd\n'; return ;;
  esac
  printf 'ssh\n'
}

socket_activated() { have systemctl && systemctl is-active --quiet ssh.socket 2>/dev/null; }

port_listening() {
  local p="$1" out=""
  if have ss; then out=$(ss -ltn 2>/dev/null)
  elif have netstat; then out=$(netstat -ltn 2>/dev/null)
  fi
  [[ "$out" =~ [:.]${p}([^0-9]|$) ]]
}

wait_port() {
  local p="$1" t="${2:-20}" i=0
  while [ "$i" -lt "$t" ]; do
    port_listening "$p" && return 0
    sleep 1
    i=$((i + 1))
  done
  return 1
}

restart_sshd() {
  if have systemctl; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  if socket_activated; then
    systemctl restart ssh.socket 2>/dev/null || return 1
  else
    local u
    u=$(service_unit)
    if have systemctl; then
      systemctl restart "$u" 2>/dev/null || service "$u" restart 2>/dev/null || return 1
    else
      service "$u" restart 2>/dev/null || /etc/init.d/"$u" restart 2>/dev/null || return 1
    fi
  fi
  sleep 1
  return 0
}

# ---------------------------------------------------------------------------
# Снимки и конфиг sshd
# ---------------------------------------------------------------------------

snapshot() {
  local d="$1"
  rm -rf "$d"
  mkdir -p "$d/sshd.d" "$d/systemd" || return 1
  [ -f "$SSHD_MAIN" ] && cp -a "$SSHD_MAIN" "$d/sshd_config"
  [ -f "$SSHD_UCF" ] && cp -a "$SSHD_UCF" "$d/sshd_config.ucf-dist"
  if [ -d "$SSHD_DIR" ]; then cp -a "$SSHD_DIR/." "$d/sshd.d/" 2>/dev/null || true; fi
  if [ -d /etc/systemd/system/ssh.socket.d ]; then
    cp -a /etc/systemd/system/ssh.socket.d/. "$d/systemd/" 2>/dev/null || true
  fi
  return 0
}

restore_snapshot() {
  local d="$1"
  [ -d "$d" ] || { warn "снимок $d не найден"; return 1; }
  rm -f "$SOCKET_DROPIN" 2>/dev/null || true
  if [ -f "$d/sshd_config" ]; then cp -a "$d/sshd_config" "$SSHD_MAIN" 2>/dev/null || true; fi
  if [ -f "$d/sshd_config.ucf-dist" ]; then cp -a "$d/sshd_config.ucf-dist" "$SSHD_UCF" 2>/dev/null || true; fi
  mkdir -p "$SSHD_DIR"
  if [ -d "$d/sshd.d" ]; then
    find "$SSHD_DIR" -mindepth 1 -maxdepth 1 -type f -delete 2>/dev/null || true
    cp -a "$d/sshd.d/." "$SSHD_DIR/" 2>/dev/null || true
  fi
  if [ -d "$d/systemd" ] && [ -n "$(ls -A "$d/systemd" 2>/dev/null)" ]; then
    mkdir -p /etc/systemd/system/ssh.socket.d
    cp -a "$d/systemd/." /etc/systemd/system/ssh.socket.d/ 2>/dev/null || true
  fi
  if have systemctl; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  return 0
}

# Закомментировать активные строки перечисленных директив в одном файле
sshd_strip() {
  local f="$1"; shift
  [ -f "$f" ] || return 0
  local keys="$*"
  awk -v K="$keys" '
    BEGIN { n = split(K, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") keep[tolower(a[i])] = 1 }
    {
      line = $0
      t = line
      sub(/^[ \t]+/, "", t)
      sub(/[ \t]+$/, "", t)
      if (t == "" || t ~ /^#/) { print line; next }
      split(t, p, /[ \t=]+/)
      if (tolower(p[1]) in keep) { print "# " line } else { print line }
    }' "$f" > "${f}.vpstmp" && cat "${f}.vpstmp" > "$f"
  rm -f "${f}.vpstmp"
}

# Убрать наш прошлый блок (чтобы повторный запуск не плодил копии)
remove_our_block() {
  local f="$1"
  [ -f "$f" ] || return 0
  awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
    $0 == b { skip = 1; next }
    $0 == e { skip = 0; next }
    !skip' "$f" > "${f}.vpstmp" && cat "${f}.vpstmp" > "$f"
  rm -f "${f}.vpstmp"
}

prepend_block() {
  local f="$1" tmp="${f}.vpstmp"
  mkdir -p "$(dirname "$f")" 2>/dev/null || true
  [ -f "$f" ] || : > "$f"
  { cat; cat "$f"; } > "$tmp" && cat "$tmp" > "$f"
  rm -f "$tmp"
}

write_socket_dropin() {
  if [ ! -e /lib/systemd/system/ssh.socket ] && [ ! -e /usr/lib/systemd/system/ssh.socket ] \
     && ! socket_activated; then
    return 0
  fi
  mkdir -p /etc/systemd/system/ssh.socket.d
  {
    echo "[Socket]"
    echo "ListenStream="
    local p
    for p in "$@"; do echo "ListenStream=$p"; done
  } > "$SOCKET_DROPIN"
  if have systemctl; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
}

# Полный набор параметров — только в основной конфиг и ucf-dist
apply_final_config() {
  local f="$1"
  remove_our_block "$f"
  sshd_strip "$f" Port PermitRootLogin PasswordAuthentication PubkeyAuthentication UsePAM \
    KbdInteractiveAuthentication ChallengeResponseAuthentication
  {
    echo "$BEGIN_MARK"
    echo "# Создано New-VpsSshAccess.ps1: $(date '+%F %T')"
    echo "Port ${SSH_PORT}"
    echo "PermitRootLogin no"
    echo "PasswordAuthentication no"
    echo "PubkeyAuthentication yes"
    echo "UsePAM yes"
    echo "KbdInteractiveAuthentication no"
    echo "ChallengeResponseAuthentication no"
    echo "$END_MARK"
  } | prepend_block "$f"
}

# Переходное состояние: оба порта, остальные параметры не трогаем
apply_bridge_config() {
  local f="$1"
  remove_our_block "$f"
  sshd_strip "$f" Port
  {
    echo "$BEGIN_MARK"
    echo "# Создано New-VpsSshAccess.ps1: $(date '+%F %T')"
    if [ "$OLD_PORT" = "$SSH_PORT" ]; then
      echo "Port ${SSH_PORT}"
    else
      echo "Port ${OLD_PORT}"
      echo "Port ${SSH_PORT}"
    fi
    echo "$END_MARK"
  } | prepend_block "$f"
}

clear_dropins() {
  if [ -d "$SSHD_DIR" ]; then
    find "$SSHD_DIR" -mindepth 1 -maxdepth 1 -type f -delete 2>/dev/null || true
  fi
}

count_dropins() {
  local n=0
  if [ -d "$SSHD_DIR" ]; then
    n=$(find "$SSHD_DIR" -mindepth 1 -maxdepth 1 -type f 2>/dev/null | wc -l)
  fi
  printf '%s\n' "$n"
}

sshd_ports() {
  sshd -T 2>/dev/null | awk 'tolower($1) == "port" { print $2 }' | sort -n | tr '\n' ' ' | sed 's/ *$//'
}

sshd_value() {
  sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1) == k { print $2; exit }'
}

sshd_test() {
  have sshd || die "на сервере не найден sshd"
  mkdir -p /run/sshd 2>/dev/null || true
  local out="" bad="" i=0
  while [ "$i" -lt 8 ]; do
    if out=$(sshd -t 2>&1); then return 0; fi
    if grep -qi 'privilege separation' <<< "$out"; then
      mkdir -p /run/sshd
      i=$((i + 1)); continue
    fi
    bad=$(sed -n 's/.*[Bb]ad configuration option: *\([A-Za-z0-9]*\).*/\1/p' <<< "$out" | head -1)
    if [ -n "$bad" ]; then
      warn "sshd не знает опцию $bad — убираю её из конфигов"
      sed -i "/^[[:space:]]*${bad}[[:space:]]/Id" "$SSHD_MAIN" 2>/dev/null || true
      [ -f "$SSHD_UCF" ] && sed -i "/^[[:space:]]*${bad}[[:space:]]/Id" "$SSHD_UCF" 2>/dev/null || true
      i=$((i + 1)); continue
    fi
    printf '%s\n' "$out" >&2
    return 1
  done
  return 1
}

is_final_state() {
  [ "$(count_dropins)" -eq 0 ] || return 1
  [ "$(sshd_ports)" = "$SSH_PORT" ] || return 1
  [ "$(sshd_value permitrootlogin)" = "no" ] || return 1
  [ "$(sshd_value passwordauthentication)" = "no" ] || return 1
  [ "$(sshd_value pubkeyauthentication)" = "yes" ] || return 1
  [ "$(sshd_value usepam)" = "yes" ] || return 1
  # Конфиг может быть правильным, а слушать будет не то (socket activation)
  port_listening "$SSH_PORT" || return 1
  if [ "$OLD_PORT" != "$SSH_PORT" ] && port_listening "$OLD_PORT"; then return 1; fi
  return 0
}

# ---------------------------------------------------------------------------
# Пользователь
# ---------------------------------------------------------------------------

user_home() { getent passwd "$NEW_USER" 2>/dev/null | cut -d: -f6; }

user_exists() { id -u "$NEW_USER" >/dev/null 2>&1; }

user_sudo_group() {
  local grp=""
  if getent group sudo >/dev/null 2>&1; then grp=sudo
  elif getent group wheel >/dev/null 2>&1; then grp=wheel
  fi
  printf '%s\n' "$grp"
}

user_in_group() {
  local grp="$1"
  [ -n "$grp" ] && [[ " $(id -nG "$NEW_USER" 2>/dev/null) " == *" $grp "* ]]
}

user_has_key() {
  local home f
  home=$(user_home)
  f="$home/.ssh/authorized_keys"
  [ -n "$home" ] && [ -f "$f" ] && grep -qxF "$PUBKEY" "$f" 2>/dev/null
}

ensure_user() {
  if user_exists; then
    ok "пользователь $NEW_USER уже существует"
    usermod -s /bin/bash "$NEW_USER" 2>/dev/null || true
  else
    useradd -m -s /bin/bash -c "VPS admin" "$NEW_USER" || die "useradd $NEW_USER не удался"
    ok "создан пользователь $NEW_USER"
  fi

  local grp
  grp=$(user_sudo_group)
  [ -n "$grp" ] || die "на сервере нет ни группы sudo, ни wheel"

  if ! have sudo; then
    if have apt-get; then
      log "  sudo не установлен — ставлю"
      DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null || true
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo </dev/null >/dev/null 2>&1 \
        || die "не удалось установить sudo"
    else
      die "sudo не установлен, а пакетного менеджера apt нет"
    fi
  fi

  if user_in_group "$grp"; then
    ok "пользователь уже в группе $grp"
  else
    usermod -aG "$grp" "$NEW_USER" || die "не удалось добавить $NEW_USER в группу $grp"
    ok "пользователь добавлен в группу $grp (sudo)"
  fi
}

install_key() {
  local home
  home=$(user_home)
  [ -n "$home" ] || die "пользователь $NEW_USER не найден"
  [ -d "$home" ] || die "нет домашнего каталога $home"
  install -d -m 700 -o "$NEW_USER" "$home/.ssh" || die "не удалось создать $home/.ssh"
  touch "$home/.ssh/authorized_keys"
  chown "$NEW_USER" "$home/.ssh" "$home/.ssh/authorized_keys" 2>/dev/null || true
  chmod 700 "$home/.ssh"
  chmod 600 "$home/.ssh/authorized_keys"
  if grep -qxF "$PUBKEY" "$home/.ssh/authorized_keys" 2>/dev/null; then
    ok "ключ уже лежит в authorized_keys пользователя $NEW_USER"
  else
    printf '%s\n' "$PUBKEY" >> "$home/.ssh/authorized_keys" || die "не удалось записать ключ"
    ok "ключ записан в ~$NEW_USER/.ssh/authorized_keys"
  fi
  if have restorecon; then restorecon -R "$home/.ssh" >/dev/null 2>&1 || true; fi
}

set_password() {
  local pw=""
  if [ -t 0 ]; then
    warn "пароль не передан (stdin — терминал) — оставляю текущий"
    return 0
  fi
  IFS= read -r pw || true
  pw="${pw#$'\xEF\xBB\xBF'}"
  pw="${pw%$'\r'}"
  if [ -z "${pw:-}" ]; then
    warn "пароль не передан — оставляю текущий"
    return 0
  fi
  printf '%s:%s\n' "$NEW_USER" "$pw" | chpasswd || die "chpasswd не смог задать пароль"
  unset pw
  ok "пароль задан"
  have usermod && usermod -U "$NEW_USER" >/dev/null 2>&1 || true
  have chage && chage -d "$(date '+%Y-%m-%d')" "$NEW_USER" >/dev/null 2>&1 || true
}

cleanup_root_key() {
  local f='/root/.ssh/authorized_keys'
  [ -f "$f" ] || return 0
  grep -qxF "$PUBKEY" "$f" 2>/dev/null || return 0
  grep -vxF "$PUBKEY" "$f" > "${f}.vpstmp" 2>/dev/null
  if [ -s "${f}.vpstmp" ]; then cat "${f}.vpstmp" > "$f"; else : > "$f"; fi
  rm -f "${f}.vpstmp"
  chmod 600 "$f" 2>/dev/null || true
  ok "ключ убран из /root/.ssh/authorized_keys"
}

# ---------------------------------------------------------------------------
# AmneziaWG
# ---------------------------------------------------------------------------

amnezia_installed() {
  have awg || [ -f /etc/amnezia/amneziawg/awg0.conf ] || [ -d /root/awg ]
}

amnezia_running() {
  ip link show awg0 >/dev/null 2>&1 && return 0
  if have systemctl && systemctl is-active --quiet 'awg-quick@awg0' 2>/dev/null; then return 0; fi
  return 1
}

# ---------------------------------------------------------------------------
# Сторожевой таймер
# ---------------------------------------------------------------------------

start_watchdog() {
  local t="${1:-180}"
  pkill -f 'vps-setup.sh watchdog' >/dev/null 2>&1 || true
  if have setsid; then
    setsid nohup bash "$0" watchdog "$t" >>"$LOG_FILE" 2>&1 </dev/null &
  else
    nohup bash "$0" watchdog "$t" >>"$LOG_FILE" 2>&1 </dev/null &
  fi
  ok "сторожевой таймер запущен: откат через $t c без подтверждения"
}

kill_watchdog() { pkill -f 'vps-setup.sh watchdog' >/dev/null 2>&1 || true; }

rollback_config() {
  if restore_snapshot "$STATE_DIR/pre-finalize"; then
    restart_sshd
    wait_port "$OLD_PORT" 25 && ok "откат выполнен, порт $OLD_PORT снова открыт" \
      || warn "откат выполнен, но $OLD_PORT не слушается — открой консоль хостера"
  else
    restore_snapshot "$STATE_DIR/orig" && restart_sshd
  fi
}

# ---------------------------------------------------------------------------
# Подкоманды
# ---------------------------------------------------------------------------

cmd_survey() {
  need_root
  local ex="no" ins="no" key="no" grp
  grp=$(user_sudo_group)
  user_exists && ex=yes
  [ "$ex" = yes ] && user_in_group "$grp" && ins=yes
  [ "$ex" = yes ] && user_has_key && key=yes

  local amz_inst=no amz_run=no
  amnezia_installed && amz_inst=yes
  amnezia_running && amz_run=yes

  local os_run=no
  sshd -t >/dev/null 2>&1 && os_run=yes

  printf 'USER_EXISTS=%s\n' "$ex"
  printf 'USER_IN_SUDO=%s\n' "$ins"
  printf 'USER_HAS_KEY=%s\n' "$key"
  printf 'DROPINS=%s\n' "$(count_dropins)"
  printf 'PORTS=%s\n' "$(sshd_ports)"
  printf 'PERMITROOTLOGIN=%s\n' "$(sshd_value permitrootlogin)"
  printf 'PASSWORDAUTH=%s\n' "$(sshd_value passwordauthentication)"
  printf 'PUBKEYAUTH=%s\n' "$(sshd_value pubkeyauthentication)"
  printf 'USEPAM=%s\n' "$(sshd_value usepam)"
  printf 'SSHD_TEST=%s\n' "$os_run"
  printf 'AMNEZIA_INSTALLED=%s\n' "$amz_inst"
  printf 'AMNEZIA_RUNNING=%s\n' "$amz_run"
  printf 'OLD_PORT=%s\n' "$OLD_PORT"
  printf 'NEW_PORT=%s\n' "$SSH_PORT"
}

cmd_ensure_user() {
  need_root
  log "== ensure-user: $NEW_USER =="
  ensure_user
  set_password
  install_key
  printf 'VPS_USER_OK\n'
}

cmd_bridge() {
  need_root
  log "== bridge: открываю порт $SSH_PORT рядом со старым $OLD_PORT =="

  if [ ! -f "$STATE_DIR/orig.done" ]; then
    snapshot "$STATE_DIR/orig" || die "не удалось снять исходный снимок sshd"
    : > "$STATE_DIR/orig.done"
    ok "исходный sshd-конфиг сохранён"
  fi

  if port_listening "$SSH_PORT" && port_listening "$OLD_PORT"; then
    ok "оба порта уже слушаются — менять нечего"
    printf 'VPS_BRIDGE_OK\n'
    return 0
  fi

  clear_dropins
  ok "каталог $SSHD_DIR очищен"
  apply_bridge_config "$SSHD_MAIN"
  apply_bridge_config "$SSHD_UCF"
  if [ "$SSH_PORT" != "$OLD_PORT" ]; then
    write_socket_dropin "$OLD_PORT" "$SSH_PORT"
  else
    write_socket_dropin "$SSH_PORT"
  fi

  sshd_test || die "sshd -t отверг конфиг (см. вывод sshd выше)"

  if ! restart_sshd; then
    warn "sshd не перезапустился — возвращаю исходный конфиг"
    restore_snapshot "$STATE_DIR/orig"
    restart_sshd || warn "исходный конфиг тоже не поднялся!"
    die "перезапуск sshd не удался"
  fi

  if ! wait_port "$OLD_PORT" 25; then
    warn "порт $OLD_PORT не слушается — откат"
    restore_snapshot "$STATE_DIR/orig"; restart_sshd
    die "старый порт не поднялся"
  fi
  if ! wait_port "$SSH_PORT" 25; then
    warn "новый порт $SSH_PORT не слушается — откат"
    restore_snapshot "$STATE_DIR/orig"; restart_sshd
    die "новый порт не поднялся"
  fi

  ok "sshd слушает $OLD_PORT и $SSH_PORT"
  printf 'VPS_BRIDGE_OK\n'
}

cmd_final() {
  need_root
  log "== final: только порт $SSH_PORT + hardening =="

  if is_final_state; then
    ok "hardening уже применён и старый порт не слушается — менять нечего"
    printf 'VPS_FINAL_OK\n'
    return 0
  fi

  rm -f "$OK_FILE" 2>/dev/null || true
  snapshot "$STATE_DIR/pre-finalize" || die "не удалось снять снимок перед final"

  clear_dropins
  ok "каталог $SSHD_DIR очищен"
  apply_final_config "$SSHD_MAIN"
  apply_final_config "$SSHD_UCF"
  write_socket_dropin "$SSH_PORT"

  if ! sshd_test; then
    warn "sshd -t отверг конфиг — откат"
    restore_snapshot "$STATE_DIR/pre-finalize"
    restart_sshd
    die "конфиг отвергнут sshd"
  fi

  start_watchdog "${WATCHDOG_TIMEOUT:-180}"

  if ! restart_sshd; then
    warn "sshd не перезапустился — откат"
    kill_watchdog
    restore_snapshot "$STATE_DIR/pre-finalize"
    restart_sshd
    die "перезапуск sshd не удался"
  fi

  if ! wait_port "$SSH_PORT" 30; then
    warn "порт $SSH_PORT не слушается — откат"
    kill_watchdog
    rollback_config
    die "новый порт не поднялся"
  fi

  if port_listening "$OLD_PORT" && [ "$OLD_PORT" != "$SSH_PORT" ]; then
    warn "старый порт $OLD_PORT всё ещё слушается — откат"
    kill_watchdog
    rollback_config
    die "старый порт не закрылся"
  fi

  local ports
  ports=$(sshd_ports)
  if [ "$ports" != "$SSH_PORT" ]; then
    warn "sshd -T показывает порты '$ports', а нужен только $SSH_PORT — откат"
    kill_watchdog
    rollback_config
    die "эффективные порты не совпали"
  fi

  if [ "$(sshd_value permitrootlogin)" != "no" ] \
     || [ "$(sshd_value passwordauthentication)" != "no" ] \
     || [ "$(sshd_value pubkeyauthentication)" != "yes" ] \
     || [ "$(sshd_value usepam)" != "yes" ] \
     || [ "$(count_dropins)" -ne 0 ]; then
    warn "эффективные параметры не совпали с нужными — откат"
    kill_watchdog
    rollback_config
    die "hardening не применился"
  fi

  # Копия для будущего отката, если запускали из /tmp
  if [ "$0" != '/root/vps-setup.sh' ] && [ -f "$0" ]; then
    install -m 700 "$0" /root/vps-setup.sh 2>/dev/null || true
  fi

  ok "sshd слушает только $SSH_PORT, старый порт закрыт"
  printf 'VPS_FINAL_OK\n'
}

cmd_rollback() {
  need_root
  log "== rollback =="
  kill_watchdog
  rollback_config
  printf 'VPS_ROLLBACK_OK\n'
}

cmd_watchdog() {
  local t="${1:-180}" i=0
  log "watchdog: жду подтверждения до $t c"
  while [ "$i" -lt "$t" ]; do
    if [ -f "$OK_FILE" ]; then
      ok "watchdog: успех подтверждён, откат не нужен"
      cleanup_root_key
      exit 0
    fi
    sleep 2
    i=$((i + 2))
  done
  warn "watchdog: подтверждения нет — откатываю sshd-конфиг"
  rollback_config
  exit 0
}

cmd_confirm() {
  need_root
  touch "$OK_FILE"
  chown "$NEW_USER" "$OK_FILE" 2>/dev/null || true
  chmod 600 "$OK_FILE" 2>/dev/null || true
  cleanup_root_key
  # Копия для будущего отката, если запускали из /tmp
  if [ "$0" != '/root/vps-setup.sh' ] && [ -f "$0" ]; then
    install -m 700 "$0" /root/vps-setup.sh 2>/dev/null || true
  fi
  ok "успех подтверждён"
  printf 'VPS_CONFIRM_OK\n'
}

case "${1:-}" in
  survey)       cmd_survey ;;
  ensure-user)  cmd_ensure_user ;;
  bridge)       cmd_bridge ;;
  final)        cmd_final ;;
  rollback)     cmd_rollback ;;
  watchdog)     cmd_watchdog "${2:-180}" ;;
  confirm)      cmd_confirm ;;
  *)
    echo "usage: $0 survey|ensure-user|bridge|final|rollback|watchdog <сек>|confirm" >&2
    exit 2
    ;;
esac
'@

# ---------------------------------------------------------------------------
# Резервная (вторая) SSH-сессия: открывается до перезапуска sshd и переживает
# его, потому что sshd не рвёт уже установленные соединения.
# ---------------------------------------------------------------------------

$script:BackupProc = $null

function Start-BackupSession {
    param([string] $Destination, [int] $SshPort, [string] $KeyFile)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'ssh'
    $psi.Arguments = (@(
            '-T',
            '-p', "$SshPort",
            '-i', ('"{0}"' -f $KeyFile),
            '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=15',
            '-o', 'StrictHostKeyChecking=accept-new',
            $Destination,
            'bash'
        ) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $false
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    Start-Sleep -Milliseconds 900
    if ($proc.HasExited) {
        throw 'резервная SSH-сессия не открылась'
    }
    $script:BackupProc = $proc
    return $proc
}

function Invoke-BackupCommand {
    param([string] $Command, [int] $TimeoutSec = 120)

    if (-not $script:BackupProc -or $script:BackupProc.HasExited) {
        throw 'резервная сессия уже закрыта'
    }

    $marker = '__VPS_DONE_' + [Guid]::NewGuid().ToString('N') + '__'
    $stdin = $script:BackupProc.StandardInput
    $stdout = $script:BackupProc.StandardOutput

    $stdin.WriteLine($Command)
    $stdin.WriteLine('echo ' + $marker + ' rc=$?')
    $stdin.Flush()

    $lines = New-Object System.Collections.Generic.List[string]
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $code = -1

    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $task = $stdout.ReadLineAsync()
        $left = [int](($TimeoutSec - $sw.Elapsed.TotalSeconds) * 1000) + 1000
        if (-not $task.Wait($left)) { throw 'таймаут резервной сессии' }
        $line = $task.Result
        if ($null -eq $line) { throw 'резервная сессия закрылась' }

        if ($line.Contains($marker)) {
            if ($line -match 'rc=(\d+)') { $code = [int] $Matches[1] }
            return [pscustomobject]@{ Output = ($lines -join "`n"); Code = $code }
        }
        $lines.Add($line)
    }
    throw 'таймаут резервной сессии'
}

function Stop-BackupSession {
    if (-not $script:BackupProc) { return }
    try {
        if (-not $script:BackupProc.HasExited) {
            $script:BackupProc.StandardInput.WriteLine('exit')
            $script:BackupProc.StandardInput.Flush()
            if (-not $script:BackupProc.WaitForExit(3000)) {
                $script:BackupProc.Kill()
            }
        }
    } catch { }
    finally { $script:BackupProc = $null }
}

# ===========================================================================
#  Порядок работы
# ===========================================================================

Write-Host ''
Write-Host '=== Новый VPS: доступ, hardening sshd, AmneziaWG ===' -ForegroundColor White

# ---------------------------------------------------------------------------
# 1. Окружение
# ---------------------------------------------------------------------------

Write-Step 'Проверяю окружение'

foreach ($exe in @('ssh', 'ssh-keygen')) {
    $found = Get-Command $exe -ErrorAction SilentlyContinue
    if (-not $found) {
        Stop-WithError "не найден $exe. Установи OpenSSH Client: Параметры -> Система -> Дополнительные компоненты -> Добавить -> OpenSSH Client"
    }
    Write-Info "$exe -> $($found.Source)"
}

if (-not (Test-Path -LiteralPath $SshDir)) {
    New-Item -ItemType Directory -Path $SshDir -Force | Out-Null
    Write-Ok "создана папка $SshDir"
} else {
    Write-Info "папка ключей: $SshDir"
}

# ---------------------------------------------------------------------------
# 2. Параметры: аргументы, конфиг, вопросы
# ---------------------------------------------------------------------------

Write-Step 'Собираю параметры'

if (-not $ConfigPath) {
    $defaultCfg = Join-Path $PSScriptRoot 'vps-access.conf'
    if (Test-Path -LiteralPath $defaultCfg) { $ConfigPath = $defaultCfg }
}

$cfg = @{}
if ($ConfigPath) {
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Stop-WithError "файл конфигурации не найден: $ConfigPath"
    }
    $cfg = Read-VpsConfigFile -Path $ConfigPath
    Write-Info "конфигурация: $ConfigPath (ключей: $($cfg.Count))"
}

# Аргументы важнее конфига, конфиг важнее вопросов
if (-not $IP) { $IP = Get-CfgValue -Config $cfg -Names @('ip', 'address', 'host') }
if (-not $User) {
    $User = Get-CfgValue -Config $cfg -Names @('user', 'bootstrapuser', 'sshuser')
    if (-not $User) { $User = 'root' }
}
if ($Port -le 0) {
    $v = Get-CfgValue -Config $cfg -Names @('port', 'bootstrapport', 'sshportold')
    if ($v) { $Port = ConvertTo-ConfigInt -Value $v -Name 'Port' } else { $Port = 22 }
}
if (-not $Alias) { $Alias = Get-CfgValue -Config $cfg -Names @('alias', 'name') }
if (-not $NewUser) { $NewUser = Get-CfgValue -Config $cfg -Names @('newuser', 'username') }
if ($SshPort -le 0) {
    $v = Get-CfgValue -Config $cfg -Names @('sshport', 'newport')
    if ($v) { $SshPort = ConvertTo-ConfigInt -Value $v -Name 'SshPort' } else { $SshPort = 2222 }
}
if (-not $NewUserPassword) {
    $NewUserPassword = Get-CfgValue -Config $cfg -Names @('newuserpassword', 'password', 'pass')
}
if (-not $KeyPassphrase) {
    $KeyPassphrase = Get-CfgValue -Config $cfg -Names @('keypassphrase', 'keypassword')
}
if (-not $PSBoundParameters.ContainsKey('SkipAmnezia')) {
    $v = Get-CfgValue -Config $cfg -Names @('skipamnezia', 'noamnezia')
    if ($v -and (ConvertTo-ConfigBool -Value $v)) { $SkipAmnezia = [switch]::new($true) }
}
if (-not $PSBoundParameters.ContainsKey('RollbackTimeout')) {
    $v = Get-CfgValue -Config $cfg -Names @('rollbacktimeout', 'watchdogtimeout')
    if ($v) { $RollbackTimeout = ConvertTo-ConfigInt -Value $v -Name 'RollbackTimeout' }
}

if (-not $IP) { $IP = (Read-Host '    IP или домен нового сервера').Trim() }
if (-not $IP) { Stop-WithError 'адрес сервера не задан' }

if (-not $Alias) {
    $answer = (Read-Host '    Короткое имя (алиас) для ssh [vps]').Trim()
    $Alias = if ($answer) { $answer } else { 'vps' }
}
if ($Alias -notmatch '^[A-Za-z0-9._-]+$') {
    Stop-WithError "алиас '$Alias' содержит недопустимые символы (можно буквы, цифры, точку, дефис, подчёркивание)"
}

if (-not $NewUser) {
    $answer = (Read-Host '    Имя нового пользователя [deploy]').Trim()
    $NewUser = if ($answer) { $answer } else { 'deploy' }
}
if ($NewUser -notmatch '^[a-z_][a-z0-9_-]{0,31}$') {
    Stop-WithError "имя '$NewUser' не годится: нужны строчные латинские буквы, цифры, дефис и подчёркивание, первый символ — буква или подчёркивание"
}

if (-not $NewUserPassword) {
    $p1 = Read-SecretText -Prompt "Пароль для $NewUser (нужен для sudo)"
    if ($p1.Length -lt 8) { Stop-WithError 'пароль короче 8 символов' }
    $p2 = Read-SecretText -Prompt 'Повтори пароль'
    if ($p1 -ne $p2) { Stop-WithError 'пароли не совпали' }
    $NewUserPassword = $p1
    $p1 = $null; $p2 = $null
}
if ($NewUserPassword.Length -lt 8) {
    Stop-WithError 'пароль нового пользователя короче 8 символов'
}
if ($NewUserPassword -match '[^\x20-\x7E]') {
    Stop-WithError 'в пароле есть не-ASCII символы: при передаче на сервер он может исказиться. Используй латиницу, цифры и знаки'
}

if (-not $KeyName) { $KeyName = "id_ed25519_$Alias" }

$keyPath = Join-Path $SshDir $KeyName
$pubPath = "$keyPath.pub"
$destination = "$User@$IP"
$newDestination = "$NewUser@$IP"
# В known_hosts нестандартный порт пишется как [адрес]:порт
$hostSpec = if ($Port -eq 22) { $IP } else { "[$IP]:$Port" }
$newHostSpec = if ($SshPort -eq 22) { $IP } else { "[$IP]:$SshPort" }

Write-Info "сервер:          $destination (текущий порт $Port)"
Write-Info "новый пользователь: $newDestination"
Write-Info "новый SSH-порт:  $SshPort"
Write-Info "алиас:           $Alias"
Write-Info "файл ключа:      $keyPath"
Write-Info "amneziawg:       $(if ($SkipAmnezia) { 'не ставить (-SkipAmnezia)' } else { 'поставить после настройки' })"

if (-not (Confirm-Action 'Всё верно, начинаем?' -DefaultYes)) {
    Stop-WithError 'отменено пользователем'
}

# ---------------------------------------------------------------------------
# 3. Доступен ли сервер
# ---------------------------------------------------------------------------

Write-Step "Проверяю, отвечает ли ${IP}:$Port"

if (Test-TcpPort -Target $IP -TcpPort $Port) {
    Write-Ok 'порт открыт, сервер отвечает'
} else {
    Write-Note 'сервер не ответил за 5 секунд (не тот IP, не поднялся, другой порт или фильтрует сеть)'
    if (-not (Confirm-Action 'Продолжить всё равно?')) { Stop-WithError 'отменено пользователем' }
}

# Предупреждаем про старый отпечаток: частый случай, когда хостер переиспользовал IP
$knownHostsPath = Join-Path $SshDir 'known_hosts'
if (Test-Path -LiteralPath $knownHostsPath) {
    $known = Invoke-Capture 'ssh-keygen' @('-F', $hostSpec, '-f', $knownHostsPath)
    if ($known.Code -eq 0) {
        Write-Note "адрес $hostSpec уже есть в known_hosts (раньше на этом IP был другой сервер)"
        if (Confirm-Action 'Удалить старый отпечаток, чтобы не поймать WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED?' -DefaultYes) {
            Write-Cmd "ssh-keygen -R $hostSpec -f `"$knownHostsPath`""
            $null = Invoke-Capture 'ssh-keygen' @('-R', $hostSpec, '-f', $knownHostsPath)
            Write-Ok 'старый отпечаток удалён'
        }
    }
}

# ---------------------------------------------------------------------------
# 4. Ключ
# ---------------------------------------------------------------------------

Write-Step 'Готовлю пару ключей'

$generate = $true
if (Test-Path -LiteralPath $keyPath) {
    Write-Note "ключ $keyPath уже существует"
    if ($Regenerate) {
        Remove-Item -LiteralPath $keyPath -Force
        if (Test-Path -LiteralPath $pubPath) { Remove-Item -LiteralPath $pubPath -Force }
        Write-Info 'старая пара удалена (-Regenerate), создаю новую'
    } else {
        # Намеренно НЕ трогаем существующий ключ: им может быть открыт доступ,
        # который мы сейчас потеряем. Пересоздание — только явным флагом -Regenerate.
        $generate = $false
        Write-Info 'переиспользую его (пересоздать принудительно: флаг -Regenerate)'
    }
}

if ($generate) {
    $comment = "$env:USERNAME@$env:COMPUTERNAME-$Alias"
    if ($NoPassphrase) {
        # ВАЖНО: в Windows PowerShell 5.1 пустой аргумент -N "" теряется по дороге,
        # и ssh-keygen падает с "option requires an argument -- N".
        # Рабочая форма — '""' в одинарных кавычках.
        Write-Cmd "ssh-keygen -q -t ed25519 -f `"$keyPath`" -C `"$comment`" -N '`"`"'"
        & ssh-keygen -q -t ed25519 -f $keyPath -C $comment -N '""'
    } else {
        Write-Info 'Сейчас ssh-keygen спросит кодовую фразу для ключа (passphrase):'
        Write-Info '  - хочешь защитить ключ — введи фразу и повтори её;'
        Write-Info '  - не хочешь — просто нажми Enter два раза, ключ будет без фразы.'
        Write-Cmd "ssh-keygen -t ed25519 -f `"$keyPath`" -C `"$comment`""
        & ssh-keygen -t ed25519 -f $keyPath -C $comment
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pubPath)) {
        Stop-WithError 'ssh-keygen не смог создать ключ'
    }
    Write-Ok "создана новая пара ($KeyName и $KeyName.pub)"
} else {
    Write-Ok 'используем существующий ключ'
}

# Дальше поведение зависит от того, есть ли на ключе фраза
$keyEncrypted = Test-KeyEncrypted -Path $keyPath
if ($keyEncrypted) {
    Write-Info 'ключ защищён кодовой фразой (её будет спрашивать ssh, пока не поднят ssh-agent)'
} else {
    Write-Info 'ключ без кодовой фразы — вход будет полностью беспарольным'
}

if (-not (Test-Path -LiteralPath $pubPath)) {
    Stop-WithError "нет публичной половины ключа: $pubPath"
}

$publicKey = (Get-Content -LiteralPath $pubPath -Raw).Trim()
if ($publicKey -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)') {
    Stop-WithError "файл $pubPath не похож на публичный ключ OpenSSH"
}
Write-Info 'отпечаток ключа:'
& ssh-keygen -l -f $pubPath | ForEach-Object { Write-Info "  $_" }

# Каким ключом ходить дальше: самим ключом или его временной копией без фразы
$authKeyPath = $keyPath
if ($keyEncrypted) {
    $authKeyPath = Initialize-AuthKey -KeyFile $keyPath -Passphrase $KeyPassphrase
    if (-not $authKeyPath) {
        Stop-WithError 'ключ защищён кодовой фразой и снять её не удалось: пересоздай ключ с -Regenerate -NoPassphrase'
    }
}

# ---------------------------------------------------------------------------
# 5. Доступ: уже настроенный сервер, временный администратор или пароль
# ---------------------------------------------------------------------------

Write-Step 'Определяю, как подключиться к серверу'

$access = $null

# (а) сервер уже настроен: новый пользователь, новый порт, ключ
if ((Test-TcpPort -Target $IP -TcpPort $SshPort) -and
    (Test-KeyLogin -Destination $newDestination -SshPort $SshPort -KeyFile $authKeyPath)) {
    $access = [pscustomobject]@{ Mode = 'managed'; Dest = $newDestination; Port = $SshPort }
    Write-Ok "сервер уже пускает $NewUser по ключу на порту $SshPort"
}

# (б) временный администратор на старом порту
if (-not $access -and (Test-TcpPort -Target $IP -TcpPort $Port) -and
    (Test-KeyLogin -Destination $destination -SshPort $Port -KeyFile $authKeyPath)) {
    $access = [pscustomobject]@{ Mode = 'admin'; Dest = $destination; Port = $Port }
    Write-Ok "вход $User по ключу на порту $Port работает"
}

# (в) пароль: заливаем ключ временному администратору
if (-not $access -and (Test-TcpPort -Target $IP -TcpPort $Port)) {
    if ($SkipUpload) {
        Stop-WithError 'входа по ключу нет, а заливка ключа отключена (-SkipUpload). Добавь ключ в панели хостера или убери флаг'
    }

    Write-Note 'Сейчас ssh спросит ПАРОЛЬ от сервера — введи его. Скрипт пароль не видит и нигде не сохраняет.'
    Write-Note 'При вводе пароля символы не отображаются — это нормально, печатай вслепую и жми Enter.'

    $keyUploadTemplate = @'
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{0}' >> ~/.ssh/authorized_keys && awk 'NF && !seen[$0]++' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.new && mv ~/.ssh/authorized_keys.new ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && grep -qxF '{0}' ~/.ssh/authorized_keys && echo SSHSETUP_OK
'@
    $keyUploadCommand = ($keyUploadTemplate.Trim()) -f $publicKey

    $sshArgs = @(
        '-p', "$Port",
        '-o', 'PubkeyAuthentication=no',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'StrictHostKeyChecking=accept-new',
        $destination,
        $keyUploadCommand
    )

    Write-Cmd "ssh -p $Port -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new $destination `"$keyUploadCommand`""
    $uploadOutput = & ssh @sshArgs
    $uploadCode = $LASTEXITCODE

    if ($uploadCode -ne 0 -or ($uploadOutput -join "`n") -notmatch 'SSHSETUP_OK') {
        Write-Host ''
        Write-Host '    Не удалось положить ключ на сервер. Частые причины:' -ForegroundColor Red
        Write-Host '      - неверный пароль или пользователь;' -ForegroundColor Red
        Write-Host '      - на сервере отключён вход по паролю (тогда добавь ключ через панель хостера и запусти скрипт с -SkipUpload);' -ForegroundColor Red
        if ($User -eq 'root') {
            Write-Host '      - вход root уже запрещён: укажи -User <пользователь с sudo> (например, ubuntu);' -ForegroundColor Red
        }
        Write-Host "      - сменился отпечаток хоста (лечится: ssh-keygen -R $hostSpec)." -ForegroundColor Red
        Stop-WithError "ssh завершился с кодом $uploadCode"
    }

    Write-Ok "ключ добавлен в authorized_keys пользователя $User (временный доступ)"
    $script:TempRootKey = $true

    if (-not (Test-KeyLogin -Destination $destination -SshPort $Port -KeyFile $authKeyPath)) {
        Write-Note 'ключ записан, но сервер его не принимает'
        Stop-WithError 'sshd не принял ключ: проверь права ~/.ssh (700) и authorized_keys (600), а также PermitRootLogin/AllowUsers'
    }
    Write-Ok 'вход по ключу подтверждён'
    $access = [pscustomobject]@{ Mode = 'admin'; Dest = $destination; Port = $Port }
}

if (-not $access) {
    Stop-WithError "не удалось войти: ни $NewUser на порту $SshPort, ни $User на порту $Port. Проверь IP, порты и ключ: возможно, сервер уже настроен, но ключ нового пользователя не подходит"
}

$script:Access = $access
$script:RemoteScript = '/tmp/vps-setup.sh'

function Invoke-ServerCmd {
    param([string] $Command, [string] $EnvPrefix = '', [int] $TimeoutSec = 900)

    $base = @(
        '-p', "$($script:Access.Port)",
        '-i', $authKeyPath,
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=15',
        '-o', 'StrictHostKeyChecking=accept-new'
    )
    $envPart = if ($EnvPrefix) { "$EnvPrefix " } else { '' }

    if ($script:Access.Mode -eq 'managed') {
        # sudo -S читает пароль из stdin; tr снимает возможный BOM и CR
        $wrapped = 'IFS= read -r p; printf ''%s\n'' "$p" | tr -d ''\357\273\277\r'' | sudo -S -p '''' {0}bash {1} {2}' -f $envPart, $script:RemoteScript, $Command
    } else {
        $adminPrefix = if ($User -eq 'root') { '' } else { 'sudo -n ' }
        $wrapped = '{0}{1}bash {2} {3}' -f $adminPrefix, $envPart, $script:RemoteScript, $Command
    }

    $args = $base + @($script:Access.Dest, $wrapped)
    $out = @($NewUserPassword | & ssh @args)
    return [pscustomobject]@{
        Code  = $LASTEXITCODE
        Lines = @($out | ForEach-Object { [string] $_ })
    }
}

# ---------------------------------------------------------------------------
# 6. Служебный скрипт на сервер
# ---------------------------------------------------------------------------

Write-Step 'Передаю на сервер служебный скрипт'

$remoteSource = $RemoteTemplate
$remoteSource = $remoteSource.Replace('@@NEW_USER@@', $NewUser)
$remoteSource = $remoteSource.Replace('@@SSH_PORT@@', "$SshPort")
$remoteSource = $remoteSource.Replace('@@OLD_PORT@@', "$Port")
$remoteSource = $remoteSource.Replace('@@PUBKEY@@', $publicKey.Replace("'", "'\''"))

# Только LF: CRLF в bash-скрипте превращается в лишний \r в конце каждой строки
$remoteText = ($remoteSource -replace "`r`n", "`n")

if ($remoteText -notmatch 'cmd_survey' -or $remoteText -notmatch 'cmd_final') {
    Stop-WithError 'внутренняя ошибка: вместо серверного скрипта собран не тот текст'
}

$trimmedText = $remoteText.TrimEnd("`n")
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $localHash = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($remoteText)) | ForEach-Object { $_.ToString('x2') })
    $localHashTrim = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($trimmedText)) | ForEach-Object { $_.ToString('x2') })
} finally { $sha.Dispose() }
$md5 = [System.Security.Cryptography.MD5]::Create()
try {
    $localMd5 = -join ($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($remoteText)) | ForEach-Object { $_.ToString('x2') })
    $localMd5Trim = -join ($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($trimmedText)) | ForEach-Object { $_.ToString('x2') })
} finally { $md5.Dispose() }

$accessArgs = @(
    '-p', "$($access.Port)",
    '-i', $authKeyPath,
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=15',
    '-o', 'StrictHostKeyChecking=accept-new'
)

# --- 6.1. что сервер умеет ---------------------------------------------------
$probeCmd = 'for c in base64 openssl sha256sum md5sum; do command -v "$c" >/dev/null 2>&1 && echo "FOUND:$c"; done; { [ -x /usr/bin/base64 ] || [ -x /bin/base64 ]; } && echo "FOUND:base64"; true'
$probeRes = Invoke-Capture 'ssh' ($accessArgs + @($access.Dest, $probeCmd))
$probeText = ($probeRes.Lines -join ' ')
if ($probeText -notmatch 'FOUND:') {
    Write-Note "не удалось распознать инструменты на сервере (код $($probeRes.Code)) — пробую base64 и sha256sum"
    $probeText = 'FOUND:base64 FOUND:sha256sum'
}
$decoder = if ($probeText -match 'FOUND:base64') { 'base64' } elseif ($probeText -match 'FOUND:openssl') { 'openssl' } else { 'none' }
$hasher = if ($probeText -match 'FOUND:sha256sum') { 'sha256sum' } elseif ($probeText -match 'FOUND:md5sum') { 'md5sum' } else { 'none' }
if ($hasher -eq 'md5sum') {
    $expectHash = $localMd5
    $expectHashTrim = $localMd5Trim
} else {
    $expectHash = $localHash
    $expectHashTrim = $localHashTrim
}
Write-Info "на сервере: декодер=$decoder, хеш=$hasher"

$delivered = $false

# --- 6.2. основной путь: base64 по stdin -------------------------------------
if (-not $PasteInNano -and $decoder -ne 'none') {
    $decCmd = if ($decoder -eq 'base64') { 'base64 -d' } else { 'openssl base64 -d' }
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remoteText))
    Write-Info "передаю по stdin через $decoder (base64, $($b64.Length) символов)"

    $uploadArgs = $accessArgs + @($access.Dest, "tr -d '\357\273\277\r' | $decCmd > $script:RemoteScript && chmod 700 $script:RemoteScript")
    Write-Cmd "ssh $($access.Dest) `"tr -d '\357\273\277\r' | $decCmd > $script:RemoteScript`"   (текст скрипта — на stdin в base64)"
    $b64 | & ssh @uploadArgs
    $uploadCode = $LASTEXITCODE

    if ($uploadCode -ne 0) {
        Write-Note "передача по stdin не удалась (код $uploadCode)"
    } else {
        $remoteHash = Get-RemoteHash -SshBase $accessArgs -Destination $access.Dest -Hasher $hasher -Path $script:RemoteScript
        $syntaxRes = Invoke-Capture 'ssh' ($accessArgs + @($access.Dest, "bash -n $script:RemoteScript 2>/dev/null && echo SYNTAX_OK || echo SYNTAX_BAD"))
        $syntaxOk = (($syntaxRes.Lines -join ' ') -match 'SYNTAX_OK')

        if ($hasher -eq 'none') {
            Write-Note 'на сервере нет sha256sum/md5sum — сверяю только синтаксис'
            $delivered = $syntaxOk
        } elseif ($remoteHash -eq $expectHash) {
            $delivered = $syntaxOk
            if ($syntaxOk) { Write-Ok 'файл на сервере совпал с оригиналом' }
            else { Write-Note 'хеш совпал, но bash -n забраковал файл' }
        } else {
            Write-Note "хеш не совпал (на сервере $remoteHash, ожидался $expectHash)"
        }
    }
}

# --- 6.3. запасной путь: nano + вставка из буфера ----------------------------
if (-not $delivered) {
    $nanoProbe = Invoke-Capture 'ssh' ($accessArgs + @($access.Dest, 'command -v nano >/dev/null 2>&1 && echo NANO_OK || echo NANO_MISSING'))
    if ((($nanoProbe.Lines -join ' ')) -notmatch 'NANO_OK') {
        Write-Note 'nano на сервере нет — ставлю (пакет nano-full, при его отсутствии — nano)'
        $installCmd = 'if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nano-full </dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nano </dev/null; elif command -v dnf >/dev/null 2>&1; then dnf install -y nano </dev/null; elif command -v yum >/dev/null 2>&1; then yum install -y nano </dev/null; else echo NO_PKG_MANAGER; exit 1; fi'
        if ($access.Mode -eq 'managed') {
            $installRun = "IFS= read -r p; printf '%s\n' `"`$p`" | tr -d '\357\273\277\r' | sudo -S -p '' sh -c '$installCmd'"
        } elseif ($User -eq 'root') {
            $installRun = $installCmd
        } else {
            $installRun = "sudo -n sh -c '$installCmd'"
        }
        $installRes = Invoke-Capture 'ssh' ($accessArgs + @($access.Dest, $installRun))
        if ((($installRes.Lines -join ' ')) -match 'NO_PKG_MANAGER' -or $installRes.Code -ne 0) {
            Stop-WithError 'nano не установлен, и поставить его не удалось'
        }
    }

    $localCopy = Join-Path ([System.IO.Path]::GetTempPath()) 'vps-setup-paste.sh'
    [System.IO.File]::WriteAllText($localCopy, $remoteText, (New-Object System.Text.UTF8Encoding($false)))

    $clipOk = $false
    try { Set-Clipboard -Value $remoteText -ErrorAction Stop; $clipOk = $true } catch { $clipOk = $false }
    if ($clipOk) { Write-Info 'текст скрипта положен в буфер обмена Windows' }
    else { Write-Note "буфер обмена недоступен — скопируй текст из файла: $localCopy" }

    if ($hasher -eq 'none') {
        $expectedBytes = [System.Text.Encoding]::UTF8.GetByteCount($remoteText)
        $verifyCmd = 'tr -d ''\r'' < {0} > {0}.lf && mv {0}.lf {0} && chmod 700 {0} && bash -n {0} && wc -c < {0}' -f $script:RemoteScript
    } else {
        $hashCmd = if ($hasher -eq 'md5sum') { 'md5sum' } else { 'sha256sum' }
        $verifyCmd = 'tr -d ''\r'' < {0} > {0}.lf && mv {0}.lf {0} && chmod 700 {0} && {1} {0} && printf ''%s'' "$(cat {0})" | {1}' -f $script:RemoteScript, $hashCmd
    }

    for ($attempt = 1; $attempt -le 3 -and -not $delivered; $attempt++) {
        Write-Host ''
        Write-Host ("    --- вставка {0} из 3 ---" -f $attempt) -ForegroundColor Yellow
        if ($clipOk) {
            Write-Info 'В nano вставь буфер обмена: Ctrl+V (Windows Terminal), Ctrl+Shift+V или правая кнопка мыши.'
        } else {
            Write-Info "Открой в nano файл $($script:RemoteScript) и вставь текст из: $localCopy"
        }
        Write-Info 'Сохранить: Ctrl+O, затем Enter. Выйти: Ctrl+X.'

        if (-not $Force) { $null = Read-Host '    Нажми Enter, когда будешь готов вставить' }
        & ssh -t -p $($access.Port) -i $authKeyPath -o StrictHostKeyChecking=accept-new $access.Dest "nano $($script:RemoteScript)"

        $ver = Invoke-Capture 'ssh' ($accessArgs + @($access.Dest, $verifyCmd))
        $ok = $false
        if ($hasher -eq 'none') {
            $sizeText = @($ver.Lines | Where-Object { $_ -match '^\d+$' } | Select-Object -First 1)
            if ($sizeText -and [int64]$sizeText -eq $expectedBytes) { $ok = $true; Write-Ok 'файл совпал по размеру' }
        } else {
            $hashes = @($ver.Lines | ForEach-Object { if ($_ -match '^([0-9a-fA-F]{32,64})') { $Matches[1].ToLowerInvariant() } })
            if ($hashes.Count -ge 1 -and $hashes[0] -eq $expectHash) { $ok = $true; Write-Ok 'файл совпал с оригиналом' }
            elseif ($hashes.Count -ge 2 -and $hashes[1] -eq $expectHashTrim) { $ok = $true; Write-Ok 'файл совпал (разница только в переводе строки)' }
        }
        if ($ok) { $delivered = $true }
        else {
            Write-Note 'файл не совпал — вставка оборвалась или текст изменился'
            if ($attempt -lt 3 -and -not (Confirm-Action 'Повторить вставку?' -DefaultYes)) { break }
        }
    }

    if (-not $delivered) {
        Stop-WithError "скрипт не удалось передать на сервер. Текст для копирования: $localCopy"
    }
    Remove-Item -LiteralPath $localCopy -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 7. Что уже сделано на сервере
# ---------------------------------------------------------------------------

Write-Step 'Смотрю, что уже сделано'

$surveyRes = Invoke-ServerCmd 'survey'
$survey = @{}
foreach ($line in $surveyRes.Lines) {
    if ($line -match '^([A-Z_]+)=(.*)$') { $survey[$Matches[1]] = $Matches[2].Trim() }
}
if ($survey.Count -eq 0) {
    Write-Host ($surveyRes.Lines -join "`n")
    Stop-WithError "не удалось получить состояние сервера (код $($surveyRes.Code))"
}

Write-Info "пользователь $NewUser : существует=$($survey['USER_EXISTS']) sudo=$($survey['USER_IN_SUDO']) ключ=$($survey['USER_HAS_KEY'])"
Write-Info "sshd              : порты='$($survey['PORTS'])' root=$($survey['PERMITROOTLOGIN']) пароль=$($survey['PASSWORDAUTH']) ключи=$($survey['PUBKEYAUTH']) PAM=$($survey['USEPAM']) drop-in=$($survey['DROPINS'])"
Write-Info "amneziawg         : установлен=$($survey['AMNEZIA_INSTALLED']) работает=$($survey['AMNEZIA_RUNNING'])"

$needUser = ($survey['USER_EXISTS'] -ne 'yes' -or $survey['USER_IN_SUDO'] -ne 'yes' -or $survey['USER_HAS_KEY'] -ne 'yes')
$dropins = 0
[int]::TryParse([string]$survey['DROPINS'], [ref]$dropins) | Out-Null
$needSsh = ($survey['PORTS'] -ne "$SshPort" -or $survey['PERMITROOTLOGIN'] -ne 'no' -or
    $survey['PASSWORDAUTH'] -ne 'no' -or $survey['PUBKEYAUTH'] -ne 'yes' -or
    $survey['USEPAM'] -ne 'yes' -or $dropins -ne 0)
$needAmnezia = ($survey['AMNEZIA_RUNNING'] -ne 'yes')

if (-not $needUser -and -not $needSsh -and -not $needAmnezia) {
    Write-Ok 'всё уже сделано — менять нечего'
} else {
    if ($needUser) { Write-Info 'нужно: пользователь / sudo / ключ' }
    if ($needSsh) { Write-Info 'нужно: конфиг sshd (порты и hardening)' }
    if ($needAmnezia) { Write-Info 'нужно: установить и запустить AmneziaWG' }
}

# ---------------------------------------------------------------------------
# 8. Доделываю недостающее
# ---------------------------------------------------------------------------

if ($needUser) {
    Write-Step "Настраиваю пользователя $NewUser"
    $r = Invoke-ServerCmd 'ensure-user'
    Write-Host ($r.Lines -join "`n")
    if ($r.Code -ne 0 -or (($r.Lines -join "`n") -notmatch 'VPS_USER_OK')) {
        Stop-WithError "не удалось настроить пользователя (код $($r.Code))"
    }
}

$backupReady = $false

if ($needSsh) {
    Write-Step 'Привожу sshd к нужному виду: все параметры в основных конфигах, слушает только новый порт'

    $portsNow = @($survey['PORTS'] -split '\s+' | Where-Object { $_ })
    $oldOpen = $portsNow -contains "$Port"

    if ($access.Mode -eq 'admin' -and $oldOpen -and $Port -ne $SshPort) {
        Write-Note "сначала открою порт $SshPort рядом со старым $Port, проверю вход, и только потом закрою старый"

        $r = Invoke-ServerCmd 'bridge'
        Write-Host ($r.Lines -join "`n")
        if ($r.Code -ne 0 -or (($r.Lines -join "`n") -notmatch 'VPS_BRIDGE_OK')) {
            Stop-WithError "не удалось открыть новый порт (код $($r.Code))"
        }

        if (-not (Test-KeyLogin -Destination $newDestination -SshPort $SshPort -KeyFile $authKeyPath)) {
            Write-Note 'вход новым пользователем на новом порту не работает — возвращаю исходный конфиг'
            $null = Invoke-ServerCmd 'rollback'
            Stop-WithError "вход $NewUser на порту $SshPort не работает"
        }
        Write-Ok "вход $NewUser на порту $SshPort работает"

        try {
            $null = Start-BackupSession -Destination $destination -SshPort $Port -KeyFile $authKeyPath
            $backupReady = $true
            Write-Ok 'вторая (резервная) сессия открыта'
        } catch {
            Write-Note "вторую сессию открыть не удалось: $($_.Exception.Message)"
        }
    }

    $script:FinalStage = $true
    $r = Invoke-ServerCmd -Command 'final' -EnvPrefix "WATCHDOG_TIMEOUT=$RollbackTimeout"
    Write-Host ($r.Lines -join "`n")
    if ($r.Code -ne 0 -or (($r.Lines -join "`n") -notmatch 'VPS_FINAL_OK')) {
        Stop-WithError "не удалось применить конфиг sshd (код $($r.Code))"
    }

    Write-Step "Проверяю вход $newDestination на порту $SshPort"
    $finalOk = Test-KeyLogin -Destination $newDestination -SshPort $SshPort -KeyFile $authKeyPath

    if (-not $finalOk) {
        Write-Note 'вход на новом порту не удался'
        if ($backupReady) {
            try { $null = Invoke-BackupCommand -Command "bash $script:RemoteScript rollback" -TimeoutSec 90 } catch { }
        } else {
            Start-Sleep -Seconds ([Math]::Min($RollbackTimeout, 200))
        }
        Stop-WithError "вход по ключу на порту $SshPort не работает. Прежний конфиг sshd возвращён, доступ не потерян"
    }
    Write-Ok "вход работает, старый порт $Port закрыт"

    # Подтверждаем успех, чтобы сторожевой таймер не откатил конфиг
    $confirmed = $false
    if ($backupReady) {
        try { $null = Invoke-BackupCommand -Command "bash $script:RemoteScript confirm" -TimeoutSec 60; $confirmed = $true } catch { }
    }
    if (-not $confirmed) {
        $touch = Invoke-Capture 'ssh' @(
            '-p', "$SshPort", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
            '-o', 'StrictHostKeyChecking=accept-new', $newDestination, 'touch ~/.vps-setup.ok'
        )
        if ($touch.Code -eq 0) { $confirmed = $true }
    }
    if ($confirmed) { Write-Ok 'успех подтверждён' }
    else { Write-Note 'не удалось поставить отметку успеха — через сторожевой таймер конфиг может откатиться' }
}

if ($backupReady) { Stop-BackupSession }

# ---------------------------------------------------------------------------
# 9. AmneziaWG — только если ещё не работает
# ---------------------------------------------------------------------------

if (-not $needAmnezia) {
    Write-Step 'AmneziaWG уже установлен и работает — пропускаю'
} elseif ($SkipAmnezia) {
    Write-Step 'AmneziaWG пропускаю (-SkipAmnezia)'
} else {
    Write-Step "Ставлю AmneziaWG от имени $NewUser (через sudo)"

    Write-Note 'Установщик интерактивный: он спросит порт AmneziaWG, подсеть, маршрутизацию и т.п.'
    Write-Note "Если он спросит SSH-порт — указывай $SshPort (старый $Port больше не слушается)."
    Write-Note "Пароль для sudo — тот, что задан пользователю $NewUser."
    Write-Note 'В конце установщик может предложить перезагрузку — это нормально.'

    $dl = 'if command -v wget >/dev/null 2>&1; then wget -O install_amneziawg.sh https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh; else curl -fsSL -o install_amneziawg.sh https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh; fi'
    $amneziaCmd = "cd ~ && $dl && chmod +x install_amneziawg.sh && sudo bash ./install_amneziawg.sh"

    Write-Cmd "ssh $Alias `"$amneziaCmd`""
    & ssh -t -p $SshPort -i $authKeyPath -o StrictHostKeyChecking=accept-new $newDestination $amneziaCmd
    if ($LASTEXITCODE -ne 0) {
        if ($LASTEXITCODE -eq 255) {
            Write-Note 'соединение закрылось (код 255) — обычно это перезагрузка, которую предложил установщик. Это нормально'
        } else {
            Write-Note "установщик завершился с кодом $LASTEXITCODE. Установщик можно запустить повторно:"
            Write-Host "    ssh $Alias" -ForegroundColor DarkGray
            Write-Host "    sudo bash ~/install_amneziawg.sh" -ForegroundColor DarkGray
        }
    } else {
        Write-Ok 'установщик AmneziaWG отработал'
    }
}

$NewUserPassword = $null

# ---------------------------------------------------------------------------
# 12. Запись блока в ~/.ssh/config
# ---------------------------------------------------------------------------

Write-Step "Прописываю алиас '$Alias' в ssh-config"

$configPath = Join-Path $SshDir 'config'
$existingLines = @()

if (Test-Path -LiteralPath $configPath) {
    $backupPath = "$configPath.bak-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')
    Copy-Item -LiteralPath $configPath -Destination $backupPath -Force
    Write-Info "бэкап старого конфига: $(Split-Path -Leaf $backupPath)"
    $existingLines = @(Get-Content -LiteralPath $configPath)
}

# Вырезаем прежний блок с таким же алиасом, если он был
$keptLines = New-Object System.Collections.Generic.List[string]
$insideOldBlock = $false
$removedLines = 0

foreach ($line in $existingLines) {
    if ($line -match '^\s*Host\s+(.+?)\s*$') {
        $hostNames = $matches[1] -split '\s+'
        $insideOldBlock = ($hostNames -contains $Alias)
    }
    if ($insideOldBlock) { $removedLines++ } else { $keptLines.Add($line) }
}

if ($removedLines -gt 0) {
    Write-Note "заменяю существующий блок 'Host $Alias' (строк: $removedLines)"
}

# Убираем пустые строки в конце, чтобы не копились
while ($keptLines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($keptLines[$keptLines.Count - 1])) {
    $keptLines.RemoveAt($keptLines.Count - 1)
}

$block = New-Object System.Collections.Generic.List[string]
if ($keptLines.Count -gt 0) { $block.Add('') }
$block.Add("Host $Alias")
$block.Add("    HostName $IP")
$block.Add("    User $NewUser")
if ($SshPort -ne 22) { $block.Add("    Port $SshPort") }
# Для стандартной папки пишем короткое ~/.ssh/<ключ> (так конфиг читаемее и переносимее),
# для нестандартной — полный путь, иначе ssh будет искать ключ не там
$defaultSshDir = Join-Path $env:USERPROFILE '.ssh'
if ($SshDir.TrimEnd('\', '/') -ieq $defaultSshDir.TrimEnd('\', '/')) {
    $block.Add("    IdentityFile ~/.ssh/$KeyName")
} else {
    $block.Add("    IdentityFile `"$keyPath`"")
}
# IdentitiesOnly: ходить к этому хосту только этим ключом, а не перебирать все
$block.Add('    IdentitiesOnly yes')
if ($keyEncrypted) {
    # Ключ с фразой: пусть ssh сам кладёт его в агент, тогда фраза спросится один раз за сеанс
    $block.Add('    AddKeysToAgent yes')
}

$allLines = @($keptLines) + @($block)
$text = ($allLines -join "`r`n") + "`r`n"

# Пишем UTF-8 БЕЗ BOM: BOM в начале config ломает разбор первой строки
[System.IO.File]::WriteAllText($configPath, $text, (New-Object System.Text.UTF8Encoding($false)))

Write-Ok "блок записан в $configPath"
foreach ($line in $block) { if ($line) { Write-Info $line } }

# ---------------------------------------------------------------------------
# 13. Итог
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host '=== Готово ===' -ForegroundColor Green
Write-Host ''
Write-Host '  Подключение:      ' -NoNewline; Write-Host "ssh $Alias" -ForegroundColor White
Write-Host '  Пользователь:     ' -NoNewline; Write-Host "$NewUser (входит только по ключу, пароль нужен для sudo)" -ForegroundColor White
Write-Host '  SSH-порт:         ' -NoNewline; Write-Host "$SshPort" -ForegroundColor White
Write-Host '  Копирование файла:' -NoNewline; Write-Host " scp .\file.txt ${Alias}:~/" -ForegroundColor White
Write-Host '  Команда на сервере:' -NoNewline; Write-Host " ssh $Alias `"sudo docker ps`"" -ForegroundColor White
Write-Host ''
Write-Host '  Приватный ключ (никому не показывать): ' -NoNewline; Write-Host $keyPath -ForegroundColor White
Write-Host ''
Write-Host '  Что теперь закрыто: root-логин и вход по паролю. Пароль от root больше не действует,'
Write-Host "  единственный вход — ключ пользователя $NewUser на порту $SshPort."
Write-Host ''
Write-Host '  Если потеряешь доступ, откат конфига sshd (порт и правила вернутся к прежним):' -ForegroundColor Gray
Write-Host "    ssh $Alias" -ForegroundColor DarkGray
Write-Host "    sudo bash /root/vps-setup.sh rollback" -ForegroundColor DarkGray
Write-Host ''
if ($keyEncrypted) {
    Write-Host '  Ключ с кодовой фразой. Чтобы не вводить её каждый раз, подними ssh-agent:' -ForegroundColor Gray
    Write-Host '    Set-Service ssh-agent -StartupType Automatic' -ForegroundColor DarkGray
    Write-Host '    Start-Service ssh-agent' -ForegroundColor DarkGray
    Write-Host "    ssh-add `"$keyPath`"" -ForegroundColor DarkGray
    Write-Host '    (в конфиг уже добавлен AddKeysToAgent yes — фраза спросится один раз за сеанс)' -ForegroundColor DarkGray
    Write-Host ''
}
if (-not $SkipAmnezia) {
    Write-Host '  Управление AmneziaWG на сервере:' -ForegroundColor Gray
    Write-Host "    ssh $Alias `"sudo bash /root/awg/manage_amneziawg.sh`"" -ForegroundColor DarkGray
    Write-Host ''
}

# Расшифрованная копия ключа (если делали) больше не нужна
Remove-TempAuthKey
