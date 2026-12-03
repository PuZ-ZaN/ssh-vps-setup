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
      6. сначала открывает новый SSH-порт рядом со старым и проверяет, что вход
         новым пользователем по ключу на новом порту работает;
      7. открывает ВТОРУЮ (резервную) SSH-сессию — она переживает перезапуск
         sshd, и через неё можно мгновенно откатиться, если новый конфиг плохой;
      8. включает hardening: PermitRootLogin no, PasswordAuthentication no,
         PubkeyAuthentication yes, UsePAM yes, новый порт, а строки
         PasswordAuthentication/PermitRootLogin ищутся и правятся ВО ВСЕХ
         конфигах /etc/ssh/sshd*; файл 50-cloud-init.conf удаляется;
      9. проверяет вход новым пользователем на новом порту и только потом
         подтверждает успех (иначе резервная сессия откатит sshd-конфиг);
     10. запускает установщик AmneziaWG от имени нового пользователя через sudo;
     11. прописывает блок Host в ~/.ssh/config и печатает итог.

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
#  prepare   создать пользователя, положить ключ, открыть новый порт рядом со старым
#  finalize  включить hardening и оставить только новый порт
#  rollback  вернуть sshd-конфиг из снимка pre-finalize
#  watchdog  аварийный откат через N секунд, если нет отметки успеха
#  confirm   отметить успех и убрать ключ из /root
#  status    показать состояние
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
SSHD_DIR='/etc/ssh/sshd_config.d'
DROPIN="${SSHD_DIR}/00-vps-hardening.conf"
SOCKET_DROPIN='/etc/systemd/system/ssh.socket.d/10-vps-port.conf'
OK_FILE="/home/${NEW_USER}/.vps-setup.ok"
SSH_KEYS="Port PermitRootLogin PasswordAuthentication PubkeyAuthentication UsePAM KbdInteractiveAuthentication ChallengeResponseAuthentication"

mkdir -p "$STATE_DIR" 2>/dev/null || true
chmod 700 "$STATE_DIR" 2>/dev/null || true
touch "$LOG_FILE" 2>/dev/null || LOG_FILE=/dev/null

log()  { local m; m="$(date '+%F %T') $*"; printf '%s\n' "$m" >>"$LOG_FILE" 2>/dev/null || true; printf '%s\n' "$m"; }
ok()   { log "  OK    $*"; }
warn() { log "  !!!   $*"; }
die()  { log "  ОШИБКА: $*"; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "нужен root"; }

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
  # Границы важны: ":22" не должен совпадать с ":2222"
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

snapshot() {
  local d="$1"
  rm -rf "$d"
  mkdir -p "$d/sshd.d" "$d/systemd" || return 1
  [ -f "$SSHD_MAIN" ] && cp -a "$SSHD_MAIN" "$d/sshd_config"
  if [ -d "$SSHD_DIR" ]; then cp -a "$SSHD_DIR/." "$d/sshd.d/" 2>/dev/null || true; fi
  if [ -d /etc/systemd/system/ssh.socket.d ]; then
    cp -a /etc/systemd/system/ssh.socket.d/. "$d/systemd/" 2>/dev/null || true
  fi
  return 0
}

restore_snapshot() {
  local d="$1"
  [ -d "$d" ] || { warn "снимок $d не найден"; return 1; }
  rm -f "$DROPIN" "$SOCKET_DROPIN" 2>/dev/null || true
  if [ -f "$d/sshd_config" ]; then cp -a "$d/sshd_config" "$SSHD_MAIN" 2>/dev/null || true; fi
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

# Include каталога drop-in должен стоять в начале sshd_config
ensure_include() {
  [ -f "$SSHD_MAIN" ] || return 0
  if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$SSHD_MAIN"; then
    return 0
  fi
  { echo "Include /etc/ssh/sshd_config.d/*.conf"; cat "$SSHD_MAIN"; } > "${SSHD_MAIN}.vpstmp" \
    && cat "${SSHD_MAIN}.vpstmp" > "$SSHD_MAIN"
  rm -f "${SSHD_MAIN}.vpstmp"
  ok "в sshd_config добавлен Include /etc/ssh/sshd_config.d/*.conf"
}

write_port_dropin() {
  mkdir -p "$SSHD_DIR"
  {
    echo "# Создано New-VpsSshAccess.ps1: $(date '+%F %T')"
    echo "# Имя 00-* читается sshd раньше остальных drop-in, поэтому побеждает."
    local p
    for p in "$@"; do echo "Port $p"; done
  } > "$DROPIN"
}

write_hardening_dropin() {
  mkdir -p "$SSHD_DIR"
  {
    echo "# Создано New-VpsSshAccess.ps1: $(date '+%F %T')"
    echo "# Читается первым (00-*), поэтому перекрывает 50-cloud-init.conf и прочие."
    echo "Port ${SSH_PORT}"
    echo "PermitRootLogin no"
    echo "PubkeyAuthentication yes"
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "ChallengeResponseAuthentication no"
    echo "UsePAM yes"
  } > "$DROPIN"
}

# На Ubuntu 22.10+ sshd запускается через ssh.socket: порт задаётся не в sshd_config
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
    if [ -n "$bad" ] && grep -qiE "^[[:space:]]*${bad}[[:space:]]" "$DROPIN" 2>/dev/null; then
      warn "sshd не знает опцию $bad — убираю её из $DROPIN"
      sed -i "/^[[:space:]]*${bad}[[:space:]]/Id" "$DROPIN"
      i=$((i + 1)); continue
    fi
    printf '%s\n' "$out" >&2
    return 1
  done
  return 1
}

verify_effective() {
  local out ports v rc=0
  out=$(sshd -T 2>/dev/null) || return 1
  ports=$(awk 'tolower($1) == "port" { print $2 }' <<< "$out" | sort -n | tr '\n' ' ')
  ports="${ports% }"
  if [ "$ports" != "$SSH_PORT" ]; then
    warn "эффективные порты sshd: '$ports', а нужен только $SSH_PORT"
    rc=1
  fi
  v=$(awk 'tolower($1) == "permitrootlogin" { print $2 }' <<< "$out" | head -1)
  [ "$v" = "no" ] || { warn "PermitRootLogin = '$v'"; rc=1; }
  v=$(awk 'tolower($1) == "passwordauthentication" { print $2 }' <<< "$out" | head -1)
  [ "$v" = "no" ] || { warn "PasswordAuthentication = '$v'"; rc=1; }
  v=$(awk 'tolower($1) == "pubkeyauthentication" { print $2 }' <<< "$out" | head -1)
  [ "$v" = "yes" ] || { warn "PubkeyAuthentication = '$v'"; rc=1; }
  v=$(awk 'tolower($1) == "usepam" { print $2 }' <<< "$out" | head -1)
  [ "$v" = "yes" ] || { warn "UsePAM = '$v'"; rc=1; }
  return $rc
}

ensure_user() {
  if id -u "$NEW_USER" >/dev/null 2>&1; then
    ok "пользователь $NEW_USER уже существует"
    usermod -s /bin/bash "$NEW_USER" 2>/dev/null || true
  else
    useradd -m -s /bin/bash -c "VPS admin" "$NEW_USER" || die "useradd $NEW_USER не удался"
    ok "создан пользователь $NEW_USER"
  fi

  local grp=""
  if getent group sudo >/dev/null 2>&1; then grp=sudo
  elif getent group wheel >/dev/null 2>&1; then grp=wheel
  else die "на сервере нет ни группы sudo, ни wheel"
  fi

  if ! have sudo; then
    if have apt-get; then
      log "  sudo не установлен — ставлю"
      DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null >/dev/null 2>&1
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo </dev/null >/dev/null 2>&1 \
        || die "не удалось установить sudo"
    else
      die "sudo не установлен, а пакетного менеджера apt нет"
    fi
  fi

  usermod -aG "$grp" "$NEW_USER" || die "не удалось добавить $NEW_USER в группу $grp"
  ok "пользователь $NEW_USER добавлен в группу $grp (sudo)"
  if [[ " $(id -nG "$NEW_USER") " != *" $grp "* ]]; then
    warn "группа $grp пока не видна в id -nG (применится при следующем входе)"
  fi
}

set_password() {
  local pw=""
  if [ -t 0 ]; then
    warn "пароль не передан (stdin — терминал) — оставляю текущий"
    return 0
  fi
  IFS= read -r pw || true
  # PowerShell может добавить BOM и CRLF — снимаем, иначе пароль станет «\xEF\xBB\xBFpass\r»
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

install_key() {
  local home=""
  home=$(getent passwd "$NEW_USER" | cut -d: -f6)
  [ -n "$home" ] || die "пользователь $NEW_USER не найден"
  [ -d "$home" ] || die "нет домашнего каталога $home"
  install -d -m 700 -o "$NEW_USER" "$home/.ssh" || die "не удалось создать $home/.ssh"
  touch "$home/.ssh/authorized_keys"
  # Группу не требуем: у пользователя может не быть одноимённой группы
  chown "$NEW_USER" "$home/.ssh" "$home/.ssh/authorized_keys" 2>/dev/null || true
  chmod 700 "$home/.ssh"
  chmod 600 "$home/.ssh/authorized_keys"
  if ! grep -qxF "$PUBKEY" "$home/.ssh/authorized_keys" 2>/dev/null; then
    printf '%s\n' "$PUBKEY" >> "$home/.ssh/authorized_keys" || die "не удалось записать ключ"
  fi
  if have restorecon; then restorecon -R "$home/.ssh" >/dev/null 2>&1 || true; fi
}

cleanup_root_key() {
  local f='/root/.ssh/authorized_keys'
  [ -f "$f" ] || return 0
  grep -qxF "$PUBKEY" "$f" 2>/dev/null || { ok "в root authorized_keys нашего ключа нет"; return 0; }
  grep -vxF "$PUBKEY" "$f" > "${f}.vpstmp" 2>/dev/null
  if [ -s "${f}.vpstmp" ]; then cat "${f}.vpstmp" > "$f"; else : > "$f"; fi
  rm -f "${f}.vpstmp"
  chmod 600 "$f" 2>/dev/null || true
  ok "ключ убран из /root/.ssh/authorized_keys"
}

open_firewall() {
  local p="$1" st=""
  if have ufw; then
    st=$(ufw status 2>/dev/null)
    if grep -qi '^Status: active' <<< "$st"; then
      ufw allow "$p"/tcp >/dev/null 2>&1 && ok "ufw: открыт $p/tcp" || warn "ufw: не удалось открыть $p/tcp"
    fi
  fi
  if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$p"/tcp >/dev/null 2>&1 \
      && firewall-cmd --reload >/dev/null 2>&1 \
      && ok "firewalld: открыт $p/tcp" || warn "firewalld: не удалось открыть $p/tcp"
  fi
}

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

# Гасим таймер, когда он больше не нужен (но НЕ из самого watchdog — он убьёт себя)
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

cmd_prepare() {
  need_root
  log "== prepare: пользователь $NEW_USER, порты $OLD_PORT и $SSH_PORT =="

  if [ ! -f "${STATE_DIR}/orig.done" ]; then
    snapshot "${STATE_DIR}/orig" || die "не удалось снять исходный снимок sshd"
    : > "${STATE_DIR}/orig.done"
    ok "исходный sshd-конфиг сохранён"
  fi

  ensure_user
  set_password
  install_key
  ok "ключ записан в ~${NEW_USER}/.ssh/authorized_keys"

  # Если порт уже слушает кто-то посторонний, sshd не сможет занять его.
  # Но на повторном запуске это может быть наш же sshd — тогда drop-in уже есть.
  if [ "$SSH_PORT" != "$OLD_PORT" ] && [ ! -f "$DROPIN" ] && port_listening "$SSH_PORT"; then
    die "порт $SSH_PORT уже кем-то занят — укажи другой -SshPort"
  fi

  sshd_strip "$SSHD_MAIN" Port
  local f
  for f in "$SSHD_DIR"/*.conf; do
    [ -f "$f" ] || continue
    [ "$f" = "$DROPIN" ] && continue
    sshd_strip "$f" Port
  done
  ensure_include
  if [ "$SSH_PORT" != "$OLD_PORT" ]; then
    write_port_dropin "$OLD_PORT" "$SSH_PORT"
    write_socket_dropin "$OLD_PORT" "$SSH_PORT"
  else
    write_port_dropin "$SSH_PORT"
    write_socket_dropin "$SSH_PORT"
  fi

  if ! sshd_test; then
    warn "sshd -t отверг конфиг — возвращаю исходный"
    restore_snapshot "${STATE_DIR}/orig"
    die "конфиг отвергнут sshd (см. вывод sshd выше)"
  fi

  if ! restart_sshd; then
    warn "sshd не перезапустился — возвращаю исходный конфиг"
    restore_snapshot "${STATE_DIR}/orig"
    restart_sshd || warn "исходный конфиг тоже не поднялся!"
    die "перезапуск sshd не удался"
  fi

  if ! wait_port "$OLD_PORT" 25; then
    warn "порт $OLD_PORT не слушается — откат"
    restore_snapshot "${STATE_DIR}/orig"
    restart_sshd
    die "старый порт не поднялся"
  fi
  if ! wait_port "$SSH_PORT" 25; then
    warn "новый порт $SSH_PORT не слушается — откат"
    restore_snapshot "${STATE_DIR}/orig"
    restart_sshd
    die "новый порт не поднялся"
  fi

  open_firewall "$SSH_PORT"
  snapshot "${STATE_DIR}/pre-finalize"
  ok "sshd слушает $OLD_PORT и $SSH_PORT"
  printf 'VPS_PREPARE_OK\n'
}

cmd_finalize() {
  need_root
  log "== finalize: hardening, остаётся только порт $SSH_PORT =="
  [ -f "${STATE_DIR}/pre-finalize/sshd_config" ] || die "нет снимка pre-finalize — сначала prepare"

  rm -f "$OK_FILE" 2>/dev/null || true

  # Ищем и правим строки ВО ВСЕХ конфигах sshd, а не только в основном файле
  sshd_strip "$SSHD_MAIN" $SSH_KEYS
  local f
  for f in "$SSHD_DIR"/*.conf; do
    [ -f "$f" ] || continue
    [ "$f" = "$DROPIN" ] && continue
    sshd_strip "$f" $SSH_KEYS
  done
  rm -f "${SSHD_DIR}/50-cloud-init.conf" "${SSHD_DIR}/50-cloud-init.sh"
  ok "директивы переписаны во всех sshd-конфигах, 50-cloud-init.conf удалён"

  ensure_include
  write_hardening_dropin
  write_socket_dropin "$SSH_PORT"

  if ! sshd_test; then
    warn "sshd -t отверг конфиг — откат"
    restore_snapshot "${STATE_DIR}/pre-finalize"
    restart_sshd
    die "конфиг отвергнут sshd"
  fi

  start_watchdog "${WATCHDOG_TIMEOUT:-180}"

  if ! restart_sshd; then
    warn "sshd не перезапустился — откат"
    kill_watchdog
    restore_snapshot "${STATE_DIR}/pre-finalize"
    restart_sshd
    die "перезапуск sshd не удался"
  fi

  if ! wait_port "$SSH_PORT" 30; then
    warn "порт $SSH_PORT не слушается — откат"
    kill_watchdog
    rollback_config
    die "новый порт не поднялся"
  fi

  if ! verify_effective; then
    warn "эффективный конфиг не тот, что нужен — откат"
    kill_watchdog
    rollback_config
    die "sshd -T показал не то, что нужно"
  fi

  ok "hardening применён, sshd слушает только $SSH_PORT"
  printf 'VPS_FINALIZE_OK\n'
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
  chown "$NEW_USER:$NEW_USER" "$OK_FILE" 2>/dev/null || true
  chmod 600 "$OK_FILE" 2>/dev/null || true
  cleanup_root_key
  ok "успех подтверждён"
  printf 'VPS_CONFIRM_OK\n'
}

cmd_status() {
  need_root
  log "== status =="
  local open=""
  port_listening "$OLD_PORT" && open="$open $OLD_PORT"
  port_listening "$SSH_PORT" && open="$open $SSH_PORT"
  log "слушаются порты:$open"
  sshd -T 2>/dev/null | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|usepam|kbdinteractiveauthentication) ' | sed 's/^/   /'
  log "снимки: $(ls -1 "$STATE_DIR" 2>/dev/null | tr '\n' ' ')"
}

case "${1:-}" in
  prepare)      cmd_prepare ;;
  finalize)     cmd_finalize ;;
  rollback)     cmd_rollback ;;
  watchdog)     cmd_watchdog "${2:-180}" ;;
  confirm)      cmd_confirm ;;
  status)       cmd_status ;;
  *)
    echo "usage: $0 prepare|finalize|rollback|watchdog <сек>|confirm|status" >&2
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
# 5. Первичный доступ временным администратором (ключ для root НЕ нужен навсегда)
# ---------------------------------------------------------------------------

Write-Step "Открываю первичный доступ: $destination"

$rootKeyReady = Test-KeyLogin -Destination $destination -SshPort $Port -KeyFile $authKeyPath
if ($rootKeyReady) {
    Write-Ok 'вход по ключу уже работает — пароль не нужен'
} elseif ($SkipUpload) {
    Stop-WithError 'вход по ключу не работает, а заливка отключена (-SkipUpload). Добавь ключ в панели хостера или убери -SkipUpload'
} else {
    Write-Note 'Сейчас ssh спросит ПАРОЛЬ от сервера — введи его. Скрипт пароль не видит и нигде не сохраняет.'
    Write-Note 'При вводе пароля символы не отображаются — это нормально, печатай вслепую и жми Enter.'

    # Удалённая команда одной строкой:
    #   mkdir/chmod  - создаём ~/.ssh с правильными правами (иначе sshd молча игнорирует ключи)
    #   printf >>    - ДОПИСЫВАЕМ ключ (одна > затёрла бы чужие ключи)
    #   awk          - выкидываем пустые строки и дубликаты
    #   echo         - маркер успеха, по нему проверяем результат
    $keyUploadTemplate = @'
mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf '\n%s\n' '{0}' >> ~/.ssh/authorized_keys && awk 'NF && !seen[$0]++' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.new && mv ~/.ssh/authorized_keys.new ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && grep -qxF '{0}' ~/.ssh/authorized_keys && echo SSHSETUP_OK
'@
    $keyUploadCommand = ($keyUploadTemplate.Trim()) -f $publicKey

    # PubkeyAuthentication=no: на этом, самом первом подключении ключей на сервере ещё нет.
    # Отключаем их совсем, чтобы ssh не перебирал имеющиеся ключи (это грозит ошибкой
    # "Too many authentication failures") и не спрашивал кодовую фразу вместо пароля.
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
    Write-Ok "публичный ключ добавлен в authorized_keys пользователя $User (это временный доступ)"
    $script:TempRootKey = $true
    $rootKeyReady = $true
}

if (-not $rootKeyReady) { Stop-WithError 'первичный доступ по ключу не подтвердился' }

# Ключ мог записаться, но не приняться (права, битая строка, кодовая фраза).
# Проверяем сразу — иначе дальше будет каскад «Permission denied» на каждом шаге.
if (Test-KeyLogin -Destination $destination -SshPort $Port -KeyFile $authKeyPath) {
    Write-Ok 'вход по ключу подтверждён'
} else {
    Write-Note 'ключ на сервере есть, но sshd его не принимает'
    if ($keyEncrypted) {
        Stop-WithError 'ключ защищён кодовой фразой, а автонастройке нужен вход без вопросов: пересоздай ключ с -Regenerate -NoPassphrase либо запусти ssh-agent и ssh-add, затем повтори'
    }
    Stop-WithError 'sshd не принял ключ: проверь права ~/.ssh (700) и authorized_keys (600), а также PermitRootLogin/AllowUsers на сервере'
}

# ---------------------------------------------------------------------------
# 6. Серверный скрипт: подготовка (пользователь, ключ, новый порт рядом со старым)
# ---------------------------------------------------------------------------

Write-Step 'Готовлю серверный скрипт и передаю его на сервер'

$remoteSource = $RemoteTemplate
$remoteSource = $remoteSource.Replace('@@NEW_USER@@', $NewUser)
$remoteSource = $remoteSource.Replace('@@SSH_PORT@@', "$SshPort")
$remoteSource = $remoteSource.Replace('@@OLD_PORT@@', "$Port")
$remoteSource = $remoteSource.Replace('@@PUBKEY@@', $publicKey.Replace("'", "'\''"))

# Только LF: CRLF в bash-скрипте превращается в лишний \r в конце каждой строки
$remoteText = ($remoteSource -replace "`r`n", "`n")

# Страховка от случайно затёртой переменной: в тексте обязан быть серверный скрипт,
# а не, например, команда заливки ключа (имена переменных в PowerShell
# регистронезависимы, и такое уже случалось).
if ($remoteText -notmatch 'cmd_prepare' -or $remoteText -notmatch 'VPS_PREPARE_OK') {
    Stop-WithError 'внутренняя ошибка: вместо серверного скрипта собран не тот текст'
}

$remoteDir = if ($User -eq 'root') { '/root' } else { '/tmp' }
$remoteScript = "$remoteDir/vps-setup.sh"
$sudoPrefix = if ($User -eq 'root') { '' } else { 'sudo -n ' }

$sshBase = @(
    '-p', "$Port",
    '-i', $authKeyPath,
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=15',
    '-o', 'StrictHostKeyChecking=accept-new'
)

# Хеши: по ним видно, что на сервер уехал ровно тот же файл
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

# --- 6.1. что сервер умеет ---------------------------------------------------
# command -v может не найти инструмент, если PATH урезан, поэтому дополнительно
# смотрим обычные места, где лежит base64.
$probeCmd = 'for c in base64 openssl sha256sum md5sum; do command -v "$c" >/dev/null 2>&1 && echo "FOUND:$c"; done; { [ -x /usr/bin/base64 ] || [ -x /bin/base64 ]; } && echo "FOUND:base64"; true'
$probeRes = Invoke-Capture 'ssh' ($sshBase + @($destination, $probeCmd))
$probeText = ($probeRes.Lines -join ' ')

if ($probeText -notmatch 'FOUND:') {
    # Пустой ответ — это «не смогли спросить», а не «ничего нет». base64 и
    # sha256sum есть на любом Debian/Ubuntu/RHEL, поэтому пробуем их.
    Write-Note "не удалось распознать инструменты на сервере (код $($probeRes.Code)) — пробую base64 и sha256sum"
    $probeText = 'FOUND:base64 FOUND:sha256sum'
}

$decoder = if ($probeText -match 'FOUND:base64') { 'base64' } elseif ($probeText -match 'FOUND:openssl') { 'openssl' } else { 'none' }
$hasher = if ($probeText -match 'FOUND:sha256sum') { 'sha256sum' } elseif ($probeText -match 'FOUND:md5sum') { 'md5sum' } else { 'none' }
Write-Info "на сервере: декодер=$decoder, хеш=$hasher"
if ($hasher -eq 'md5sum') {
    $expectHash = $localMd5
    $expectHashTrim = $localMd5Trim
} else {
    $expectHash = $localHash
    $expectHashTrim = $localHashTrim
}

$delivered = $false

# --- 6.2. основной путь: файл едет по stdin в base64, без scp -----------------
# sed/awk для этого не подходят: они не переносят произвольный текст (кавычки,
# длина, экранирование), а base64 — это чистый ASCII и точное совпадение байт.
if (-not $PasteInNano -and $decoder -ne 'none') {
    $decCmd = if ($decoder -eq 'base64') { 'base64 -d' } else { 'openssl base64 -d' }
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remoteText))
    Write-Info "передаю по stdin через $decoder (base64, $($b64.Length) символов)"

    $uploadArgs = $sshBase + @($destination, "tr -d '\357\273\277\r' | $decCmd > $remoteScript && chmod 700 $remoteScript")
    Write-Cmd "ssh $destination `"tr -d '\357\273\277\r' | $decCmd > $remoteScript`"   (текст скрипта — на stdin в base64)"
    $b64 | & ssh @uploadArgs
    $uploadCode = $LASTEXITCODE

    if ($uploadCode -ne 0) {
        Write-Note "передача по stdin не удалась (код $uploadCode)"
    } else {
        $remoteHash = Get-RemoteHash -SshBase $sshBase -Destination $destination -Hasher $hasher -Path $remoteScript
        $syntaxRes = Invoke-Capture 'ssh' ($sshBase + @($destination, "bash -n $remoteScript 2>/dev/null && echo SYNTAX_OK || echo SYNTAX_BAD"))
        $syntaxOk = (($syntaxRes.Lines -join ' ') -match 'SYNTAX_OK')

        if ($hasher -eq 'none') {
            Write-Note 'на сервере нет sha256sum/md5sum — сверяю только синтаксис'
            $delivered = $syntaxOk
            if ($syntaxOk) { Write-Ok 'файл передан, синтаксис bash в порядке' }
        } elseif ($remoteHash -eq $expectHash) {
            $delivered = $syntaxOk
            if ($syntaxOk) {
                Write-Ok 'файл на сервере совпал с оригиналом'
            } else {
                Write-Note 'хеш совпал, но bash -n забраковал файл'
            }
        } else {
            Write-Note "хеш не совпал (на сервере $remoteHash, ожидался $expectHash)"
        }
    }
}

# --- 6.3. запасной путь: nano + вставка из буфера обмена ---------------------
if (-not $delivered) {
    if (-not $PasteInNano -and $decoder -eq 'none') {
        Write-Note 'на сервере нет ни base64, ни openssl — остаётся вставка через nano'
    }

    $nanoProbe = Invoke-Capture 'ssh' ($sshBase + @($destination, 'command -v nano >/dev/null 2>&1 && echo NANO_OK || echo NANO_MISSING'))
    if ((($nanoProbe.Lines -join ' ')) -notmatch 'NANO_OK') {
        Write-Note 'nano на сервере нет — ставлю (пакет nano-full, при его отсутствии — nano)'
        $installCmd = 'if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nano-full </dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nano </dev/null; elif command -v dnf >/dev/null 2>&1; then dnf install -y nano </dev/null; elif command -v yum >/dev/null 2>&1; then yum install -y nano </dev/null; else echo NO_PKG_MANAGER; exit 1; fi'
        if ($User -eq 'root') { $installRun = $installCmd } else { $installRun = "sudo -n sh -c '$installCmd'" }
        Write-Cmd "ssh $destination `"apt-get update && apt-get install -y nano-full`"   (или dnf/yum install -y nano)"
        $installRes = Invoke-Capture 'ssh' ($sshBase + @($destination, $installRun))
        if ((($installRes.Lines -join ' ')) -match 'NO_PKG_MANAGER' -or $installRes.Code -ne 0) {
            Stop-WithError 'nano не установлен, и поставить его не удалось (нет apt-get/dnf/yum или нет сети)'
        }
        $nanoProbe = Invoke-Capture 'ssh' ($sshBase + @($destination, 'command -v nano >/dev/null 2>&1 && echo NANO_OK || echo NANO_MISSING'))
        if ((($nanoProbe.Lines -join ' ')) -notmatch 'NANO_OK') { Stop-WithError 'nano установить не удалось' }
        Write-Ok 'nano установлен'
    } else {
        Write-Info 'nano на сервере уже есть'
    }

    $localCopy = Join-Path ([System.IO.Path]::GetTempPath()) 'vps-setup-paste.sh'
    [System.IO.File]::WriteAllText($localCopy, $remoteText, (New-Object System.Text.UTF8Encoding($false)))

    $clipOk = $false
    try { Set-Clipboard -Value $remoteText -ErrorAction Stop; $clipOk = $true } catch { $clipOk = $false }
    if ($clipOk) {
        Write-Info 'текст скрипта положен в буфер обмена Windows'
    } else {
        Write-Note "буфер обмена недоступен — скопируй текст вручную из файла: $localCopy"
    }

    # tr убирает CR, который терминал может добавить при вставке; затем сверка хеша
    if ($hasher -eq 'none') {
        $expectedBytes = [System.Text.Encoding]::UTF8.GetByteCount($remoteText)
        $verifyCmd = 'tr -d ''\r'' < {0} > {0}.lf && mv {0}.lf {0} && chmod 700 {0} && bash -n {0} && wc -c < {0}' -f $remoteScript
    } else {
        $hashCmd = if ($hasher -eq 'md5sum') { 'md5sum' } else { 'sha256sum' }
        $verifyCmd = 'tr -d ''\r'' < {0} > {0}.lf && mv {0}.lf {0} && chmod 700 {0} && {1} {0} && printf ''%s'' "$(cat {0})" | {1}' -f $remoteScript, $hashCmd
    }

    for ($attempt = 1; $attempt -le 3 -and -not $delivered; $attempt++) {
        Write-Host ''
        Write-Host ("    --- вставка {0} из 3 ---" -f $attempt) -ForegroundColor Yellow
        if ($clipOk) {
            Write-Info 'В nano вставь буфер обмена: Ctrl+V (Windows Terminal), Ctrl+Shift+V или правая кнопка мыши.'
            Write-Info 'В самом nano Ctrl+V листает вниз — вставку делает терминал, а не nano.'
        } else {
            Write-Info "Открой в nano файл $remoteScript и вставь туда текст из: $localCopy"
        }
        Write-Info 'Сохранить: Ctrl+O, затем Enter. Выйти: Ctrl+X.'
        Write-Info 'После выхода скрипт сам сверит контрольную сумму.'

        if (-not $Force) { $null = Read-Host '    Нажми Enter, когда будешь готов вставить' }
        Write-Cmd "ssh -t $destination `"nano $remoteScript`""
        & ssh -t -p $Port -i $authKeyPath -o StrictHostKeyChecking=accept-new $destination "nano $remoteScript"

        $ver = Invoke-Capture 'ssh' ($sshBase + @($destination, $verifyCmd))
        $ok = $false

        if ($hasher -eq 'none') {
            $sizeText = @($ver.Lines | Where-Object { $_ -match '^\d+$' } | Select-Object -First 1)
            if ($sizeText -and [int64]$sizeText -eq $expectedBytes) {
                $ok = $true
                Write-Ok 'файл на сервере совпал по размеру'
            }
        } else {
            $hashes = @($ver.Lines | ForEach-Object { if ($_ -match '^([0-9a-fA-F]{32,64})') { $Matches[1].ToLowerInvariant() } })
            if ($hashes.Count -ge 1 -and $hashes[0] -eq $expectHash) {
                $ok = $true
                Write-Ok 'файл на сервере совпал с оригиналом'
            } elseif ($hashes.Count -ge 2 -and $hashes[1] -eq $expectHashTrim) {
                $ok = $true
                Write-Ok 'файл на сервере совпал (разница только в переводе строки в конце)'
            }
        }

        if ($ok) {
            $delivered = $true
        } else {
            Write-Note 'файл на сервере не совпал с оригиналом — вставка оборвалась или текст изменился'
            if ($attempt -lt 3 -and -not (Confirm-Action 'Повторить вставку?' -DefaultYes)) { break }
        }
    }

    if (-not $delivered) {
        Stop-WithError "скрипт не удалось передать на сервер. Текст для копирования оставлен здесь: $localCopy"
    }
    Remove-Item -LiteralPath $localCopy -Force -ErrorAction SilentlyContinue
}

# --- 6.4. запуск подготовки ---------------------------------------------------
# Метка старта + 2>&1: если команда не запустилась или bash ругнулся, это будет
# видно в выводе, а не превратится в загадочное «код 0 без вывода».
$prepareCmd = "echo VPS_PREPARE_START; ${sudoPrefix}bash $remoteScript prepare 2>&1"
$prepareArgs = $sshBase + @($destination, $prepareCmd)
Write-Cmd "ssh -p $Port $destination `"bash $remoteScript prepare`""
# Пароль нового пользователя уходит на сервер по stdin — в командной строке его нет
$prepareOutput = @($NewUserPassword | & ssh @prepareArgs)
$prepareCode = $LASTEXITCODE
$prepareText = ($prepareOutput -join "`n")
if ($prepareCode -ne 0 -or $prepareText -notmatch 'VPS_PREPARE_OK') {
    Write-Host $prepareText
    if ($prepareText -notmatch 'VPS_PREPARE_START') {
        Write-Note 'на сервере не появилась даже метка старта: команда не запустилась'
        Write-Note "проверь вручную: ssh -p $Port $destination `"bash $remoteScript prepare`""
    } elseif ($prepareText -notmatch 'ОШИБКА') {
        Write-Note 'скрипт на сервере запустился, но не дошёл до конца и не сказал, почему'
    }
    Stop-WithError "подготовка на сервере не удалась (код $prepareCode)"
}
Write-Ok "пользователь $NewUser создан, ключ на месте, порт $SshPort слушается"

# Пароль на сервер уже передан — держать его в памяти незачем
$NewUserPassword = $null

# ---------------------------------------------------------------------------
# 7. Проверка входа новым пользователем на новом порту (пока root ещё доступен)
# ---------------------------------------------------------------------------

Write-Step "Проверяю вход $newDestination на порту $SshPort"

$probeArgs = @('-p', "$SshPort", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
    '-o', 'StrictHostKeyChecking=accept-new', $newDestination, 'whoami')
Write-Cmd "ssh -p $SshPort -i `"$authKeyPath`" $newDestination whoami"
$probe = Invoke-Capture 'ssh' $probeArgs
$probeCode = $probe.Code
$probeUser = (($probe.Lines -join '') -replace "`r", '').Trim()

if ($probeCode -ne 0 -or $probeUser -ne $NewUser) {
    Write-Note "вход не удался (код $probeCode, ответ '$probeUser'). Возвращаю исходный конфиг sshd"
    $rbArgs = @('-p', "$Port", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
        '-o', 'StrictHostKeyChecking=accept-new', $destination, "${sudoPrefix}bash $remoteScript rollback")
    $null = Invoke-Capture 'ssh' $rbArgs
    Stop-WithError "вход новым пользователем по ключу не работает. Порт $Port остался открыт — проверь authorized_keys и права на ~$NewUser/.ssh"
}
Write-Ok "вход работает: сервер ответил '$probeUser'"

# ---------------------------------------------------------------------------
# 8. Резервная (вторая) сессия и hardening
# ---------------------------------------------------------------------------

Write-Step 'Открываю резервную SSH-сессию (она переживёт перезапуск sshd)'

$backupReady = $false
try {
    $null = Start-BackupSession -Destination $destination -SshPort $Port -KeyFile $authKeyPath
    $backupReady = $true
    Write-Ok 'вторая сессия открыта — через неё можно мгновенно откатить конфиг'
} catch {
    Write-Note "вторую сессию открыть не удалось ($($_.Exception.Message)). Полагаюсь на сторожевой таймер на сервере"
}

try {
    Write-Step 'Включаю hardening sshd и оставляю только новый порт'

    $finArgs = @(
        '-p', "$Port",
        '-i', $authKeyPath,
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=15',
        '-o', 'ServerAliveInterval=5',
        '-o', 'StrictHostKeyChecking=accept-new',
        $destination,
        "echo VPS_FINALIZE_START; ${sudoPrefix}WATCHDOG_TIMEOUT=$RollbackTimeout bash $remoteScript finalize 2>&1"
    )
    Write-Cmd "ssh -p $Port $destination `"bash $remoteScript finalize`""
    # С этого момента временный ключ в root не трогаем: он нужен как аварийный вход
    $script:FinalStage = $true
    $finOut = @(& ssh @finArgs)
    $finCode = $LASTEXITCODE
    $finText = ($finOut -join "`n")

    if ($finCode -ne 0 -or $finText -notmatch 'VPS_FINALIZE_OK') {
        Write-Host $finText
        if ($finText -notmatch 'VPS_FINALIZE_START') {
            Write-Note 'на сервере не появилась даже метка старта: команда не запустилась'
        }
        # Серверный finalize уже откатился сам, если что-то пошло не так
        Stop-WithError "hardening не применился (код $finCode). Серверный скрипт вернул прежний конфиг sshd"
    }
    Write-Ok 'sshd перезапущен: PermitRootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, UsePAM yes'

    # -----------------------------------------------------------------------
    # 9. Главная проверка: вход новым пользователем на новом порту
    # -----------------------------------------------------------------------

    Write-Step "Проверяю вход $newDestination на новом порту $SshPort"

    $finalArgs = @('-p', "$SshPort", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=20',
        '-o', 'StrictHostKeyChecking=accept-new', $newDestination, 'whoami')
    Write-Cmd "ssh -p $SshPort -i `"$authKeyPath`" $newDestination whoami"
    $final = Invoke-Capture 'ssh' $finalArgs
    $finalCode = $final.Code
    $finalUser = (($final.Lines -join '') -replace "`r", '').Trim()

    if ($finalCode -ne 0 -or $finalUser -ne $NewUser) {
        Write-Note "вход на новом порту не удался (код $finalCode, ответ '$finalUser')"

        if ($backupReady) {
            Write-Note 'откатываю конфиг через резервную сессию'
            try {
                $rb = Invoke-BackupCommand -Command "bash $remoteScript rollback" -TimeoutSec 90
                Write-Note ($rb.Output.Trim())
            } catch {
                Write-Note "резервная сессия не ответила: $($_.Exception.Message)"
            }
        } else {
            Write-Note "резервной сессии нет: жду сторожевой таймер ($RollbackTimeout c), он вернёт старый порт"
            Start-Sleep -Seconds ([Math]::Min($RollbackTimeout, 200))
        }

        if (Test-KeyLogin -Destination $destination -SshPort $Port -KeyFile $authKeyPath) {
            Write-Note "старый порт $Port снова отвечает по ключу"
        } else {
            Write-Note "старый порт $Port пока не отвечает — открой консоль хостера и выполни: bash $remoteScript rollback"
        }
        Stop-WithError "вход по ключу на порту $SshPort не работает. Прежний конфиг sshd возвращён, доступ не потерян"
    }
    Write-Ok "вход работает: сервер ответил '$finalUser'"

    # -----------------------------------------------------------------------
    # 10. Подтверждаем успех, чтобы сторожевой таймер не откатил конфиг
    # -----------------------------------------------------------------------

    $confirmed = $false
    if ($backupReady) {
        try {
            $null = Invoke-BackupCommand -Command "bash $remoteScript confirm" -TimeoutSec 60
            $confirmed = $true
        } catch {
            Write-Note "резервная сессия не ответила на confirm: $($_.Exception.Message)"
        }
    }
    if (-not $confirmed) {
        # Запасной путь: новый пользователь сам ставит отметку успеха
        $touchResult = Invoke-Capture 'ssh' @(
            '-p', "$SshPort", '-i', $authKeyPath, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
            '-o', 'StrictHostKeyChecking=accept-new', $newDestination, 'touch ~/.vps-setup.ok'
        )
        if ($touchResult.Code -eq 0) { $confirmed = $true }
    }
    if ($confirmed) {
        Write-Ok 'успех подтверждён, сторожевой таймер отключён'
    } else {
        Write-Note 'не удалось поставить отметку успеха — через сторожевой таймер конфиг откатится; проверь сервер вручную'
    }
}
finally {
    Stop-BackupSession
}

# ---------------------------------------------------------------------------
# 11. AmneziaWG
# ---------------------------------------------------------------------------

if ($SkipAmnezia) {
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
            Write-Note "установщик завершился с кодом $LASTEXITCODE. Доступ и hardening уже настроены; установщик можно запустить повторно:"
            Write-Host "    ssh $Alias" -ForegroundColor DarkGray
            Write-Host "    sudo bash ~/install_amneziawg.sh" -ForegroundColor DarkGray
        }
    } else {
        Write-Ok 'установщик AmneziaWG отработал'
    }
}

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
