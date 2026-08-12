<#
.SYNOPSIS
    Настраивает беспарольный SSH-доступ к новому VPS за один заход.

.DESCRIPTION
    Скрипт делает всю рутину, которую обычно выполняют руками при аренде нового сервера:
      1. проверяет, что OpenSSH на месте;
      2. спрашивает IP (и, если надо, пользователя/порт/алиас);
      3. генерирует отдельную пару ключей ed25519 под этот сервер;
      4. заливает публичный ключ в ~/.ssh/authorized_keys на сервере (пароль
         спрашивает сам ssh — скрипт его нигде не хранит);
      5. прописывает блок Host в C:\Users\<ты>\.ssh\config (с бэкапом файла);
      6. проверяет, что вход по ключу работает без пароля.

    Работает на штатном Windows OpenSSH, сторонние утилиты (PuTTY, sshpass) не нужны.
    Совместим с Windows PowerShell 5.1 и PowerShell 7+.

.PARAMETER IP
    IP-адрес или домен сервера. Если не задан — скрипт спросит.

.PARAMETER Alias
    Короткое имя для ~/.ssh/config, чтобы ходить как `ssh vps`. По умолчанию спросит (подсказка: vps).

.PARAMETER User
    Пользователь на сервере. По умолчанию root.

.PARAMETER Port
    SSH-порт сервера. По умолчанию 22.

.PARAMETER KeyName
    Имя файла ключа в папке .ssh. По умолчанию id_ed25519_<алиас>.

.PARAMETER NoPassphrase
    Не спрашивать кодовую фразу вообще — сразу создать ключ без неё.
    По умолчанию фразу спрашивает сам ssh-keygen: хочешь — вводишь, не хочешь — жмёшь Enter.

.PARAMETER SkipUpload
    Не заливать ключ на сервер. Нужно, когда хостер уже вставил публичный ключ
    в панели при создании сервера — тогда останется только конфиг и проверка.

.PARAMETER Regenerate
    Пересоздать ключ, даже если файл с таким именем уже есть (старая пара будет удалена).
    Без этого флага существующий ключ переиспользуется — так нельзя случайно снести рабочий доступ.

.PARAMETER Force
    Не задавать уточняющих вопросов (продолжать, даже если сервер не ответил на пинг порта,
    и молча чистить устаревший отпечаток в known_hosts). Ключи этот флаг не удаляет.

.PARAMETER SshDir
    Папка .ssh. Менять нужно только для тестов, по умолчанию C:\Users\<ты>\.ssh.

.EXAMPLE
    .\New-VpsSshAccess.ps1
    Интерактивный режим: спросит IP, алиас и пароль от сервера.

.EXAMPLE
    .\New-VpsSshAccess.ps1 -IP 203.0.113.10 -Alias prod -User deploy -Port 2222
    Всё задано аргументами, вручную вводится только пароль от сервера.

.NOTES
    Автор: vihrea1337. Лицензия MIT.
#>

[CmdletBinding()]
param(
    [string] $IP,
    [string] $Alias,
    [string] $User = 'root',
    [int]    $Port = 22,
    [string] $KeyName,
    [switch] $NoPassphrase,
    [switch] $SkipUpload,
    [switch] $Regenerate,
    [switch] $Force,
    [string] $SshDir = (Join-Path $env:USERPROFILE '.ssh')
)

$ErrorActionPreference = 'Stop'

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

function Stop-WithError {
    param([string] $Text)
    Write-Host ''
    Write-Host "ОШИБКА: $Text" -ForegroundColor Red
    exit 1
}

function Confirm-Action {
    param([string] $Question, [switch] $DefaultYes)
    if ($Force) { return $true }
    $suffix = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $answer = (Read-Host "    $Question $suffix").Trim().ToLower()
    if ($answer -eq '') { return [bool]$DefaultYes }
    return ($answer -eq 'y' -or $answer -eq 'yes' -or $answer -eq 'д' -or $answer -eq 'да')
}

Write-Host ''
Write-Host '=== Настройка беспарольного SSH-доступа к VPS ===' -ForegroundColor White

# ---------------------------------------------------------------------------
# 1. Проверка окружения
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
# 2. Параметры подключения
# ---------------------------------------------------------------------------

Write-Step 'Собираю параметры сервера'

if (-not $IP) { $IP = (Read-Host '    IP или домен нового сервера').Trim() }
if (-not $IP) { Stop-WithError 'адрес сервера не задан' }

if (-not $Alias) {
    $answer = (Read-Host '    Короткое имя (алиас) для ssh [vps]').Trim()
    $Alias = if ($answer) { $answer } else { 'vps' }
}
if ($Alias -notmatch '^[A-Za-z0-9._-]+$') {
    Stop-WithError "алиас '$Alias' содержит недопустимые символы (можно буквы, цифры, точку, дефис, подчёркивание)"
}

if (-not $KeyName) { $KeyName = "id_ed25519_$Alias" }

$keyPath = Join-Path $SshDir $KeyName
$pubPath = "$keyPath.pub"
$destination = "$User@$IP"
# В known_hosts нестандартный порт пишется как [адрес]:порт
$hostSpec = if ($Port -eq 22) { $IP } else { "[$IP]:$Port" }

Write-Info "сервер:     $destination (порт $Port)"
Write-Info "алиас:      $Alias"
Write-Info "файл ключа: $keyPath"

# ---------------------------------------------------------------------------
# 3. Доступен ли сервер
# ---------------------------------------------------------------------------

Write-Step "Проверяю, отвечает ли ${IP}:$Port"

$reachable = $false
try {
    $client = New-Object System.Net.Sockets.TcpClient
    $async  = $client.BeginConnect($IP, $Port, $null, $null)
    if ($async.AsyncWaitHandle.WaitOne(5000)) {
        $client.EndConnect($async)
        $reachable = $true
    }
    $client.Close()
} catch {
    $reachable = $false
}

if ($reachable) {
    Write-Ok 'порт открыт, сервер отвечает'
} else {
    Write-Note 'сервер не ответил за 5 секунд (не тот IP, не поднялся, другой порт или фильтрует сеть)'
    if (-not (Confirm-Action 'Продолжить всё равно?')) { Stop-WithError 'отменено пользователем' }
}

# Предупреждаем про старый отпечаток: частый случай, когда хостер переиспользовал IP
$knownHostsPath = Join-Path $SshDir 'known_hosts'
if (Test-Path -LiteralPath $knownHostsPath) {
    & ssh-keygen -F $hostSpec -f $knownHostsPath 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Note "адрес $hostSpec уже есть в known_hosts (раньше на этом IP был другой сервер)"
        if (Confirm-Action 'Удалить старый отпечаток, чтобы не поймать WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED?' -DefaultYes) {
            Write-Cmd "ssh-keygen -R $hostSpec -f `"$knownHostsPath`""
            & ssh-keygen -R $hostSpec -f $knownHostsPath | Out-Null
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
Write-Info 'отпечаток ключа:'
& ssh-keygen -l -f $pubPath | ForEach-Object { Write-Info "  $_" }

# ---------------------------------------------------------------------------
# 5. Заливка публичного ключа на сервер
# ---------------------------------------------------------------------------

if ($SkipUpload) {
    Write-Step 'Заливку ключа пропускаю (-SkipUpload)'
    Write-Info 'предполагается, что публичный ключ уже добавлен на сервере (например, через панель хостера)'
} else {
    Write-Step "Заливаю публичный ключ на $destination"
    Write-Note 'Сейчас ssh спросит ПАРОЛЬ от сервера — введи его. Скрипт пароль не видит и нигде не сохраняет.'
    Write-Note 'При вводе пароля символы не отображаются — это нормально, печатай вслепую и жми Enter.'

    # Удалённая команда одной строкой:
    #   mkdir/chmod  - создаём ~/.ssh с правильными правами (иначе sshd молча игнорирует ключи)
    #   printf >>    - ДОПИСЫВАЕМ ключ (одна > затёрла бы чужие ключи)
    #   awk          - выкидываем пустые строки и дубликаты
    #   echo         - маркер успеха, по нему проверяем результат
    $remoteTemplate = @'
mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf '\n%s\n' '{0}' >> ~/.ssh/authorized_keys && awk 'NF && !seen[$0]++' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.new && mv ~/.ssh/authorized_keys.new ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo SSHSETUP_OK
'@
    $remoteCommand = ($remoteTemplate.Trim()) -f $publicKey

    # PubkeyAuthentication=no: на этом, самом первом подключении ключей на сервере ещё нет.
    # Отключаем их совсем, чтобы ssh не перебирал имеющиеся ключи (это грозит ошибкой
    # "Too many authentication failures") и не спрашивал кодовую фразу вместо пароля.
    $sshArgs = @(
        '-p', "$Port",
        '-o', 'PubkeyAuthentication=no',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'StrictHostKeyChecking=accept-new',
        $destination,
        $remoteCommand
    )

    Write-Cmd "ssh -p $Port -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new $destination `"<команда добавления ключа>`""
    $uploadOutput = & ssh @sshArgs
    $uploadCode = $LASTEXITCODE

    if ($uploadCode -ne 0 -or ($uploadOutput -join "`n") -notmatch 'SSHSETUP_OK') {
        Write-Host ''
        Write-Host '    Не удалось положить ключ на сервер. Частые причины:' -ForegroundColor Red
        Write-Host '      - неверный пароль или пользователь;' -ForegroundColor Red
        Write-Host '      - на сервере отключён вход по паролю (тогда добавь ключ через панель хостера и запусти скрипт с -SkipUpload);' -ForegroundColor Red
        Write-Host "      - сменился отпечаток хоста (лечится: ssh-keygen -R $hostSpec)." -ForegroundColor Red
        Stop-WithError "ssh завершился с кодом $uploadCode"
    }

    Write-Ok 'публичный ключ добавлен в ~/.ssh/authorized_keys на сервере'
}

# ---------------------------------------------------------------------------
# 6. Запись блока в ~/.ssh/config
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
$block.Add("    User $User")
if ($Port -ne 22) { $block.Add("    Port $Port") }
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
# 7. Проверка
# ---------------------------------------------------------------------------

Write-Step "Проверяю вход командой: ssh $Alias"

if ($keyEncrypted) {
    Write-Note 'ключ с кодовой фразой — ssh сейчас спросит ЕЁ (это не пароль от сервера)'
    Write-Cmd "ssh $Alias `"hostname; whoami`""
    $checkOutput = & ssh -F $configPath -o StrictHostKeyChecking=accept-new $Alias 'hostname; whoami'
} else {
    # BatchMode=yes запрещает любые интерактивные запросы: если ключ не работает,
    # команда честно упадёт, а не спросит пароль и не создаст иллюзию успеха.
    Write-Cmd "ssh -o BatchMode=yes -o ConnectTimeout=10 $Alias `"hostname; whoami`""
    $checkOutput = & ssh -F $configPath -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new $Alias 'hostname; whoami'
}
$checkCode = $LASTEXITCODE

if ($checkCode -ne 0) {
    Write-Host ''
    Write-Host '    Вход по ключу не прошёл. Диагностика: ' -ForegroundColor Red -NoNewline
    Write-Host "ssh -v $Alias" -ForegroundColor White
    Stop-WithError "проверочное подключение завершилось с кодом $checkCode"
}

Write-Ok 'сервер пустил по ключу, пароль от сервера не спрашивался'
foreach ($line in $checkOutput) { Write-Info "ответ сервера: $line" }

# ---------------------------------------------------------------------------
# 8. Итог
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host '=== Готово ===' -ForegroundColor Green
Write-Host ''
Write-Host '  Подключение:      ' -NoNewline; Write-Host "ssh $Alias" -ForegroundColor White
Write-Host '  Копирование файла:' -NoNewline; Write-Host " scp .\file.txt ${Alias}:/root/" -ForegroundColor White
Write-Host '  Команда на сервере:' -NoNewline; Write-Host " ssh $Alias `"docker ps`"" -ForegroundColor White
Write-Host ''
Write-Host '  Приватный ключ (никому не показывать): ' -NoNewline; Write-Host $keyPath -ForegroundColor White
Write-Host ''
if ($keyEncrypted) {
    Write-Host '  Ключ с кодовой фразой. Чтобы не вводить её каждый раз, подними ssh-agent:' -ForegroundColor Gray
    Write-Host '    Set-Service ssh-agent -StartupType Automatic' -ForegroundColor DarkGray
    Write-Host '    Start-Service ssh-agent' -ForegroundColor DarkGray
    Write-Host "    ssh-add `"$keyPath`"" -ForegroundColor DarkGray
    Write-Host '    (в конфиг уже добавлен AddKeysToAgent yes — фраза спросится один раз за сеанс)' -ForegroundColor DarkGray
    Write-Host ''
}
Write-Host '  Следующий шаг по желанию — запретить вход по паролю на сервере:' -ForegroundColor Gray
Write-Host "    ssh $Alias `"sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config; sshd -t && systemctl restart ssh`"" -ForegroundColor DarkGray
Write-Host '    (перед этим держи открытой вторую сессию, пока не убедишься, что вход работает)' -ForegroundColor DarkGray
Write-Host ''
