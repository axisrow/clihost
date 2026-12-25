# CLIHost — документация

CLIHost — это Docker-образ с веб-терминалом (ttyd) и предустановленными AI CLI
(Claude Code, Codex, Antigravity CLI, Copilot, OpenCode, Droid, Hermes Agent, ao).
Эта страница — отправная точка: выберите свой сценарий.

---

## Сценарий 1: CLIHost Cloud

Облачный вариант — на сайте <https://clihost.etopro.com>:

- **Запись в лист ожидания:** [заявка на доступ](https://clihost.etopro.com/auth/github/waitlist?lang=ru).
  Доступ выдаётся по мере обработки заявок — мгновенного доступа нет, сроки не
  гарантируются.
- **Статус и новости** публикуются на самом сайте.

Всё остальное на этой странице описывает **self-hosted** установку на своём
сервере.

## Сценарий 2: Self-hosted (свой сервер + Docker)

**Требования:** Linux-машина (VPS, домашний сервер) с Docker — основной
сценарий; через Docker Desktop на Mac/Windows тоже работает, но не является
целевой конфигурацией. Порты: **8080** — веб-терминал, **22** — SSH
(опционально).

### 1. Сборка и запуск

```bash
git clone https://github.com/axisrow/clihost.git
cd clihost
docker build -t clihost .

docker run -d --name clihost \
  -p 22:22 -p 8080:8080 \
  -e TTYD_PASSWORD='замените-на-свой-пароль' \
  -e PASSWORD_SECRET='замените-на-случайную-строку' \
  -v "$(pwd)/volume/hapi:/home/hapi" \
  clihost
```

- `TTYD_PASSWORD` — пароль веб-терминала. Без него проверяется системный пароль
  пользователя `hapi`, а по умолчанию у этой учётной записи пароля нет — вход
  будет невозможен.
- `PASSWORD_SECRET` — секрет подписи сессий. Без него при каждом старте
  генерируется случайный, и все сессии слетают при перезапуске контейнера.
- `-v ...:/home/hapi` — постоянное хранилище данных. Монтируйте **ровно
  `/home/hapi`, не `/home`** — иначе слетает сохранённый логин Claude Code
  (подробности и миграция — в [README](../README.md), раздел про volume).

Проверка, что контейнер жив:

```bash
curl http://localhost:8080/health
```

### 2. Вход через веб-терминал

Откройте `http://localhost:8080` (на своей машине) или `http://<ip-сервера>:8080`.

- Логин — `hapi` (`TTYD_USER`, менять не нужно), пароль — `TTYD_PASSWORD` из
  команды запуска.
- Первый терминал создаётся автоматически; на дашборде «+ New terminal»
  добавляет ещё один, крестик у плитки закрывает терминал.
- **С телефона** тот же адрес работает без настроек: виртуальная клавиатура
  включена по умолчанию (`VIRTUAL_KEYBOARD=true`), вставка текста и картинок в
  терминал поддерживается.

### 3. Вход по SSH

По умолчанию вход по SSH невозможен: у `hapi` пароля нет, root-логин выключен.
Поддерживаемый путь — задать `ROOT_PASSWORD` при запуске:

```bash
docker run -d --name clihost \
  -p 22:22 -p 8080:8080 \
  -e TTYD_PASSWORD='замените-на-свой-пароль' \
  -e PASSWORD_SECRET='замените-на-случайную-строку' \
  -e ROOT_PASSWORD='замените-на-свой-пароль' \
  -v "$(pwd)/volume/hapi:/home/hapi" \
  clihost
```

```bash
ssh root@<ip-сервера>
```

Порт 22 должен быть доступен снаружи. На PaaS вроде Railway произвольные порты
не пробрасываются — для внешнего SSH там есть отдельный туннель (см.
[README](../README.md), «External SSH tunnel»).

### 4. Первая команда и AI CLI

В терминале доступны предустановленные CLI: `claude`, `codex`, `agy`,
`copilot`, `opencode`, `droid`, `hermes`, `ao` — плюс обычный
Linux-инструментарий (git, tmux, rsync и т.д.).

Для `claude` с z.ai GLM Coding Plan передайте токен только через runtime env:

```bash
docker run ... -e ANTHROPIC_AUTH_TOKEN=<ваш-токен> ...
```

Токен не вшивается в образ и не попадает в файлы настроек (см.
[README](../README.md), раздел про GLM).

### Переменные окружения

Главное (полная таблица — в [.env.example](../.env.example) и
[README](../README.md)):

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `PORT` | 8080 | Порт веб-терминала внутри контейнера |
| `TTYD_PASSWORD` | — | Пароль веб-терминала (рекомендуется задать) |
| `PASSWORD_SECRET` | авто | Подпись сессий; задайте, чтобы сессии переживали рестарт |
| `ROOT_PASSWORD` | — | Включает root-логин по SSH |
| `SECURE_COOKIES` | false | `true`, если сайт открыт по HTTPS |
| `SESSION_TIMEOUT` | 604800 | Срок жизни сессии, секунд (7 дней) |
| `VIRTUAL_KEYBOARD` | true | Экранная клавиатура на мобильных |
| `MAX_TERMINALS` | 100 | Лимит одновременных терминалов |

> Флаги `INSTALL_<KEY>` (состав образа; `INSTALL_HAPI` по умолчанию `false`) —
> **build-time**: через `docker run -e` они не работают, только
> `--build-arg`. См. [README](../README.md), «Модульный состав образа».

### Данные: `/home/hapi`

Всё состояние живёт в `/home/hapi` и с примонтированным volume переживает
перезапуск, пересоздание контейнера и обновление образа:

- `.hapi/` — логи и состояние сервисов (ao-daemon, droid-daemon, ssh-tunnel и др.);
- `.claude/` — настройки и учётные данные Claude Code;
- `.uploads/` — картинки, вставленные в терминал;
- `.ssh-host-keys/` — хранилище SSH host-ключей (отпечатки переживают пересоздание);
- `.ao/` — состояние agent-orchestrator.

### Резервное копирование и обновление

**Backup.** `/home/hapi` — обычный volume/каталог: остановите контейнер и
скопируйте `volume/hapi` (rsync/tar). Для выборочной синхронизации
git/gh-конфига с хостом есть `bin/clihost-sync.sh` (см.
[README](../README.md), раздел о синхронизации).

**Обновление** — пересборка и пересоздание контейнера с тем же volume:

```bash
cd clihost
git pull
docker build -t clihost .
docker rm -f clihost
# запустить заново той же командой docker run, что и раньше
```

Данные в `/home/hapi` и SSH host-ключи сохраняются. Если `PASSWORD_SECRET`
не задан, активные веб-сессии слетят — это нормально.

### Диагностика: `/health` и логи

```bash
curl http://localhost:8080/health
docker logs clihost
```

- `/health` отвечает без авторизации: `status`, `uptime`, `ttyd`,
  `terminal_count`, список терминалов. Значение `"no terminals"` — **не**
  ошибка: терминалы создаются автоматически при открытии дашборда.
- Логи отдельных сервисов внутри контейнера: `/home/hapi/.hapi/ao-daemon.log`,
  `droid-daemon.log`, `ssh-tunnel.log` (когда соответствующие демоны включены).
- Контракт обязательности процессов и поведения при их падении —
  [service-lifecycle.md](service-lifecycle.md).

### Типичные проблемы

| Симптом | Причина и что делать |
|---|---|
| Веб-вход не принимает пароль | `TTYD_PASSWORD` не задан, а у `hapi` пароля нет. Перезапустите контейнер с `-e TTYD_PASSWORD=...` |
| Сессии слетают при каждом рестарте контейнера | Не задан `PASSWORD_SECRET` — при старте генерируется новый |
| SSH отказывает в пароле | `ROOT_PASSWORD` не задан (root-логин выключен) или порт 22 не проброшен |
| Claude Code «auth keeps resetting» | Volume смонтирован в `/home` вместо `/home/hapi`; в `docker logs` будет громкий WARNING. Как исправить — раздел про volume в [README](../README.md) |
| SSH-клиент ругается на изменившийся отпечаток хоста | Ключи персистентны и меняются только при явной ротации (удаление `.ssh-host-keys`). Обновите запись в `known_hosts` |
| Порт 8080 занят | Поменяйте внешнюю сторону маппинга: `-p 8081:8080` (внутренний `PORT` остаётся 8080) |
| На дашборде нет пункта «HAPI Server» | Норма для headless-сборки по умолчанию (`INSTALL_HAPI=false`). Вернуть — собрать с `INSTALL_HAPI=true` |
| `/health` не отвечает | Смотрите `docker logs <контейнер>`; порядок старта сервисов — [service-lifecycle.md](service-lifecycle.md) |

---

## Внутренние материалы

Эти документы — для контрибьюторов и эксплуатации, не для первого запуска:

- [service-lifecycle.md](service-lifecycle.md) — контракт обязательности
  сервисов, startup-проверки, поведение при падении процессов.
- [codex-dokku.md](codex-dokku.md) — отдельный read-only Codex app на Dokku.
- [codex-sandbox.md](codex-sandbox.md) — runbook офлайн-проверки песочницы и
  отката.
- [ao-headless-pilot.md](ao-headless-pilot.md) — runbook headless-пилота
  agent-orchestrator (#144).
- [technical-debt-audit-107.md](technical-debt-audit-107.md) — аудит
  технического долга (#107).

Архитектура, модульная сборка и соглашения разработки — в корневом
[README](../README.md) и `CLAUDE.md`.
