"""Модуль «Автонода»: развёртывание ноды по SSH и регистрация в мастер-панели."""
from __future__ import annotations

import asyncio
import re
import shlex
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import asyncssh
from sqlmodel import Session

from ..db import engine
from ..models import ServerNode, utcnow
from . import notifications, settings_store, telegram
from .logbus import bus
from .marzban import MarzbanClient, MarzbanError

DEFAULT_INSTALL_CMD = (
    'sudo bash -c "$(curl -sL '
    'https://github.com/Gozargah/Marzban-scripts/raw/master/marzban-node.sh)" @ install'
)

# Установка ноды для кнопки «Заменить» (пересоздание Aeza): сначала firewall
# (INPUT DROP, блок SMTP/BitTorrent и приватных сетей), потом Docker и нода.
# Так машина не успевает «насветить» исходящими соединениями до включения
# фильтра — именно на это жалуются хостеры в abuse-тикетах.
SETUP_NODE_SCRIPT = r"""#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}')}"
IFACE="${IFACE:-ens18}"

echo "[1/5] Ожидание блокировок apt/dpkg и установка iptables..."
systemctl stop apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
  sleep 2
done
dpkg --configure -a || true
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables iptables-persistent

echo "[2/5] Настройка iptables для интерфейса ${IFACE}..."
iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -A INPUT -i lo -j ACCEPT
iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -C INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -C INPUT -p udp --dport 443 -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport 443 -j ACCEPT
iptables -C INPUT -p tcp --dport 8443 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport 8443 -j ACCEPT
iptables -C INPUT -p udp --dport 8443 -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport 8443 -j ACCEPT
iptables -C INPUT -p tcp -m multiport --dports 62050,62051 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp -m multiport --dports 62050,62051 -j ACCEPT
iptables -P INPUT DROP

iptables -N DOCKER-USER 2>/dev/null || true

for CHAIN in OUTPUT DOCKER-USER; do
  iptables -C "$CHAIN" -p tcp -m multiport --dports 25,465,587,2525 -j DROP 2>/dev/null || iptables -I "$CHAIN" -p tcp -m multiport --dports 25,465,587,2525 -j DROP
  iptables -C "$CHAIN" -p udp -m multiport --dports 25,465,587,2525 -j DROP 2>/dev/null || iptables -I "$CHAIN" -p udp -m multiport --dports 25,465,587,2525 -j DROP
  iptables -C "$CHAIN" -p tcp --dport 6881:6999 -j DROP 2>/dev/null || iptables -I "$CHAIN" -p tcp --dport 6881:6999 -j DROP
  iptables -C "$CHAIN" -p udp --dport 6881:6999 -j DROP 2>/dev/null || iptables -I "$CHAIN" -p udp --dport 6881:6999 -j DROP
done

for NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16; do
  iptables -C OUTPUT -o "$IFACE" -d "$NET" -j DROP 2>/dev/null || iptables -I OUTPUT -o "$IFACE" -d "$NET" -j DROP
  iptables -C DOCKER-USER -o "$IFACE" -d "$NET" -j DROP 2>/dev/null || iptables -I DOCKER-USER -o "$IFACE" -d "$NET" -j DROP
done

echo "[3/5] Сохранение правил фаервола..."
netfilter-persistent save

echo "[4/5] Установка Docker и ноды Marzban..."
curl -fsSL https://get.docker.com | sh
systemctl enable --now docker
bash -c "$(curl -sL https://github.com/Gozargah/Marzban-scripts/raw/master/marzban-node.sh)" @ install

echo "[5/5] Проверка 25-го порта..."
timeout 3 bash -c "</dev/tcp/smtp.gmail.com/25" 2>/dev/null && echo "WARNING: Port 25 open" || echo "Port 25 blocked"
"""

SETUP_NODE_PATH = "/root/setup-node.sh"
SETUP_NODE_MARK = "BSTVPN_SETUP_NODE_EOF"

# Куда нода ждёт сертификат панели. Свежий `marzban-node.sh` кладёт его в
# cert.pem (`SSL_CLIENT_CERT_FILE` в docker-compose), образы постарше читают
# ssl_client_cert.pem — пишем оба имени, какой бы образ ни поднялся.
NODE_DATA_DIR = "/var/lib/marzban-node"
NODE_CERT_NAMES = ("cert.pem", "ssl_client_cert.pem")


def setup_node_command() -> str:
    """Команда для DeployJob: записать setup-node.sh и запустить его.

    Heredoc с quoted-маркером, поэтому `$IFACE`, `$(...)` и прочие подстановки
    внутри скрипта не раскрываются оболочкой панели.
    """
    return (
        f"cat <<'{SETUP_NODE_MARK}' > {SETUP_NODE_PATH}\n"
        f"{SETUP_NODE_SCRIPT}"
        f"{SETUP_NODE_MARK}\n"
        f"chmod +x {SETUP_NODE_PATH} && {SETUP_NODE_PATH}"
    )

# Подсказки интерактивного установщика marzban-node.sh
_RE_CERT = re.compile(r"certificate|ssl_client_cert|begin certificate", re.I)
_RE_REST = re.compile(r"rest|rpyc|protocol", re.I)
_RE_PORT = re.compile(r"\bport\b", re.I)
_RE_YESNO = re.compile(r"\((?:y/n|yes/no|Y/n|y/N)\)|\[(?:y/n|Y/n|y/N)\]", re.I)
_RE_SUDO = re.compile(r"\[sudo\] password", re.I)
_RE_MENU = re.compile(r"(?m)^\s*\[?\s*1[\).]\s")
_RE_MENU_LINE = re.compile(r"(?im)^\s*\[?\s*\d[\).]\s+\S")
_RE_PROMPT_HINT = re.compile(
    r"\((?:y/n|yes/no|Y/n|y/N)\)|\[(?:y/n|Y/n|y/N)\]|certificate|cert\b|"
    r"\bport\b|protocol|\brest\b|rpyc|select|choose|press enter|default|[:\?>]\s*$",
    re.I,
)


def _looks_like_prompt(line: str) -> bool:
    """Похожа ли строка на приглашение ввода (ждать ответа)."""
    text = line.strip()
    if not text:
        return False
    return bool(_RE_PROMPT_HINT.search(text))


def _truthy(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class DeployJob:
    id: str
    host: str
    port: int
    username: str
    password: str
    name: str
    location: str = ""
    command: str = ""
    certificate: str = ""
    status: str = "pending"  # pending | running | done | error
    error: str = ""
    node_id: int | None = None
    public_ip: str = ""
    installed: bool = False
    # Хосты в подписке (домены) заводит владелец панели вручную, поэтому автонода
    # просит Marzban не создавать хост автоматически: `add_as_new_host=true`
    # добавлял запись с адресом ноды, и после замены машины в подписке оставался
    # мёртвый хост со старым IP (появлялся не сразу — Marzban создаёт его
    # асинхронно, уже после установки). Пересоздание машины Aeza тоже не должно
    # плодить дубли с IP: домен уже указывает на нужный адрес через DNS.
    add_host: bool = False
    # Пайп замены IP разворачивает ноду сам: он пишет одно сводное уведомление,
    # поэтому деплой внутри него в ленту не дублируется.
    notify: bool = True
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def as_dict(self) -> dict:
        return {
            "id": self.id, "host": self.host, "port": self.port,
            "username": self.username, "name": self.name, "location": self.location,
            "status": self.status, "error": self.error, "node_id": self.node_id,
            "public_ip": self.public_ip, "installed": self.installed,
            "started_at": self.started_at, "finished_at": self.finished_at,
        }


JOBS: dict[str, DeployJob] = {}


def log(job: DeployJob, line: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    for chunk in (str(line).rstrip().splitlines() or [""]):
        bus.publish(job.id, f"[{stamp}] {chunk}")


def panel_host(settings: dict) -> str:
    url = (settings.get("marzban_base_url") or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    return urlsplit(url).hostname or ""


def marzban_client(settings: dict) -> MarzbanClient:
    return MarzbanClient(
        base_url=settings.get("marzban_base_url", ""),
        username=settings.get("marzban_username", ""),
        password=settings.get("marzban_password", ""),
        verify_tls=_truthy(settings.get("marzban_verify_tls", "true")),
    )


async def _stream(conn: asyncssh.SSHClientConnection, job: DeployJob, cmd: str,
                  timeout: float = 1800) -> int:
    log(job, f"$ {cmd.splitlines()[0][:300]}")
    proc = await conn.create_process(cmd, stderr=asyncssh.STDOUT)

    async def pump() -> int:
        async for chunk in proc.stdout:
            for line in chunk.rstrip().splitlines():
                log(job, line)
        return await proc.wait()

    try:
        return await asyncio.wait_for(pump(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.terminate()
        raise RuntimeError(f"команда не завершилась за {int(timeout)} с")


async def _write_remote(conn: asyncssh.SSHClientConnection, path: str, content: str) -> None:
    marker = f"BSTVPN_{abs(hash((path, time.time()))) & 0xFFFFFF:x}"
    script = f"cat > {shlex.quote(path)} <<'{marker}'\n{content}\n{marker}\n"
    result = await conn.run(script, check=False)
    if result.exit_status != 0:
        raise RuntimeError(f"не удалось записать {path}: {result.stderr}")


async def _write_node_certificate(conn: asyncssh.SSHClientConnection, job: DeployJob,
                                  cert: str) -> bool:
    """Положить сертификат панели в каталог данных ноды.

    Раньше здесь был прямой `cat > /var/lib/marzban-node/ssl_client_cert.pem`, и
    на машине, где установщик не дошёл до `mkdir -p` (сорвался на вопросе про
    порт), шаг падал с «No such file or directory» — пайп обрывался уже после
    установки ноды. Теперь каталог создаём сами, пишем оба имени файла (свежий
    `marzban-node.sh` читает cert.pem) и не считаем неудачу фатальной:
    установщик мог сохранить сертификат сам.
    """
    await conn.run(f"mkdir -p {shlex.quote(NODE_DATA_DIR)}", check=False)
    written: list[str] = []
    for name in NODE_CERT_NAMES:
        try:
            await _write_remote(conn, f"{NODE_DATA_DIR}/{name}", cert + "\n")
            written.append(name)
        except RuntimeError as exc:
            log(job, f"! {exc}")
    if written:
        log(job, f"сертификат записан: {', '.join(written)} ({len(cert)} байт)")
        return True
    log(job, "! сертификат не записан — нода не авторизуется в панели; "
             f"проверьте {NODE_DATA_DIR} на машине вручную")
    return False


async def _fetch_certificate(settings: dict) -> str:
    cert = (settings.get("deploy_certificate") or "").strip()
    if cert:
        return cert
    try:
        return (await marzban_client(settings).node_settings()).strip()
    except MarzbanError:
        return ""


def _install_cmd(command: str, username: str) -> str:
    """Команда установщика с поправкой на пользователя SSH."""
    cmd = (command or "").strip() or DEFAULT_INSTALL_CMD
    if (username or "root").strip().lower() == "root":
        # под root sudo может быть не установлен — убираем его
        return re.sub(r"^\s*sudo\s+", "", cmd, count=1)
    # под обычным пользователем читаем пароль sudo из stdin
    return re.sub(r"^\s*sudo\s+", "sudo -S ", cmd, count=1)


async def _run_interactive(conn: asyncssh.SSHClientConnection, job: DeployJob, cmd: str,
                           certificate: str, password: str,
                           node_port: int = 62050, api_port: int = 62051,
                           timeout: float = 2400) -> int:
    """Запуск установщика в PTY с автоответами на вопросы.

    Установщик marzban-node.sh по очереди спрашивает согласие, просит вставить
    сертификат панели, предлагает выбрать REST-протокол и порты. Отвечаем:
    сертификат → REST (1/y) → порты из настроек (по умолчанию Enter).
    """
    log(job, f"$ {cmd.splitlines()[0][:300]}")
    proc = await conn.create_process(cmd, term_type="xterm", term_size=(120, 45))
    deadline = time.time() + timeout
    idle_limit = 300.0
    last_output = time.time()
    buffer = ""   # незавершённый хвост вывода (без перевода строки)
    recent: list[str] = []   # последние строки вывода — контекст для меню
    counts: dict[str, int] = {}
    sig = ""
    current = ""
    state = {"cert": 0, "sudo": 0, "rest": 0, "port": 0, "menu": False}

    async def answer(text: str, reason: str) -> None:
        nonlocal buffer
        lines = text.strip().splitlines()
        shown = lines[0][:60] if lines else "<Enter>"
        log(job, f"→ ответ ({reason}): {shown}" + (" …" if len(lines) > 1 else ""))
        proc.stdin.write(text + "\n")
        await proc.stdin.drain()
        counts[sig] = counts.get(sig, 0) + 1
        buffer = ""

    try:
        while True:
            if time.time() > deadline:
                proc.terminate()
                raise RuntimeError(f"установщик не завершился за {int(timeout)} с")
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=30)
            except asyncio.TimeoutError:
                if proc.exit_status is not None:
                    break
                if time.time() - last_output > idle_limit:
                    log(job, f"! нет вывода {int(idle_limit)} с — прерываю установщик")
                    proc.terminate()
                    break
                # неизвестное приглашение: ждём 20 с и соглашаемся с умолчанием
                if current.strip() and counts.get(current.strip(), 0) == 0 \
                        and time.time() - last_output > 20:
                    sig = current.strip()
                    await answer("", "неизвестное приглашение")
                continue
            if not chunk:
                break
            last_output = time.time()
            buffer += chunk
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.rstrip("\r")
                if not line.strip():
                    continue
                log(job, line)
                recent.append(line)
                del recent[:-8]
                if _RE_MENU_LINE.search(line):
                    state["menu"] = True
            current = buffer.strip() or (recent[-1].strip() if recent else "")
            context = "\n".join(recent[-6:]) + "\n" + buffer
            sig = current
            if not current or counts.get(sig, 0) >= 3:
                continue
            if not (_looks_like_prompt(current)):
                continue  # обычная строка вывода, не приглашение

            if _RE_SUDO.search(current) and state["sudo"] < 2:
                state["sudo"] += 1
                if not password:
                    raise RuntimeError("установщик требует пароль sudo, но он не задан")
                await answer(password, "пароль sudo")
            elif _RE_CERT.search(current) and "BEGIN CERTIFICATE" not in context \
                    and state["cert"] < 2:
                if not certificate:
                    raise RuntimeError("установщик просит сертификат, но он не задан")
                state["cert"] += 1
                await answer(certificate.strip(), "сертификат панели")
            elif (_RE_PORT.search(current) or "62050" in current or "62051" in current) \
                    and state["port"] < 4:
                state["port"] += 1
                port = str(api_port if re.search(r"api", current, re.I) else node_port)
                await answer(port, "порт ноды")
            elif (_RE_REST.search(current) or (state["menu"] and _looks_like_prompt(current))) \
                    and state["rest"] < 2:
                state["rest"] += 1
                state["menu"] = False
                await answer("1" if _RE_MENU.search(context) else "y", "REST-протокол")
            elif _RE_YESNO.search(current):
                await answer("y", "подтверждение")
            else:
                await answer("", "значение по умолчанию")
    finally:
        try:
            proc.stdin.write_eof()
        except Exception:  # noqa: BLE001
            pass
    try:
        code = await asyncio.wait_for(proc.wait(), timeout=120)
    except asyncio.TimeoutError:
        proc.terminate()
        code = -1
    log(job, f"установщик завершился с кодом {code}")
    return code


async def _save_server(job: DeployJob) -> None:
    with Session(engine) as db:
        rows: list[ServerNode] = []
        # Нода могла быть переиспользована (пересоздание машины): тогда в базе уже
        # есть строка с тем же marzban_node_id, но со старым IP — её и обновляем,
        # иначе на каждый деплой появлялся бы дубль.
        if job.node_id:
            rows = db.query(ServerNode).filter(
                ServerNode.marzban_node_id == job.node_id).all()
        if not rows:
            rows = db.query(ServerNode).filter(
                ServerNode.ip == (job.public_ip or job.host)).all()
        row = rows[0] if rows else ServerNode(ip=job.public_ip or job.host, name=job.name)
        row.name = job.name
        row.location = job.location
        row.ip = job.public_ip or job.host
        row.ssh_port = job.port
        row.ssh_user = job.username
        row.marzban_node_id = job.node_id
        row.status = "connected" if job.status == "done" else (
            "error" if job.status == "error" else "deploying")
        row.last_error = job.error
        row.updated_at = utcnow()
        db.add(row)
        db.commit()


async def _connect_ready(job: DeployJob, connect_kwargs: dict,
                         attempts: int = 8, delay: float = 20.0):
    """Подключиться к свежей машине, дожидаясь её готовности.

    Aeza отдаёт `active` сразу после установки ОС, но система в этот момент
    ещё доинициализируется (в логах видно два ребута и старт sshd позже), а
    sshd рвёт pre-auth соединения (`Timeout before authentication`) — пайп
    падал с `Connection lost` через 20 секунд, не успев записать скрипт.
    """
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            conn = await asyncssh.connect(**connect_kwargs)
        except (asyncssh.Error, OSError) as exc:
            last_error = exc
            if attempt == attempts:
                raise
            log(job, f"! SSH не готов ({exc}) — попытка {attempt}/{attempts}, "
                     f"ждём {int(delay)} с")
            await asyncio.sleep(delay)
            continue
        ready = await _wait_system_ready(conn, job)
        if ready:
            return conn
        conn.close()
        last_error = RuntimeError("ОС на машине не вышла в готовое состояние")
        if attempt == attempts:
            raise last_error
        log(job, f"! система ещё грузится — повтор подключения {attempt}/{attempts}")
        await asyncio.sleep(delay)
    raise last_error or RuntimeError("не удалось подключиться по SSH")


async def _wait_system_ready(conn: asyncssh.SSHClientConnection, job: DeployJob,
                             min_uptime: float = 45.0, timeout: float = 420.0) -> bool:
    """Дождаться, пока ОС закончит загрузку и перестанет перезагружаться."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            res = await conn.run(
                "cat /proc/uptime 2>/dev/null; systemctl is-system-running 2>/dev/null || true",
                check=False, timeout=30,
            )
        except (asyncssh.Error, OSError):
            return False
        lines = [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]
        uptime = 0.0
        if lines:
            try:
                uptime = float(lines[0].split()[0])
            except (IndexError, ValueError):
                uptime = 0.0
        state = lines[1] if len(lines) > 1 else ""
        if state in ("running", "degraded") and uptime >= min_uptime:
            log(job, f"система готова: uptime {int(uptime)} с, state={state}")
            return True
        log(job, f"ждём инициализацию ОС: uptime {int(uptime)} с, "
                 f"state={state or 'неизвестно'}")
        await asyncio.sleep(10)
    return False


async def _run(job: DeployJob, settings: dict) -> None:
    connect_kwargs: dict = {
        "host": job.host, "port": job.port, "username": job.username,
        "known_hosts": None, "connect_timeout": 25,
    }
    key = (settings.get("deploy_ssh_key") or "").strip()
    if job.password:
        connect_kwargs["password"] = job.password
    elif key:
        connect_kwargs["client_keys"] = [asyncssh.import_private_key(key)]
    else:
        raise RuntimeError("не переданы ни пароль, ни приватный SSH-ключ")

    log(job, f"→ SSH {job.username}@{job.host}:{job.port}")
    conn = await _connect_ready(job, connect_kwargs)
    async with conn:
        probe = await conn.run("whoami; uname -sr; (docker --version || true)", check=False)
        log(job, "preflight:\n" + (probe.stdout or "").strip())

        command = (job.command or "").strip() or (settings.get("deploy_command") or "").strip()
        cert = (job.certificate or "").strip() or await _fetch_certificate(settings)
        if not cert:
            log(job, "! сертификат не задан — установщик не сможет его вставить")
        node_port = int(settings.get("marzban_node_port") or 62050)
        api_port = int(settings.get("marzban_api_port") or 62051)

        code = await _run_interactive(
            conn, job, _install_cmd(command, job.username), cert, job.password,
            node_port=node_port, api_port=api_port, timeout=2400,
        )
        if cert:
            # страховка: если установщик не спросил сертификат, кладём файл сами
            await _write_node_certificate(conn, job, cert)
        else:
            log(job, "! сертификат не получен — нода не сможет авторизоваться в панели")
        if code != 0:
            log(job, f"! установщик вернул код {code} — проверяю состояние сервиса")

        if _truthy(settings.get("deploy_firewall_enabled", "true")) and \
                (settings.get("deploy_firewall_script") or "").strip():
            await _write_remote(conn, "/root/bastrvpn_firewall.sh",
                                settings["deploy_firewall_script"])
            ports = f"{settings.get('marzban_node_port', '62050')} {settings.get('marzban_api_port', '62051')}"
            env = " ".join([
                f"PANEL_IP={shlex.quote(panel_host(settings))}",
                f"SSH_PORT={job.port}",
                f"NODE_TCP_PORTS={shlex.quote(ports)}",
            ])
            code = await _stream(
                conn, job,
                f"chmod +x /root/bastrvpn_firewall.sh && {env} bash /root/bastrvpn_firewall.sh",
                timeout=900,
            )
            if code != 0:
                log(job, "! firewall завершился с ошибкой — продолжаю развёртывание")

        if _truthy(settings.get("deploy_restart_node", "true")):
            # `marzban-node restart` и `docker compose up -d` у некоторых сборок
            # обёрнуты в `logs -f` и не возвращают управление: шаг висел до
            # таймаута 600 с, хотя нода уже была поднята. Поэтому рестартим
            # контейнер напрямую, а стримящие команды ограничиваем `timeout`.
            await _stream(
                conn, job,
                "if docker inspect marzban-node >/dev/null 2>&1; then "
                "timeout 120 docker restart marzban-node; "
                "elif [ -d /root/Marzban-node ]; then cd /root/Marzban-node && "
                "docker compose down --remove-orphans && "
                "timeout 180 docker compose up -d; "
                "else timeout 120 marzban-node restart || true; fi",
                timeout=300,
            )

        state = await conn.run(
            "if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx marzban-node; "
            "then echo NODE_CONTAINER_UP; fi; "
            "if systemctl is-active marzban-node 2>/dev/null | grep -qx active; "
            "then echo NODE_SERVICE_ACTIVE; fi; "
            "docker ps --format '{{.Names}}' 2>/dev/null | tr '\\n' ' '",
            check=False,
        )
        state_text = (state.stdout or "").strip()
        log(job, "состояние ноды:\n" + (state_text or "<пусто>"))
        # Сертификат и конфиг живут в volume ноды: если их не видно изнутри
        # контейнера, панель покажет это сразу, а не «нода не подключается».
        files = await conn.run(
            "docker exec marzban-node sh -c 'ls -l /var/lib/marzban-node' 2>/dev/null || true",
            check=False,
        )
        listing = (files.stdout or "").strip()
        if listing:
            log(job, "файлы ноды:\n" + listing)
        elif cert:
            log(job, f"! {NODE_DATA_DIR} внутри контейнера пуст — "
                     "сертификат не попал в volume ноды")
        job.installed = "NODE_CONTAINER_UP" in state_text or "NODE_SERVICE_ACTIVE" in state_text
        if not job.installed:
            raise RuntimeError(
                "marzban-node не запустился (нет контейнера/сервиса) — смотрите лог установщика"
            )

        ips = await conn.run(
            "curl -4 -s --max-time 10 https://api.ipify.org || "
            "curl -4 -s --max-time 10 https://ifconfig.me",
            check=False,
        )
        stdout = (ips.stdout or "").strip()
        job.public_ip = stdout.splitlines()[0] if stdout else job.host
        log(job, f"публичный IP ноды: {job.public_ip}")

    client = marzban_client(settings)
    # Пересоздание машины сохраняет имя ноды, поэтому создавать её заново нельзя:
    # `POST /api/node` вернёт 409 «Node already exists». ensure_node переиспользует
    # существующую запись и просто переводит её на новый адрес.
    node, created = await client.ensure_node(
        name=job.name,
        address=job.public_ip or job.host,
        port=int(settings.get("marzban_node_port") or 62050),
        api_port=int(settings.get("marzban_api_port") or 62051),
        usage_coefficient=float(settings.get("marzban_usage_coefficient") or 1),
        add_as_new_host=job.add_host,
    )
    job.node_id = node.get("id")
    if created:
        log(job, f"нода добавлена в Marzban: id={job.node_id}, host={job.public_ip}")
    else:
        log(job, f"нода уже была в Marzban (id={job.node_id}) — адрес переведён "
                 f"на {job.public_ip}")
        # Мастер держит открытую сессию со старым (уже удалённым) адресом: без
        # reconnect он показывает `error: Connection timed out` при живых портах.
        try:
            await client.reconnect_node(job.node_id)
        except MarzbanError as exc:
            log(job, f"! переподключение не отправлено: {exc}")
    connected = await client.wait_connected(
        job.node_id, timeout=180, on_log=lambda message: log(job, message)
    )
    log(job, f"нода подключена: {connected.get('name')} / {connected.get('status')}")


async def run_deploy(job: DeployJob) -> None:
    job.status = "running"
    log(job, "=== старт развёртывания ===")
    with Session(engine) as db:
        settings = settings_store.get_all(db)
    try:
        for attempt in (1, 2):
            try:
                await _run(job, settings)
                job.status = "done"
                break
            except (asyncssh.Error, OSError, MarzbanError, RuntimeError) as exc:
                # Свежая машина может перезагрузиться/сбросить SSH посреди
                # установки. Скрипт идемпотентен, поэтому один повтор безопасен
                # и экономит целый цикл «удалить и заказать заново».
                retryable = isinstance(
                    exc, (asyncssh.ConnectionLost, asyncssh.DisconnectError, ConnectionError))
                if attempt == 1 and retryable and not job.installed:
                    log(job, f"! соединение оборвалось ({exc}) — повтор установки через 45 с")
                    await asyncio.sleep(45)
                    continue
                raise
    except (asyncssh.Error, OSError, MarzbanError, RuntimeError) as exc:
        job.status = "error"
        job.error = str(exc)
        log(job, f"ОШИБКА: {exc}")
    except Exception as exc:  # noqa: BLE001
        job.status = "error"
        job.error = f"{type(exc).__name__}: {exc}"
        log(job, f"ОШИБКА: {job.error}")
    finally:
        job.finished_at = time.time()
        await _save_server(job)
        log(job, f"=== {job.status} ===")
        bus.publish(job.id, "__done__")
        icon = "✅" if job.status == "done" else "❌"
        if job.notify:
            notifications.record_safe(
                kind="deploy",
                severity="ok" if job.status == "done" else "err",
                title=(f"Нода развёрнута: {job.name or job.host}"
                       if job.status == "done"
                       else f"Развёртывание не удалось: {job.name or job.host}"),
                body="\n".join(filter(None, [
                    f"Адрес: {job.public_ip or job.host}:{job.port}",
                    f"Нода в Marzban: #{job.node_id}" if job.node_id else "",
                    f"Ошибка: {job.error}" if job.error else "",
                ])),
                details={"host": job.host, "public_ip": job.public_ip,
                         "node_id": job.node_id, "location": job.location,
                         "status": job.status, "error": job.error,
                         "installed": job.installed},
                address=job.public_ip or job.host,
            )
        await telegram.notify(
            settings,
            f"{icon} <b>Автонода</b>\n{job.name} ({job.public_ip or job.host})\n"
            f"статус: {job.status}\n{job.error}".strip(),
        )
