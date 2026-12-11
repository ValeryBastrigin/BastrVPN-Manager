"""Реестр настроек панели.

Каждый пункт описывает поле: ключ, группа, подпись, тип и значение по умолчанию.
Фронтенд рисует формы «Настроек» из этого реестра — ничего нехардкожено в UI.
"""
from __future__ import annotations

MARK = "BSTVPN_EOF"

FIREWALL_SCRIPT = r"""#!/usr/bin/env bash
# BastrVPN Manager: firewall для Marzban-ноды.
# Переменные передаются панелью: PANEL_IP, SSH_PORT, NODE_TCP_PORTS, INBOUND_TCP, INBOUND_UDP
set -euo pipefail
SSH_PORT="${SSH_PORT:-22}"
PANEL_IP="${PANEL_IP:-}"
NODE_TCP_PORTS="${NODE_TCP_PORTS:-62050 62051}"
INBOUND_TCP="${INBOUND_TCP:-443 8443}"
INBOUND_UDP="${INBOUND_UDP:-443 8443}"
IFACE="${IFACE:-$(ip -4 route show default | awk '{print $5; exit}')}"
IFACE="${IFACE:-eth0}"
export DEBIAN_FRONTEND=noninteractive
systemctl stop apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
apt-get update -qq
apt-get install -y -qq iptables iptables-persistent
iptables -F INPUT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j ACCEPT
iptables -A INPUT -p icmp --icmp-type destination-unreachable -j ACCEPT
iptables -A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 20/s -j ACCEPT
iptables -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
  -m recent --update --seconds 60 --hitcount 8 -j DROP
iptables -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW -m recent --set -j ACCEPT
if [ -n "$PANEL_IP" ]; then
  for p in $NODE_TCP_PORTS; do iptables -A INPUT -p tcp -s "$PANEL_IP" --dport "$p" -j ACCEPT; done
else
  for p in $NODE_TCP_PORTS; do iptables -A INPUT -p tcp --dport "$p" -j ACCEPT; done
fi
for p in $INBOUND_TCP; do iptables -A INPUT -p tcp --dport "$p" -j ACCEPT; done
for p in $INBOUND_UDP; do iptables -A INPUT -p udp --dport "$p" -j ACCEPT; done
iptables -P INPUT DROP
iptables -N DOCKER-USER 2>/dev/null || true
[ -n "$PANEL_IP" ] && iptables -I OUTPUT 1 -d "$PANEL_IP" -j ACCEPT
for CHAIN in OUTPUT DOCKER-USER; do
  iptables -A "$CHAIN" -p tcp -m multiport --dports 25,465,587,2525 -j DROP
  iptables -A "$CHAIN" -p udp -m multiport --dports 25,465,587,2525 -j DROP
  iptables -A "$CHAIN" -p tcp --dport 6881:6999 -j DROP
  iptables -A "$CHAIN" -p udp --dport 6881:6999 -j DROP
  for NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
    iptables -A "$CHAIN" -o "$IFACE" -d "$NET" -j DROP
  done
done
printf 'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n' \
  > /etc/sysctl.d/99-disable-ipv6.conf
sysctl --system >/dev/null
install -d /etc/iptables
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
netfilter-persistent save >/dev/null 2>&1 || true
systemctl enable netfilter-persistent >/dev/null 2>&1 || true
echo "firewall: OK (iface=$IFACE, panel=${PANEL_IP:-any})"
"""

_SPEC: list[dict] = [
    # ── Автонода ────────────────────────────────────────────────────────────
    {"key": "deploy_command", "group": "Автонода", "type": "textarea",
     "label": "Команда развёртывания Marzban-ноды",
     "default": 'sudo bash -c "$(curl -sL https://github.com/Gozargah/Marzban-scripts/raw/master/marzban-node.sh)" @ install',
     "help": "Выполняется на ноде по SSH (bash -lc) после подключения."},
    {"key": "deploy_certificate", "group": "Автонода", "type": "textarea",
     "label": "Сертификат (client cert панели, PEM)", "default": "",
     "help": "Если пусто — панель заберёт его из Marzban: GET /api/node/settings."},
    {"key": "deploy_firewall_script", "group": "Автонода", "type": "textarea",
     "label": "Скрипт firewall для ноды", "default": FIREWALL_SCRIPT,
     "help": "Запускается на ноде. PANEL_IP / SSH_PORT / NODE_TCP_PORTS панель подставит сама."},
    {"key": "deploy_firewall_enabled", "group": "Автонода", "type": "bool",
     "label": "Применять firewall при развёртывании", "default": "true"},
    {"key": "deploy_restart_node", "group": "Автонода", "type": "bool",
     "label": "Перезапускать контейнер ноды после установки сертификата",
     "default": "true"},
    {"key": "deploy_ssh_key", "group": "Автонода", "type": "secret_textarea",
     "label": "Приватный SSH-ключ (если вход по ключу)",
     "default": "", "help": "OpenSSH private key. Пусто — используется пароль из формы."},
    # ── Marzban ─────────────────────────────────────────────────────────────
    {"key": "marzban_base_url", "group": "Marzban", "type": "text",
     "label": "URL мастер-панели", "default": "",
     "help": "Например https://panel.example.com:8000"},
    {"key": "marzban_username", "group": "Marzban", "type": "text",
     "label": "Логин sudo-админа", "default": ""},
    {"key": "marzban_password", "group": "Marzban", "type": "secret",
     "label": "Пароль sudo-админа", "default": ""},
    {"key": "marzban_verify_tls", "group": "Marzban", "type": "bool",
     "label": "Проверять TLS-сертификат панели", "default": "true"},
    {"key": "marzban_node_port", "group": "Marzban", "type": "number",
     "label": "Порт ноды (SERVICE_PORT)", "default": "62050"},
    {"key": "marzban_api_port", "group": "Marzban", "type": "number",
     "label": "Порт Xray API ноды", "default": "62051"},
    {"key": "marzban_usage_coefficient", "group": "Marzban", "type": "number",
     "label": "Коэффициент расхода трафика", "default": "1"},
    # ── IP-чекер ────────────────────────────────────────────────────────────
    {"key": "sub_link", "group": "IP-чекер", "type": "text",
     "label": "Ссылка на подписку Marzban", "default": "",
     "help": "Например https://panel.example.com/sub/TOKEN. По этой ссылке работают «Пинг» и "
             "«Обновить» в IP-чекере — на самой странице она больше не показывается."},
    {"key": "ping_interval_minutes", "group": "IP-чекер", "type": "number",
     "label": "Интервал проверки, минут", "default": "5"},
    {"key": "ping_timeout_seconds", "group": "IP-чекер", "type": "number",
     "label": "Таймаут одного запроса, сек", "default": "8"},
    {"key": "ping_attempts", "group": "IP-чекер", "type": "number",
     "label": "Попыток на адрес", "default": "3"},
    {"key": "ping_fail_threshold", "group": "IP-чекер", "type": "number",
     "label": "Порог провалов подряд до ротации", "default": "3",
     "help": "Сколько прогонов подряд IP должен падать, чтобы панель "
             "предупредила или сменила IP (см. «Авторотация»)."},
    {"key": "checks_skip_addresses", "group": "IP-чекер", "type": "text",
     "label": "Служебные адреса (не проверять)", "default": "1.1.1.1",
     "help": "Через запятую. В подписке есть хосты-заглушки (сайт, бот, "
             "поддержка) с адресом 1.1.1.1: туннеля там нет, и без исключения "
             "они каждый прогон попадают в «выпавшие IP»."},
    {"key": "check_concurrency", "group": "IP-чекер", "type": "number",
     "label": "Параллельных проверок", "default": "8"},
    {"key": "ping_probe_url", "group": "IP-чекер", "type": "text",
     "label": "URL для проверки через туннель",
     "default": "https://cp.cloudflare.com/generate_204"},
    # ── Детекция РФ ─────────────────────────────────────────────────────────
    {"key": "rf_probe_enabled", "group": "Детекция РФ", "type": "bool",
     "label": "Смотреть на ноды из России", "default": "true",
     "help": "Проверка идёт не из панели, а с чужих узлов в РФ: видно блокировку, "
             "которая не ломает локальный туннель."},
    {"key": "rf_probe_interval_minutes", "group": "Детекция РФ", "type": "number",
     "label": "Автопинг локаций, минут", "default": "20",
     "help": "Globalping без токена даёт 250 проб в час (проба — один узел). "
             "20 адресов × 4 пробы = 80 на прогон, то есть 3 прогона в час."},
    {"key": "rf_probe_primary", "group": "Детекция РФ", "type": "select",
     "label": "Основной источник", "default": "globalping",
     "options": ["globalping", "check-host"],
     "help": "globalping — 250 измерений/час без ключа, города и провайдеры на выбор. "
             "check-host — 5 узлов в РФ (Москва/СПб), без документированных лимитов."},
    {"key": "rf_probe_reserve", "group": "Детекция РФ", "type": "bool",
     "label": "Подтверждать провал вторым источником", "default": "true",
     "help": "Резервный источник спрашивается только когда основной показал провал, "
             "то есть подтверждает блокировку, а не тратит лимит впустую."},
    {"key": "rf_probe_locations", "group": "Детекция РФ", "type": "text",
     "label": "Локации Globalping", "default": "Moscow,Saint Petersburg",
     "help": "Города через запятую или коды стран (RU, FI). Пусто — вся Россия."},
    {"key": "rf_probe_checkhost_nodes", "group": "Детекция РФ", "type": "text",
     "label": "Узлы check-host", "default": "ru1,ru2,ru5,ru3,ru4",
     "help": "ru1/ru2/ru5 — Москва, ru3/ru4 — Санкт-Петербург (список "
             "https://check-host.net/nodes/hosts)."},
    {"key": "rf_probe_samples", "group": "Детекция РФ", "type": "number",
     "label": "Проб на замер", "default": "2",
     "help": "Сколько узлов Globalping опрашивать на адрес (1…10). Проба — единица "
             "квоты, поэтому 2 узла на TCP и 2 на TLS."},
    {"key": "rf_probe_min_share", "group": "Детекция РФ", "type": "number",
     "label": "Кворум узлов РФ, %", "default": "80",
     "help": "Какую долю узлов из РФ должен пройти адрес, чтобы детекция считала его "
             "доступным. 80 % — это 4 из 5 узлов check-host: один таймаут в норме. "
             "Ниже (3/5, 2/5, 1/5) адрес уходит на арбитраж к NeuroCat, а без него — "
             "«подозрение на блокировку»: именно так выглядит «RU 4 из 11»."},
    {"key": "rf_probe_neurocat", "group": "Детекция РФ", "type": "bool",
     "label": "Арбитраж спорных замеров (NeuroCat)", "default": "true",
     "help": "Спорные адреса (ниже кворума, но часть узлов отвечает) проверяются "
             "в neurocat.pro: 22 узла (11 РФ + 11 зарубежных) и машиночитаемый вердикт. "
             "Блокировка — ротация разрешена; «доступно» — ротация отменяется и уходит "
             "уведомление; «порт закрыт» — смена IP не поможет."},
    {"key": "rf_probe_neurocat_url", "group": "Детекция РФ", "type": "text",
     "label": "Адрес NeuroCat", "default": "https://neurocat.pro"},
    {"key": "rf_probe_neurocat_hourly", "group": "Детекция РФ", "type": "number",
     "label": "Лимит NeuroCat, адресов в час", "default": "5",
     "help": "Сервис разрешает не больше 5 разных адресов в час с одного IP и кэширует "
             "отчёт на час. Ответы тоже кэшируются, поэтому один адрес лимит не тратит "
             "дважды."},
    {"key": "rf_probe_neurocat_timeout", "group": "Детекция РФ", "type": "number",
     "label": "Таймаут NeuroCat, секунд", "default": "75",
     "help": "Опрос 22 узлов идёт до минуты: короткий таймаут вернёт «нет ответа» "
             "и арбитраж не сработает."},
    {"key": "rf_probe_http", "group": "Детекция РФ", "type": "bool",
     "label": "Проверять TLS/HTTP-хендшейк", "default": "true",
     "help": "Второй замер: HTTPS-запрос к домену. 406 от Reality-fallback — это "
             "норма (TLS прошёл); сетевой таймаут — признак DPI."},
    {"key": "rf_probe_concurrency", "group": "Детекция РФ", "type": "number",
     "label": "Адресов параллельно", "default": "3",
     "help": "Чтобы прогон 12 адресов не растягивался на минуты."},
    {"key": "rf_probe_max_addresses", "group": "Детекция РФ", "type": "number",
     "label": "Максимум адресов за прогон", "default": "20",
     "help": "Страховка от лимита источников: один адрес — два измерения "
             "(TCP + TLS). 20 адресов × 4 прогона в час = 160 из 250."},
    {"key": "rf_probe_globalping_token", "group": "Детекция РФ", "type": "secret",
     "label": "Globalping: токен (необязательно)", "default": "",
     "help": "Без токена 250 измерений в час. Токен (GitHub-спонсор) поднимает квоту."},
    {"key": "rf_probe_canary", "group": "Детекция РФ", "type": "bool",
     "label": "Контрольный замер (эталон)", "default": "true",
     "help": "Перед выводами детекция проверяет нейтральный адрес с тех же узлов РФ "
             "(по умолчанию 1.1.1.1:443). Если и он не отвечает — это белые списки "
             "или локальное глушение, а не мёртвый IP: авторотацию такой прогон "
             "не запускает."},
    {"key": "rf_probe_canary_target", "group": "Детекция РФ", "type": "text",
     "label": "Эталон для контрольного замера", "default": "1.1.1.1:443",
     "help": "Хост:порт, который заведомо доступен из РФ. Нужен как «свидетель»: "
             "если эталон молчит со всех узлов, глушат сеть, а не нашу ноду."},
    {"key": "rf_probe_event_probe", "group": "Детекция РФ", "type": "bool",
     "label": "Догоняющий замер по подозрению чекера", "default": "true",
     "help": "Туннель провалился несколько прогонов подряд — детекция РФ меряет "
             "только этот адрес, не ожидая планового тика (20 минут)."},
    {"key": "rf_probe_event_cooldown_min", "group": "Детекция РФ", "type": "number",
     "label": "Пауза между догоняющими замерами, минут", "default": "5",
     "help": "Один адрес не меряем чаще, чем раз в это время: проба адреса — это "
             "4 измерения Globalping, квота не бесконечная."},
    {"key": "rf_probe_event_max", "group": "Детекция РФ", "type": "number",
     "label": "Максимум адресов за догоняющий замер", "default": "3",
     "help": "Страховка квоты: 3 адреса — это 12 измерений сверх планового прогона."},
    {"key": "rf_probe_neurocat_confirm", "group": "Детекция РФ", "type": "bool",
     "label": "NeuroCat: подтверждение закрывает порог", "default": "true",
     "help": "Если арбитраж ответил «блокировка», второй прогон детекции не ждём — "
             "ротация запускается сразу. Иначе нода висит в бане лишние 20 минут."},
    {"key": "rf_probe_block_threshold", "group": "Детекция РФ", "type": "number",
     "label": "Провалов подряд до ротации", "default": "2",
     "help": "Сколько прогонов детекции РФ подряд должны показать блокировку, чтобы "
             "нода ушла в ротацию (второй триггер, помимо IP-чекера)."},
    {"key": "rf_probe_confirm_ttl_min", "group": "Детекция РФ", "type": "number",
     "label": "Свежесть подтверждения, минут", "default": "45",
     "help": "Серия провалов старше этого срока не считается: после смены IP старые "
             "замеры относятся к прежнему адресу и не должны запускать ротацию."},
    {"key": "rf_probe_min_nodes", "group": "Детекция РФ", "type": "number",
     "label": "Минимум узлов РФ для подтверждения", "default": "2",
     "help": "Замер, где ответил один узел, считается «нет данных»: ротация по нему "
             "не запускается — движок не знает точно, блокировка это или нет."},

    # ── Авторотация ─────────────────────────────────────────────────────────
    {"key": "rotation_strategy", "group": "Авторотация", "type": "select",
     "label": "Стратегия ротации", "default": "auto",
     "options": ["auto", "change_ip", "recreate"],
     "help": "Стратегию задаёт хостер: Aeza и Hostes пересоздают машину "
             "(recreate — адрес живой машины не поменять), Timeweb и OneDash "
             "меняют IP (change_ip). Поле работает только как значение по "
             "умолчанию для провайдера без своего флага."},
    {"key": "rotation_require_rf", "group": "Авторотация", "type": "bool",
     "label": "Ротировать только с подтверждением из РФ", "default": "true",
     "help": "Когда включено, провал туннеля без подтверждения из Москвы/СПб "
             "оставляет ноду в покое: так белые списки не превращаются в ложную "
             "ротацию. Выключить, если детекция РФ недоступна."},
    {"key": "rotation_auto", "group": "Авторотация", "type": "bool",
     "label": "Автоматическая ротация без подтверждения", "default": "false",
     "help": "Когда включено, IP-чекер при серии провалов (порог «IP-чекера») "
             "сам меняет IP. Когда выключено — только уведомляет в Telegram."},
    {"key": "rotation_hosts_sync", "group": "Авторотация", "type": "bool",
     "label": "Перевешивать хосты Marzban при смене IP", "default": "true",
     "help": "Хосты — это адреса, которые попадают в подписку. Без синхронизации "
             "после смены IP подписка продолжает отдавать мёртвый адрес."},
    {"key": "rotation_cooldown_hours", "group": "Авторотация", "type": "number",
     "label": "Cooldown на сервер, часов", "default": "6",
     "help": "Запрет менять IP одного и того же сервера чаще, чем раз в N часов "
             "в авторежиме. Ручную кнопку «Заменить» не блокирует. "
             "0 — без ограничения."},
    {"key": "replace_parallel_limit", "group": "Авторотация", "type": "number",
     "label": "Замен одновременно", "default": "3",
     "help": "Сколько пайпов «Заменить» идёт параллельно. Заказы у одного "
             "провайдера всё равно выполняются по очереди (лимиты хостинга), "
             "поэтому больше 3 ускоряет только деплой нод. 0 — без ограничения."},
    # ── DNS нод ─────────────────────────────────────────────────────────────
    {"key": "dns_enabled", "group": "DNS нод", "type": "bool",
     "label": "Обновлять DNS при смене IP", "default": "true",
     "help": "Адрес ноды в подписке — домен, поэтому смена IP без правки "
             "A-записи оставит клиентов на мёртвом адресе."},
    {"key": "dns_provider", "group": "DNS нод", "type": "select",
     "label": "Провайдер DNS", "default": "cloudflare",
     "options": ["cloudflare"]},
    {"key": "dns_api_token", "group": "DNS нод", "type": "secret",
     "label": "Cloudflare API Token", "default": "",
     "help": "Dashboard → My Profile → API Tokens → шаблон «Edit zone DNS» "
             "(Zone.DNS:Edit для зоны нод)."},
    {"key": "dns_zone", "group": "DNS нод", "type": "text",
     "label": "Зона", "default": "bastrvpn.site",
     "help": "Зона, в которой лежат A-записи нод (например de1.bastrvpn.site)."},
    {"key": "dns_ttl", "group": "DNS нод", "type": "number",
     "label": "TTL записей, сек", "default": "60",
     "help": "60 — минимум Cloudflare и максимум скорости переключения клиентов."},
    {"key": "dns_template", "group": "DNS нод", "type": "text",
     "label": "Шаблон имени ноды", "default": "{node}.bastrvpn.site",
     "help": "Используется, если для старого IP не нашлось готовой A-записи."},
    # ── Хостинги ────────────────────────────────────────────────────────────
    {"key": "aeza_api_key", "group": "Хостинги", "type": "secret",
     "label": "Aeza: API-ключ", "default": ""},
    {"key": "aeza_base_url", "group": "Хостинги", "type": "text",
     "label": "Aeza: API base URL", "default": "https://my.aeza.net/api/v2"},
    {"key": "aeza_delete_command", "group": "Хостинги", "type": "text",
     "label": "Aeza: команда удаления сервиса", "default": "delete"},
    {"key": "aeza_change_method", "group": "Хостинги", "type": "text",
     "label": "Aeza: method смены IP", "default": "balance",
     "help": "Способ оплаты смены IP: balance (с баланса) или slug платежа "
             "из /billing/payment-methods. Смена IP у Aeza платная (2 ₽)."},
    {"key": "aeza_order_payload", "group": "Хостинги", "type": "textarea",
     "label": "Aeza: JSON заказа (резерв)",
     "default": '{"method":"balance","orders":[{"productId":0,"location":"","paymentTerm":"hour"}]}',
     "help": "Не нужен: при «Заменить» панель копирует продукт, ОС и тариф "
             "удаляемой машины. Поле используется, только если конфигурацию "
             "прочитать не удалось."},
    {"key": "aeza_order_method", "group": "Хостинги", "type": "text",
     "label": "Aeza: способ оплаты заказа", "default": "balance",
     "help": "Способ оплаты новой машины при пересоздании (balance — с баланса)."},
    {"key": "hostes_api_key", "group": "Хостинги", "type": "secret",
     "label": "Hostes: API-ключ", "default": "",
     "help": "my.hostes.io → Developer → API-ключи (sk_live_…). Передаётся "
             "заголовком Authorization: Bearer."},
    {"key": "hostes_base_url", "group": "Хостинги", "type": "text",
     "label": "Hostes: API base URL",
     "default": "https://api.hostes.io/publicapi"},
    {"key": "hostes_servers_path", "group": "Хостинги", "type": "text",
     "label": "Hostes: путь списка серверов", "default": "/servers",
     "help": "Public API: /servers, /servers/{id}/ips, /account/balance."},
    {"key": "hostes_location_id", "group": "Хостинги", "type": "text",
     "label": "Hostes: локация для каталога тарифов", "default": "",
     "help": "UUID из /locations. Нужен, чтобы смотреть тарифы и цены "
             "(/configs?location_id=…): оттуда берётся configuration_id "
             "для JSON заказа. Если в заказе location_id уже указан — "
             "поле можно не заполнять."},
    {"key": "hostes_ip_amount", "group": "Хостинги", "type": "number",
     "label": "Hostes: сколько IP покупать при замене", "default": "1",
     "help": "У Hostes нет смены IP: «замена» = покупка дополнительного IPv4 "
             "(около $2 за адрес с баланса). Старый IP остаётся на сервере, "
             "убрать его можно только в панели."},
    {"key": "hostes_order_payload", "group": "Хостинги", "type": "textarea",
     "label": "Hostes: JSON заказа сервера", "default": "",
     "help": 'Нужен только для стратегии «пересоздать»: name, location_id, '
             'os_id, configuration_id, period_months (1/3/6/12). '
             'configuration_id — из /configs?location_id=… (T1…T5/S1…S4). '
             'Почасовой тариф Public API не поддерживает: поля billing/hours '
             'будут отклонены, такие машины заказываются в кабинете и в панели '
             'не видны (HOURLY_NOT_SUPPORTED). Перед заказом панель сверяет '
             'цену тарифа с балансом.'},
    # ── Hostes: кабинет (почасовые машины) ──────────────────────────────────
    {"key": "hostes_cabinet_base_url", "group": "Хостинги", "type": "text",
     "label": "Hostes: API кабинета", "default": "https://my.hostes.io/api/v1",
     "help": "Внутренний API my.hostes.io: Public API почасовые машины не отдаёт "
             "и не создаёт, а кабинет умеет (POST /services/vps/create с "
             "billingMode=hourly). Только для чтения списка и заказа."},
    {"key": "hostes_account_email", "group": "Хостинги", "type": "text",
     "label": "Hostes: e-mail кабинета", "default": "",
     "help": "Логин my.hostes.io — по нему панель получает токен кабинета "
             "(POST /auth/login)."},
    {"key": "hostes_account_password", "group": "Хостинги", "type": "secret",
     "label": "Hostes: пароль кабинета", "default": "",
     "help": "Нужен для входа в кабинет и для удаления машины: "
             "DELETE /services/vps/{id} требует пароль аккаунта."},
    {"key": "hostes_hourly_location", "group": "Хостинги", "type": "text",
     "label": "Hostes: локация почасовых машин", "default": "de",
     "help": "slug из каталога кабинета: de, pl, nl…"},
    {"key": "hostes_hourly_hours", "group": "Хостинги", "type": "number",
     "label": "Hostes: часов оплачивать", "default": "1",
     "help": "1…24. Столько часов списывается при заказе машины: при "
             "пересоздании хватает часа, продление — в кабинете."},
    {"key": "hostes_hourly_cpu", "group": "Хостинги", "type": "number",
     "label": "Hostes: ядер у новой машины", "default": "1"},
    {"key": "hostes_hourly_ram", "group": "Хостинги", "type": "number",
     "label": "Hostes: RAM (ГБ) у новой машины", "default": "1"},
    {"key": "hostes_hourly_disk", "group": "Хостинги", "type": "number",
     "label": "Hostes: диск (ГБ) у новой машины", "default": "10",
     "help": "1/1/10 — минимальный конструктор: $0.06 в час (у тарифа T1 — "
             "$0.10). Нода Marzban на такой машине работает."},
    {"key": "hostes_hourly_os", "group": "Хостинги", "type": "text",
     "label": "Hostes: ОС новой машины", "default": "Ubuntu 24.04",
     "help": "Имя из каталога /catalog/os; при пересоздании берётся ОС "
             "удаляемой машины, это значение — запасное."},
    {"key": "onedash_api_key", "group": "Хостинги", "type": "secret",
     "label": "OneDash: API-ключ", "default": ""},
    {"key": "onedash_base_url", "group": "Хостинги", "type": "text",
     "label": "OneDash: API base URL", "default": "https://api.rdp-onedash.ru/api"},
    {"key": "onedash_tariff_id", "group": "Хостинги", "type": "number",
     "label": "OneDash: tariff_id", "default": ""},
    {"key": "onedash_location", "group": "Хостинги", "type": "text",
     "label": "OneDash: локация", "default": "msk"},
    {"key": "onedash_processor", "group": "Хостинги", "type": "text",
     "label": "OneDash: процессор", "default": "intel"},
    {"key": "onedash_system", "group": "Хостинги", "type": "text",
     "label": "OneDash: ОС (код)", "default": "ubuntu_24"},
    {"key": "onedash_period_days", "group": "Хостинги", "type": "number",
     "label": "OneDash: срок аренды, дней", "default": "7"},
    {"key": "onedash_static_ip", "group": "Хостинги", "type": "bool",
     "label": "OneDash: выделенный IP", "default": "true"},
    {"key": "timeweb_api_key", "group": "Хостинги", "type": "secret",
     "label": "Timeweb: API-ключ", "default": "",
     "help": "Timeweb Cloud → «API и Terraform» → токен (JWT). Передаётся заголовком "
             "Authorization: Bearer и даёт доступ ко всему аккаунту — храните как пароль."},
    {"key": "timeweb_base_url", "group": "Хостинги", "type": "text",
     "label": "Timeweb: API base URL",
     "default": "https://api.timeweb.cloud/api/v1"},
    {"key": "timeweb_preset_id", "group": "Хостинги", "type": "number",
     "label": "Timeweb: id тарифа (пресета)", "default": "",
     "help": "Из GET /presets/servers. Полезные: 6803 — Cloud NL-15 (1 CPU/1 ГБ/15 ГБ NVMe, "
             "nl-1, 950 ₽/мес ≈ 1.32 ₽/час), 2020-е id — us-4, 2447 — Cloud-15 (ru-1). "
             "В каталоге цена месячная, но списание у Timeweb почасовое."},
    {"key": "timeweb_location", "group": "Хостинги", "type": "text",
     "label": "Timeweb: локация", "default": "nl-1",
     "help": "nl-1 (Нидерланды), us-4 (США), de-1, ru-1,ru-2,ru-3,ru-4,ru-5, kz-1. "
             "Локацию задаёт сам тариф — поле нужно панели, чтобы показать цену и "
             "подсказать тариф той же конфигурации при замене машины."},
    {"key": "timeweb_os_id", "group": "Хостинги", "type": "number",
     "label": "Timeweb: id ОС", "default": "99",
     "help": "Из GET /os/servers: 99 — Ubuntu 24.04, 79 — Ubuntu 22.04, "
             "95 — Debian 12, 67 — Debian 11."},
    {"key": "timeweb_bandwidth", "group": "Хостинги", "type": "number",
     "label": "Timeweb: канал, Мбит/с", "default": "200",
     "help": "Поле bandwidth у Timeweb обязательно при создании сервера. "
             "Если оставить пустым — панель возьмёт значение из пресета."},
    {"key": "timeweb_is_ddos_guard", "group": "Хостинги", "type": "bool",
     "label": "Timeweb: DDoS-защита (L3/L4)", "default": "false",
     "help": "Включается только при создании сервера (изменить потом нельзя)."},
    {"key": "timeweb_delete_extra_ips", "group": "Хостинги", "type": "bool",
     "label": "Timeweb: удалять прежний IPv4 при смене", "default": "true",
     "help": "Публичный IPv4 у Timeweb — отдельная сущность аккаунта (/floating-ips): "
             "новый адрес привязывается к машине, старый отвязывается и удаляется, "
             "поэтому смена не пересоздаёт ноду и не копит платные адреса. Если "
             "выключить — старый адрес останется на машине."},
    {"key": "timeweb_comment", "group": "Хостинги", "type": "text",
     "label": "Timeweb: комментарий сервера", "default": "BastrVPN",
     "help": "Виден в кабинете Timeweb Cloud — по нему удобно находить машины панели."},
    {"key": "timeweb_order_payload", "group": "Хостинги", "type": "textarea",
     "label": "Timeweb: JSON заказа (резерв)", "default": "",
     "help": 'Необязательно: поля, которые домешиваются в тело POST /servers. '
             'Например {"availability_zone":"ams-1","ssh_keys_ids":[123]} — привязка '
             'SSH-ключа или конкретная зона. Тариф, ОС и канал задаются настройками выше.'},
    {"key": "timeweb_guest_config", "group": "Хостинги", "type": "bool",
     "label": "Timeweb: прописывать новый IPv4 в ОС по SSH (резерв)",
     "default": "false",
     "help": "Обычно не нужно: привязанный floating IPv4 машина видит сама, и "
             "смена IP идёт целиком по API. Включайте, только если на конкретной "
             "машине новый адрес не отвечает — тогда панель зайдёт по SSH (ключ "
             "«Автоноды» или root-пароль ниже) и добавит адрес на интерфейс."},
    {"key": "timeweb_reboot_on_bind", "group": "Хостинги", "type": "bool",
     "label": "Timeweb: перезагружать машину, если новый IPv4 не ответил",
     "default": "false",
     "help": "Резервный шаг по API (POST /servers/{id}/action reboot): гость "
             "подхватит привязанный адрес при старте сети. Делается только если "
             "адрес не ответил сам и включён предыдущий пункт/ключ не помог. "
             "Старый IP в это время остаётся рабочим."},
    {"key": "timeweb_ssh_user", "group": "Хостинги", "type": "text",
     "label": "Timeweb: SSH-пользователь (резерв смены IP)", "default": "root",
     "help": "Нужен только для резервного шага «прописывать новый IPv4 в ОС». "
             "Для обычной смены адреса по API вход в машину не требуется."},
    {"key": "timeweb_ssh_port", "group": "Хостинги", "type": "number",
     "label": "Timeweb: SSH-порт (резерв смены IP)", "default": "22"},
    {"key": "timeweb_ssh_password", "group": "Хостинги", "type": "secret",
     "label": "Timeweb: root-пароль ноды (резерв смены IP)", "default": "",
     "help": "Для смены IP не обязателен: адрес меняется по API. Нужен только "
             "если включено «прописывать новый IPv4 в ОС по SSH», а ключа "
             "«Автоноды» на машине нет. Timeweb скрывает root-пароль в карточке "
             "сервера, поэтому его задаёт оператор."},
    # ── Уведомления ─────────────────────────────────────────────────────────
    {"key": "telegram_enabled", "group": "Уведомления", "type": "bool",
     "label": "Отправлять уведомления в Telegram", "default": "false"},
    {"key": "telegram_bot_token", "group": "Уведомления", "type": "secret",
     "label": "Telegram: токен бота", "default": ""},
    {"key": "telegram_chat_id", "group": "Уведомления", "type": "text",
     "label": "Telegram: chat_id получателя", "default": ""},
]

DEFAULTS: dict[str, dict] = {item["key"]: item for item in _SPEC}

SECRET_TYPES = {"secret", "secret_textarea"}
GROUPS_ORDER = ["Автонода", "Marzban", "IP-чекер", "Детекция РФ", "Авторотация",
                "DNS нод", "Хостинги", "Уведомления"]


def spec_list() -> list[dict]:
    """Поля в стабильном порядке групп."""
    ordered: list[dict] = []
    for group in GROUPS_ORDER:
        ordered.extend(d for d in _SPEC if d["group"] == group)
    ordered.extend(d for d in _SPEC if d["group"] not in GROUPS_ORDER)
    return ordered


def is_secret(key: str) -> bool:
    return DEFAULTS.get(key, {}).get("type") in SECRET_TYPES
