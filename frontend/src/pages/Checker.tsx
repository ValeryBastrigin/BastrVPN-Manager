import { useEffect, useRef, useState } from "react";
import { api, type ProbeAnswer, type ProbeItem, type ReplaceJob, type ReplaceStep, type RotationLimits } from "../api";
import ReplacePanel from "../components/ReplacePanel";

type Result = {
  id: number;
  address: string;
  port: number;
  remark: string;
  protocol: string;
  mode: string;
  status: string;
  latency_ms: number | null;
  jitter_ms: number | null;
  loss_pct: number | null;
  verdict: string;
  detail: string;
  // Кому принадлежит машина — бэкенд подмешивает по спискам провайдеров.
  resolved_ip?: string;
  provider?: string;
  provider_label?: string;
  provider_server_id?: string;
  provider_server_name?: string;
  provider_approx?: boolean;
  provider_net?: string;
};

type Subscription = {
  count: number;
  configs: number;
  endpoints: {
    address: string; port: number; protocol: string;
    remark: string; security: string; network: string;
    transports?: string[];
  }[];
  link: string;
  fetched_at: string;
  from_settings: boolean;
};

const VERDICT: Record<string, string> = {
  ok: "доступен",
  available: "доступен",
  local_issue: "локальная помеха",
  blocked_by_rkn: "заблокирован (РКН)",
  manual: "ручная отметка",
};

// Вердикт детекции из РФ. Отдельно от VERDICT: туннель может быть жив, а
// нода для российских клиентов уже недоступна — это разные утверждения.
const RF_VERDICT: Record<string, string> = {
  available: "доступна",
  suspected_block: "похоже на блок",
  down: "недоступна",
  // Контрольный замер не прошёл: глушат сеть/включили белые списки — про ноду
  // такой прогон не говорит ничего.
  local_blackout: "локальное глушение",
  unknown: "нет данных",
};

const RF_BADGE: Record<string, string> = {
  available: "ok",
  suspected_block: "warn",
  down: "err",
  local_blackout: "info",
  unknown: "info",
};

// «2/2» и «5/5» — это разные источники, а не разные регионы: Globalping
// опрашивает 2 локации (Москва, Санкт-Петербург), check-host — 5 узлов, и он
// подключается вторым, когда основной источник не набрал кворум.
type RfWorst = { kind: "tcp" | "http"; answer: ProbeAnswer; share: number };

// Бейдж показывает **худший** из двух замеров, потому что вердикт выставляет
// именно он. Раньше в бейдж всегда попадал TCP, и нода с «TCP 2/2, TLS 2/5»
// горела зелёным «2/2» — блокировка TLS была видна только в подсказке.
function rfWorst(probe: ProbeItem | undefined): RfWorst | null {
  if (!probe) return null;
  const items: RfWorst[] = [];
  for (const kind of ["tcp", "http"] as const) {
    const answer = probe[kind];
    if (!answer || !answer.total) continue;
    items.push({ kind, answer, share: answer.ok / answer.total });
  }
  if (!items.length) return null;
  return items.reduce((a, b) => (b.share < a.share ? b : a));
}

// Источник худшего замера: подпись объясняет и «2/5 у check-host», и
// «2/2 у Globalping» — без неё счётчики выглядели противоречием.
function rfSourceLabel(probe: ProbeItem | undefined): string {
  const worst = rfWorst(probe);
  if (!worst) return "";
  const names: string[] = [];
  for (const part of (worst.answer.source || "").split("+")) {
    const key = part.trim();
    const label = key === "globalping" ? "Globalping"
      : key === "check-host" ? "check-host" : key;
    if (label && !names.includes(label)) names.push(label);
  }
  return names.join(" + ");
}

function rfKindLabel(probe: ProbeItem | undefined): string {
  const worst = rfWorst(probe);
  if (!worst) return "";
  return worst.kind === "tcp" ? "TCP" : "TLS";
}

function rfCellText(probe: ProbeItem | undefined) {
  if (!probe) return "—";
  const worst = rfWorst(probe);
  if (worst) return `${worst.answer.ok}/${worst.answer.total}`;
  return RF_VERDICT[probe.verdict] || probe.verdict;
}

// Подсказка по строке «РФ»: чьими глазами смотрели и что именно ответило.
function rfHint(probe: ProbeItem | undefined) {
  if (!probe) return "детекция РФ ещё не запускалась — кнопка «РФ» в строке";
  const parts: string[] = [];
  const worst = rfWorst(probe);
  if (worst) {
    const kind = worst.kind === "tcp" ? "TCP" : "TLS/HTTP";
    const verdict = RF_VERDICT[probe.verdict] || probe.verdict;
    parts.push(`${verdict}: ${kind} ${worst.answer.ok}/${worst.answer.total} узлов РФ`
      + ` (${Math.round(worst.share * 100)}%)`
      + (worst.share < 0.8 ? " — ниже кворума («Детекция РФ → Кворум узлов РФ»)" : ""));
  }
  if (probe.checked_at) parts.push(`замер ${fmtTime(probe.checked_at)}`);
  for (const kind of ["tcp", "http"] as const) {
    const answer = probe[kind];
    if (!answer) continue;
    parts.push(
      `${kind === "tcp" ? "TCP" : "TLS"}: ${answer.ok}/${answer.total}`
        + ` (${answer.source}${answer.latency_ms != null
          ? `, ${Math.round(answer.latency_ms)} мс` : ""})`
        + `${answer.locations ? ` · ${answer.locations}` : ""}`
        + `${answer.detail ? ` · ${answer.detail}` : ""}`,
    );
  }
  if (probe.reason) parts.push(probe.reason);
  return parts.join("\n");
}

// Порядок для схлопывания старых прогонов, где на IP приходилось по строке
// на каждый транспорт: у адреса остаётся лучший результат.
const RANK: Record<string, number> = { ok: 2, degraded: 1 };

function mergeByAddress(results: Result[]): Result[] {
  const best = new Map<string, Result>();
  for (const row of results) {
    if (!row.address) continue;
    const current = best.get(row.address);
    if (!current || (RANK[row.status] || 0) > (RANK[current.status] || 0)) {
      best.set(row.address, row);
    }
  }
  return [...best.values()].sort((a, b) => a.address.localeCompare(b.address));
}

function fmtTime(iso: string) {
  try {
    return new Date(iso).toLocaleTimeString("ru-RU", {
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
  } catch {
    return iso;
  }
}

// Время замера без даты обманывает: «11:45:00» вчерашнего прогона выглядит как
// сегодняшний. Поэтому для не сегодняшних отметок добавляем день и месяц.
function fmtStamp(iso: string) {
  try {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso;
    const today = new Date();
    if (date.toDateString() === today.toDateString()) return fmtTime(iso);
    return `${date.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" })} `
      + fmtTime(iso);
  } catch {
    return iso;
  }
}

function statusBadge(status: string) {
  const cls = status === "ok" ? "ok" : status === "degraded" ? "warn" : "err";
  return <span className={`badge ${cls}`}>{status}</span>;
}

// Хостинг адреса: «≈» — догадка по подсети (точного совпадения в списке нет).
function hostLabel(result: Result) {
  if (!result.provider_label) return "—";
  return `${result.provider_approx ? "≈ " : ""}${result.provider_label}`;
}

function hostHint(result: Result) {
  if (!result.provider_label) return "хостинг не определён: адрес не найден в списках провайдеров";
  if (result.provider_approx) {
    return [
      `возможно, ${result.provider_label}: подсеть ${result.provider_net || "—"} встречается `
        + "у провайдера, но точного совпадения в списке серверов нет "
        + "(почасовые машины Hostes в Public API не отдаются)",
      result.resolved_ip && `IP ${result.resolved_ip}`,
    ].filter(Boolean).join(" · ");
  }
  return [
    result.provider_server_name && `сервер ${result.provider_server_name}`,
    result.provider_server_id && `#${result.provider_server_id}`,
    result.resolved_ip && `IP ${result.resolved_ip}`,
  ].filter(Boolean).join(" · ");
}

// Вторая строка в колонке «Хостинг»: какую именно машину менять при ручной ротации.
// Имя сервера живёт в title — в строке оно растягивало таблицу на три строки.
function hostDetail(result: Result) {
  if (!result.provider_label) return "";
  if (result.provider_approx) return "в API нет";
  if (result.provider_server_id) return `#${result.provider_server_id}`;
  if (result.provider_server_name) return result.provider_server_name;
  return "нет в списке";
}

// Хостеры, которые не меняют адрес у существующей машины: у Aeza смена IP
// упирается в лимит 3/сутки и 2 ₽, у Hostes почасовую машину вообще нельзя
// перевесить на другой адрес, поэтому «Заменить» = удалить машину и заказать
// такую же новую. У Timeweb, наоборот, публичный IPv4 отвязывается от машины и
// удаляется — там «Заменить» меняет только адрес.
const RECREATE_PROVIDERS = ["aeza", "hostes"];

// Человеческий текст стратегии: одна и та же подпись в карточке ноды и в
// подтверждении кнопки «Заменить».
function strategyLabel(value: string) {
  if (value === "recreate") return "пересоздание (recreate)";
  if (value === "change_ip") return "смена IP (change_ip)";
  return "—";
}

function strategyHint(value: string) {
  if (value === "recreate") {
    return "Хостер не меняет адрес живой машины: панель удалит её и закажет "
      + "такую же новую (Aeza, Hostes).";
  }
  if (value === "change_ip") {
    return "Адрес меняется у той же машины: дешевле и быстрее (Timeweb).";
  }
  return "Провайдер не определён — стратегия будет выбрана при ротации.";
}

// Ключ для свитчей «нода на авторотации» больше не используется: состояние
// живёт на сервере (/api/rotation/targets), иначе движок не знал бы о
// выключенных нодах. Константа оставлена только для миграции старых браузеров.
const ENABLED_KEY = "checker.enabled";

// Компактный тумблер в стиле Termius: узкая «дорожка» + бегунок, состояние
// читается по цвету и положению, без текста внутри.
function NodeSwitch({ checked, onChange, hint }: {
  checked: boolean;
  onChange: (value: boolean) => void;
  hint?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className={`switch${checked ? " on" : ""}`}
      title={hint || (checked ? "Включена" : "Выключена")}
      onClick={() => onChange(!checked)}
    >
      <span className="switch-knob" />
    </button>
  );
}


function needsRecreate(result: Result) {
  return RECREATE_PROVIDERS.includes(result.provider || "") && !result.provider_approx;
}

// Текст подтверждения кнопки «Заменить»: сценарий зависит от того, умеет ли
// хостер менять адрес живой машины.
function replaceBaseText(result: Result, target: string) {
  if (result.provider === "timeweb") {
    return `Заменить IP для ${target}?\n\n` +
      "Timeweb: публичный IPv4 закреплён за аккаунтом, а не за машиной, поэтому " +
      "машина и нода остаются на месте:\n" +
      "1. заказывается новый IPv4 и привязывается к этой же машине\n" +
      "2. проверяется, что он принимает входящие (SSH и порт ноды)\n" +
      "3. старый адрес отвязывается и удаляется\n" +
      "4. A-запись Cloudflare перевешивается на новый IP\n" +
      "5. адрес ноды в Marzban обновляется, туннель проверяется\n\n" +
      "Оплата: IPv4 тарифицируется почасово, но старый адрес удаляется, поэтому " +
      "сумма в счёте не растёт (двойной адрес живёт минуты).\n" +
      "Время: 2–5 минут. Переустановка ноды не нужна.";
  }
  if (result.provider === "aeza") {
    return `Заменить IP для ${target}?\n\n` +
      "Aeza не меняет адрес у существующей машины, поэтому сценарий такой:\n" +
      "1. машина удаляется (место в лимите 5/5 освобождается)\n" +
      "2. заказывается такая же новая — у неё сразу новый IP\n" +
      "3. на новой машине разворачивается нода (SSH, marzban-node)\n" +
      "4. A-запись Cloudflare перевешивается на новый IP\n" +
      "5. туннель проверяется\n\n" +
      "Оплата: новый сервер по тарифу удаляемой машины (сейчас ~5 ₽/час с баланса Aeza).\n" +
      "Время: 10–25 минут. Старая машина удаляется без возможности отката.";
  }
  if (result.provider === "hostes") {
    return `Заменить IP для ${target}?\n\n` +
      "Hostes не меняет адрес у существующей машины, поэтому сценарий такой:\n" +
      "1. почасовая машина удаляется (кабинет требует пароль аккаунта — он в настройках)\n" +
      "2. заказывается такая же новая через кабинет (конструктор 1/1/10 = $0.06/час)\n" +
      "3. ждём статус active: пока сервис pending, root-пароль не действует\n" +
      "4. на новой машине разворачивается нода (SSH, marzban-node)\n" +
      "5. A-запись Cloudflare перевешивается на новый IP, туннель проверяется\n\n" +
      "Оплата: списание за час новой машины с баланса Hostes (~$0.06 при 1 CPU / 1 ГБ / 10 ГБ).\n" +
      "Время: 5–15 минут. Старая машина удаляется без возможности отката.";
  }
  return `Заменить IP для ${target}?\n\n` +
    "1. провайдер выдаёт новый IP\n" +
    "2. A-запись Cloudflare перевешивается на него\n" +
    "3. адрес ноды в Marzban обновляется\n" +
    "4. туннель проверяется\n\n" +
    "OneDash: адрес меняется у живой машины, тарификация не меняется.";
}

// Предупреждение о лимитах авто-ротации добавляем в конец подтверждения, но
// запуск не блокируем: решение принимает человек, а лимит — страховка движка.
function replaceConfirmText(result: Result, target: string, warning = "") {
  const base = replaceBaseText(result, target);
  if (!warning) return base;
  return `${base}\n\n⚠ ${warning}.\nРучная замена этим не блокируется — пайп запустится.`;
}

// Те же правила, что проверяет backend перед **автоматической** ротацией
// (rotation._guard). Дневного лимита ротаций нет; остался только cooldown на
// сервер, и он ручную замену не блокирует — поэтому это предупреждение в
// подсказке и в подтверждении, а не запрет. Прод 10.12: лимит «замены 9/3»
// красил кнопку «Заменить» в красный и не давал починить ноду до полуночи.
function rotationWarning(limits: RotationLimits | null, result: Result): string {
  // Пересоздание машины не тратит cooldown: он считается по IP сервера,
  // который к моменту замены будет уже другим — предупреждать не о чем.
  if (!limits || needsRecreate(result)) return "";
  const key = result.provider && result.provider_server_id
    ? `${result.provider}:${result.provider_server_id}`
    : "";
  const until = key ? limits.servers?.[key]?.until : "";
  if (until) {
    return `сервер ротировали меньше ${limits.cooldown_hours} ч назад (cooldown до ${fmtTime(until)})`;
  }
  return "";
}

// Состояние одной замены: у каждой ноды своя вкладка в панели «Замена IP».
// Пайпы при этом идут параллельно, поэтому держим массив, а не одну задачу.
type Panel = {
  address: string;
  job: ReplaceJob | null;
  steps: ReplaceStep[];
  log: string[];
};

export default function Checker() {
  const [link, setLink] = useState("");
  const [data, setData] = useState<{ batch_id: string; mode: string; results: Result[] }>({
    batch_id: "", mode: "", results: [],
  });
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [sub, setSub] = useState<Subscription | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  // Ход замены IP по кнопке: каждая нода — своя вкладка. Пайпы идут
  // параллельно, поэтому одновременно может быть открыто несколько панелей.
  const [panels, setPanels] = useState<Panel[]>([]);
  const [activePanel, setActivePanel] = useState("");
  // Адреса, чью вкладку оператор скрыл, но пайп ещё идёт: кнопку «Заменить»
  // для них держим заблокированной.
  const [runningHidden, setRunningHidden] = useState<string[]>([]);
  // Актуальные значения для фонового опроса журнала замен: интервал создаётся
  // один раз, поэтому замыкание не должно «замерзать» на первом рендере.
  const panelsRef = useRef<Panel[]>([]);
  const hiddenRef = useRef<string[]>([]);
  useEffect(() => { panelsRef.current = panels; }, [panels]);
  useEffect(() => { hiddenRef.current = runningHidden; }, [runningHidden]);
  // Какая карточка сейчас снимается с журнала («Снять»/«Отменить»).
  const [dropBusy, setDropBusy] = useState("");
  // Предполётные ограничения: дневной лимит и cooldown по серверам.
  const [limits, setLimits] = useState<RotationLimits | null>(null);
  // Детекция РФ: последний замер по каждому адресу + идущие ручные прогоны.
  const [probes, setProbes] = useState<Record<string, ProbeItem>>({});
  // Когда последний раз опрашивали узлы РФ: без этого времени нельзя понять,
  // актуален ли бейдж «1/2» или замер был час назад — и люди гоняют прогон зря.
  const [probeAt, setProbeAt] = useState("");
  const [probing, setProbing] = useState(false);
  const [probingRow, setProbingRow] = useState("");
  // Свитч «нода на авторотации»: состояние приходит с сервера, выключенную
  // ноду движок не трогает (промах «белые списки» тоже виден здесь).
  const [enabled, setEnabled] = useState<Record<string, boolean>>({});
  // Стратегия ротации по провайдеру: recreate у Aeza/Hostes, change_ip у Timeweb.
  const [strategies, setStrategies] = useState<Record<string, string>>({});
  // Раскрытые карточки на телефоне: по умолчанию строка свёрнута до одной-двух
  // линий, детали открываются тапом по шеврону.
  const [opened, setOpened] = useState<string[]>([]);

  useEffect(() => {
    // Свитч раньше жил в localStorage: старое значение читаем один раз, чтобы
    // не потерять настройки оператора, и сразу отправляем его на сервер.
    try {
      const saved = JSON.parse(localStorage.getItem(ENABLED_KEY) || "{}");
      if (saved && typeof saved === "object" && !Array.isArray(saved)) {
        for (const [address, value] of Object.entries(saved)) {
          if (value === false) {
            void api.setRotationTarget(address, false).catch(() => undefined);
          }
        }
        localStorage.removeItem(ENABLED_KEY);
      }
    } catch {
      // повреждённое значение в localStorage не должно ломать страницу
    }
  }, []);

  async function toggleEnabled(address: string, value: boolean) {
    const previous = enabled[address] !== false;
    setEnabled((prev) => ({ ...prev, [address]: value }));
    try {
      const res = await api.setRotationTarget(address, value);
      setStrategies((prev) => res.policy?.strategies || prev);
      setNote(value
        ? `${address}: на авторотации — серия провалов сменит IP автоматически`
        : `${address}: снята с авторотации — IP меняется только вручную`);
    } catch (err: any) {
      // Сервер — источник правды: при ошибке возвращаем прежнее положение,
      // иначе свитч покажет состояние, которого движок не видит.
      setEnabled((prev) => ({ ...prev, [address]: previous }));
      setError(`Авторотация ${address}: ${err.message || "не сохранена"}`);
    }
  }

  async function loadTargets() {
    try {
      const { policy, targets } = await api.rotationPolicy();
      const map: Record<string, boolean> = {};
      for (const [address, item] of Object.entries(targets || {})) {
        map[address] = item.auto_rotation !== false;
      }
      setEnabled(map);
      setStrategies(policy?.strategies || {});
    } catch {
      // старая панель: свитчи останутся включёнными по умолчанию
    }
  }

  // Стратегия для строки: серверная карта приоритетнее локального списка
  // (настройка «Стратегия ротации» может форсировать значение).
  function strategyFor(result: Result) {
    if (!result.provider || result.provider_approx) return "";
    return strategies[result.provider]
      || (RECREATE_PROVIDERS.includes(result.provider) ? "recreate" : "change_ip");
  }

  function toggleOpen(address: string) {
    setOpened((prev) => (prev.includes(address)
      ? prev.filter((item) => item !== address)
      : [...prev, address]));
  }

  useEffect(() => {
    void init();
  }, []);

  // Авто-ротация стартует на сервере сама (детекция РФ → свитч ноды), шаги при
  // этом те же, что у кнопки «Заменить». Без опроса журнала оператор видел бы
  // авто-замену только после перезагрузки страницы — «чёрный ящик». Здесь
  // новая задача подхватывается и открывается панель с этапами.
  useEffect(() => {
    const timer = window.setInterval(() => { void pollReplaceJobs(); }, 6000);
    return () => window.clearInterval(timer);
  }, []);

  async function pollReplaceJobs() {
    let jobs: ReplaceJob[] = [];
    try {
      ({ jobs } = await api.replaceJobs());
    } catch {
      return; // журнал недоступен — не мешаем работе чекера
    }
    const live = jobs.filter((job) => job.status === "running"
      || job.status === "pending" || job.status === "interrupted");
    for (const job of live) {
      const target = job.address;
      if (panelsRef.current.some((panel) => panel.address === target)) continue;
      if (hiddenRef.current.includes(target)) continue;
      if (rowBusy(target)) continue;
      upsertPanel(target, { job, steps: job.steps, log: [] });
      setActivePanel((current) => current || target);
      setNote(`Авторотация ${target}: ${job.step || "старт"}`);
      void followReplace(job.id, target);
    }
  }

  async function init() {
    void loadLimits();
    void loadProbes();
    void loadTargets();
    try {
      const { fields } = await api.settings();
      const saved = fields.find((item) => item.key === "sub_link")?.value || "";
      setLink(saved);
      if (saved) await refreshSub(true, saved);
    } catch {
      // настройки недоступны — работаем без предзаполнения
    }
    try {
      const res = await api.checkResults();
      setData(res as any);
    } catch {
      // истории прогонов ещё нет
    }
    try {
      // Рестарт панели убивает задачу в памяти: показываем, что замена
      // прервана, а не молчим до бесконечного опроса.
      const { jobs } = await api.replaceJobs();
      // Вкладку перезагрузили — подхватываем активные и возобновлённые задачи:
      // пайпы живут на сервере, и их может быть несколько. Старые `error`
      // («панель перезапускалась») больше не поднимаем: бэкенд переводит их в
      // `interrupted` и доводит сам, иначе карточка висела после каждого F5.
      const live = jobs.filter((job) => job.status === "running"
        || job.status === "pending" || job.status === "interrupted");
      const restore = live.slice(0, 6);
      if (restore.length) {
        setPanels(restore.map((job) => ({
          address: job.address, job, steps: job.steps, log: [],
        })));
        const first = restore[0];
        setActivePanel(first.address);
        setNote(`Замен в работе: ${live.length} — ${live.map((job) => job.address).join(", ")}`);
        for (const job of live) void followReplace(job.id, job.address);
      }
    } catch {
      // журнал замен недоступен — не мешаем работе чекера
    }
  }

  async function loadLimits() {
    try {
      setLimits(await api.rotationLimits());
    } catch {
      // эндпоинт недоступен (старая панель) — не блокируем кнопки
    }
  }

  async function loadProbes() {
    try {
      const res = await api.probeResults();
      const map: Record<string, ProbeItem> = {};
      for (const item of res.items || []) map[item.address] = item;
      setProbes(map);
      // Время батча: время по каждому адресу точнее, но если источники не
      // заполнили `checked_at`, остаётся хотя бы время замера.
      setProbeAt(res.created_at || "");
    } catch {
      // детекция ещё не запускалась или выключена — колонка покажет «—»
    }
  }

  // Детекция из РФ: кнопка в шапке — вся подписка, кнопка в строке — один адрес.
  async function probeAll() {
    if (probing || probingRow) return;
    setProbing(true);
    setError("");
    setNote("Детекция РФ: опрашиваю узлы в Москве и Санкт-Петербурге…");
    try {
      const res = await api.runProbe("");
      if (res.skipped) {
        setNote(`Детекция РФ: ${res.skipped}`);
      } else {
        const blocked = (res.items || []).filter((item) => item.verdict !== "available");
        setNote(`Детекция РФ: ${res.count ?? (res.items || []).length} адрес(ов)`
          + (blocked.length
            ? ` — проблемы: ${blocked.map((item) => `${item.address} (${RF_VERDICT[item.verdict] || item.verdict})`).join(", ")}`
            : " — все адреса видны из РФ"));
      }
      await loadProbes();
    } catch (err: any) {
      setError(`Детекция РФ: ${err.message}`);
      setNote("");
    } finally {
      setProbing(false);
    }
  }

  async function probeOne(result: Result) {
    const target = result.address;
    if (probing || probingRow) return;
    setProbingRow(target);
    setNote(`Детекция РФ для ${target}: спрашиваю узлы в РФ…`);
    try {
      const res = await api.runProbe(target);
      const item = (res.items || []).find((row) => row.address === target);
      if (item) {
        setProbes((prev) => ({ ...prev, [target]: {
          ...item, checked_at: res.created_at || prev[target]?.checked_at,
        } }));
        setProbeAt(res.created_at || item.checked_at || "");
        setNote(`Детекция РФ ${target}: ${RF_VERDICT[item.verdict] || item.verdict}`
          + `${item.reason ? ` — ${item.reason}` : ""}`);
      } else {
        setNote(`Детекция РФ ${target}: ${res.skipped || "источники не ответили"}`);
      }
    } catch (err: any) {
      setError(`Детекция РФ ${target}: ${err.message}`);
      setNote("");
    } finally {
      setProbingRow("");
    }
  }

  async function refreshSub(quiet = false, urlOverride?: string) {
    const target = (urlOverride ?? link).trim();
    setRefreshing(true);
    if (!quiet) {
      setError("");
      setNote("");
    }
    try {
      const res = await api.refreshSubscription(target, false);
      setSub(res as Subscription);
      if (!quiet) {
        setNote(
          `Подписка обновлена: ${res.count} адрес(ов), ${res.configs} конфиг(ов) — ${res.link}`
        );
      }
    } catch (err: any) {
      if (quiet) {
        setSub(null);
      } else {
        setError(err.message);
      }
    } finally {
      setRefreshing(false);
    }
  }

  async function run() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const res = await api.runChecks();
      setData(res as any);
      setNote(
        res.mode === "tunnel"
          ? "Проверено через реальный туннель (xray)."
          : "Режим TCP: xray не найден — проверка прямая, менее точная."
      );
      void refreshSub(true);
      void loadProbes();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  // Вкладки панели замены: одна нода — одна вкладка, upsert по адресу.
  function upsertPanel(address: string, patch: Partial<Panel>) {
    setPanels((prev) => {
      const index = prev.findIndex((item) => item.address === address);
      if (index < 0) {
        return [...prev, { address, job: null, steps: [], log: [], ...patch }];
      }
      const next = [...prev];
      next[index] = { ...next[index], ...patch };
      return next;
    });
  }

  // Опрос задачи обновляет только открытые вкладки: иначе «Скрыть» возвращало
  // бы панель на место следующим же тиком.
  function updatePanel(address: string, patch: Partial<Panel>) {
    setPanels((prev) => prev.map((item) => (
      item.address === address ? { ...item, ...patch } : item
    )));
  }

  // Кнопка блокируется только у ноды с активной заменой — остальные свободны.
  // Скрытые вкладки тоже считаются: пайп живёт на сервере, повторный запуск
  // той же ноды всё равно получит 409.
  function rowBusy(address: string): boolean {
    return runningHidden.includes(address) || panels.some((panel) => panel.address === address
      && (!panel.job || panel.job.status === "running" || panel.job.status === "pending"));
  }

  function hidePanel(address: string) {
    const target = panels.find((item) => item.address === address);
    const busy = !!target
      && (!target.job || target.job.status === "running" || target.job.status === "pending");
    setPanels((prev) => prev.filter((item) => item.address !== address));
    if (busy) {
      setRunningHidden((hidden) => (hidden.includes(address) ? hidden : [...hidden, address]));
    }
    setActivePanel("");
  }

  async function dropPanel(address: string) {
    // «Скрыть» прячет карточку только в браузере — после перезагрузки страницы
    // она возвращается из журнала. «Снять» убирает задачу на сервере.
    const target = panels.find((item) => item.address === address);
    const jobId = target?.job?.id;
    if (!jobId) {
      hidePanel(address);
      return;
    }
    setDropBusy(address);
    try {
      const res = await api.replaceDrop(jobId);
      if (res.cancelled) {
        setNote(`Отмена ${address}: пайп остановится перед следующим необратимым шагом.`);
        return;
      }
      setPanels((prev) => prev.filter((item) => item.address !== address));
      setRunningHidden((hidden) => hidden.filter((item) => item !== address));
      setActivePanel("");
      setNote(`Задача ${address} снята с журнала.`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setDropBusy("");
    }
  }

  async function replaceIp(result: Result) {
    // Детекции нет: решение принимает человек, кнопка только исполняет пайп.
    const target = result.address;
    if (rowBusy(target)) return;
    // Лимит и cooldown пере-считываем прямо перед запуском: страница могла
    // висеть открытой, пока в другом окне уже прошла замена.
    let snapshot = limits;
    try {
      snapshot = await api.rotationLimits();
      setLimits(snapshot);
    } catch {
      // недоступно — полагаемся на серверную проверку внутри пайпа
    }
    const warning = rotationWarning(snapshot, result);
    const agreed = window.confirm(replaceConfirmText(result, target, warning));
    if (!agreed) return;
    setError("");
    upsertPanel(target, { job: null, steps: [], log: [] });
    setActivePanel(target);
    setNote(needsRecreate(result)
      ? `Пересоздание машины для ${target}: удаляю старую и заказываю новую…`
      : `Замена IP для ${target}: запускаю…`);
    try {
      const { job } = await api.replaceIp(target, false,
        needsRecreate(result) ? "recreate" : "");
      upsertPanel(target, { job, steps: job.steps });
      setRunningHidden((hidden) => hidden.filter((item) => item !== target));
      // Пайп не ждём: следующую ноду можно запускать сразу — замены идут
      // параллельно, а прогресс каждой виден на её вкладке.
      void followReplace(job.id, target);
    } catch (err: any) {
      setError(err.message);
      setNote("");
      setPanels((prev) => prev.filter((item) => item.address !== target));
      setActivePanel((current) => (current === target ? "" : current));
    }
  }

  async function followReplace(jobId: string, target: string) {
    // Пересоздание машины у Aeza идёт 10–25 минут (удаление, заказ ОС, деплой
    // ноды), поэтому держим опрос до 50 минут, а не до 10.
    for (let tick = 0; tick < 1500; tick += 1) {
      await new Promise((resolve) => setTimeout(resolve, 2000));
      let res;
      try {
        res = await api.replaceJob(jobId);
      } catch (err: any) {
        if (err?.status === 401) {
          // Cookie истекла посреди наблюдения. Пайп живёт на сервере, поэтому
          // он может спокойно доработать — просим войти заново, а не пугаем
          // «журнал потерян, панель перезапускалась».
          setError("Сессия истекла: войдите в панель заново. Замена при этом могла "
            + "продолжиться на сервере — после входа проверьте адрес в чекере "
            + "и журнал задач «Замена IP».");
          setPanels((prev) => prev.filter((item) => item.address !== target));
          setRunningHidden((hidden) => hidden.filter((item) => item !== target));
          return;
        }
        // Панель перезапускалась: журнал в памяти пропал. Честно говорим об
        // этом и снимаем блокировку с кнопок, а не крутим опрос до таймаута.
        setError(`Журнал замены потерян (панель перезапускалась): ${err.message}. `
          + "Проверьте адрес в провайдере и, если IP уже сменился, повторите проверку.");
        setPanels((prev) => prev.filter((item) => item.address !== target));
        setRunningHidden((hidden) => hidden.filter((item) => item !== target));
        return;
      }
      const job = res.job;
      updatePanel(target, {
        job,
        steps: job.steps,
        log: res.log.filter((line) => line !== "__done__"),
      });
      const last = job.steps[job.steps.length - 1];
      const verb = job.strategy === "recreate" ? "Пересоздание" : "Замена";
      if (last) setNote(`${verb} ${target}: ${last.name} — ${last.detail || job.step}`);
      if (job.status === "done" || job.status === "error") {
        setRunningHidden((hidden) => hidden.filter((item) => item !== target));
        setNote(
          job.status === "done"
            ? `${verb} ${target}: ${job.message || `${job.old_ip} → ${job.new_ip}`}`
            : `${verb} ${target} не удалось: ${job.message}`
        );
        if (job.status === "error") setError(job.message);
        void loadLimits();
        try {
          const fresh = await api.checkResults();
          setData(fresh as any);
          await refreshSub(true);
        } catch {
          // обновление списка не критично: пайп уже отработал
        }
        return;
      }
    }
    setNote(`Замена ${target}: задача всё ещё идёт — журнал доступен ниже.`);
  }

  const rows = mergeByAddress(data.results.filter((row) => row.address));
  // Панель «Замена IP»: активная вкладка, её нода и список вкладок. Активная
  // вкладка всегда есть, пока открыта хотя бы одна замена.
  const activeRow = panels.find((panel) => panel.address === activePanel) ?? panels[0];
  const panelRow = activeRow
    ? rows.find((row) => row.address === activeRow.address)
    : undefined;
  const panelTabs = panels.map((panel) => ({
    address: panel.address,
    state: (!panel.job || panel.job.status === "running" || panel.job.status === "pending")
      ? "running" as const
      : panel.job.status === "done" ? "done" as const : "error" as const,
  }));

  // Кнопка «Детекция РФ» для строки таблицы и для мобильной карточки: иконка
  // земного шара, пока идёт замер — спиннер.
  function probeButton(result: Result) {
    return (
      <button
        className="icon-btn"
        onClick={() => probeOne(result)}
        disabled={probing || !!probingRow}
        title={`Детекция РФ: проверить ${result.address} с узлов в Москве/СПб`
          + "\nGlobalping (основной) + check-host (подтверждение)"}
        aria-label="Детекция РФ"
      >
        {probingRow === result.address ? (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" strokeWidth="2" strokeLinecap="round"
               className="spin">
            <path d="M21 12a9 9 0 1 1-3.5-7.1" />
          </svg>
        ) : (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" strokeWidth="2" strokeLinecap="round"
               strokeLinejoin="round">
            <circle cx="12" cy="12" r="9" />
            <path d="M3 12h18" />
            <path d="M12 3c2.5 2.6 3.8 5.6 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3Z" />
          </svg>
        )}
      </button>
    );
  }

  // Подсказка к «Заменить»: зависит от того, меняет хостер адрес живой машины
  // или пересоздаёт её. Лимиты авто-ротации ручную замену не блокируют —
  // поэтому это предупреждение, а не запрет.
  function replaceHint(result: Result, warning: string) {
    const base = needsRecreate(result)
      ? `${result.provider_label || result.provider}: удалить машину и `
        + "заказать новую с чистым IP, развернуть ноду (платно, 10–25 минут)"
      : "Заменить IP: провайдер → DNS → Marzban → проверка туннеля";
    return warning ? `${base}\n\nВнимание: ${warning}` : base;
  }

  function replaceButton(result: Result, warning: string) {
    return (
      <button
        className="btn ghost sm"
        onClick={() => replaceIp(result)}
        disabled={rowBusy(result.address)}
        title={replaceHint(result, warning)}
      >
        {rowBusy(result.address) ? "Меняю…" : "Заменить"}
      </button>
    );
  }

  // Ячейка «РФ»: худший замер бейджем + что именно замеряли и откуда.
  function rfCell(probe: ProbeItem | undefined) {
    if (!probe) return <span className="muted">—</span>;
    const worst = rfWorst(probe);
    const cities = worst?.answer.locations || "";
    return (
      <span className="rf-cell">
        <span className={`badge ${RF_BADGE[probe.verdict] || "info"}`}
              title={rfHint(probe)}>
          {rfCellText(probe)}
        </span>
        <span className="muted small rf-city">
          {[rfKindLabel(probe), rfSourceLabel(probe), cities].filter(Boolean).join(" · ")}
        </span>
      </span>
    );
  }

  // Детали РФ для развёрнутой карточки: на телефоне подсказка бейджа (title)
  // недоступна — её показывает только мышь. Поэтому вердикт, оба замера и
  // арбитраж NeuroCat выводим обычным текстом, без обрезки.
  function rfDetails(probe: ProbeItem | undefined) {
    if (!probe) {
      return <span className="muted">детекция РФ ещё не запускалась</span>;
    }
    const worst = rfWorst(probe);
    const verdict = RF_VERDICT[probe.verdict] || probe.verdict;
    return (
      <div className="rf-details">
        <div className="rf-verdict">
          <span className={`badge ${RF_BADGE[probe.verdict] || "info"}`}>{verdict}</span>
          {worst && (
            <span className="muted small">
              решает худший замер: {rfKindLabel(probe)} {worst.answer.ok}/
              {worst.answer.total} ({Math.round(worst.share * 100)}%)
            </span>
          )}
          {probe.checked_at && (
            <span className="muted small">замер {fmtTime(probe.checked_at)}</span>
          )}
        </div>
        {(["tcp", "http"] as const).map((kind) => {
          const answer = probe[kind];
          if (!answer) return null;
          const share = answer.total ? answer.ok / answer.total : 0;
          const badge = share >= 0.8 ? "ok" : share > 0 ? "warn" : "err";
          const meta = [
            answer.source,
            answer.latency_ms != null ? `${Math.round(answer.latency_ms)} мс` : "",
          ].filter(Boolean).join(" · ");
          return (
            <div className="rf-row" key={kind}>
              <div className="rf-row-head">
                <span className="rf-row-kind">{kind === "tcp" ? "TCP" : "TLS"}</span>
                <span className={`badge ${badge}`}>
                  {answer.ok}/{answer.total}
                </span>
                {meta && <span className="muted small">{meta}</span>}
                {share < 0.8 && (
                  <span className="muted small">ниже кворума</span>
                )}
              </div>
              {answer.locations && (
                <div className="rf-row-text muted">{answer.locations}</div>
              )}
              {answer.detail && <div className="rf-row-text">{answer.detail}</div>}
            </div>
          );
        })}
        {probe.reason && <div className="rf-row-text">{probe.reason}</div>}
      </div>
    );
  }

  // Карточка ноды на телефоне: свёрнутая — адрес, IP и свитч в одной строке,
  // ниже полоска «2/2 · РФ · Заменить · пинг»; детали открываются шевроном.
  function renderCard(result: Result, warning: string) {
    const probe = probes[result.address];
    const isOn = enabled[result.address] !== false;
    const open = opened.includes(result.address);
    const state = result.status === "ok" ? "ok" : result.status === "degraded" ? "warn" : "err";
    return (
      <article
        key={result.address}
        className={`node-card${open ? " open" : ""}`}
      >
        <div className="node-main">
          <button
            className="node-chevron"
            onClick={() => toggleOpen(result.address)}
            aria-expanded={open}
            aria-label={open ? "Свернуть подробности" : "Показать подробности"}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" strokeWidth="2.4" strokeLinecap="round"
                 strokeLinejoin="round">
              <path d="M9 6l6 6-6 6" />
            </svg>
          </button>
          <div className="node-id">
            <span className="node-addr">
              <span
                className={`node-state ${state}`}
                title={`status: ${result.status}`}
              />
              {result.address}
            </span>
            {result.resolved_ip && result.resolved_ip !== result.address && (
              <span className="node-ip mono">{result.resolved_ip}</span>
            )}
          </div>
          <NodeSwitch
            checked={isOn}
            onChange={(value) => toggleEnabled(result.address, value)}
            hint={isOn
              ? "Нода на авторотации: серия провалов → панель сменит IP сама "
                + "(стратегия зависит от хостера)"
              : "Нода снята с авторотации: IP меняется только вручную кнопкой «Заменить»"}
          />
        </div>
        <div className="node-tools">
          {probe
            ? (
              // Тап по «1/2» разворачивает детали: на телефоне title не
              // читается, а цифра — самое очевидное место для подробностей.
              <button
                type="button"
                className={`badge badge-hit ${RF_BADGE[probe.verdict] || "info"}`}
                onClick={() => toggleOpen(result.address)}
                aria-expanded={open}
                aria-label={`Детали детекции РФ: ${rfCellText(probe)}`}
                title={rfHint(probe)}
              >
                {rfCellText(probe)}
              </button>
            )
            : (
              <span className="badge info" title="Детекция РФ ещё не запускалась">
                —
              </span>
            )}
          {probe && (rfKindLabel(probe) || rfSourceLabel(probe)) && (
            <span className="muted small rf-source"
                  title={`Детекция РФ: вердикт по худшему замеру — ${
                    [rfKindLabel(probe), rfSourceLabel(probe)].filter(Boolean).join(" ")}`}>
              {"РФ · " + [rfKindLabel(probe), rfSourceLabel(probe)].filter(Boolean).join(" · ")}
            </span>
          )}
          {probeButton(result)}
          {replaceButton(result, warning)}
          <span className="spacer" />
          <span className="node-stat">
            {result.latency_ms != null ? `${Math.round(result.latency_ms)} мс` : "—"}
          </span>
        </div>
        {open && (
          <dl className="node-details">
            <div><dt>Хостинг</dt><dd>{hostLabel(result)}</dd></div>
            <div><dt>Статус</dt><dd>{statusBadge(result.status)}</dd></div>
            <div><dt>Jitter</dt><dd>
              {result.jitter_ms != null ? `${Math.round(result.jitter_ms)} мс` : "—"}
            </dd></div>
            <div><dt>Потери</dt><dd>
              {result.loss_pct != null ? `${result.loss_pct}%` : "—"}
            </dd></div>
            <div className="full"><dt>Локация</dt><dd>{result.remark || "—"}</dd></div>
            <div className="full"><dt>Детекция РФ</dt><dd>{rfDetails(probe)}</dd></div>
            <div><dt>Авторотация</dt><dd>
              {isOn
                ? <span className="badge ok">включена</span>
                : <span className="badge info">выключена</span>}
            </dd></div>
            <div><dt>Стратегия</dt><dd title={strategyHint(strategyFor(result))}>
              {strategyFor(result)
                ? <span className={`badge ${strategyFor(result) === "recreate" ? "warn" : "ok"}`}>
                  {strategyLabel(strategyFor(result))}
                </span>
                : <span className="muted">—</span>}
            </dd></div>
            {result.detail && (
              <div className="full"><dt>Причина</dt><dd>{result.detail}</dd></div>
            )}
          </dl>
        )}
      </article>
    );
  }

  // Насколько свеж замер РФ: бейдж в шапке предупреждает, если он старше
  // получаса (авто-детекция идёт каждые 20 минут) — чтобы не гадать, актуален
  // ли вердикт «1/2», и не гонять прогон «на всякий случай».
  // Берём самое свежее время по адресам: ручной прогон одного адреса не должен
  // выглядеть как «вся подписка проверена только что».
  const probeStamps = Object.values(probes)
    .map((item) => item.checked_at || "")
    .filter(Boolean)
    .sort();
  const probeNewest = probeStamps.length ? probeStamps[probeStamps.length - 1] : probeAt;
  const probeOldest = probeStamps.length ? probeStamps[0] : "";
  const probeAgeMin = probeNewest
    ? Math.max(0, Math.round((Date.now() - new Date(probeNewest).getTime()) / 60000))
    : null;
  const probeStale = probeAgeMin == null || probeAgeMin > 30;
  const probeAgeText = probeAgeMin == null
    ? "замера ещё не было"
    : probeAgeMin < 1 ? "меньше минуты назад" : `${probeAgeMin} мин назад`;
  const probeSpread = probeOldest && probeNewest
    && fmtStamp(probeOldest) !== fmtStamp(probeNewest)
    ? ` · самый старый замер ${fmtStamp(probeOldest)}`
    : "";

  return (
    <div>
      <h1>IP-чекер</h1>
      <p className="subtitle">
        Подписка Marzban → список IP. Один IP — одна строка: транспорты проверяются
        по очереди, выигрывает первый ответивший, поэтому дублей нет.{" "}
        {!link.trim() && (
          <span className="muted">
            Ссылка на подписку задаётся в «Настройках» → IP-чекер.
          </span>
        )}
      </p>

      {error && <div className="alert err">{error}</div>}
      {note && <div className="alert info">{note}</div>}

      {activeRow && (
        <ReplacePanel
          address={activeRow.address}
          host={panelRow?.provider_label
            ? {
              label: hostLabel(panelRow),
              detail: hostDetail(panelRow),
              hint: hostHint(panelRow),
            }
            : null}
          job={activeRow.job}
          steps={activeRow.steps}
          log={activeRow.log}
          tabs={panelTabs}
          onSelect={setActivePanel}
          onHide={() => hidePanel(activeRow.address)}
          onRetry={panelRow ? () => replaceIp(panelRow) : undefined}
          onDrop={activeRow.job ? () => dropPanel(activeRow.address) : undefined}
          dropBusy={dropBusy === activeRow.address}
        />
      )}

      <div className="card">
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Результаты</h2>
          <div className="row" style={{ gap: 8 }}>
            {rows.length > 0 && (() => {
              const on = rows.filter((row) => enabled[row.address] !== false).length;
              return (
                <span
                  className={`badge${on === rows.length ? " ok" : " warn"}`}
                  title="Сколько нод включено свитчем (метка в панели)"
                >
                  вкл {on}/{rows.length}
                </span>
              );
            })()}
            {/* Актуальность детекции РФ: время последнего опроса узлов Москвы и
                СПб + сколько минут назад. Без него непонятно, «1/2» — свежий
                замер или утренний, и прогон запускают зря. */}
            <span
              className={`badge ${probeStale ? "warn" : "info"}`}
              title={probeNewest
                ? `Последняя детекция РФ: ${fmtStamp(probeNewest)} (${probeAgeText})`
                  + ` · адресов с замером: ${Object.keys(probes).length}`
                  + probeSpread
                  + (probeStale ? " · замер устарел, нажмите «РФ»" : "")
                  + " · кнопка «РФ» рядом запускает новый замер"
                : "Детекция РФ ещё не запускалась — нажмите «РФ», чтобы опросить узлы Москвы и СПб"}
            >
              {probeNewest ? `РФ ${fmtStamp(probeNewest)}` : "РФ —"}
            </span>
            <span className="muted small">
              {busy
                ? "проверяю…"
                : [
                    sub ? `обновлено ${fmtTime(sub.fetched_at)}` : "",
                    sub ? `IP ${sub.count}` : "",
                    data.mode ? `режим ${data.mode}` : "",
                  ]
                    .filter(Boolean)
                    .join(" · ")}
            </span>
            <button
              className={`icon-btn with-label${refreshing ? " spin" : ""}`}
              onClick={() => refreshSub(false)}
              disabled={refreshing}
              title="Обновить подписку: перечитать её заново и сверить список адресов"
              aria-label="Обновить подписку"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M3 12a9 9 0 0 1 15.3-6.4L21 8" />
                <path d="M21 3v5h-5" />
                <path d="M21 12a9 9 0 0 1-15.3 6.4L3 16" />
                <path d="M3 21v-5h5" />
              </svg>
              <span className="only-mobile">Обновить</span>
            </button>
            <button
              className={`icon-btn with-label${probing ? " spin" : ""}`}
              onClick={probeAll}
              disabled={probing || !!probingRow || !rows.length}
              title="Детекция РФ: замереть все адреса с узлов в Москве и СПб (Globalping, резерв — check-host)"
              aria-label="Детекция РФ"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" strokeWidth="2" strokeLinecap="round"
                   strokeLinejoin="round">
                <circle cx="12" cy="12" r="9" />
                <path d="M3 12h18" />
                <path d="M12 3c2.5 2.6 3.8 5.6 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3Z" />
              </svg>
              <span className="only-mobile">{probing ? "Смотрю из РФ…" : "РФ"}</span>
            </button>
            <button
              className="icon-btn accent with-label"
              onClick={run}
              disabled={busy || !link.trim()}
              title="Пинг: проверить все адреса подписки сейчас"
              aria-label="Пинг"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                <path d="M13 2 4.5 13.5H11l-1 8.5 8.5-11.5H12l1-8.5Z" />
              </svg>
              <span className="only-mobile">{busy ? "Проверяю…" : "Пинг"}</span>
            </button>
          </div>
        </div>
        {!rows.length && (
          <p className="muted small">
            Проверок ещё не было. Ссылка на подписку задаётся в «Настройках» → IP-чекер.
          </p>
        )}
        {/* Телефон: компактные строки-карточки вместо широкой таблицы. */}
        {rows.length > 0 && (
          <div className="node-list only-phone">
            {rows.map((result) => renderCard(result, rotationWarning(limits, result)))}
          </div>
        )}
        {rows.length > 0 && (
          <div className="table-wrap only-desktop">
            <table>
            <thead>
              <tr>
                <th title="Свитч авторотации: включённая нода меняет IP сама при серии провалов, выключенная — только вручную">
                  Вкл
                </th>
                <th>IP</th>
                <th title="Хостинг определён по спискам серверов провайдеров: Aeza, Hostes, OneDash">
                  Хостинг
                </th>
                <th>Статус</th>
                <th title="Детекция РФ: видно ли адрес с узлов в Москве и Санкт-Петербурге (Globalping + check-host)">
                  РФ
                </th>
                <th>Пинг</th><th>Локация / remark</th>
                <th>Jitter</th><th>Потери</th><th>Причина</th><th>Действия</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((result) => {
                const warning = rotationWarning(limits, result);
                return (
                <tr key={result.address}>
                  <td className="switch-cell" data-label="Вкл">
                    <NodeSwitch
                      checked={enabled[result.address] !== false}
                      onChange={(value) => toggleEnabled(result.address, value)}
                      hint={enabled[result.address] !== false
                        ? "Нода на авторотации: движок сменит IP сам при серии провалов"
                        : "Нода снята с авторотации: IP меняется только вручную"}
                    />
                  </td>
                  <td
                    className="mono"
                    data-label="IP"
                    style={result.status === "ok"
                      ? { color: "var(--ok)", fontWeight: 600 }
                      : undefined}
                    title={`ответил порт ${result.port}${result.protocol ? ` · ${result.protocol}` : ""}`}
                  >
                    <span className="addr">{result.address}</span>
                    {result.resolved_ip && result.resolved_ip !== result.address && (
                      <span className="muted small addr-ip"> · {result.resolved_ip}</span>
                    )}
                  </td>
                  <td data-label="Хостинг" title={hostHint(result)}>
                    {result.provider_label ? (
                      <span className="host-cell">
                        <span className="badge info">{hostLabel(result)}</span>
                        <span className="muted small host-server">{hostDetail(result)}</span>
                        {strategyFor(result) && (
                          <span
                            className="muted small host-strategy"
                            title={strategyHint(strategyFor(result))}
                          >
                            {strategyLabel(strategyFor(result))}
                          </span>
                        )}
                      </span>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td data-label="Статус">
                    {statusBadge(result.status)}
                    {result.verdict && (
                      <span className="badge info" style={{ marginLeft: 6 }}>
                        {VERDICT[result.verdict] || result.verdict}
                      </span>
                    )}
                  </td>
                  <td data-label="РФ" title={rfHint(probes[result.address])}>
                    {rfCell(probes[result.address])}
                  </td>
                  <td data-label="Пинг">
                    {result.latency_ms != null ? `${Math.round(result.latency_ms)} мс` : "—"}
                  </td>
                  <td data-label="Локация">{result.remark || "—"}</td>
                  <td data-label="Jitter">
                    {result.jitter_ms != null ? `${Math.round(result.jitter_ms)} мс` : "—"}
                  </td>
                  <td data-label="Потери">
                    {result.loss_pct != null ? `${result.loss_pct}%` : "—"}
                  </td>
                  <td
                    className={`reason${result.status === "ok" ? " muted" : ""}`}
                    data-label="Причина"
                  >
                    {result.detail || "—"}
                  </td>
                  <td className="actions" data-label="Действия">
                    <div className="row" style={{ gap: 4 }}>
                      {probeButton(result)}
                      {replaceButton(result, warning)}
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
          </div>
        )}
      </div>
    </div>
  );
}
