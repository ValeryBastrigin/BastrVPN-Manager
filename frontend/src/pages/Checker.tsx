import { useEffect, useState } from "react";
import { api, type ReplaceJob, type ReplaceStep, type RotationLimits } from "../api";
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
  disabled: "второй уровень выключен",
};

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

function needsRecreate(result: Result) {
  return RECREATE_PROVIDERS.includes(result.provider || "") && !result.provider_approx;
}

// Текст подтверждения кнопки «Заменить»: сценарий зависит от того, умеет ли
// хостер менять адрес живой машины.
function replaceConfirmText(result: Result, target: string) {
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

// Те же правила, что проверяет backend перед сменой IP (rotation._guard).
// Считаем их заранее: иначе кнопка «Заменить» доходит до пятого шага пайпа и
// падает на «лимит исчерпан», хотя это было известно ещё до старта.
function rotationBlock(limits: RotationLimits | null, result: Result): string {
  // Пересоздание машины не тратит лимит смен IP, а cooldown считается по IP
  // сервера, который к моменту замены будет уже другим — блокировать нельзя.
  if (!limits || needsRecreate(result)) return "";
  const key = result.provider && result.provider_server_id
    ? `${result.provider}:${result.provider_server_id}`
    : "";
  const until = key ? limits.servers?.[key]?.until : "";
  if (until) {
    return `сервер ротировали меньше ${limits.cooldown_hours} ч назад — cooldown до ${fmtTime(until)}`;
  }
  if (limits.exhausted) {
    return `дневной лимит ротаций исчерпан (${limits.used_today}/${limits.daily_limit}) — `
      + "поднять в «Настройки → Авторотация»";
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
  // Предполётные ограничения: дневной лимит и cooldown по серверам.
  const [limits, setLimits] = useState<RotationLimits | null>(null);

  useEffect(() => {
    void init();
  }, []);

  async function init() {
    void loadLimits();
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
      // Вкладку перезагрузили — подхватываем все активные замены и все
      // прерванные: пайпы живут на сервере, и их может быть несколько.
      const live = jobs.filter((job) => job.status === "running" || job.status === "pending");
      const lost = jobs.filter((job) => job.status === "error"
        && job.message.includes("перезапускалась"));
      const restore = [...live, ...lost].slice(0, 6);
      if (restore.length) {
        setPanels(restore.map((job) => ({
          address: job.address, job, steps: job.steps, log: [],
        })));
        const first = restore[0];
        setActivePanel(first.address);
        setNote(live.length
          ? `Замен в работе: ${live.length} — ${live.map((job) => job.address).join(", ")}`
          : `Замена ${first.address} прервана перезапуском панели: `
            + `${first.old_ip || "?"} → ${first.new_ip || "новый IP не подтверждён"}`);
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

  async function saveLink() {
    try {
      await api.saveSettings({ sub_link: link.trim() });
      setNote("Ссылка сохранена — по ней работает автопинг.");
      if (link.trim()) await refreshSub(true, link.trim());
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function run() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      if (link.trim()) {
        await api.saveSettings({ sub_link: link.trim() });
      }
      const res = await api.runChecks();
      setData(res as any);
      setNote(
        res.mode === "tunnel"
          ? "Проверено через реальный туннель (xray)."
          : "Режим TCP: xray не найден — проверка прямая, менее точная."
      );
      void refreshSub(true);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function reputation(result: Result) {
    setNote("Спрашиваю NeuroCat (лимит ~5 проверок в час)…");
    try {
      const res: any = await api.reputation(result.address, result.port);
      setNote(`NeuroCat: ${VERDICT[res.verdict] || res.verdict} — ${res.detail || ""}`);
    } catch (err: any) {
      setNote(`NeuroCat: ${err.message}`);
    }
  }

  async function mark(result: Result, verdict: string) {
    try {
      await api.mark(result.address, verdict, "из панели");
      const res = await api.checkResults();
      setData(res as any);
    } catch (err: any) {
      setError(err.message);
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
    const block = rotationBlock(snapshot, result);
    if (block) {
      setNote("");
      setError(`Замена ${target} не запущена: ${block}.`);
      return;
    }
    const agreed = window.confirm(replaceConfirmText(result, target));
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

  return (
    <div>
      <h1>IP-чекер</h1>
      <p className="subtitle">
        Подписка Marzban → список IP. Один IP — одна строка: транспорты проверяются
        по очереди, выигрывает первый ответивший, поэтому дублей нет.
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
        />
      )}

      <div className="card">
        <div className="field">
          <label>Ссылка на подписку</label>
          <input
            placeholder="https://panel.example.com/sub/TOKEN"
            value={link}
            onChange={(e) => setLink(e.target.value)}
          />
          <span className="help">Подписка парсится на бэкенде; сами конфиги в лог не пишутся.</span>
        </div>
        <div className="row" style={{ marginTop: 14 }}>
          <button className="btn" onClick={saveLink} disabled={!link.trim()}>Сохранить ссылку</button>
          <span className="spacer" />
          <span className="muted small">проверка и обновление — кнопками в шапке «Результатов»</span>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Результаты</h2>
          <div className="row" style={{ gap: 8 }}>
            {limits && limits.daily_limit > 0 && (
              <span
                className={`badge ${limits.exhausted ? "err" : "info"}`}
                title={limits.exhausted
                  ? "Дневной лимит ротаций исчерпан — «Заменить» заблокировано до завтра"
                  : "Сколько замен IP осталось на сегодня"}
              >
                замены {limits.used_today}/{limits.daily_limit}
              </span>
            )}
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
        {!rows.length && <p className="muted small">Проверок ещё не было.</p>}
        {rows.length > 0 && (
          <div className="table-wrap">
            <table>
            <thead>
              <tr>
                <th>IP</th>
                <th title="Хостинг определён по спискам серверов провайдеров: Aeza, Hostes, OneDash">
                  Хостинг
                </th>
                <th>Статус</th><th>Пинг</th><th>Локация / remark</th>
                <th>Jitter</th><th>Потери</th><th>Причина</th><th>Действия</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((result) => {
                const block = rotationBlock(limits, result);
                return (
                <tr key={result.address}>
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
                      <button
                        className="icon-btn"
                        onClick={() => reputation(result)}
                        title="NeuroCat: проверить репутацию IP"
                        aria-label="NeuroCat"
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none"
                             stroke="currentColor" strokeWidth="2" strokeLinecap="round"
                             strokeLinejoin="round">
                          <path d="M4.2 4.2 6 8.3" />
                          <path d="M19.8 4.2 18 8.3" />
                          <path d="M5.5 8.3a6.5 6.5 0 0 0 13 0" />
                          <circle cx="9.5" cy="11.6" r=".9" fill="currentColor" stroke="none" />
                          <circle cx="14.5" cy="11.6" r=".9" fill="currentColor" stroke="none" />
                        </svg>
                      </button>
                      <button
                        className="btn ghost sm"
                        onClick={() => replaceIp(result)}
                        disabled={!!block || rowBusy(result.address)}
                        title={block
                          ? `Заменить пока нельзя: ${block}`
                          : needsRecreate(result)
                            ? `${result.provider_label || result.provider}: удалить машину и `
                              + "заказать новую с чистым IP, развернуть ноду "
                              + "(платно, 10–25 минут)"
                            : "Заменить IP: провайдер → DNS → Marzban → проверка туннеля"}
                      >
                        {rowBusy(result.address) ? "Меняю…" : "Заменить"}
                      </button>
                      <button className="btn ghost sm" onClick={() => mark(result, "blocked_by_rkn")}>
                        блок
                      </button>
                      <button className="btn ghost sm" onClick={() => mark(result, "ok")}>
                        ок
                      </button>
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
