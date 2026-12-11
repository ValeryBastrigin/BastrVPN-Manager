import { useEffect, useMemo, useRef, useState } from "react";
import type { ReplaceJob, ReplaceStep } from "../api";

/**
 * Панель «Замена IP»: ступенчатый прогресс пайпа плюс живой журнал.
 *
 * Бэкенд отмечает шаг только когда он уже выполнен (services/replace.py →
 * mark()). Поэтому между отметками UI выглядел бы подвисшим: список плана
 * нужен, чтобы показать «сейчас идёт» и «сколько ещё осталось».
 */
const PLAN = [
  "адрес", "нода", "Marzban", "домен", "смена IP",
  "DNS", "DNS-проверка", "Marzban", "проверка туннеля", "итог",
];

// Aeza: у существующей машины IP не меняют — её удаляют и заказывают новую.
// План другой: конфигурация → цена → удаление → заказ → деплой ноды.
const RECREATE_PLAN = [
  "адрес", "нода", "Marzban", "домен", "конфигурация", "цена",
  "удаление машины", "заказ новой", "новый адрес", "установка ноды",
  "DNS", "DNS-проверка", "хосты Marzban", "проверка туннеля", "итог",
];

// Пробный прогон останавливается на «смене IP»: остальные этапы не наступят
// никогда, показывать их серым — только пугать.
const DRY_PLAN = [...PLAN.slice(0, PLAN.indexOf("смена IP") + 1), "итог"];

type State = "done" | "active" | "pending";

type Stage = {
  key: string;
  name: string;
  state: State;
  // Для выполненных — статус шага (ok/warn/skip/error), для «в работе» — pending.
  status: ReplaceStep["status"] | "pending";
  detail: string;
  at: string;
};

const ICON: Record<string, string> = { ok: "✓", warn: "!", skip: "–", error: "✗" };

function buildStages(steps: ReplaceStep[], job: ReplaceJob | null): Stage[] {
  const plan = job?.dry_run
    ? DRY_PLAN
    : job?.strategy === "recreate" ? RECREATE_PLAN : PLAN;
  const slots: (ReplaceStep | null)[] = plan.map(() => null);
  const extras: { at: number; step: ReplaceStep }[] = [];

  // Последовательное сопоставление: в плане «Marzban» встречается дважды,
  // поэтому каждый факт ищет первый свободный слот начиная с курсора.
  let cursor = 0;
  for (const step of steps) {
    let found = -1;
    for (let i = cursor; i < plan.length; i += 1) {
      if (plan[i] === step.name) {
        found = i;
        break;
      }
    }
    if (found < 0) extras.push({ at: cursor, step });
    else {
      slots[found] = step;
      cursor = found + 1;
    }
  }

  const live = !job || job.status === "pending" || job.status === "running"
    || job.status === "interrupted";
  const stages: Stage[] = [];
  let extra = 0;
  const drain = (limit: number) => {
    while (extra < extras.length && extras[extra].at <= limit) {
      const step = extras[extra].step;
      stages.push({
        key: `extra-${extra}-${step.at}`, name: step.name, state: "done",
        status: step.status, detail: step.detail, at: step.at,
      });
      extra += 1;
    }
  };

  let active = false;
  plan.forEach((name, index) => {
    drain(index);
    const step = slots[index];
    if (step) {
      stages.push({
        key: `slot-${index}-${step.at}`, name, state: "done",
        status: step.status, detail: step.detail, at: step.at,
      });
      return;
    }
    // Текущий этап: пока задача идёт, показываем его сразу — со спиннером.
    const isActive = live && !active;
    if (isActive) active = true;
    stages.push({
      key: `slot-${index}`, name,
      state: isActive ? "active" : "pending",
      status: "pending", detail: "", at: "",
    });
  });
  drain(plan.length);

  // Задача завершилась: «хвост» из несбывшихся этапов обрезаем, иначе выглядит,
  // будто пайп всё ещё чего-то ждёт.
  if (!live) {
    const cut = stages.findIndex((stage) => stage.state === "pending");
    if (cut >= 0) stages.length = cut;
  }
  return stages;
}

function tone(stage: Stage): string {
  if (stage.state === "active") return "running";
  if (stage.state === "pending") return "pending";
  return stage.status;
}

function logTone(line: string): string {
  if (/\]\s*✓/.test(line)) return "ok";
  if (/\]\s*✗/.test(line)) return "err";
  if (/\]\s*!/.test(line)) return "warn";
  if (/\]\s*–/.test(line)) return "dim";
  return "";
}

function duration(job: ReplaceJob | null): string {
  if (!job) return "";
  const end = job.finished_at ?? Date.now() / 1000;
  const seconds = Math.max(0, Math.round(end - job.started_at));
  return seconds >= 60 ? `${Math.floor(seconds / 60)} мин ${seconds % 60} с` : `${seconds} с`;
}

type Props = {
  address: string;
  host: { label: string; detail: string; hint: string } | null;
  job: ReplaceJob | null;
  steps: ReplaceStep[];
  log: string[];
  // Параллельные замены живут вкладками: у каждой ноды свой пайп и свой журнал.
  tabs?: { address: string; state: "running" | "done" | "error" }[];
  onSelect?: (address: string) => void;
  onHide: () => void;
  onRetry?: () => void;
  // «Снять»: завершённую задачу убрать из журнала, идущую — отменить.
  onDrop?: () => void;
  dropBusy?: boolean;
};

// Вкладка — это адрес ноды; длинный домен в узкой карточке не помещается.
function tabLabel(address: string): string {
  return address.replace(/\.bastrvpn\.site$/, "");
}

export default function ReplacePanel({ address, host, job, steps, log, tabs, onSelect,
                                      onHide, onRetry, onDrop, dropBusy }: Props) {
  const stages = useMemo(() => buildStages(steps, job), [steps, job]);
  const done = stages.filter((stage) => stage.state === "done").length;
  const percent = stages.length ? Math.round((done / stages.length) * 100) : 0;
  const state = !job || job.status === "pending" || job.status === "running"
    || job.status === "interrupted" ? "running" : job.status;
  const label = !job ? "запускаю…"
    : job.status === "pending" ? "в очереди"
    : job.status === "running" ? `идёт${job.step ? ` · ${job.step}` : ""}`
    : job.status === "interrupted" ? "продолжаю после рестарта панели…"
    : job.status === "done" ? "готово" : "остановлено";
  const [copied, setCopied] = useState(false);

  // Журнал держим хвостом, но с запасом — оператор видит контекст ошибки.
  const tail = useMemo(() => log.slice(-24), [log]);
  const logRef = useRef<HTMLPreElement | null>(null);
  useEffect(() => {
    const node = logRef.current;
    // Автопрокрутка, только если оператор не отлистал вверх сам.
    if (node && node.scrollHeight - node.scrollTop - node.clientHeight < 80) {
      node.scrollTop = node.scrollHeight;
    }
  }, [tail.length]);

  async function copyLog() {
    try {
      await navigator.clipboard.writeText(log.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // буфер обмена запрещён (http, права) — журнал всё равно виден на экране
    }
  }

  return (
    <div className={`card pipe-card ${state}`}>
      <div className="card-head">
        <h2 style={{ margin: 0 }}>
          {job?.reason?.source === "auto"
            ? (job?.strategy === "recreate"
              ? "Авторотация · пересоздание"
              : "Авторотация · смена IP")
            : (job?.strategy === "recreate" ? "Пересоздание машины" : "Замена IP")}
          {" · "}
          <span className="mono">{address}</span>
        </h2>
        <span className={`pipe-state ${state}`}>
          <span className="pipe-dot" aria-hidden />
          {label}
          {job && (job.status === "running" || job.status === "done") && (
            <span className="muted small"> · {duration(job)}</span>
          )}
        </span>
      </div>

      {tabs && tabs.length > 1 && (
        <div className="pipe-tabs" role="tablist" aria-label="Идущие замены">
          {tabs.map((tab) => (
            <button
              key={tab.address}
              role="tab"
              type="button"
              aria-selected={tab.address === address}
              className={`pipe-tab ${tab.state}${tab.address === address ? " active" : ""}`}
              onClick={() => onSelect?.(tab.address)}
              title={tab.address}
            >
              <span className="pipe-tab-dot" aria-hidden />
              <span className="mono">{tabLabel(tab.address)}</span>
            </button>
          ))}
        </div>
      )}

      {host?.label && (
        <p className="muted small" style={{ margin: "0 0 12px" }} title={host.hint}>
          Хостинг: <b>{host.label}</b>{host.detail ? ` · ${host.detail}` : ""}
        </p>
      )}

      <div
        className={`pipe-bar ${state}`}
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        aria-label="Этапы замены IP"
      >
        <span className="pipe-bar-fill" style={{ width: `${percent}%` }} />
      </div>
      <div className="pipe-meta">
        <span className="muted small">{done} из {stages.length} этапов · {percent}%</span>
        {job?.reason?.source === "auto" && (
          <span className="badge info"
            title="Запущено детекцией блокировки: свитч ноды включён, цикл полный — до установки ноды и записи в Cloudflare">
            авто
          </span>
        )}
        {job?.reason?.source === "manual" && (
          <span className="badge" title="Запущено кнопкой «Заменить»">по кнопке</span>
        )}
        {job?.dry_run && <span className="badge info">пробный прогон</span>}
        {job && job.new_ip && job.new_ip !== job.old_ip && (
          <span className="mono small">
            {job.old_ip} <span className="muted">→</span> {job.new_ip}
          </span>
        )}
      </div>

      <ol className="pipe">
        {stages.map((stage) => {
          const kind = tone(stage);
          return (
            <li key={stage.key} className={`pipe-item ${kind}`}>
              <span className="pipe-marker" aria-hidden>
                {stage.state === "active" ? <span className="pipe-spin" />
                  : stage.state === "pending" ? null
                  : ICON[stage.status] || "•"}
              </span>
              <span className="pipe-body">
                <span className="pipe-line">
                  <span className="pipe-name">{stage.name}</span>
                  {stage.at && <span className="pipe-time">{stage.at}</span>}
                </span>
                {stage.detail && <span className="pipe-detail">{stage.detail}</span>}
              </span>
            </li>
          );
        })}
      </ol>

      {job?.status === "error" && job.message && (
        <div className="alert err" style={{ margin: "12px 0 0" }}>{job.message}</div>
      )}
      {job?.status === "done" && job.message && (
        <div className="alert info" style={{ margin: "12px 0 0" }}>{job.message}</div>
      )}

      {tail.length > 0 && (
        <div className="log-box">
          <div className="log-head">
            <span className="muted small">журнал · {log.length} строк</span>
            <button className="btn ghost sm" onClick={copyLog}>
              {copied ? "скопировано" : "копировать"}
            </button>
          </div>
          <pre className="console short" ref={logRef}>
            {tail.map((line, index) => (
              <span key={`${index}-${line.slice(0, 40)}`} className={`log-line ${logTone(line)}`}>
                {line}
              </span>
            ))}
          </pre>
        </div>
      )}

      <div className="row" style={{ marginTop: 12 }}>
        <button className="btn ghost sm" onClick={onHide}>Скрыть</button>
        {onDrop && (
          <button className="btn ghost sm" onClick={onDrop} disabled={dropBusy}
            title={state === "running"
              ? "Остановить замену перед следующим необратимым шагом"
              : "Убрать задачу из журнала — карточка больше не вернётся"}>
            {dropBusy ? "снимаю…" : state === "running" ? "Отменить" : "Снять"}
          </button>
        )}
        {job?.status === "error" && onRetry && (
          <button className="btn sm" onClick={onRetry}>Повторить</button>
        )}
      </div>
    </div>
  );
}
