import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { NotificationItem, NotificationStats } from "../api";
import Diagnostics from "../components/Diagnostics";

type Props = { onUnread?: (count: number) => void };

const KIND_LABEL: Record<string, string> = {
  rotation: "Замена IP",
  block: "Блокировка",
  deploy: "Автонода",
  error: "Ошибка",
  info: "Инфо",
};

const SEVERITY_ICON: Record<string, string> = {
  ok: "✓",
  warn: "!",
  err: "✕",
  info: "i",
};

const FILTERS: { id: string; label: string }[] = [
  { id: "", label: "Все" },
  { id: "rotation", label: "Замены IP" },
  { id: "block", label: "Блокировки" },
  { id: "deploy", label: "Автонода" },
  { id: "error", label: "Ошибки" },
];

function localTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
}

function dayLabel(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Без даты";
  const today = new Date();
  const yesterday = new Date();
  yesterday.setDate(today.getDate() - 1);
  const same = (a: Date, b: Date) => a.toDateString() === b.toDateString();
  if (same(date, today)) return "Сегодня";
  if (same(date, yesterday)) return "Вчера";
  return date.toLocaleDateString("ru-RU", { day: "numeric", month: "long", year: "numeric" });
}

/** Детали события: шаги пайпа, факты и замеры контуров РФ. */
function NoticeDetails({ details }: { details: Record<string, any> }) {
  const steps: any[] = Array.isArray(details.steps) ? details.steps : [];
  const diag = (details.diagnostics || {}) as Record<string, any>;
  const check = (diag.check || {}) as Record<string, any>;
  const contours: { kind: string; ok: number; total: number; locations: string }[] =
    Object.entries((diag.contours || {}) as Record<string, any>).map(([kind, data]) => {
      const item = (data || {}) as Record<string, any>;
      return {
        kind,
        ok: Number(item.ok) || 0,
        total: Number(item.total) || 0,
        locations: String(item.locations || ""),
      };
    });

  const facts: [string, string][] = [];
  const add = (label: string, value: any) => {
    if (value === null || value === undefined || value === "" || typeof value === "object") return;
    facts.push([label, String(value)]);
  };
  add("Причина", details["причина"] || diag.reason);
  add("Старый IP", details.old_ip);
  add("Новый IP", details.new_ip);
  add("Домен", details.domain);
  add("Провалов подряд", diag.fails);
  add("Проверка", check.detail || check.status);
  add("Длительность", details.duration_s ? `${details.duration_s} с` : "");
  add("Детали", details.detail);

  return (
    <div className="notice-details">
      {steps.length > 0 && (
        <ol className="notice-steps">
          {steps.map((step, index) => (
            <li key={`${step.name}-${index}`} className={`notice-step ${step.status || "skip"}`}>
              <span className="notice-step-dot" aria-hidden="true" />
              <span className="notice-step-name">{step.name}</span>
              {step.detail && <span className="notice-step-detail">{step.detail}</span>}
              {step.at && <time className="notice-step-at">{step.at}</time>}
            </li>
          ))}
        </ol>
      )}
      {facts.length > 0 && (
        <dl className="notice-facts">
          {facts.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      )}
      {contours.length > 0 && (
        <div className="notice-contours">
          {contours.map((item) => (
            <span
              key={item.kind}
              className={`contour ${Number(item.ok) >= Number(item.total) ? "ok" : "err"}`}
            >
              {String(item.kind).toUpperCase()} {item.ok}/{item.total}
              {item.locations ? ` · ${item.locations}` : ""}
            </span>
          ))}
        </div>
      )}
      {!steps.length && !facts.length && !contours.length && (
        <p className="muted small" style={{ margin: 0 }}>Дополнительных данных нет.</p>
      )}
    </div>
  );
}

export default function Notifications({ onUnread }: Props) {
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [stats, setStats] = useState<NotificationStats | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [kind, setKind] = useState("");
  const [onlyUnread, setOnlyUnread] = useState(false);
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});

  // Поиск с паузой: не дёргаем API на каждую букву.
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 350);
    return () => window.clearTimeout(timer);
  }, [query]);

  async function load(params: { before?: number; append?: boolean; silent?: boolean } = {}) {
    if (!params.silent) setLoading(true);
    try {
      const data = await api.notifications({
        limit: 60,
        kind,
        unread: onlyUnread,
        q: search,
        before_id: params.before,
      });
      setItems((prev) => (params.append ? [...prev, ...data.items] : data.items));
      setStats(data.stats);
      setHasMore(data.has_more);
      setError("");
      onUnread?.(data.stats.unread);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // Фильтры — единственное, что здесь меняется: load() читает их из замыкания.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, onlyUnread, search]);

  // Тихий опрос: новые события появляются сами, без перезагрузки страницы.
  useEffect(() => {
    const timer = window.setInterval(() => {
      void load({ silent: true });
    }, 30000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, onlyUnread, search]);

  const groups = useMemo(() => {
    const map = new Map<string, NotificationItem[]>();
    for (const item of items) {
      const key = (item.created_at || "").slice(0, 10) || "unknown";
      const list = map.get(key) || [];
      list.push(item);
      map.set(key, list);
    }
    return [...map.values()].map((list) => ({
      label: dayLabel(list[0].created_at),
      items: list,
    }));
  }, [items]);

  async function markAll() {
    setBusy("read-all");
    try {
      await api.notificationsRead();
      await load({ silent: true });
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  async function markOne(item: NotificationItem) {
    if (item.read) return;
    setItems((prev) => prev.map((row) => (row.id === item.id ? { ...row, read: true } : row)));
    try {
      await api.notificationRead(item.id);
      onUnread?.(Math.max(0, (stats?.unread ?? 1) - 1));
    } catch {
      // Тихо: при следующем опросе состояние придёт с сервера.
    }
  }

  async function removeOne(item: NotificationItem) {
    setItems((prev) => prev.filter((row) => row.id !== item.id));
    try {
      await api.notificationDelete(item.id);
      await load({ silent: true });
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function clearAll() {
    if (!window.confirm("Удалить все уведомления? Журналы ротаций и логи останутся.")) return;
    setBusy("clear");
    try {
      await api.notificationsClear();
      await load({ silent: true });
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  const unread = stats?.unread ?? 0;

  return (
    <div className="notif-page">
      <header className="notif-head">
        <div>
          <h1>Уведомления</h1>
          <p className="subtitle">
            Что случилось с нодами: замены IP с причиной, блокировки, ошибки
            развёртывания. События пишет панель — читать <code>docker logs</code> не нужно.
          </p>
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <button className="btn ghost sm" onClick={() => load()} disabled={loading}>
            {loading ? "Обновляю…" : "Обновить"}
          </button>
          <button className="btn sm" onClick={markAll} disabled={busy === "read-all" || !unread}>
            {busy === "read-all" ? "…" : "Прочитать все"}
          </button>
          <button className="btn ghost sm" onClick={clearAll} disabled={busy === "clear" || !items.length}>
            {busy === "clear" ? "…" : "Очистить"}
          </button>
        </div>
      </header>

      <div className="notif-stats">
        <div className="stat-card">
          <span className="stat-label">Непрочитано</span>
          <b className={unread ? "accent" : ""}>{unread}</b>
        </div>
        <div className="stat-card">
          <span className="stat-label">За сутки</span>
          <b>{stats?.day_total ?? 0}</b>
        </div>
        <div className="stat-card">
          <span className="stat-label">Замен IP</span>
          <b>{stats?.day_rotations ?? 0}</b>
        </div>
        <div className="stat-card">
          <span className="stat-label">Блокировок</span>
          <b className={stats?.day_blocks ? "warn" : ""}>{stats?.day_blocks ?? 0}</b>
        </div>
        <div className="stat-card">
          <span className="stat-label">Ошибок</span>
          <b className={stats?.day_errors ? "err" : ""}>{stats?.day_errors ?? 0}</b>
        </div>
      </div>

      <div className="notif-toolbar">
        <div className="chip-row">
          {FILTERS.map((filter) => (
            <button
              key={filter.id || "all"}
              className={`chip ${kind === filter.id ? "active" : ""}`}
              onClick={() => setKind(filter.id)}
            >
              {filter.label}
            </button>
          ))}
          <button
            className={`chip ${onlyUnread ? "active" : ""}`}
            onClick={() => setOnlyUnread((value) => !value)}
          >
            Только непрочитанные
          </button>
        </div>
        <label className="search">
          <span aria-hidden="true">⌕</span>
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="IP, провайдер, текст…"
          />
        </label>
      </div>

      {error && <div className="alert err">{error}</div>}

      {loading && !items.length && <p className="muted">Загрузка…</p>}

      {!loading && !items.length && (
        <div className="empty-state">
          <span className="empty-icon" aria-hidden="true">🔔</span>
          <h2>{search || kind || onlyUnread ? "Ничего не найдено" : "Пока тихо"}</h2>
          <p className="muted">
            {search || kind || onlyUnread
              ? "Сбросьте фильтры или измените запрос."
              : "Здесь появятся замены IP с причиной, блокировки и ошибки развёртывания."}
          </p>
        </div>
      )}

      {groups.map((group) => (
        <section className="notif-day" key={group.label}>
          <h2 className="notif-day-label">{group.label}</h2>
          <div className="feed">
            {group.items.map((item) => {
              const open = !!expanded[item.id];
              const detailsAvailable = Object.keys(item.details || {}).length > 0;
              return (
                <article
                  key={item.id}
                  className={`notice sev-${item.severity}${item.read ? "" : " unread"}`}
                >
                  <span className={`notice-icon sev-${item.severity}`} aria-hidden="true">
                    {SEVERITY_ICON[item.severity] || "•"}
                  </span>
                  <div className="notice-main">
                    <div className="notice-head">
                      <h3>{item.title}</h3>
                      <time dateTime={item.created_at}>{localTime(item.created_at)}</time>
                    </div>
                    {item.body && <p className="notice-text">{item.body}</p>}
                    <div className="notice-tags">
                      <span className={`chip kind kind-${item.kind}`}>
                        {KIND_LABEL[item.kind] || item.kind}
                      </span>
                      {item.address && <span className="chip mono">{item.address}</span>}
                      {item.provider && (
                        <span className="chip">
                          {item.provider}
                          {item.provider_server_id ? ` #${item.provider_server_id}` : ""}
                        </span>
                      )}
                      {!item.read && <span className="chip unread-chip">новое</span>}
                    </div>
                    {detailsAvailable && (
                      <button
                        className="notice-toggle"
                        onClick={() =>
                          setExpanded((prev) => ({ ...prev, [item.id]: !prev[item.id] }))
                        }
                        aria-expanded={open}
                      >
                        {open ? "Скрыть детали" : "Детали"}
                        <span className={`chevron${open ? " open" : ""}`} aria-hidden="true">
                          ⌄
                        </span>
                      </button>
                    )}
                    {open && <NoticeDetails details={item.details} />}
                  </div>
                  <div className="notice-actions">
                    {!item.read && (
                      <button
                        className="icon-btn sm"
                        title="Отметить прочитанным"
                        onClick={() => markOne(item)}
                      >
                        ✓
                      </button>
                    )}
                    <button
                      className="icon-btn sm"
                      title="Удалить"
                      onClick={() => removeOne(item)}
                    >
                      ✕
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      ))}

      {hasMore && (
        <div className="notif-more">
          <button
            className="btn ghost"
            onClick={() => load({ before: items[items.length - 1]?.id, append: true })}
          >
            Показать более ранние
          </button>
        </div>
      )}

      <details className="fold diag-fold">
        <summary>
          <span>Диагностика и журнал ротации</span>
          <span className="fold-hint">блокировки, ремонт хостов, история операций</span>
        </summary>
        <div className="fold-body">
          <Diagnostics />
        </div>
      </details>
    </div>
  );
}
