import { useEffect, useState } from "react";
import { api, RotationStatsPayload } from "../api";

/**
 * Диагностика ротации: что «сгорело» по чекеру и чем это лечится, плюс журнал
 * прошлых операций. Раньше это была страница «Авторотация»; теперь она живёт
 * внутри «Уведомлений» — лента отвечает на «что случилось», а этот блок на
 * «что делать прямо сейчас».
 */
export default function Diagnostics() {
  const [blocked, setBlocked] = useState<{
    threshold: number; auto: boolean; hosts_sync: boolean; items: any[];
  } | null>(null);
  const [logs, setLogs] = useState<any[]>([]);
  // Статистика авторотации: что движок делал 30 дней и сколько раз не тронул
  // ноду из-за белых списков/выключенного свитча.
  const [stats, setStats] = useState<RotationStatsPayload | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    void loadBlocked();
    void loadLogs();
    void loadStats();
  }, []);

  async function loadBlocked() {
    try {
      setBlocked(await api.blockedIps());
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function loadLogs() {
    try {
      const res = await api.rotationLogs();
      setLogs(res.logs);
    } catch {
      setLogs([]);
    }
  }

  async function loadStats() {
    try {
      setStats(await api.rotationStats(30));
    } catch {
      setStats(null);
    }
  }

  // Контрольный замер: проверяем эталон с узлов РФ вручную — так видно,
  // действительно ли «белые списки», или нода одна выпала.
  async function runCanary() {
    setBusy("canary");
    setError("");
    setNote("");
    try {
      const { canary } = await api.rotationCanary();
      setNote(
        canary.status === "ok"
          ? `Эталон ${canary.target} доступен из РФ (${canary.ok}/${canary.total}) — `
            + "сеть жива, падение адреса это действительно нода."
          : `Эталон ${canary.target} не отвечает (${canary.ok}/${canary.total})${
            canary.locations ? ` · ${canary.locations}` : ""
          } — похоже на белые списки: ротация не поможет.`
      );
      await loadStats();
    } catch (err: any) {
      setError(`Контрольный замер: ${err.message}`);
    } finally {
      setBusy("");
    }
  }

  async function bindIp(address: string) {
    setBusy(`bind:${address}`);
    setError("");
    setNote("");
    try {
      const res = await api.bindNode(address);
      if (res.bound.length) {
        const item = res.bound[0];
        setNote(`${address} привязан к ${item.provider} #${item.provider_server_id} — можно менять IP`);
        await loadBlocked();
      } else {
        setNote(`${address} не найден ни у одного провайдера с API-ключом.`);
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  async function repairHosts() {
    setBusy("hosts");
    setError("");
    setNote("");
    try {
      const res = await api.repairHosts();
      const pairs = Object.entries(res.pairs || {})
        .map(([oldIp, newIp]) => `${oldIp} → ${newIp}`)
        .join(", ");
      setNote(
        res.updated.length
          ? `Хосты обновлены: ${res.updated.join(", ")} (${pairs})`
          : "Нечего исправлять: хосты уже смотрят на актуальные IP."
      );
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  async function linkMarzban() {
    setBusy("marzban");
    setError("");
    setNote("");
    try {
      const res = await api.bindMarzban();
      if (res.error) {
        setError(`Marzban: ${res.error}`);
        return;
      }
      setNote(
        res.linked.length
          ? `Сопоставлено нод: ${res.linked.length} — ` +
            res.linked
              .map((item) => `${item.ip} → #${item.marzban_node_id} (${item.marzban_name})`)
              .join(", ")
          : `Совпадений нет: в Marzban ${res.nodes} нод(ы), ни одна не совпала по IP.`
      );
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  async function replace(address: string) {
    if (!window.confirm(`Заменить IP для ${address}? Провайдер спишет деньги.`)) return;
    setBusy(`replace:${address}`);
    setError("");
    setNote("");
    try {
      const res = await api.replaceIp(address);
      setNote(`Замена запущена: задача ${res.job.id.slice(0, 8)} — прогресс в «IP-чекере».`);
      await loadBlocked();
      await loadLogs();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="diag">
      {error && <div className="alert err">{error}</div>}
      {note && <div className="alert info">{note}</div>}

      <div className="card">
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Авторотация: статистика</h2>
          <div className="row wrap" style={{ gap: 8 }}>
            <span className="muted small">
              {stats
                ? [
                    stats.policy.auto ? "авторежим включён" : "только предупреждения",
                    `порог ${stats.policy.threshold} прогонов`,
                    `РФ ${stats.policy.rf_threshold}`,
                  ].join(" · ")
                : "нет данных"}
            </span>
            <button className="btn ghost sm" onClick={loadStats}>Обновить</button>
            <button
              className="btn ghost sm"
              onClick={runCanary}
              disabled={busy === "canary"}
              title="Проверить эталон (1.1.1.1:443) с узлов РФ: жив ли канал вообще"
            >
              {busy === "canary" ? "…" : "Контрольный замер"}
            </button>
          </div>
        </div>
        {!stats && (
          <p className="muted small">
            Статистика появится после первого прогона проверок с включённой
            авторотацией.
          </p>
        )}
        {stats && (
          <div className="stat-grid">
            <div className="stat">
              <span className="stat-value">{stats.stats.totals.rotated}</span>
              <span className="stat-label">ротаций за {stats.stats.days} дн.</span>
            </div>
            <div className="stat">
              <span className="stat-value">{stats.stats.totals.skipped}</span>
              <span className="stat-label">пропущено (нода не тронута)</span>
            </div>
            <div className="stat">
              <span className="stat-value">{stats.stats.totals.whitelist_skips}</span>
              <span className="stat-label">из них белые списки / глушение</span>
            </div>
            <div className="stat">
              <span className="stat-value">
                {stats.stats.totals.avg_rotation_ms
                  ? `${Math.round(stats.stats.totals.avg_rotation_ms / 1000)} с`
                  : "—"}
              </span>
              <span className="stat-label">средняя ротация</span>
            </div>
            <div className="stat">
              <span className="stat-value">{stats.stats.totals.errors}</span>
              <span className="stat-label">ошибок (лимит/cooldown/API)</span>
            </div>
          </div>
        )}
        {stats?.canary && (
          <p className="muted small canary-line">
            Контрольный замер {stats.canary.target}:{" "}
            <span className={`badge ${
              stats.canary.status === "ok" ? "ok"
                : stats.canary.status === "down" ? "err" : "info"
            }`}>
              {stats.canary.status === "ok"
                ? `${stats.canary.ok}/${stats.canary.total} — сеть жива`
                : stats.canary.status === "down"
                  ? `${stats.canary.ok}/${stats.canary.total} — глушат сеть (белые списки)`
                  : "нет данных"}
            </span>{" "}
            {(stats.canary.checked_at || "").replace("T", " ").slice(0, 19)}
            {stats.canary.locations ? ` · ${stats.canary.locations}` : ""}
          </p>
        )}
        {!!Object.keys(stats?.stats.by_reason || {}).length && (
          <p className="muted small" style={{ marginTop: 6 }}>
            Решения:{" "}
            {Object.entries(stats!.stats.by_reason)
              .slice(0, 5)
              .map(([code, count]) => `${stats!.stats.reasons[code] || code} — ${count}`)
              .join(" · ")}
          </p>
        )}
        {!!stats?.stats.recent.length && (
          <details className="fold">
            <summary>
              <span className="fold-title">Последние решения движка</span>
              <span className="fold-hint">{stats.stats.recent.length}</span>
            </summary>
            <div className="fold-body">
              <table>
                <thead>
                  <tr>
                    <th>Когда</th><th>Адрес</th><th>Триггер</th><th>Стратегия</th>
                    <th>Итог</th><th>Причина</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.stats.recent.map((row) => (
                    <tr key={row.id}>
                      <td className="small" data-label="Когда">
                        {row.created_at.replace("T", " ").slice(0, 19)}
                      </td>
                      <td className="mono small" data-label="Адрес">{row.address}</td>
                      <td className="small" data-label="Триггер">
                        {row.trigger === "rf" ? "РФ" : row.trigger === "manual" ? "вручную" : "чекер"}
                      </td>
                      <td className="small" data-label="Стратегия">{row.strategy || "—"}</td>
                      <td data-label="Итог">
                        <span className={`badge ${
                          row.status === "rotated" ? "ok"
                            : row.status === "error" ? "err" : "warn"
                        }`}>
                          {row.status === "rotated" ? "ротация"
                            : row.status === "error" ? "ошибка" : "пропуск"}
                        </span>
                      </td>
                      <td className="reason small" data-label="Причина">
                        {stats.stats.reasons[row.reason] || row.reason || row.detail || "—"}
                        {row.canary === "down" ? " · белые списки" : ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Блокировки по чекеру</h2>
          <div className="row wrap" style={{ gap: 8 }}>
            <span className="muted small">
              {blocked
                ? [
                    `порог ${blocked.threshold} прогонов`,
                    blocked.auto ? "авторежим включён" : "ждёт подтверждения",
                    blocked.hosts_sync ? "" : "хосты не синхронизируются",
                  ].filter(Boolean).join(" · ")
                : "нет данных"}
            </span>
            <button className="btn ghost sm" onClick={loadBlocked}>Обновить</button>
            <button className="btn ghost sm" onClick={repairHosts} disabled={busy === "hosts"}
                    title="Перевесить хосты Marzban, застрявшие на старых IP">
              {busy === "hosts" ? "…" : "Починить хосты"}
            </button>
            <button className="btn ghost sm" onClick={linkMarzban} disabled={busy === "marzban"}
                    title="Сопоставить ноды «Автоноды» с нодами Marzban по IP">
              {busy === "marzban" ? "…" : "Сопоставить с Marzban"}
            </button>
          </div>
        </div>
        {!blocked?.items.length && (
          <p className="muted small">
            Нет IP, падающих {blocked?.threshold ?? 3} прогона подряд. Порог меняется
            в «Настройках» → «IP-чекер» → «Порог провалов подряд до ротации».
          </p>
        )}
        {!!blocked?.items.length && (
          <table>
            <thead>
              <tr>
                <th>IP</th><th>Провалов</th><th>Нода</th><th>Причина</th><th>Действия</th>
              </tr>
            </thead>
            <tbody>
              {blocked.items.map((item) => (
                <tr key={item.address}>
                  <td className="mono" data-label="IP" style={{ color: "var(--err)", fontWeight: 600 }}>
                    {item.address}
                  </td>
                  <td data-label="Провалов">{item.fails}</td>
                  <td className="small" data-label="Нода">
                    {item.node_name || "—"}
                    {item.provider ? ` · ${item.provider} #${item.provider_server_id}` : ""}
                    {item.strategy ? ` · ${item.strategy}` : ""}
                    {item.auto_rotation === false && (
                      <span className="badge info" style={{ marginLeft: 6 }}>
                        снята с авторотации
                      </span>
                    )}
                  </td>
                  <td className="reason" data-label="Причина">{item.detail || "—"}</td>
                  <td className="actions" data-label="Действия">
                    {item.rotatable ? (
                      <button
                        className="btn danger sm"
                        onClick={() => replace(item.address)}
                        disabled={busy.startsWith("replace:")}
                        title="Сменить IP у провайдера и перевесить хосты Marzban"
                      >
                        {busy === `replace:${item.address}` ? "…" : "Сменить IP"}
                      </button>
                    ) : (
                      <button
                        className="btn ghost sm"
                        onClick={() => bindIp(item.address)}
                        disabled={busy === `bind:${item.address}`}
                        title="Найти этот IP среди серверов у провайдеров с API-ключом"
                      >
                        {busy === `bind:${item.address}` ? "…" : "Найти у провайдера"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Журнал ротаций</h2>
          <button className="btn ghost sm" onClick={loadLogs}>Обновить</button>
        </div>
        {!logs.length && <p className="muted small">Операций пока не было.</p>}
        {logs.length > 0 && (
          <table>
            <thead>
              <tr><th>Когда</th><th>Провайдер</th><th>Сервер</th><th>Стратегия</th><th>IP</th><th>Статус</th></tr>
            </thead>
            <tbody>
              {logs.map((entry) => (
                <tr key={entry.id}>
                  <td className="small" data-label="Когда">
                    {(entry.created_at || "").replace("T", " ").slice(0, 19)}
                  </td>
                  <td data-label="Провайдер">{entry.provider}</td>
                  <td className="mono small" data-label="Сервер">{entry.provider_server_id}</td>
                  <td className="small" data-label="Стратегия">{entry.strategy}</td>
                  <td className="mono small" data-label="IP">
                    {entry.old_ip || "—"} → {entry.new_ip || "—"}
                  </td>
                  <td data-label="Статус">
                    <span
                      className={`badge ${
                        entry.status === "done" ? "ok" : entry.status === "error" ? "err" : "warn"
                      }`}
                    >
                      {entry.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
