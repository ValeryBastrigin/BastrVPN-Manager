import { useEffect, useState } from "react";
import { api } from "../api";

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
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    void loadBlocked();
    void loadLogs();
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
