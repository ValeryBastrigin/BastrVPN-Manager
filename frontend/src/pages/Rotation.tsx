import { useEffect, useState } from "react";
import { api } from "../api";

export default function Rotation() {
  const [providers, setProviders] = useState<any[]>([]);
  const [strategy, setStrategy] = useState("change_ip");
  const [auto, setAuto] = useState(false);
  const [limit, setLimit] = useState(3);
  const [servers, setServers] = useState<Record<string, any[]>>({});
  const [logs, setLogs] = useState<any[]>([]);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [blocked, setBlocked] = useState<{
    threshold: number; auto: boolean; hosts_sync: boolean; items: any[];
  } | null>(null);

  useEffect(() => {
    api.providers()
      .then((res: any) => {
        setProviders(res.providers);
        setStrategy(res.strategy);
        setAuto(res.auto);
        setLimit(res.daily_limit);
      })
      .catch((err) => setError(err.message));
    api.rotationLogs().then((res: any) => setLogs(res.logs)).catch(() => undefined);
    void loadBlocked();
  }, []);

  async function loadBlocked() {
    try {
      setBlocked(await api.blockedIps());
    } catch {
      setBlocked(null);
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

  async function loadServers(key: string) {
    setBusy(`load:${key}`);
    setError("");
    try {
      const res = await api.providerServers(key);
      setServers((prev) => ({ ...prev, [key]: res.servers }));
    } catch (err: any) {
      setError(`${key}: ${err.message}`);
    } finally {
      setBusy("");
    }
  }

  async function rotate(key: string, serverId: string) {
    setBusy(`rotate:${key}:${serverId}`);
    setError("");
    setNote("");
    try {
      const plan: any = await api.rotationPlan(key, serverId);
      const steps = (plan.steps || []).map((step: string, index: number) => `${index + 1}. ${step}`).join("\n");
      const question = `Провайдер: ${key}\nСервер: ${plan.server?.name} (${plan.server?.ip || "нет IP"})\n\n${steps}\n\nВыполнить?`;
      if (!window.confirm(question)) {
        setBusy("");
        return;
      }
      const result: any = await api.rotate(key, serverId, plan.strategy, true);
      setNote(`Готово: ${JSON.stringify(result)}`);
      await loadServers(key);
      await loadBlocked();
      const res = await api.rotationLogs();
      setLogs(res.logs);
    } catch (err: any) {
      setError(err.message);
      const res = await api.rotationLogs().catch(() => ({ logs: [] as any[] }));
      setLogs(res.logs);
    } finally {
      setBusy("");
    }
  }

  return (
    <div>
      <h1>Авторотация</h1>
      <p className="subtitle">
        Стратегия: <b>{strategy}</b> · {auto ? "авторежим включён" : "нужно подтверждение"} ·{" "}
        {limit > 0 ? `лимит ${limit}/сутки` : "без лимита на сутки"}
      </p>

      {error && <div className="alert err">{error}</div>}
      {note && <div className="alert info" style={{ whiteSpace: "pre-wrap" }}>{note}</div>}

      <div className="grid grid-3">
        {providers.map((provider) => (
          <div className="provider" key={provider.key}>
            <div className="provider-head">
              <b>{provider.label}</b>
              <span className={`badge ${provider.configured ? "ok" : "warn"}`}>
                {provider.configured ? "ключ задан" : "нет ключа"}
              </span>
            </div>
            <button
              className="btn sm"
              onClick={() => loadServers(provider.key)}
              disabled={!provider.configured || busy === `load:${provider.key}`}
            >
              {busy === `load:${provider.key}` ? "Загружаю…" : "Показать серверы"}
            </button>

            {servers[provider.key]?.length ? (
              <div className="server-list">
                {servers[provider.key].map((server) => (
                  <div className="server-row" key={server.id}>
                    <div className="server-main">
                      <span className="mono small">
                        {server.sub_address || <span className="muted">не в подписке</span>}
                      </span>
                      <span className="muted small">
                        {server.name} · #{server.id} ·{" "}
                        {server.ips?.length > 1 ? server.ips.join(", ") : server.ip || "нет IP"}
                      </span>
                    </div>
                    <button
                      className="btn danger sm"
                      onClick={() => rotate(provider.key, server.id)}
                      disabled={busy.startsWith("rotate:")}
                    >
                      {busy === `rotate:${provider.key}:${server.id}` ? "…" : "Ротация"}
                    </button>
                  </div>
                ))}
              </div>
            ) : null}
            {servers[provider.key] && !servers[provider.key].length && (
              <p className="muted small" style={{ marginTop: 10 }}>Серверов не найдено.</p>
            )}
          </div>
        ))}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Блокировки по чекеру</h2>
          <div className="row" style={{ gap: 8 }}>
            <span className="muted small">
              {blocked
                ? [
                    `порог ${blocked.threshold} прогонов`,
                    blocked.auto ? "авторежим включён" : "ждёт подтверждения",
                    blocked.hosts_sync ? "" : "хосты не синхронизируются",
                  ].filter(Boolean).join(" · ")
                : "нет данных"}
            </span>
            <button className="btn ghost sm" onClick={loadBlocked} disabled={busy === "hosts"}>
              Обновить
            </button>
            <button className="btn ghost sm" onClick={repairHosts} disabled={busy === "hosts"}
                    title="Перевесить хосты Marzban, застрявшие на старых IP">
              {busy === "hosts" ? "…" : "Починить хосты подписки"}
            </button>
            <button className="btn ghost sm" onClick={linkMarzban} disabled={busy === "marzban"}
                    title="Сопоставить ноды «Автоноды» с нодами Marzban по IP — без этого мастер не узнает новый адрес">
              {busy === "marzban" ? "…" : "Сопоставить с Marzban"}
            </button>
          </div>
        </div>
        {!blocked?.items.length && (
          <p className="muted small">
            Нет IP, падающих {blocked?.threshold ?? 3} прогона подряд. Порог меняется
            в настройках («IP-чекер» → «Порог провалов подряд до ротации»).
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
                        onClick={() => rotate(item.provider, item.provider_server_id)}
                        disabled={busy.startsWith("rotate:")}
                        title="Сменить IP у провайдера и перевесить хосты Marzban"
                      >
                        Сменить IP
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
        <h2>Журнал ротаций</h2>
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
