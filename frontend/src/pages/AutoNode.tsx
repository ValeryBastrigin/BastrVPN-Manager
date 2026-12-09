import { FormEvent, useEffect, useRef, useState } from "react";
import { api, SettingsField } from "../api";

type Job = {
  id: string;
  status: string;
  name: string;
  host: string;
  public_ip: string;
  error: string;
  installed: boolean;
  node_id?: number | null;
};

const DEFAULT_COMMAND =
  'sudo bash -c "$(curl -sL https://github.com/Gozargah/Marzban-scripts/raw/master/marzban-node.sh)" @ install';

const STATUS_LABEL: Record<string, string> = {
  pending: "в очереди",
  running: "разворачивается",
  done: "поднята",
  error: "ошибка",
};

function statusBadge(status?: string) {
  const cls = status === "done" ? "ok" : status === "error" ? "err" : "warn";
  return <span className={`badge ${cls}`}>{STATUS_LABEL[status || ""] || status || "—"}</span>;
}

export default function AutoNode() {
  const [form, setForm] = useState({ ip: "", username: "root", password: "" });
  const [command, setCommand] = useState(DEFAULT_COMMAND);
  // Что реально лежит в настройках: сравнение с полем показывает, сохранена ли
  // команда (после F5 страница подставит именно сохранённое значение).
  const [savedCommand, setSavedCommand] = useState(DEFAULT_COMMAND);
  const [savingCommand, setSavingCommand] = useState(false);
  const [commandNote, setCommandNote] = useState("");
  const [certificate, setCertificate] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [servers, setServers] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const esRef = useRef<EventSource | null>(null);
  const consoleRef = useRef<HTMLPreElement | null>(null);

  useEffect(() => {
    refresh();
    loadDefaults();
    return () => esRef.current?.close();
  }, []);

  useEffect(() => {
    if (consoleRef.current) consoleRef.current.scrollTop = consoleRef.current.scrollHeight;
  }, [log]);

  async function loadDefaults() {
    try {
      const data = await api.settings();
      const byKey: Record<string, SettingsField> = {};
      data.fields.forEach((field) => (byKey[field.key] = field));
      const saved = (byKey.deploy_command?.value || "").trim() || DEFAULT_COMMAND;
      setCommand(saved);
      setSavedCommand(saved);
      const savedCert = (byKey.deploy_certificate?.value || "").trim();
      if (savedCert) setCertificate((prev) => prev || savedCert);
    } catch {
      /* панель ещё не настроена — остаются значения по умолчанию */
    }
    try {
      const { certificate: cert } = await api.marzbanCertificate();
      if (cert) setCertificate((prev) => prev || cert);
    } catch {
      /* Marzban недоступен — сертификат можно вставить вручную */
    }
  }

  async function refresh() {
    try {
      setServers((await api.servers()).servers);
    } catch {
      /* панель ещё не настроена */
    }
    try {
      setNodes((await api.marzbanNodes()).nodes);
    } catch {
      /* Marzban недоступен */
    }
  }

  async function saveCommand() {
    // Команда уходит в настройки панели (Автонода → Команда развёртывания), а не
    // в запуск: сохранённое подхватится при следующем открытии страницы и в
    // развёртываниях, где команда не передана явно.
    const value = command.trim();
    if (!value) {
      setError("Команда установки пустая: впишите команду перед сохранением");
      setCommandNote("");
      return;
    }
    setSavingCommand(true);
    setError("");
    setCommandNote("");
    try {
      await api.saveSettings({ deploy_command: value });
      setCommand(value);
      setSavedCommand(value);
      setCommandNote("сохранено — команда будет выполняться при следующих развёртываниях");
    } catch (err: any) {
      setError(err.message || "Не удалось сохранить команду");
    } finally {
      setSavingCommand(false);
    }
  }

  async function start(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setLog([]);
    setJob(null);
    try {
      const response = await api.deploy({ ...form, port: 22, command, certificate });
      setJob(response.job);
      const source = new EventSource(`/api/deploy/${response.job.id}/events`);
      esRef.current = source;
      source.onmessage = async (message) => {
        const line: string = JSON.parse(message.data);
        if (line === "__done__") {
          source.close();
          try {
            const data = await api.deployJob(response.job.id);
            setJob(data.job);
            setError(data.job?.status === "error" ? data.job.error || "Развёртывание не удалось" : "");
          } catch {
            /* статус обновится при следующем запуске */
          }
          setBusy(false);
          refresh();
          return;
        }
        setLog((prev) => [...prev.slice(-800), line]);
      };
      source.onerror = () => {
        source.close();
        setBusy(false);
      };
    } catch (err: any) {
      setError(err.message || "Не удалось запустить развёртывание");
      setBusy(false);
    }
  }

  async function removeServer(id: number) {
    if (!window.confirm("Удалить сервер из панели (и ноду из Marzban)?")) return;
    try {
      await api.deleteServer(id);
      refresh();
    } catch (err: any) {
      setError(err.message);
    }
  }
  return (
    <div>
      <h1>Автонода</h1>
      <p className="subtitle">
        Доступ по SSH → установщик Marzban-node → сертификат панели → REST и порты по умолчанию →
        регистрация ноды в Marzban.
      </p>

      {error && <div className="alert err">{error}</div>}

      {job?.installed && (
        <div className={`alert ${job.status === "done" ? "ok" : "info"}`}>
          Сервер развернут: <span className="mono">{job.public_ip || job.host}</span>
          {job.status === "done"
            ? job.node_id
              ? ` · нода #${job.node_id} в Marzban`
              : ""
            : ` · но не добавлен в Marzban: ${job.error}`}
        </div>
      )}

      <form className="card" onSubmit={start}>
        <div className="card-head">
          <h2>Новая нода</h2>
          <span className="badge info">вход по SSH</span>
        </div>
        <div className="grid grid-3">
          <div className="field">
            <label>IP-адрес</label>
            <input
              required
              placeholder="1.2.3.4"
              value={form.ip}
              onChange={(e) => setForm({ ...form, ip: e.target.value })}
            />
          </div>
          <div className="field">
            <label>Пользователь</label>
            <input
              placeholder="root"
              value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
            />
          </div>
          <div className="field">
            <label>Пароль</label>
            <input
              type="password"
              placeholder="пароль SSH"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
            />
          </div>
        </div>
        <details className="fold">
          <summary>
            <span className="fold-title">Команда установки</span>
            <span className="fold-hint">
              {command.trim() === savedCommand
                ? "сохранена"
                : "есть несохранённые изменения"}
              {" · "}{command.trim().length} симв.
            </span>
          </summary>
          <div className="fold-body">
            <label className="fold-label" htmlFor="deploy-command">
              Команда установки (выполняется на ноде)
            </label>
            <textarea
              id="deploy-command"
              rows={3}
              value={command}
              onChange={(e) => {
                setCommand(e.target.value);
                setCommandNote("");
              }}
            />
            <div className="row" style={{ marginTop: 8 }}>
              <button
                className="btn ghost sm"
                type="button"
                onClick={saveCommand}
                disabled={savingCommand || busy}
                title="Запомнить команду в настройках панели (Автонода → Команда развёртывания)"
              >
                {savingCommand ? "Сохраняю…" : "Сохранить команду"}
              </button>
              <button
                className="btn ghost sm"
                type="button"
                disabled={savingCommand || busy}
                onClick={() => {
                  setCommand(DEFAULT_COMMAND);
                  setCommandNote("вернул стандартную — нажмите «Сохранить команду», чтобы запомнить");
                }}
              >
                Сбросить
              </button>
              {commandNote && <span className="muted small">{commandNote}</span>}
            </div>
          </div>
        </details>
        <details className="fold">
          <summary>
            <span className="fold-title">Сертификат панели</span>
            <span className="fold-hint">
              {certificate.trim()
                ? `задан · ${certificate.trim().length} симв.`
                : "не задан — установщик спросит сертификат"}
            </span>
          </summary>
          <div className="fold-body">
            <label className="fold-label" htmlFor="deploy-certificate">
              Сертификат панели (вставляется на вопрос установщика)
            </label>
            <textarea
              id="deploy-certificate"
              className="tall"
              placeholder="-----BEGIN CERTIFICATE-----"
              value={certificate}
              onChange={(e) => setCertificate(e.target.value)}
            />
          </div>
        </details>
        <div className="row" style={{ marginTop: 16 }}>
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? "Разворачиваю…" : "Развернуть"}
          </button>
          {job && statusBadge(job.status)}
          {job?.status === "done" && <span className="badge ok">сервер развернут</span>}
          {job?.public_ip && <span className="muted mono">{job.public_ip}</span>}
        </div>
      </form>

      <div className="card">
        <div className="card-head">
          <h2>Лог развёртывания</h2>
          <button className="btn ghost sm" onClick={refresh}>Обновить списки</button>
        </div>
        {!log.length && (
          <p className="muted small">Запустите развёртывание — здесь будет живой лог по шагам.</p>
        )}
        <pre className="console" ref={consoleRef}>{log.join("\n")}</pre>
      </div>
      <div className="card">
        <h2>Серверы панели</h2>
        {!servers.length && <p className="muted small">Пока пусто.</p>}
        {servers.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>IP</th><th>Нода</th><th>Статус</th><th />
              </tr>
            </thead>
            <tbody>
              {servers.map((server) => (
                <tr key={server.id}>
                  <td className="mono" data-label="IP">{server.ip}</td>
                  <td className="mono" data-label="Нода">{server.marzban_node_id ?? "—"}</td>
                  <td data-label="Статус">
                    {statusBadge(
                      server.status === "connected"
                        ? "done"
                        : server.status === "error" ? "error" : "running",
                    )}
                  </td>
                  <td data-label="">
                    <button className="btn danger sm" onClick={() => removeServer(server.id)}>
                      Удалить
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>Ноды в Marzban</h2>
        {!nodes.length && <p className="muted small">Нет данных (проверьте настройки Marzban).</p>}
        {nodes.length > 0 && (
          <table>
            <thead>
              <tr><th>ID</th><th>Имя</th><th>Адрес</th><th>Статус</th><th>Xray</th></tr>
            </thead>
            <tbody>
              {nodes.map((node) => (
                <tr key={node.id}>
                  <td className="mono" data-label="ID">{node.id}</td>
                  <td data-label="Имя">{node.name}</td>
                  <td className="mono" data-label="Адрес">{node.address}:{node.port}</td>
                  <td data-label="Статус">
                    <span
                      className={`badge ${
                        node.status === "connected" ? "ok" : node.status === "error" ? "err" : "warn"
                      }`}
                    >
                      {node.status}
                    </span>
                  </td>
                  <td className="muted small" data-label="Xray">{node.xray_version || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
