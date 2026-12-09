import { useEffect, useState } from "react";
import { api, SettingsField } from "../api";

interface Props {
  /** Логин текущей сессии — показываем в блоке «Аккаунт». */
  user: string;
  onLogout: () => void | Promise<void>;
}

export default function Settings({ user, onLogout }: Props) {
  const [fields, setFields] = useState<SettingsField[]>([]);
  const [groups, setGroups] = useState<string[]>([]);
  const [values, setValues] = useState<Record<string, string>>({});
  const [dirty, setDirty] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void load();
  }, []);

  async function load() {
    try {
      const res = await api.settings();
      setFields(res.fields);
      setGroups(res.groups);
      const initial: Record<string, string> = {};
      res.fields.forEach((field) => {
        initial[field.key] = field.type.startsWith("secret") ? "" : field.value;
      });
      setValues(initial);
      setDirty(new Set());
    } catch (err: any) {
      setError(err.message);
    }
  }

  function update(key: string, value: string) {
    setValues((prev) => ({ ...prev, [key]: value }));
    setDirty((prev) => new Set(prev).add(key));
  }

  async function save() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const payload: Record<string, string> = {};
      dirty.forEach((key) => {
        payload[key] = values[key] ?? "";
      });
      if (!Object.keys(payload).length) {
        setNote("Изменений нет.");
        return;
      }
      await api.saveSettings(payload);
      setNote("Настройки сохранены.");
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function testMarzban() {
    setNote("Проверяю Marzban…");
    try {
      const res: any = await api.testMarzban();
      setNote(res.ok ? `Marzban доступен, нод: ${res.nodes ?? 0}` : `Marzban: ${res.error}`);
    } catch (err: any) {
      setNote(`Marzban: ${err.message}`);
    }
  }

  async function testTelegram() {
    setNote("Отправляю тест в Telegram…");
    try {
      const res: any = await api.testTelegram();
      setNote(res.ok ? "Сообщение отправлено." : `Telegram: ${res.detail}`);
    } catch (err: any) {
      setNote(`Telegram: ${err.message}`);
    }
  }

  async function pullCertificate() {
    setNote("Забираю сертификат из Marzban…");
    try {
      const res = await api.marzbanCertificate();
      update("deploy_certificate", res.certificate);
      setNote("Сертификат получен — нажмите «Сохранить».");
    } catch (err: any) {
      setNote(`Сертификат: ${err.message}`);
    }
  }
  function renderField(field: SettingsField) {
    const value = values[field.key] ?? "";
    const isSecret = field.type.startsWith("secret");
    const placeholder = isSecret && field.is_set ? "•••••••• (сохранено, пусто = не менять)" : "";

    let control;
    if (field.type === "bool") {
      const checked = value === "true";
      control = (
        <label className="row" style={{ gap: 8 }}>
          <input
            type="checkbox"
            className="check"
            checked={checked}
            onChange={(e) => update(field.key, e.target.checked ? "true" : "false")}
          />
          <span className="small">{checked ? "включено" : "выключено"}</span>
        </label>
      );
    } else if (field.type === "select") {
      control = (
        <select value={value} onChange={(e) => update(field.key, e.target.value)}>
          {field.options.map((option) => (
            <option key={option} value={option}>{option}</option>
          ))}
        </select>
      );
    } else if (field.type === "number") {
      control = (
        <input
          type="number"
          value={value}
          onChange={(e) => update(field.key, e.target.value)}
        />
      );
    } else if (field.type.includes("textarea")) {
      control = (
        <textarea
          className={field.key.includes("firewall") ? "tall" : ""}
          value={value}
          placeholder={placeholder}
          onChange={(e) => update(field.key, e.target.value)}
        />
      );
    } else {
      control = (
        <input
          type={isSecret ? "password" : "text"}
          value={value}
          placeholder={placeholder}
          onChange={(e) => update(field.key, e.target.value)}
        />
      );
    }

    return (
      <div
        className="field"
        key={field.key}
        style={field.type.includes("textarea") ? { gridColumn: "1 / -1" } : undefined}
      >
        <label htmlFor={field.key}>{field.label}</label>
        {control}
        {field.help && <span className="help">{field.help}</span>}
      </div>
    );
  }

  return (
    <div>
      <h1>Настройки</h1>
      <p className="subtitle">
        Всё, что нужно модулям: команда развёртывания, сертификат, доступы Marzban, хостинги, Telegram.
      </p>

      {error && <div className="alert err">{error}</div>}
      {note && <div className="alert info">{note}</div>}

      <div className="card">
        <div className="row">
          <button className="btn primary" onClick={save} disabled={busy}>
            {busy ? "Сохраняю…" : "Сохранить"}
          </button>
          <button className="btn" onClick={testMarzban}>Проверить Marzban</button>
          <button className="btn" onClick={testTelegram}>Тест Telegram</button>
          <button className="btn" onClick={pullCertificate}>Забрать сертификат из панели</button>
          <span className="spacer" />
          <span className="muted small">
            {dirty.size ? `изменено полей: ${dirty.size}` : "изменений нет"}
          </span>
        </div>
      </div>

      {groups.map((group) => (
        <div className="settings-group" key={group}>
          <h2>{group}</h2>
          <div className="card">
            <div className="grid grid-2">
              {fields.filter((field) => field.group === group).map(renderField)}
            </div>
          </div>
        </div>
      ))}

      <div className="settings-group">
        <h2>Аккаунт</h2>
        <div className="card account-card">
          <div className="account-row">
            <span className="account-avatar" aria-hidden="true">
              {(user.trim()[0] || "?").toUpperCase()}
            </span>
            <div className="account-id">
              <b>{user}</b>
              <span className="muted small">администратор панели</span>
            </div>
            <span className="spacer" />
            <button className="btn danger" onClick={() => void onLogout()}>
              Выйти из аккаунта
            </button>
          </div>
          <p className="help account-hint">
            Сессия хранится в cookie панели. После выхода понадобится логин и пароль
            из <code>.env</code> сервера.
          </p>
        </div>
      </div>
    </div>
  );
}

