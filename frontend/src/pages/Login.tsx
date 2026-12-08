import { FormEvent, useState } from "react";
import { api } from "../api";

export default function Login({ onLogin }: { onLogin: (username: string) => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.login(username.trim(), password);
      onLogin(username.trim());
    } catch (err: any) {
      setError(err.message || "Не удалось войти");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <form className="card auth-card" onSubmit={submit}>
        <div className="brand" style={{ marginBottom: 14 }}>
          <span className="dot" /> BastrVPN <span className="brand-soft">Manager</span>
        </div>
        <div className="auth-title">Вход в панель</div>
        <p className="subtitle small">Логин и пароль задаются в ENV (ADMIN_USERNAME / ADMIN_PASSWORD).</p>
        {error && <div className="alert err">{error}</div>}
        <div className="grid" style={{ marginBottom: 16 }}>
          <div className="field">
            <label>Логин</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
          </div>
          <div className="field">
            <label>Пароль</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
            />
          </div>
        </div>
        <button className="btn primary" type="submit" disabled={busy} style={{ width: "100%" }}>
          {busy ? "Проверяю…" : "Войти"}
        </button>
      </form>
    </div>
  );
}
