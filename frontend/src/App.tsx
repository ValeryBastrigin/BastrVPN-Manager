import { useEffect, useState, type SVGProps } from "react";
import { api } from "./api";
import Login from "./pages/Login";
import AutoNode from "./pages/AutoNode";
import Checker from "./pages/Checker";
import Notifications from "./pages/Notifications";
import Settings from "./pages/Settings";

type Page = "autonode" | "checker" | "notifications" | "settings";

const NAV: { id: Page; label: string }[] = [
  { id: "autonode", label: "Автонода" },
  { id: "checker", label: "IP-чекер" },
  { id: "notifications", label: "Уведомления" },
  { id: "settings", label: "Настройки" },
];

const TITLES: Record<Page, string> = {
  autonode: "Автонода",
  checker: "IP-чекер",
  notifications: "Уведомления",
  settings: "Настройки",
};

const ICON_PROPS: SVGProps<SVGSVGElement> = {
  width: 21,
  height: 21,
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.9,
  strokeLinecap: "round",
  strokeLinejoin: "round",
  "aria-hidden": true,
};

/** Иконки нижней панели: контурные, в одном весе штриха. */
function NavIcon({ name }: { name: Page }) {
  if (name === "autonode") {
    return (
      <svg {...ICON_PROPS}>
        <path d="M12 3 3 8l9 5 9-5-9-5Z" />
        <path d="M3 13.2 12 18l9-4.8" />
      </svg>
    );
  }
  if (name === "checker") {
    return (
      <svg {...ICON_PROPS}>
        <path d="M3 12h3.4l2.4 7 4.2-14 2.4 7H21" />
      </svg>
    );
  }
  if (name === "notifications") {
    return (
      <svg {...ICON_PROPS}>
        <path d="M18.2 8.4a6.2 6.2 0 1 0-12.4 0c0 6.2-2.6 6.2-2.6 8.2h17.6c0-2-2.6-2-2.6-8.2Z" />
        <path d="M10.1 20.4a2.2 2.2 0 0 0 3.8 0" />
      </svg>
    );
  }
  return (
    <svg {...ICON_PROPS}>
      <path d="M4 21v-6" />
      <path d="M4 11V3" />
      <path d="M12 21v-9" />
      <path d="M12 8V3" />
      <path d="M20 21v-4" />
      <path d="M20 13V3" />
      <path d="M1.6 15h4.8" />
      <path d="M9.6 8h4.8" />
      <path d="M17.6 17h4.8" />
    </svg>
  );
}

export default function App() {
  const [user, setUser] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [page, setPage] = useState<Page>("autonode");
  const [unread, setUnread] = useState(0);

  useEffect(() => {
    api
      .me()
      .then((data) => setUser(data.username))
      .catch(() => setUser(null))
      .finally(() => setReady(true));
  }, []);

  // Бейдж непрочитанных на нижней вкладке: лёгкий запрос раз в минуту, чтобы
  // счётчик обновлялся и на других страницах (события пишет бэкенд, а не UI).
  useEffect(() => {
    if (!user) return;
    let alive = true;
    const load = () => {
      api.notificationsUnread()
        .then((data) => {
          if (alive) setUnread(data.unread);
        })
        .catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, 60000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [user, page]);

  // Меню больше нет — навигация в нижней панели. Esc-обработчик и блокировка
  // скролла были нужны шторке, поэтому эффект удалён вместе с ней.
  function go(next: Page) {
    setPage(next);
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  async function logout() {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setPage("autonode");
      setUnread(0);
    }
  }

  if (!ready) return <div className="center muted">Загрузка…</div>;
  if (!user) return <Login onLogin={setUser} />;

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-brand">
          <span className="dot" />
          <span className="topbar-name">
            BastrVPN <span className="brand-soft">Manager</span>
          </span>
          <span className="topbar-sep" aria-hidden="true" />
          <span className="topbar-title">{TITLES[page]}</span>
        </div>
        <span className="topbar-user mono">{user}</span>
      </header>

      <main className="main">
        {page === "autonode" && <AutoNode />}
        {page === "checker" && <Checker />}
        {page === "notifications" && <Notifications onUnread={setUnread} />}
        {page === "settings" && <Settings user={user} onLogout={logout} />}
      </main>

      {/* Нижняя панель в стиле мобильных приложений: всегда под большим пальцем,
          подложка полупрозрачная с блюром, чтобы контент читался под ней. */}
      <nav className="tabbar" aria-label="Разделы">
        {NAV.map((item) => {
          const active = page === item.id;
          return (
            <button
              key={item.id}
              type="button"
              className={`tab${active ? " active" : ""}`}
              onClick={() => go(item.id)}
              aria-current={active ? "page" : undefined}
              aria-label={
                item.id === "notifications" && unread > 0
                  ? `${item.label}, непрочитанных: ${unread}`
                  : item.label
              }
            >
              <span className="tab-icon">
                <NavIcon name={item.id} />
                {item.id === "notifications" && unread > 0 && (
                  <span className="tab-badge" aria-hidden="true">
                    {unread > 99 ? "99+" : unread}
                  </span>
                )}
              </span>
              <span className="tab-label">{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}

