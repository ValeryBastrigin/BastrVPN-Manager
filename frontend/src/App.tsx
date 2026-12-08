import { useEffect, useState } from "react";
import { api } from "./api";
import Login from "./pages/Login";
import AutoNode from "./pages/AutoNode";
import Checker from "./pages/Checker";
import Rotation from "./pages/Rotation";
import Settings from "./pages/Settings";

type Page = "autonode" | "checker" | "rotation" | "settings";

const NAV: { id: Page; label: string; icon: string }[] = [
  { id: "autonode", label: "Автонода", icon: "🚀" },
  { id: "checker", label: "IP-чекер", icon: "📡" },
  { id: "rotation", label: "Авторотация", icon: "🔄" },
];

const TITLES: Record<Page, string> = {
  autonode: "Автонода",
  checker: "IP-чекер",
  rotation: "Авторотация",
  settings: "Настройки",
};

function BurgerIcon({ open }: { open: boolean }) {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none"
         stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
      {open ? (
        <>
          <path d="M5 5l14 14" />
          <path d="M19 5L5 19" />
        </>
      ) : (
        <>
          <path d="M4 6h16" />
          <path d="M4 12h16" />
          <path d="M4 18h16" />
        </>
      )}
    </svg>
  );
}

export default function App() {
  const [user, setUser] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [page, setPage] = useState<Page>("autonode");
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    api
      .me()
      .then((data) => setUser(data.username))
      .catch(() => setUser(null))
      .finally(() => setReady(true));
  }, []);

  // Меню-шторка на телефоне: Esc закрывает, скролл страницы блокируется,
  // чтобы жест не «проваливался» под оверлей.
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    document.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  function go(next: Page) {
    setPage(next);
    setMenuOpen(false);
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  if (!ready) return <div className="center muted">Загрузка…</div>;
  if (!user) return <Login onLogin={setUser} />;

  return (
    <div className="app">
      <header className="topbar">
        <button
          className="icon-btn burger"
          onClick={() => setMenuOpen((open) => !open)}
          aria-label={menuOpen ? "Закрыть меню" : "Открыть меню"}
          aria-expanded={menuOpen}
          aria-controls="app-sidebar"
        >
          <BurgerIcon open={menuOpen} />
        </button>
        <div className="topbar-brand">
          <span className="dot" />
          <span className="topbar-title">{TITLES[page]}</span>
        </div>
        <span className="topbar-user mono">{user}</span>
      </header>

      <aside id="app-sidebar" className={`sidebar${menuOpen ? " open" : ""}`}>
        <div className="brand">
          <span className="dot" />
          BastrVPN <span className="brand-soft">Manager</span>
        </div>
        <nav className="nav">
          {NAV.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${page === item.id ? "active" : ""}`}
              onClick={() => go(item.id)}
            >
              <span>{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <button
            className={`nav-item ${page === "settings" ? "active" : ""}`}
            onClick={() => go("settings")}
          >
            <span>⚙️</span>Настройки
          </button>
          <button
            className="nav-item ghost"
            onClick={async () => {
              try {
                await api.logout();
              } finally {
                setUser(null);
                setMenuOpen(false);
              }
            }}
          >
            <span>⏏</span>Выйти ({user})
          </button>
        </div>
      </aside>

      {menuOpen && (
        <button
          className="scrim"
          onClick={() => setMenuOpen(false)}
          aria-label="Закрыть меню"
          tabIndex={-1}
        />
      )}

      <main className="main">
        {page === "autonode" && <AutoNode />}
        {page === "checker" && <Checker />}
        {page === "rotation" && <Rotation />}
        {page === "settings" && <Settings />}
      </main>
    </div>
  );
}
