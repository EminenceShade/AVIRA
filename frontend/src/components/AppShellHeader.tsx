import type { DashboardSection } from "../types/api";
import { AviraBrandMark } from "./Icons";

interface AppShellHeaderProps {
  activeSection: DashboardSection;
  onSelectSection: (section: DashboardSection) => void;
}

const SECTIONS: readonly { id: DashboardSection; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "conversations", label: "Conversations" },
  { id: "findings", label: "Findings" },
  { id: "operations", label: "Operations" },
];

export function AppShellHeader({ activeSection, onSelectSection }: AppShellHeaderProps) {
  return (
    <header className="app-header">
      <div className="header-inner">
        <a
          className="brand-link"
          href="#overview"
          onClick={(e) => {
            e.preventDefault();
            onSelectSection("overview");
          }}
        >
          <AviraBrandMark />
          <h1 className="visually-hidden">AVIRA</h1>
        </a>

        <nav className="nav-dock" aria-label="Dashboard sections">
          {SECTIONS.map((sec) => {
            const active = activeSection === sec.id;
            return (
              <button
                key={sec.id}
                type="button"
                className={active ? "nav-pill is-active" : "nav-pill"}
                data-section={sec.id}
                aria-pressed={active}
                onClick={() => onSelectSection(sec.id)}
              >
                {sec.label}
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
