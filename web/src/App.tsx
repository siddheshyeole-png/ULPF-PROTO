import React, { useState } from 'react';
import { StatusPage } from './pages/StatusPage';
import { SourcesPage } from './pages/SourcesPage';
import { OnboardingPage } from './pages/OnboardingPage';
import { EventsPage } from './pages/EventsPage';
import { MappingsPage } from './pages/MappingsPage';
import { ComparisonPage } from './pages/ComparisonPage';
import { LineagePage } from './pages/LineagePage';
import { BenchmarksPage } from './pages/BenchmarksPage';
import { AuditPage } from './pages/AuditPage';

import {
  Activity,
  Server,
  Sparkles,
  Database,
  Layers,
  Split,
  GitBranch,
  BarChart3,
  ShieldCheck,
  Cpu,
  Terminal,
} from 'lucide-react';

type PageId =
  | 'status'
  | 'sources'
  | 'onboarding'
  | 'events'
  | 'mappings'
  | 'comparison'
  | 'lineage'
  | 'benchmarks'
  | 'audit';

export const App: React.FC = () => {
  const [currentPage, setCurrentPage] = useState<PageId>('status');
  const [activeEventId, setActiveEventId] = useState<string>('latest');

  const navItems = [
    { id: 'status' as PageId, label: 'Framework Status', icon: Activity, category: 'Core Diagnostics' },
    { id: 'sources' as PageId, label: 'Sources Catalog', icon: Server, category: 'Source Ingestion' },
    { id: 'onboarding' as PageId, label: 'Onboarding Studio', icon: Sparkles, category: 'Source Ingestion' },
    { id: 'events' as PageId, label: 'Event Explorer', icon: Database, category: 'Pipeline Telemetry' },
    { id: 'mappings' as PageId, label: 'Mapping Registry', icon: Layers, category: 'Pipeline Telemetry' },
    { id: 'comparison' as PageId, label: 'Raw vs Normalized', icon: Split, category: 'Pipeline Telemetry' },
    { id: 'lineage' as PageId, label: 'Lineage DAG', icon: GitBranch, category: 'Provenance & Audit' },
    { id: 'benchmarks' as PageId, label: 'Benchmarks', icon: BarChart3, category: 'Evaluation' },
    { id: 'audit' as PageId, label: 'Security Audit', icon: ShieldCheck, category: 'Provenance & Audit' },
  ];

  const handleInspectLineage = (eventId: string) => {
    setActiveEventId(eventId);
    setCurrentPage('lineage');
  };

  const handleInspectComparison = (eventId: string) => {
    setActiveEventId(eventId);
    setCurrentPage('comparison');
  };

  const renderPage = () => {
    switch (currentPage) {
      case 'status':
        return <StatusPage />;
      case 'sources':
        return <SourcesPage onNavigateToOnboard={() => setCurrentPage('onboarding')} />;
      case 'onboarding':
        return <OnboardingPage />;
      case 'events':
        return (
          <EventsPage
            onInspectLineage={handleInspectLineage}
            onInspectComparison={handleInspectComparison}
          />
        );
      case 'mappings':
        return <MappingsPage />;
      case 'comparison':
        return <ComparisonPage initialEventId={activeEventId} />;
      case 'lineage':
        return <LineagePage initialEventId={activeEventId} />;
      case 'benchmarks':
        return <BenchmarksPage />;
      case 'audit':
        return <AuditPage />;
      default:
        return <StatusPage />;
    }
  };

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div className="sidebar-header">
          <div className="brand-badge">
            <div className="brand-icon">U</div>
            <div>
              <div className="brand-title">ULPF CONSOLE</div>
              <div className="brand-subtitle">v0.1.0 • Air-Gapped</div>
            </div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-category">Core Monitoring</div>
          <button
            className={`nav-item ${currentPage === 'status' ? 'active' : ''}`}
            onClick={() => setCurrentPage('status')}
          >
            <Activity className="nav-icon" /> Framework Status
          </button>

          <div className="nav-category">Source Management</div>
          <button
            className={`nav-item ${currentPage === 'sources' ? 'active' : ''}`}
            onClick={() => setCurrentPage('sources')}
          >
            <Server className="nav-icon" /> Sources Catalog
          </button>
          <button
            className={`nav-item ${currentPage === 'onboarding' ? 'active' : ''}`}
            onClick={() => setCurrentPage('onboarding')}
          >
            <Sparkles className="nav-icon" /> Onboarding Studio
          </button>

          <div className="nav-category">Pipeline Inspection</div>
          <button
            className={`nav-item ${currentPage === 'events' ? 'active' : ''}`}
            onClick={() => setCurrentPage('events')}
          >
            <Database className="nav-icon" /> Event Explorer
          </button>
          <button
            className={`nav-item ${currentPage === 'mappings' ? 'active' : ''}`}
            onClick={() => setCurrentPage('mappings')}
          >
            <Layers className="nav-icon" /> Mapping Registry
          </button>
          <button
            className={`nav-item ${currentPage === 'comparison' ? 'active' : ''}`}
            onClick={() => setCurrentPage('comparison')}
          >
            <Split className="nav-icon" /> Raw vs Normalized
          </button>

          <div className="nav-category">Provenance & Quality</div>
          <button
            className={`nav-item ${currentPage === 'lineage' ? 'active' : ''}`}
            onClick={() => setCurrentPage('lineage')}
          >
            <GitBranch className="nav-icon" /> Lineage DAG
          </button>
          <button
            className={`nav-item ${currentPage === 'benchmarks' ? 'active' : ''}`}
            onClick={() => setCurrentPage('benchmarks')}
          >
            <BarChart3 className="nav-icon" /> Benchmarks
          </button>
          <button
            className={`nav-item ${currentPage === 'audit' ? 'active' : ''}`}
            onClick={() => setCurrentPage('audit')}
          >
            <ShieldCheck className="nav-icon" /> Security Audit
          </button>
        </nav>

        <div className="sidebar-footer">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="status-pill ready">
              <span className="status-dot"></span> AIR-GAP READY
            </span>
            <span className="font-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
              LOCAL ONLY
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-wrapper">
        <header className="topbar">
          <div className="page-title-group">
            <Terminal size={15} color="var(--accent-cyan)" />
            <span className="page-title">
              {navItems.find((n) => n.id === currentPage)?.label || 'Console'}
            </span>
            <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              • http://127.0.0.1:8000
            </span>
          </div>

          <div className="topbar-actions">
            <span className="status-pill ready font-mono" style={{ fontSize: 11 }}>
              OCSF v1.1.0 • DuckDB 1.5.5
            </span>
          </div>
        </header>

        <main className="content-area">{renderPage()}</main>
      </div>
    </div>
  );
};
export default App;
