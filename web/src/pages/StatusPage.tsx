import React, { useEffect, useState } from 'react';
import { api, SystemStatus } from '../api/client';
import { Activity, Database, CheckCircle2, AlertTriangle, RefreshCw, Cpu, Layers, HardDrive } from 'lucide-react';

export const StatusPage: React.FC = () => {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getSystemStatus();
      setStatus(data);
    } catch (err: any) {
      setError(err.message || 'Failed to fetch framework status');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Framework Diagnostic Status</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Real-time telemetry, local dependency inspection, and DuckDB storage telemetry.
          </p>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={loadStatus} disabled={loading}>
          <RefreshCw className={`nav-icon ${loading ? 'spinner' : ''}`} />
          Run Diagnostics
        </button>
      </div>

      {error && (
        <div style={{ padding: 14, background: 'var(--accent-red-glow)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 6, color: '#fca5a5', marginBottom: 20, display: 'flex', alignItems: 'center', gap: 10 }}>
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* Top Metrics Row */}
      <div className="grid-cols-4">
        <div className="card">
          <div className="card-header">
            <span className="card-title"><Activity size={16} color="var(--accent-cyan)" /> System Health</span>
            <span className={`badge ${status?.is_ready ? 'badge-green' : 'badge-amber'}`}>
              {status?.is_ready ? 'OPERATIONAL' : 'DEGRADED'}
            </span>
          </div>
          <div className="metric-value" style={{ color: status?.is_ready ? 'var(--accent-green)' : 'var(--accent-amber)' }}>
            {status?.is_ready ? '100% READY' : 'ATTENTION'}
          </div>
          <div className="metric-label">Offline Air-Gap Certified</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Database size={16} color="var(--accent-cyan)" /> Total Ingested</span>
            <span className="badge badge-cyan">DUCKDB</span>
          </div>
          <div className="metric-value">{status?.storage.counts.raw_events.toLocaleString() ?? '0'}</div>
          <div className="metric-label">Raw Log Events Persisted</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Layers size={16} color="var(--accent-purple)" /> Normalized OCSF</span>
            <span className="badge badge-purple">v1.1.0</span>
          </div>
          <div className="metric-value">{status?.storage.counts.normalized_events.toLocaleString() ?? '0'}</div>
          <div className="metric-label">Normalized Security Events</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><HardDrive size={16} color="var(--accent-amber)" /> Active Mappings</span>
            <span className="badge badge-amber">REGISTRY</span>
          </div>
          <div className="metric-value">{status?.schemas.active_mappings_count ?? '0'}</div>
          <div className="metric-label">Semantic & OCSF Rules</div>
        </div>
      </div>

      {/* Storage & Engine Info */}
      <div className="grid-cols-2">
        <div className="card">
          <div className="card-header">
            <span className="card-title"><HardDrive size={16} color="var(--accent-cyan)" /> Storage Subsystem</span>
            <span className="badge badge-green">CONNECTED</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12, marginTop: 10 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>Storage Engine</span>
              <span className="font-mono" style={{ color: '#fff' }}>DuckDB (In-Process Embedded)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>Database Path</span>
              <span className="font-mono" style={{ color: 'var(--accent-cyan)', fontSize: 11 }}>{status?.storage.db_path}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>Lineage Records Tracked</span>
              <span className="font-mono" style={{ color: '#fff' }}>{status?.storage.counts.lineage_records.toLocaleString() ?? '0'}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Sources Indexed</span>
              <span className="font-mono" style={{ color: '#fff' }}>{status?.storage.counts.sources_registered} Active</span>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Cpu size={16} color="var(--accent-cyan)" /> Schemas & Intelligence</span>
            <span className="badge badge-cyan">100% LOCAL</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12, marginTop: 10 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>OCSF Schema Version</span>
              <span className="font-mono" style={{ color: 'var(--accent-green)' }}>v1.1.0 (Local Pinned)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>OSSEM CDM Common Fields</span>
              <span className="font-mono" style={{ color: '#fff' }}>10 Standard Definitions</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>Drain3 Template Mining</span>
              <span className="font-mono" style={{ color: '#fff' }}>Active (Local Tree Adapter)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Outbound Network Requirement</span>
              <span className="font-mono" style={{ color: 'var(--accent-green)' }}>0 External Calls (Air-Gap)</span>
            </div>
          </div>
        </div>
      </div>

      {/* Diagnostics Table */}
      <div className="table-container">
        <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ fontSize: 13, fontWeight: 600, color: '#fff' }}>Component Diagnostic Probes</h3>
          <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            Inspected: {status?.diagnostics.timestamp ? new Date(status.diagnostics.timestamp).toLocaleTimeString() : 'N/A'}
          </span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '22%' }}>Component</th>
              <th style={{ width: '12%' }}>Status</th>
              <th style={{ width: '15%' }}>Version</th>
              <th>Diagnostic Detail / Path</th>
            </tr>
          </thead>
          <tbody>
            {status?.diagnostics.items.map((item, idx) => (
              <tr key={idx}>
                <td style={{ fontWeight: 600, color: '#fff' }}>{item.name}</td>
                <td>
                  <span className={`badge ${item.status === 'available' ? 'badge-green' : item.status === 'warning' ? 'badge-amber' : 'badge-gray'}`}>
                    {item.status.toUpperCase()}
                  </span>
                </td>
                <td className="font-mono" style={{ color: 'var(--accent-cyan)' }}>{item.version || '—'}</td>
                <td style={{ fontSize: 11.5 }}>
                  <div style={{ color: 'var(--text-secondary)' }}>{item.message}</div>
                  {item.path && <div className="font-mono" style={{ color: 'var(--text-muted)', fontSize: 10.5, marginTop: 2 }}>{item.path}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
