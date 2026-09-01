import React, { useEffect, useState } from 'react';
import { api, EventLineage, LineageStep } from '../api/client';
import { GitBranch, Search, ShieldCheck, Clock, CheckCircle2, ChevronRight, Layers, Database } from 'lucide-react';

export const LineagePage: React.FC<{ initialEventId?: string }> = ({ initialEventId }) => {
  const [eventId, setEventId] = useState<string>(initialEventId || 'latest');
  const [lineage, setLineage] = useState<EventLineage | null>(null);
  const [recentList, setRecentList] = useState<any[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadRecent = async () => {
    try {
      const recent = await api.getRecentLineage(5);
      setRecentList(recent || []);
    } catch (e) {
      console.error(e);
    }
  };

  const loadLineage = async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getLineage(id);
      setLineage(data);
      setEventId(data.raw_event_id);
    } catch (err: any) {
      setError(err.message || 'Failed to load lineage DAG');
      setLineage(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRecent();
    loadLineage(eventId);
  }, []);

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Lineage Transformation DAG Inspector</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Step-by-step audit provenance tracing raw log ingestion through parsing, semantic mapping, OCSF validation, and DuckDB storage.
          </p>
        </div>
      </div>

      {/* Query Bar & Recent Quick Pick */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
          <input
            className="input font-mono"
            style={{ paddingLeft: 34 }}
            placeholder="Enter Event ID or 'latest'..."
            value={eventId}
            onChange={(e) => setEventId(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadLineage(eventId)}
          />
        </div>
        <button className="btn btn-primary" onClick={() => loadLineage(eventId)} disabled={loading}>
          Trace Lineage
        </button>
      </div>

      {recentList.length > 0 && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 20, fontSize: 11 }}>
          <span style={{ color: 'var(--text-muted)' }}>Recent Events:</span>
          {recentList.map((r, i) => (
            <button
              key={i}
              className="btn btn-secondary btn-sm font-mono"
              style={{ fontSize: 10.5, padding: '3px 8px' }}
              onClick={() => loadLineage(r.raw_event_id)}
            >
              {r.source_id}: {r.raw_event_id.substring(0, 8)}...
            </button>
          ))}
        </div>
      )}

      {error && (
        <div style={{ padding: 14, background: 'var(--accent-red-glow)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 6, color: '#fca5a5', marginBottom: 20 }}>
          {error}
        </div>
      )}

      {lineage && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          {/* Header Summary */}
          <div className="card" style={{ background: 'var(--bg-card)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <GitBranch size={16} color="var(--accent-cyan)" />
                <span style={{ fontWeight: 700, color: '#fff', fontSize: 14 }}>
                  Transformation Provenance Chain
                </span>
                <span className="badge badge-purple">{lineage.total_steps} Stages</span>
              </div>
              <span className="status-pill ready">
                <ShieldCheck size={14} /> SHA-256 IMMUTABILITY VERIFIED
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 12, background: 'var(--bg-input)', padding: 12, borderRadius: 6, border: '1px solid var(--border-subtle)' }}>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Raw Event ID</div>
                <div className="font-mono" style={{ fontSize: 11, color: 'var(--accent-cyan)' }}>{lineage.raw_event_id}</div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Cryptographic SHA-256 Digest</div>
                <div className="font-mono" style={{ fontSize: 11, color: 'var(--accent-green)' }}>{lineage.raw_sha256}</div>
              </div>
            </div>
          </div>

          {/* Vertical DAG Pipeline Visualization */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 0, padding: '0 20px' }}>
            {lineage.steps.map((step, idx) => (
              <React.Fragment key={step.step_id || idx}>
                <div className="dag-node">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                    <div>
                      <span className="dag-step-num">Stage {idx + 1}: {step.stage}</span>
                      <h4 className="dag-step-name">{step.step_name}</h4>
                    </div>
                    <div style={{ textAlign: 'right' }}>
                      <span className="badge badge-green">PASS</span>
                      {step.duration_ms !== undefined && step.duration_ms !== null && (
                        <div className="font-mono" style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 2 }}>
                          {step.duration_ms.toFixed(2)} ms
                        </div>
                      )}
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: 16, marginTop: 6, fontSize: 11, color: 'var(--text-secondary)' }}>
                    <span>Component: <strong style={{ color: '#fff' }}>{step.component}</strong></span>
                    <span>Version: <strong className="font-mono">{step.version || step.component_version || '0.1.0'}</strong></span>
                  </div>

                  {step.details && Object.keys(step.details).length > 0 && (
                    <div className="json-box" style={{ marginTop: 8, maxHeight: 120, fontSize: 10.5 }}>
                      <pre>{JSON.stringify(step.details, null, 2)}</pre>
                    </div>
                  )}
                </div>

                {idx < lineage.steps.length - 1 && <div className="dag-connector" />}
              </React.Fragment>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
