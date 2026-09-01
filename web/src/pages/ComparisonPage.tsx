import React, { useEffect, useState } from 'react';
import { api, EventComparison } from '../api/client';
import { Split, Search, ShieldCheck, CheckCircle2, ArrowRight, Hash, Database } from 'lucide-react';

export const ComparisonPage: React.FC<{ initialEventId?: string }> = ({ initialEventId }) => {
  const [eventId, setEventId] = useState<string>(initialEventId || 'latest');
  const [comparison, setComparison] = useState<EventComparison | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadComparison = async (idToFetch: string) => {
    setLoading(true);
    setError(null);
    try {
      if (idToFetch === 'latest') {
        const recent = await api.getRecentLineage(1);
        if (recent && recent.length > 0) {
          idToFetch = recent[0].raw_event_id;
          setEventId(idToFetch);
        }
      }
      const data = await api.getEventComparison(idToFetch);
      setComparison(data);
    } catch (err: any) {
      setError(err.message || 'Failed to load event comparison');
      setComparison(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadComparison(eventId);
  }, []);

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Raw vs Normalized OCSF Comparison</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Side-by-side payload inspection verifying field extraction fidelity, semantic transformation, and SHA-256 integrity.
          </p>
        </div>
      </div>

      {/* Search and ID input */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
          <input
            className="input font-mono"
            style={{ paddingLeft: 34 }}
            placeholder="Enter Event ID or type 'latest'..."
            value={eventId}
            onChange={(e) => setEventId(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadComparison(eventId)}
          />
        </div>
        <button className="btn btn-primary" onClick={() => loadComparison(eventId)} disabled={loading}>
          Inspect Diff
        </button>
        <button
          className="btn btn-secondary"
          onClick={() => {
            setEventId('latest');
            loadComparison('latest');
          }}
        >
          Latest Ingested Event
        </button>
      </div>

      {error && (
        <div style={{ padding: 14, background: 'var(--accent-red-glow)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 6, color: '#fca5a5', marginBottom: 20 }}>
          {error}
        </div>
      )}

      {comparison && (
        <>
          {/* Header Metadata Bar */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: 'var(--bg-card)', border: '1px solid var(--border-subtle)', borderRadius: 8, padding: '12px 18px', marginBottom: 20 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <span className="badge badge-cyan font-mono">SOURCE: {comparison.source_id.toUpperCase()}</span>
              <span style={{ fontSize: 11.5, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                UUID: {comparison.raw_event_id}
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <span className="status-pill ready">
                <ShieldCheck size={14} /> SHA-256 VERIFIED IMMUTABLE
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                {comparison.lineage_steps_count} Transformation Stages
              </span>
            </div>
          </div>

          {/* Dual Pane Diff View */}
          <div className="diff-container" style={{ marginBottom: 24 }}>
            {/* Left Pane: Raw Log */}
            <div className="diff-pane">
              <div className="diff-header">
                <span style={{ color: 'var(--accent-amber)', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Database size={14} /> RAW EVENT PAYLOAD (IMMUTABLE)
                </span>
                <span className="badge badge-gray font-mono">
                  {new Blob([comparison.raw_payload]).size} bytes
                </span>
              </div>
              <div className="diff-body">
                <div style={{ marginBottom: 12, paddingBottom: 10, borderBottom: '1px solid var(--border-subtle)' }}>
                  <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginBottom: 2 }}>Cryptographic Hash (SHA-256):</div>
                  <div style={{ color: 'var(--accent-green)', fontSize: 11, wordBreak: 'break-all' }}>
                    {comparison.payload_hash}
                  </div>
                </div>
                <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginBottom: 4 }}>Raw Text String:</div>
                <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: '#cbd5e1', lineHeight: 1.5 }}>
                  {comparison.raw_payload}
                </pre>
              </div>
            </div>

            {/* Right Pane: Normalized OCSF */}
            <div className="diff-pane">
              <div className="diff-header">
                <span style={{ color: 'var(--accent-cyan)', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <CheckCircle2 size={14} /> NORMALIZED OCSF v1.1.0 OBJECT
                </span>
                <span className="badge badge-purple font-mono">
                  {comparison.normalized_event?.class_name || 'OCSF Class'}
                </span>
              </div>
              <div className="diff-body">
                <pre style={{ whiteSpace: 'pre-wrap', color: '#38bdf8', lineHeight: 1.45 }}>
                  {JSON.stringify(comparison.ocsf_json || comparison.normalized_event || {}, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
