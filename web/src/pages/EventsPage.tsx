import React, { useEffect, useState } from 'react';
import { api, LogEventRecord, ProcessPipelineResult } from '../api/client';
import { Database, Search, Filter, Play, CheckCircle2, AlertTriangle, Eye, Layers, ChevronRight, X } from 'lucide-react';

export const EventsPage: React.FC<{
  onInspectLineage: (eventId: string) => void;
  onInspectComparison: (eventId: string) => void;
}> = ({ onInspectLineage, onInspectComparison }) => {
  const [events, setEvents] = useState<LogEventRecord[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [sourceFilter, setSourceFilter] = useState<string>('');
  
  // Ad-hoc Log Ingest Drawer
  const [showProcessModal, setShowProcessModal] = useState<boolean>(false);
  const [adhocLog, setAdhocLog] = useState<string>('Jun 14 15:16:01 combo sshd[24580]: Accepted password for root from 192.168.1.50 port 54321 ssh2');
  const [adhocSource, setAdhocSource] = useState<string>('openssh');
  const [processing, setProcessing] = useState<boolean>(false);
  const [processResult, setProcessResult] = useState<ProcessPipelineResult | null>(null);

  // Quick JSON Inspector Modal
  const [selectedEvent, setSelectedEvent] = useState<LogEventRecord | null>(null);

  const loadEvents = async () => {
    setLoading(true);
    try {
      const res = await api.getEvents({
        search: search || undefined,
        source: sourceFilter || undefined,
        limit: 50,
      });
      setEvents(res.events || []);
      setTotal(res.total || 0);
    } catch (err) {
      console.error('Failed to load events', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvents();
  }, [sourceFilter]);

  const handleProcessAdHoc = async () => {
    if (!adhocLog.trim()) return;
    setProcessing(true);
    try {
      const res = await api.processAdHocLog(adhocLog, adhocSource);
      setProcessResult(res);
      loadEvents();
    } catch (err: any) {
      alert(`Pipeline error: ${err.message}`);
    } finally {
      setProcessing(false);
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Event Explorer & Pipeline Execution</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Query DuckDB normalized event repository or execute live 8-stage transformations on ad-hoc logs.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-primary btn-sm" onClick={() => setShowProcessModal(true)}>
            <Play size={14} /> Process Ad-Hoc Log
          </button>
        </div>
      </div>

      {/* Filter Row */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
          <input
            className="input"
            style={{ paddingLeft: 34 }}
            placeholder="Search raw payloads, usernames, IPs, message text..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadEvents()}
          />
        </div>
        <select
          className="select"
          style={{ width: 180 }}
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
        >
          <option value="">All Sources</option>
          <option value="linux">Linux</option>
          <option value="openssh">OpenSSH</option>
          <option value="apache">Apache</option>
          <option value="windows">Windows</option>
          <option value="hdfs">HDFS</option>
          <option value="bgl">BGL</option>
          <option value="vendor-x">Vendor-X</option>
        </select>
        <button className="btn btn-secondary btn-sm" onClick={loadEvents}>
          Search
        </button>
      </div>

      {/* Events Table */}
      <div className="table-container">
        <div style={{ padding: '12px 18px', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Showing <strong>{events.length}</strong> of <strong>{total.toLocaleString()}</strong> events in DuckDB
          </span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '15%' }}>Source / Ingested</th>
              <th style={{ width: '18%' }}>OCSF Class</th>
              <th style={{ width: '45%' }}>Raw Event Payload</th>
              <th style={{ width: '12%' }}>SHA-256 Hash</th>
              <th style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.raw_id}>
                <td>
                  <span className="badge badge-cyan font-mono">{ev.source_id}</span>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>
                    {ev.ingested_at ? new Date(ev.ingested_at).toLocaleTimeString() : 'N/A'}
                  </div>
                </td>
                <td>
                  {ev.class_uid ? (
                    <div>
                      <span className="badge badge-purple">{ev.class_name || `Class ${ev.class_uid}`}</span>
                      <div className="font-mono" style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>
                        UID: {ev.class_uid}
                      </div>
                    </div>
                  ) : (
                    <span className="badge badge-gray">Unmapped</span>
                  )}
                </td>
                <td>
                  <div
                    className="font-mono"
                    style={{
                      fontSize: 11.5,
                      color: '#cbd5e1',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      maxWidth: 450,
                    }}
                    title={ev.raw_payload}
                  >
                    {ev.raw_payload}
                  </div>
                </td>
                <td>
                  <span className="font-mono" style={{ fontSize: 10.5, color: 'var(--accent-green)' }}>
                    {ev.payload_hash.substring(0, 10)}...
                  </span>
                </td>
                <td style={{ textAlign: 'right' }}>
                  <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                    <button
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '3px 8px', fontSize: 10.5 }}
                      onClick={() => setSelectedEvent(ev)}
                    >
                      <Eye size={12} /> JSON
                    </button>
                    <button
                      className="btn btn-outline-cyan btn-sm"
                      style={{ padding: '3px 8px', fontSize: 10.5 }}
                      onClick={() => onInspectComparison(ev.raw_id)}
                    >
                      Diff
                    </button>
                    <button
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '3px 8px', fontSize: 10.5 }}
                      onClick={() => onInspectLineage(ev.raw_id)}
                    >
                      Lineage
                    </button>
                  </div>
                </td>
              </tr>
            ))}
            {events.length === 0 && (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
                  No events found in DuckDB. Ingest a log using "Process Ad-Hoc Log" above.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Process Ad-hoc Log Modal */}
      {showProcessModal && (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 200, padding: 20 }}>
          <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-active)', borderRadius: 8, width: '100%', maxWidth: 700, maxHeight: '90vh', overflowY: 'auto', padding: 20 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
              <h3 style={{ fontSize: 15, fontWeight: 700, color: '#fff' }}>Execute Complete 8-Stage Pipeline</h3>
              <button className="btn btn-secondary btn-sm" onClick={() => { setShowProcessModal(false); setProcessResult(null); }}>
                <X size={14} />
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 12 }}>
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Source ID</label>
                  <input className="input" value={adhocSource} onChange={(e) => setAdhocSource(e.target.value)} />
                </div>
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Preset Quick Loads</label>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button className="btn btn-secondary btn-sm" onClick={() => { setAdhocSource('openssh'); setAdhocLog('Jun 14 15:16:01 combo sshd[24580]: Accepted password for root from 192.168.1.50 port 54321 ssh2'); }}>
                      OpenSSH
                    </button>
                    <button className="btn btn-secondary btn-sm" onClick={() => { setAdhocSource('apache'); setAdhocLog('198.51.100.1 - jsmith [23/Jun/2026:14:32:10 +0000] "POST /api/v1/auth HTTP/1.1" 200 4523'); }}>
                      Apache
                    </button>
                    <button className="btn btn-secondary btn-sm" onClick={() => { setAdhocSource('windows'); setAdhocLog('{"EventID": 4624, "TargetUserName": "admin", "IpAddress": "10.0.0.5", "LogonType": 2}'); }}>
                      Windows
                    </button>
                  </div>
                </div>
              </div>

              <div>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Raw Log Line</label>
                <textarea className="textarea" rows={3} value={adhocLog} onChange={(e) => setAdhocLog(e.target.value)} />
              </div>

              <button className="btn btn-primary" onClick={handleProcessAdHoc} disabled={processing}>
                <Play className={`nav-icon ${processing ? 'spinner' : ''}`} />
                {processing ? 'Executing 8 Pipeline Stages...' : 'Run Pipeline Transformation'}
              </button>

              {processResult && (
                <div style={{ marginTop: 14 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                    <span className="badge badge-green">STATUS: {processResult.status.toUpperCase()}</span>
                    <span className="font-mono" style={{ fontSize: 11, color: 'var(--accent-cyan)' }}>
                      Raw SHA-256: {processResult.payload_hash.substring(0, 16)}...
                    </span>
                  </div>

                  <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                    Normalized OCSF v1.1.0 Result:
                  </div>
                  <div className="json-box">
                    <pre>{JSON.stringify(processResult.normalized_ocsf || {}, null, 2)}</pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Selected Event JSON Modal */}
      {selectedEvent && (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 200, padding: 20 }}>
          <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-active)', borderRadius: 8, width: '100%', maxWidth: 650, maxHeight: '85vh', overflowY: 'auto', padding: 20 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
              <div>
                <h3 style={{ fontSize: 14, fontWeight: 700, color: '#fff' }}>OCSF v1.1.0 Normalized Event Record</h3>
                <span className="font-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>ID: {selectedEvent.raw_id}</span>
              </div>
              <button className="btn btn-secondary btn-sm" onClick={() => setSelectedEvent(null)}>
                <X size={14} />
              </button>
            </div>
            <div className="json-box">
              <pre>{JSON.stringify(selectedEvent.ocsf_event || {}, null, 2)}</pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
