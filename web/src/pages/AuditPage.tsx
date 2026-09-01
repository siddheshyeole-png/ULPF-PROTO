import React, { useEffect, useState } from 'react';
import { api, AuditLogEntry } from '../api/client';
import { ShieldCheck, Lock, RefreshCw, KeyRound, CheckCircle2, AlertCircle } from 'lucide-react';

export const AuditPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  // Standalone hash verifier
  const [verifyText, setVerifyText] = useState<string>('');
  const [expectedHash, setExpectedHash] = useState<string>('');
  const [verifyResult, setVerifyResult] = useState<{ match: boolean; computed: string } | null>(null);

  const loadAuditLogs = async () => {
    setLoading(true);
    try {
      const data = await api.getAuditLogs(50);
      setLogs(data || []);
    } catch (e) {
      console.error('Failed to load audit logs', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAuditLogs();
  }, []);

  const handleComputeHash = async () => {
    if (!verifyText) return;
    const msgBuffer = new TextEncoder().encode(verifyText);
    const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const hashHex = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');

    setVerifyResult({
      computed: hashHex,
      match: expectedHash.trim().toLowerCase() === hashHex.toLowerCase(),
    });
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Security & Audit Trail</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Cryptographic raw-event immutability logs, pipeline provenance verification, and security telemetry.
          </p>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={loadAuditLogs}>
          <RefreshCw className={`nav-icon ${loading ? 'spinner' : ''}`} /> Refresh Audit Trail
        </button>
      </div>

      {/* Security Assurance Cards */}
      <div className="grid-cols-3" style={{ marginBottom: 24 }}>
        <div className="card">
          <div className="card-header">
            <span className="card-title"><ShieldCheck size={16} color="var(--accent-green)" /> Immutability Guarantee</span>
            <span className="badge badge-green">ACTIVE</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Every raw log ingested into DuckDB has its SHA-256 checksum calculated on entry and verified on retrieval.
          </p>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Lock size={16} color="var(--accent-cyan)" /> Air-Gap Isolation</span>
            <span className="badge badge-cyan">VERIFIED</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Core transformation engine operates with 0 outbound socket connections, external DNS queries, or cloud LLM calls.
          </p>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><KeyRound size={16} color="var(--accent-purple)" /> Tamper Detection</span>
            <span className="badge badge-purple">STRICT</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Any payload mutation in storage invalidates lineage verification and triggers security alerts.
          </p>
        </div>
      </div>

      {/* Interactive Tamper Check Widget */}
      <div className="card" style={{ marginBottom: 24 }}>
        <div className="card-header">
          <span className="card-title"><ShieldCheck size={16} color="var(--accent-cyan)" /> Interactive SHA-256 Tamper-Detection Tool</span>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          <div>
            <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Raw Log Text String</label>
            <textarea
              className="textarea"
              rows={3}
              placeholder="Paste raw log string to calculate cryptographic hash..."
              value={verifyText}
              onChange={(e) => setVerifyText(e.target.value)}
            />
          </div>
          <div>
            <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Expected SHA-256 Hash</label>
            <input
              className="input font-mono"
              placeholder="e.g. 2ca80a2ad60187e90515dac8923e95a2d5bf194dc235048a827e8ef5c908ec4a"
              value={expectedHash}
              onChange={(e) => setExpectedHash(e.target.value)}
            />
            <button className="btn btn-primary" style={{ marginTop: 10, width: '100%' }} onClick={handleComputeHash}>
              Verify Cryptographic Integrity
            </button>
          </div>
        </div>

        {verifyResult && (
          <div style={{ marginTop: 14, padding: 12, borderRadius: 6, background: verifyResult.match ? 'var(--accent-green-glow)' : 'var(--accent-red-glow)', border: `1px solid ${verifyResult.match ? 'rgba(16,185,129,0.3)' : 'rgba(239,68,68,0.3)'}` }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: verifyResult.match ? 'var(--accent-green)' : '#fca5a5', fontWeight: 600, fontSize: 13 }}>
              {verifyResult.match ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />}
              <span>{verifyResult.match ? 'CRYPTOGRAPHIC CHECKSUM VERIFIED MATCH' : 'CHECKSUM MISMATCH DETECTED'}</span>
            </div>
            <div className="font-mono" style={{ fontSize: 11, color: '#cbd5e1', marginTop: 4 }}>
              Computed SHA-256: {verifyResult.computed}
            </div>
          </div>
        )}
      </div>

      {/* Audit Table */}
      <div className="table-container">
        <div style={{ padding: '12px 18px', borderBottom: '1px solid var(--border-subtle)' }}>
          <h3 style={{ fontSize: 13, fontWeight: 600, color: '#fff' }}>Immutable Audit Log Records</h3>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '12%' }}>Audit Ref</th>
              <th style={{ width: '15%' }}>Timestamp</th>
              <th style={{ width: '18%' }}>Event Type</th>
              <th style={{ width: '12%' }}>Source</th>
              <th style={{ width: '22%' }}>SHA-256 Checksum</th>
              <th>Integrity Status</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((log) => (
              <tr key={log.audit_id}>
                <td>
                  <span className="font-mono" style={{ fontWeight: 600, color: 'var(--accent-cyan)' }}>
                    {log.audit_id}
                  </span>
                </td>
                <td style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {log.timestamp ? new Date(log.timestamp).toLocaleString() : 'N/A'}
                </td>
                <td>
                  <span className="badge badge-cyan">{log.event_type}</span>
                </td>
                <td>
                  <span className="badge badge-gray font-mono">{log.source_id}</span>
                </td>
                <td>
                  <span className="font-mono" style={{ fontSize: 11, color: 'var(--accent-green)' }}>
                    {log.sha256_hash.substring(0, 16)}...
                  </span>
                </td>
                <td>
                  <span className="status-pill ready" style={{ fontSize: 10.5 }}>
                    <ShieldCheck size={12} /> {log.immutability_status}
                  </span>
                </td>
              </tr>
            ))}
            {logs.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>
                  No audit log entries found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
