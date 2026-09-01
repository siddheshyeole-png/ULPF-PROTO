import React, { useState } from 'react';
import { api, OnboardingSession, CandidateMapping } from '../api/client';
import { Sparkles, CheckCircle2, AlertCircle, Save, ArrowRight, Play, FileCode, Check } from 'lucide-react';

const SAMPLE_PRESETS: Record<string, { source: string; text: string }> = {
  'Vendor-X Firewall': {
    source: 'vendor-x',
    text: `2026-08-31 22:30:15 [VENDOR-X-FIREWALL] src_ip=10.1.2.50 src_port=54321 dst_ip=198.51.100.1 dst_port=443 proto=TCP action=DENY user=jdoe policy_id=9920 session_id=987654
2026-08-31 22:30:16 [VENDOR-X-FIREWALL] src_ip=10.1.2.51 src_port=54322 dst_ip=198.51.100.1 dst_port=80 proto=TCP action=ALLOW user=alice policy_id=9921 session_id=987655
2026-08-31 22:30:18 [VENDOR-X-AUTH] auth_type=MFA status=SUCCESS user=admin src_ip=10.0.0.15 realm=corporate`,
  },
  'Custom JSON Webhook': {
    source: 'custom-api',
    text: `{"timestamp":"2026-08-31T22:35:00Z","client_ip":"192.168.1.100","http_method":"POST","endpoint":"/api/login","status_code":200,"user_account":"security_admin","execution_time_ms":42.5}`,
  },
  'Legacy Mainframe Batch': {
    source: 'mainframe-app',
    text: `2026-08-31 22:40:01 SYS-JOB-7701 PROGRAM=ACCTPAY USER=BATCH01 STATUS=COMPLETED DURATION=1440S RECORDS=9502`,
  },
};

export const OnboardingPage: React.FC = () => {
  const [sourceName, setSourceName] = useState<string>('vendor-x');
  const [sampleText, setSampleText] = useState<string>(SAMPLE_PRESETS['Vendor-X Firewall'].text);
  const [loading, setLoading] = useState<boolean>(false);
  const [session, setSession] = useState<OnboardingSession | null>(null);
  const [mappings, setMappings] = useState<CandidateMapping[]>([]);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleAnalyze = async () => {
    if (!sourceName.trim() || !sampleText.trim()) return;
    setLoading(true);
    setError(null);
    setSaveSuccess(null);
    try {
      const res = await api.analyzeOnboarding(sourceName, sampleText);
      setSession(res);
      setMappings(res.candidate_mappings || []);
    } catch (err: any) {
      setError(err.message || 'Analysis failed');
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateMapping = (index: number, field: keyof CandidateMapping, value: any) => {
    const updated = [...mappings];
    updated[index] = { ...updated[index], [field]: value };
    setMappings(updated);
  };

  const handleApproveAndSave = async () => {
    if (!session) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.approveOnboarding(sourceName, mappings, session.session_id);
      setSaveSuccess(res.message);
    } catch (err: any) {
      setError(err.message || 'Failed to save configuration');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Unknown Source Onboarding Studio</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Automated format discovery, Drain3 template clustering, and interactive candidate mapping review.
          </p>
        </div>
      </div>

      {error && (
        <div style={{ padding: 14, background: 'var(--accent-red-glow)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 6, color: '#fca5a5', marginBottom: 20, display: 'flex', alignItems: 'center', gap: 10 }}>
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}

      {saveSuccess && (
        <div style={{ padding: 14, background: 'var(--accent-green-glow)', border: '1px solid rgba(16,185,129,0.3)', borderRadius: 6, color: '#86efac', marginBottom: 20, display: 'flex', alignItems: 'center', gap: 10 }}>
          <CheckCircle2 size={18} />
          <span>{saveSuccess}</span>
        </div>
      )}

      <div className="grid-cols-2">
        {/* Left: Input Form */}
        <div className="card">
          <div className="card-header">
            <span className="card-title"><FileCode size={16} color="var(--accent-cyan)" /> Sample Ingestion</span>
            <div style={{ display: 'flex', gap: 6 }}>
              {Object.keys(SAMPLE_PRESETS).map((k) => (
                <button
                  key={k}
                  className="btn btn-secondary btn-sm"
                  style={{ fontSize: 10.5 }}
                  onClick={() => {
                    setSourceName(SAMPLE_PRESETS[k].source);
                    setSampleText(SAMPLE_PRESETS[k].text);
                  }}
                >
                  {k}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
              <label style={{ display: 'block', fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                Source Identifier
              </label>
              <input
                className="input"
                value={sourceName}
                onChange={(e) => setSourceName(e.target.value)}
                placeholder="e.g. vendor-firewall-v2"
              />
            </div>

            <div>
              <label style={{ display: 'block', fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                Raw Log Payload (single or multi-line sample)
              </label>
              <textarea
                className="textarea"
                rows={9}
                value={sampleText}
                onChange={(e) => setSampleText(e.target.value)}
                placeholder="Paste raw log lines here..."
              />
            </div>

            <button className="btn btn-primary" onClick={handleAnalyze} disabled={loading || !sampleText.trim()}>
              <Play className={`nav-icon ${loading ? 'spinner' : ''}`} />
              {loading ? 'Mining Templates & Detecting...' : 'Analyze Log Sample'}
            </button>
          </div>
        </div>

        {/* Right: Detection & Drain3 Analysis */}
        <div className="card">
          <div className="card-header">
            <span className="card-title"><Sparkles size={16} color="var(--accent-purple)" /> AI / Discovery Telemetry</span>
            {session && <span className="badge badge-green">ANALYSIS READY</span>}
          </div>

          {!session ? (
            <div style={{ textAlign: 'center', padding: '60px 20px', color: 'var(--text-muted)' }}>
              <p>Paste a raw sample on the left and click <strong>Analyze Log Sample</strong>.</p>
              <p style={{ fontSize: 11, marginTop: 8 }}>
                Drain3 will cluster log variables and generate candidate field mappings against the local OSSEM catalog.
              </p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
                <div style={{ background: 'var(--bg-input)', padding: 10, borderRadius: 6, border: '1px solid var(--border-subtle)' }}>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Detected Format</div>
                  <div className="font-mono" style={{ fontWeight: 700, color: 'var(--accent-cyan)' }}>
                    {session.detected_format.toUpperCase()}
                  </div>
                </div>
                <div style={{ background: 'var(--bg-input)', padding: 10, borderRadius: 6, border: '1px solid var(--border-subtle)' }}>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Parser Selected</div>
                  <div className="font-mono" style={{ fontWeight: 700, color: '#fff' }}>
                    {session.selected_parser}
                  </div>
                </div>
                <div style={{ background: 'var(--bg-input)', padding: 10, borderRadius: 6, border: '1px solid var(--border-subtle)' }}>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Confidence</div>
                  <div className="font-mono" style={{ fontWeight: 700, color: 'var(--accent-green)' }}>
                    {(session.format_confidence * 100).toFixed(0)}%
                  </div>
                </div>
              </div>

              {session.drain3_template && (
                <div>
                  <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                    Mined Drain3 Template Structure:
                  </div>
                  <div className="json-box" style={{ fontSize: 11, color: 'var(--accent-amber)', maxHeight: 120 }}>
                    {session.drain3_template}
                  </div>
                </div>
              )}

              <div>
                <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                  Extracted Dynamic Tokens ({Object.keys(session.extracted_fields || {}).length} variables):
                </div>
                <div className="json-box" style={{ maxHeight: 140 }}>
                  <pre>{JSON.stringify(session.extracted_fields, null, 2)}</pre>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Candidate Mappings Table */}
      {mappings.length > 0 && (
        <div className="table-container" style={{ marginTop: 24 }}>
          <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <h3 style={{ fontSize: 13, fontWeight: 600, color: '#fff' }}>Candidate Field Mapping Review</h3>
              <p style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Review and adjust semantic targets before approving. All configurations persist to local schemas.
              </p>
            </div>
            <button className="btn btn-primary btn-sm" onClick={handleApproveAndSave} disabled={loading}>
              <Save size={14} /> Approve & Save Configuration
            </button>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '20%' }}>Source Field Token</th>
                <th style={{ width: '22%' }}>Sample Extracted Value</th>
                <th style={{ width: '22%' }}>Semantic Concept</th>
                <th style={{ width: '24%' }}>Target OCSF Field Path</th>
                <th>Confidence</th>
              </tr>
            </thead>
            <tbody>
              {mappings.map((m, idx) => (
                <tr key={idx}>
                  <td>
                    <span className="font-mono" style={{ fontWeight: 600, color: '#fff' }}>{m.source_field}</span>
                  </td>
                  <td>
                    <span className="font-mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                      {typeof m.sample_value === 'object' ? JSON.stringify(m.sample_value) : String(m.sample_value)}
                    </span>
                  </td>
                  <td>
                    <input
                      className="input"
                      style={{ padding: '4px 8px', fontSize: 11.5 }}
                      value={m.semantic_concept || ''}
                      onChange={(e) => handleUpdateMapping(idx, 'semantic_concept', e.target.value)}
                      placeholder="e.g. source_ip, username"
                    />
                  </td>
                  <td>
                    <input
                      className="input font-mono"
                      style={{ padding: '4px 8px', fontSize: 11.5, color: 'var(--accent-cyan)' }}
                      value={m.ocsf_target || 'unmapped'}
                      onChange={(e) => handleUpdateMapping(idx, 'ocsf_target', e.target.value)}
                      placeholder="e.g. src_endpoint.ip"
                    />
                  </td>
                  <td>
                    <span className="badge badge-cyan font-mono">
                      {(m.confidence * 100).toFixed(0)}%
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
