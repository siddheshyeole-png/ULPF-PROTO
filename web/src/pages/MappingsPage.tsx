import React, { useEffect, useState } from 'react';
import { api, MappingRecord, MappingStats } from '../api/client';
import { Layers, Search, PlusCircle, CheckCircle, Sliders, Shield, Tag } from 'lucide-react';

export const MappingsPage: React.FC = () => {
  const [mappings, setMappings] = useState<MappingRecord[]>([]);
  const [stats, setStats] = useState<MappingStats | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [sourceFilter, setSourceFilter] = useState<string>('');

  // Add rule modal
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [newSource, setNewSource] = useState<string>('*');
  const [newSourceField, setNewSourceField] = useState<string>('');
  const [newConcept, setNewConcept] = useState<string>('');
  const [newTarget, setNewTarget] = useState<string>('');

  const loadData = async () => {
    setLoading(true);
    try {
      const [mList, mStats] = await Promise.all([
        api.getMappings({ search: search || undefined, source: sourceFilter || undefined }),
        api.getMappingStats(),
      ]);
      setMappings(mList || []);
      setStats(mStats);
    } catch (err) {
      console.error('Failed to load mappings', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [sourceFilter]);

  const handleCreateMapping = async () => {
    if (!newSourceField.trim() || !newTarget.trim()) return;
    try {
      await api.createMapping({
        source: newSource,
        source_field: newSourceField,
        semantic_concept: newConcept || undefined,
        ocsf_target: newTarget,
      });
      setShowAddModal(false);
      setNewSourceField('');
      setNewConcept('');
      setNewTarget('');
      loadData();
    } catch (err: any) {
      alert(`Error creating mapping: ${err.message}`);
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Semantic & OCSF Mapping Registry</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Central catalog of field extraction rules, OSSEM Common Data Model normalizers, and OCSF targets.
          </p>
        </div>
        <button className="btn btn-primary btn-sm" onClick={() => setShowAddModal(true)}>
          <PlusCircle size={14} /> Add Mapping Rule
        </button>
      </div>

      {/* Stats Cards */}
      <div className="grid-cols-4">
        <div className="card">
          <div className="card-header">
            <span className="card-title"><Layers size={15} color="var(--accent-cyan)" /> Total Rules</span>
            <span className="badge badge-cyan">ACTIVE</span>
          </div>
          <div className="metric-value">{stats?.total_mappings.toLocaleString() ?? '0'}</div>
          <div className="metric-label">Registered Field Mappings</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Shield size={15} color="var(--accent-green)" /> High Confidence</span>
            <span className="badge badge-green">&ge; 90%</span>
          </div>
          <div className="metric-value" style={{ color: 'var(--accent-green)' }}>
            {stats?.confidence_distribution['high (>= 0.9)'] ?? '0'}
          </div>
          <div className="metric-label">Deterministic Mappings</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Tag size={15} color="var(--accent-purple)" /> OSSEM DDM / CDM</span>
            <span className="badge badge-purple">BUILT-IN</span>
          </div>
          <div className="metric-value">
            {((stats?.by_method['ossem_ddm'] || 0) + (stats?.by_method['ossem_cdm'] || 0)).toLocaleString()}
          </div>
          <div className="metric-label">Knowledge Base Rules</div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title"><Sliders size={15} color="var(--accent-amber)" /> Custom / AI</span>
            <span className="badge badge-amber">LOCAL</span>
          </div>
          <div className="metric-value">
            {((stats?.by_method['public_schema'] || 0) + (stats?.by_method['manual'] || 0) + (stats?.by_method['drain3'] || 0)).toLocaleString()}
          </div>
          <div className="metric-label">Source & Drain3 Rules</div>
        </div>
      </div>

      {/* Filter Row */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
          <input
            className="input"
            style={{ paddingLeft: 34 }}
            placeholder="Search source field, semantic concept, or target OCSF path..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadData()}
          />
        </div>
        <select className="select" style={{ width: 180 }} value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
          <option value="">All Sources (*)</option>
          <option value="windows">Windows</option>
          <option value="linux">Linux</option>
          <option value="openssh">OpenSSH</option>
          <option value="apache">Apache</option>
          <option value="zeek">Zeek</option>
          <option value="suricata">Suricata</option>
          <option value="vendor-x">Vendor-X</option>
        </select>
        <button className="btn btn-secondary btn-sm" onClick={loadData}>
          Filter
        </button>
      </div>

      {/* Mappings Table */}
      <div className="table-container">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '12%' }}>Source</th>
              <th style={{ width: '22%' }}>Source Field Key</th>
              <th style={{ width: '22%' }}>Semantic Concept</th>
              <th style={{ width: '26%' }}>Target OCSF Schema Path</th>
              <th style={{ width: '10%' }}>Method</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {mappings.map((m, idx) => (
              <tr key={idx}>
                <td>
                  <span className="badge badge-gray font-mono">{m.source}</span>
                </td>
                <td>
                  <span className="font-mono" style={{ fontWeight: 600, color: '#fff' }}>{m.source_field}</span>
                </td>
                <td>
                  {m.semantic_concept ? (
                    <span className="badge badge-purple">{m.semantic_concept}</span>
                  ) : (
                    <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>—</span>
                  )}
                </td>
                <td>
                  <span className="font-mono" style={{ color: 'var(--accent-cyan)', fontWeight: 600 }}>
                    {m.ocsf_target}
                  </span>
                </td>
                <td>
                  <span className="badge badge-gray">{m.method}</span>
                </td>
                <td>
                  <span className={`badge ${m.confidence >= 0.9 ? 'badge-green' : m.confidence >= 0.7 ? 'badge-amber' : 'badge-gray'}`}>
                    {(m.confidence * 100).toFixed(0)}%
                  </span>
                </td>
              </tr>
            ))}
            {mappings.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
                  No mapping rules found matching current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Add Mapping Rule Modal */}
      {showAddModal && (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.75)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 200, padding: 20 }}>
          <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-active)', borderRadius: 8, width: '100%', maxWidth: 500, padding: 20 }}>
            <h3 style={{ fontSize: 15, fontWeight: 700, color: '#fff', marginBottom: 14 }}>Register Custom Field Mapping</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Source Scope (* for all)</label>
                <input className="input" value={newSource} onChange={(e) => setNewSource(e.target.value)} />
              </div>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Source Field Key</label>
                <input className="input" value={newSourceField} onChange={(e) => setNewSourceField(e.target.value)} placeholder="e.g. client_addr" />
              </div>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Semantic Concept (Optional)</label>
                <input className="input" value={newConcept} onChange={(e) => setNewConcept(e.target.value)} placeholder="e.g. source_ip" />
              </div>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>Target OCSF Attribute Path</label>
                <input className="input font-mono" value={newTarget} onChange={(e) => setNewTarget(e.target.value)} placeholder="e.g. src_endpoint.ip" />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button className="btn btn-secondary" onClick={() => setShowAddModal(false)}>Cancel</button>
                <button className="btn btn-primary" onClick={handleCreateMapping}>Register Rule</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
