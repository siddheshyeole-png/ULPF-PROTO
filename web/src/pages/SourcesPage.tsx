import React, { useEffect, useState } from 'react';
import { api, SourceItem } from '../api/client';
import { Server, Search, CheckCircle, PlusCircle, RefreshCw, Filter, Layers } from 'lucide-react';

export const SourcesPage: React.FC<{ onNavigateToOnboard: () => void }> = ({ onNavigateToOnboard }) => {
  const [sources, setSources] = useState<SourceItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');

  const loadSources = async () => {
    setLoading(true);
    try {
      const data = await api.getSources();
      setSources(data);
    } catch (err) {
      console.error('Failed to load sources', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSources();
  }, []);

  const categories = ['ALL', ...Array.from(new Set(sources.map((s) => s.category)))];

  const filteredSources = sources.filter((s) => {
    const matchesSearch =
      s.display_name.toLowerCase().includes(search.toLowerCase()) ||
      s.source_id.toLowerCase().includes(search.toLowerCase()) ||
      s.vendor.toLowerCase().includes(search.toLowerCase());
    const matchesCategory = selectedCategory === 'ALL' || s.category === selectedCategory;
    return matchesSearch && matchesCategory;
  });

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Log Sources Catalog</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Manage built-in and enterprise custom log sources, format parsers, and live ingested event volumes.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-secondary btn-sm" onClick={loadSources}>
            <RefreshCw className={`nav-icon ${loading ? 'spinner' : ''}`} /> Refresh
          </button>
          <button className="btn btn-primary btn-sm" onClick={onNavigateToOnboard}>
            <PlusCircle size={14} /> Onboard New Source
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
          <input
            className="input"
            style={{ paddingLeft: 34 }}
            placeholder="Search by source identifier, vendor, or parser..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <Filter size={14} style={{ color: 'var(--text-muted)' }} />
          {categories.map((cat) => (
            <button
              key={cat}
              className={`btn btn-sm ${selectedCategory === cat ? 'btn-primary' : 'btn-secondary'}`}
              style={{ fontSize: 11 }}
              onClick={() => setSelectedCategory(cat)}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Sources Table */}
      <div className="table-container">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '18%' }}>Source ID</th>
              <th style={{ width: '22%' }}>Display Name / Vendor</th>
              <th style={{ width: '16%' }}>Detected Format</th>
              <th style={{ width: '20%' }}>Target OCSF Class</th>
              <th style={{ width: '12%' }}>Ingested Events</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filteredSources.map((src) => (
              <tr key={src.source_id}>
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Server size={14} color="var(--accent-cyan)" />
                    <span className="font-mono" style={{ fontWeight: 600, color: '#fff' }}>
                      {src.source_id}
                    </span>
                  </div>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2, paddingLeft: 22 }}>
                    Category: {src.category}
                  </div>
                </td>
                <td>
                  <div style={{ color: '#fff', fontWeight: 500 }}>{src.display_name}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{src.vendor}</div>
                </td>
                <td>
                  <span className="badge badge-gray">{src.format}</span>
                  <div className="font-mono" style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 3 }}>
                    Parser: {src.recommended_parser}
                  </div>
                </td>
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <Layers size={13} color="var(--accent-purple)" />
                    <span style={{ color: 'var(--accent-purple)', fontSize: 11.5, fontWeight: 500 }}>
                      {src.target_ocsf_class}
                    </span>
                  </div>
                </td>
                <td>
                  <span className="font-mono" style={{ fontWeight: 700, color: src.event_count > 0 ? 'var(--accent-cyan)' : 'var(--text-muted)' }}>
                    {src.event_count.toLocaleString()}
                  </span>
                  <span style={{ fontSize: 10, color: 'var(--text-muted)', marginLeft: 4 }}>events</span>
                </td>
                <td>
                  <span className={`badge ${src.is_active ? 'badge-green' : 'badge-gray'}`}>
                    <CheckCircle size={10} />
                    {src.is_active ? 'ACTIVE' : 'INACTIVE'}
                  </span>
                </td>
              </tr>
            ))}
            {filteredSources.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>
                  No sources matched your query. Click "Onboard New Source" to add one.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
