import React, { useEffect, useState } from 'react';
import { api, BenchmarkDatasetInfo, BenchmarkMetricResult } from '../api/client';
import { BarChart3, Play, RefreshCw, Zap, CheckCircle2, Clock, Layers, ShieldCheck } from 'lucide-react';

export const BenchmarksPage: React.FC = () => {
  const [datasets, setDatasets] = useState<BenchmarkDatasetInfo[]>([]);
  const [selectedDataset, setSelectedDataset] = useState<string>('openssh');
  const [loadingManifest, setLoadingManifest] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [result, setResult] = useState<BenchmarkMetricResult | null>(null);

  const loadManifest = async () => {
    setLoadingManifest(true);
    try {
      const manifest = await api.getBenchmarksManifest();
      setDatasets(manifest.datasets || []);
      if (manifest.datasets?.length) {
        setSelectedDataset(manifest.datasets[0].dataset_id);
      }
    } catch (e) {
      console.error('Failed to load benchmark manifest', e);
    } finally {
      setLoadingManifest(false);
    }
  };

  useEffect(() => {
    loadManifest();
  }, []);

  const handleRunBenchmark = async (datasetId?: string) => {
    const target = datasetId || selectedDataset;
    setRunning(true);
    try {
      const metric = await api.runBenchmark(target);
      setResult(metric);
    } catch (err: any) {
      alert(`Benchmark execution failed: ${err.message}`);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, color: '#fff' }}>Empirical Benchmark Runner</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>
            Empirical throughput (EPS), format parsing fidelity, and OCSF compliance testing against standard LOGPAI LogHub datasets.
          </p>
        </div>
      </div>

      {/* Dataset Selection Grid */}
      <div className="grid-cols-3" style={{ marginBottom: 24 }}>
        {datasets.map((d) => (
          <div
            key={d.dataset_id}
            className="card"
            style={{
              cursor: 'pointer',
              borderColor: selectedDataset === d.dataset_id ? 'var(--accent-cyan)' : 'var(--border-subtle)',
              background: selectedDataset === d.dataset_id ? 'var(--bg-card-hover)' : 'var(--bg-card)',
            }}
            onClick={() => setSelectedDataset(d.dataset_id)}
          >
            <div className="card-header">
              <span className="card-title font-mono" style={{ fontSize: 13 }}>{d.name}</span>
              <span className="badge badge-gray font-mono">{d.format_hint}</span>
            </div>
            <p style={{ fontSize: 11.5, color: 'var(--text-muted)', minHeight: 34 }}>{d.description}</p>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12, paddingTop: 10, borderTop: '1px solid var(--border-subtle)' }}>
              <span className="font-mono" style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
                {d.lines_count} lines ({d.size_bytes} B)
              </span>
              <button
                className={`btn btn-sm ${selectedDataset === d.dataset_id ? 'btn-primary' : 'btn-secondary'}`}
                style={{ fontSize: 11 }}
                onClick={(e) => {
                  e.stopPropagation();
                  setSelectedDataset(d.dataset_id);
                  handleRunBenchmark(d.dataset_id);
                }}
                disabled={running}
              >
                <Play size={12} /> Run
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Benchmark Results */}
      {result && (
        <div style={{ marginTop: 10 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
            <h3 style={{ fontSize: 15, fontWeight: 700, color: '#fff' }}>
              Execution Metrics: <span style={{ color: 'var(--accent-cyan)' }}>{result.name}</span>
            </h3>
            <span className="badge badge-green font-mono">
              TOTAL DURATION: {result.duration_ms.toFixed(2)} ms
            </span>
          </div>

          <div className="grid-cols-4">
            <div className="card">
              <div className="card-header">
                <span className="card-title"><Zap size={15} color="var(--accent-cyan)" /> Throughput</span>
                <span className="badge badge-cyan">LIVE EPS</span>
              </div>
              <div className="metric-value" style={{ color: 'var(--accent-cyan)' }}>
                {result.throughput_eps.toFixed(1)} <span style={{ fontSize: 14, fontWeight: 400 }}>EPS</span>
              </div>
              <div className="metric-label">Events Processed / Second</div>
            </div>

            <div className="card">
              <div className="card-header">
                <span className="card-title"><CheckCircle2 size={15} color="var(--accent-green)" /> Parsing Rate</span>
                <span className="badge badge-green">ACCURACY</span>
              </div>
              <div className="metric-value" style={{ color: 'var(--accent-green)' }}>
                {result.parsing_accuracy_pct.toFixed(1)}%
              </div>
              <div className="metric-label">{result.parsed_count} / {result.total_events} Events Parsed</div>
            </div>

            <div className="card">
              <div className="card-header">
                <span className="card-title"><Layers size={15} color="var(--accent-purple)" /> OCSF Compliance</span>
                <span className="badge badge-purple">NORMALIZED</span>
              </div>
              <div className="metric-value" style={{ color: 'var(--accent-purple)' }}>
                {result.ocsf_compliance_pct.toFixed(1)}%
              </div>
              <div className="metric-label">{result.ocsf_count} / {result.total_events} Validated OCSF</div>
            </div>

            <div className="card">
              <div className="card-header">
                <span className="card-title"><ShieldCheck size={15} color="var(--accent-amber)" /> Traceability</span>
                <span className="badge badge-amber">LINEAGE</span>
              </div>
              <div className="metric-value" style={{ color: 'var(--accent-amber)' }}>
                {result.traceability_pct.toFixed(1)}%
              </div>
              <div className="metric-label">{result.unique_templates} Unique Templates</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
