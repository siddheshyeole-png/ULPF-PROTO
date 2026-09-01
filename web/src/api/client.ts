/**
 * ULPF Operator Console API Client
 * Connects React presentation UI directly to local ULPF Python services.
 */

const API_BASE = '/api/v1';

export interface DiagnosticItem {
  name: string;
  status: 'available' | 'missing' | 'degraded' | 'warning';
  version?: string;
  path?: string;
  details?: Record<string, any>;
  message?: string;
}

export interface DoctorReport {
  framework_name: string;
  framework_version: string;
  timestamp: string;
  is_ready: boolean;
  items: DiagnosticItem[];
}

export interface SystemStatus {
  framework_name: string;
  framework_version: string;
  is_ready: boolean;
  diagnostics: DoctorReport;
  storage: {
    db_path: string;
    engine: string;
    health: Record<string, any>;
    counts: {
      raw_events: number;
      parsed_events: number;
      semantic_events: number;
      normalized_events: number;
      lineage_records: number;
      sources_registered: number;
      mappings_active: number;
    };
  };
  schemas: {
    ocsf_classes_indexed: number;
    ossem_definitions: number;
    active_mappings_count: number;
  };
}

export interface SourceItem {
  source_id: string;
  display_name: string;
  vendor: string;
  format: string;
  recommended_parser: string;
  target_ocsf_class: string;
  category: string;
  description: string;
  event_count: number;
  is_active: boolean;
  type: 'built_in' | 'custom';
}

export interface CandidateMapping {
  source_field: string;
  sample_value: any;
  semantic_concept: string | null;
  ocsf_target: string;
  provider: string;
  confidence: number;
  provenance: string;
  is_approved?: boolean;
}

export interface OnboardingSession {
  session_id: string;
  source_name: string;
  sample_log: string;
  state: string;
  detected_format: string;
  format_confidence: number;
  selected_parser: string;
  is_unstructured: boolean;
  drain3_template?: string;
  drain3_cluster_id?: number;
  extracted_fields: Record<string, any>;
  candidate_mappings: CandidateMapping[];
  overall_confidence: number;
  saved_config_path?: string;
}

export interface LogEventRecord {
  raw_id: string;
  source_id: string;
  raw_payload: string;
  payload_hash: string;
  ingested_at: string;
  norm_id?: string;
  class_uid?: number;
  class_name?: string;
  category_uid?: number;
  ocsf_event?: Record<string, any>;
}

export interface EventListResponse {
  total: number;
  limit: number;
  offset: number;
  events: LogEventRecord[];
}

export interface ProcessPipelineResult {
  status: string;
  raw_event_id: string;
  raw_payload: string;
  payload_hash: string;
  normalized_event_id?: string;
  stage_results: Record<string, any>;
  normalized_ocsf?: Record<string, any>;
  errors: string[];
}

export interface MappingRecord {
  source: string;
  vendor: string;
  source_field: string;
  semantic_concept?: string;
  ocsf_target: string;
  method: string;
  confidence: number;
  provenance: string;
  version: string;
  approval_status: string;
  is_active: boolean;
}

export interface MappingStats {
  total_mappings: number;
  by_method: Record<string, number>;
  by_source: Record<string, number>;
  confidence_distribution: {
    'high (>= 0.9)': number;
    'medium (0.7 - 0.89)': number;
    'low (< 0.7)': number;
  };
}

export interface LineageStep {
  step_id: string;
  stage: string;
  step_name: string;
  component: string;
  version: string;
  component_version?: string;
  timestamp: string;
  status: string;
  input_ref?: string;
  output_ref?: string;
  duration_ms?: number;
  details?: Record<string, any>;
}

export interface EventLineage {
  status: string;
  raw_event_id: string;
  raw_payload: string;
  raw_sha256: string;
  integrity_verified: boolean;
  total_steps: number;
  created_at?: string;
  steps: LineageStep[];
}

export interface BenchmarkDatasetInfo {
  dataset_id: string;
  name: string;
  source_system: string;
  description: string;
  sample_file: string;
  lines_count: number;
  size_bytes: number;
  format_hint: string;
}

export interface BenchmarkMetricResult {
  dataset_id: string;
  name: string;
  total_events: number;
  unique_templates: number;
  parsed_count: number;
  semantic_count: number;
  ocsf_count: number;
  traceable_count: number;
  parsing_accuracy_pct: number;
  semantic_accuracy_pct: number;
  ocsf_compliance_pct: number;
  traceability_pct: number;
  duration_ms: number;
  throughput_eps: number;
  avg_latency_ms: number;
  detected_formats: Record<string, number>;
}

export interface AuditLogEntry {
  audit_id: string;
  timestamp: string;
  event_type: string;
  source_id: string;
  target_ref: string;
  sha256_hash: string;
  immutability_status: string;
  actor: string;
  details: string;
}

export interface EventComparison {
  raw_event_id: string;
  source_id: string;
  raw_payload: string;
  payload_hash: string;
  ingested_at?: string;
  normalized_event?: Record<string, any>;
  ocsf_json?: Record<string, any>;
  lineage_steps_count: number;
  integrity_verified: boolean;
}

// ---------------------------------------------------------------------------
// API Methods
// ---------------------------------------------------------------------------

async function apiFetch<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...options?.headers,
    },
  });
  if (!res.ok) {
    const errorText = await res.text();
    let errorDetail = errorText;
    try {
      const parsed = JSON.parse(errorText);
      if (parsed.detail) errorDetail = parsed.detail;
    } catch {
      // keep raw string
    }
    throw new Error(errorDetail || `HTTP error ${res.status}`);
  }
  return res.json();
}

export const api = {
  // Page 1: Framework Status
  getDoctor: () => apiFetch<DoctorReport>(`${API_BASE}/doctor`),
  getSystemStatus: () => apiFetch<SystemStatus>(`${API_BASE}/status`),

  // Page 2: Sources Catalog
  getSources: () => apiFetch<SourceItem[]>(`${API_BASE}/sources`),

  // Page 3: Onboarding Studio
  analyzeOnboarding: (source_name: string, sample_text: string) =>
    apiFetch<OnboardingSession>(`${API_BASE}/onboard/analyze`, {
      method: 'POST',
      body: JSON.stringify({ source_name, sample_text }),
    }),
  approveOnboarding: (source_name: string, approved_mappings: any[], session_id?: string) =>
    apiFetch<{ status: string; saved_config_path: string; mappings_count: number; message: string }>(
      `${API_BASE}/onboard/approve`,
      {
        method: 'POST',
        body: JSON.stringify({ source_name, approved_mappings, session_id }),
      }
    ),

  // Page 4: Event Explorer & Ad-hoc Processing
  getEvents: (params?: { source?: string; class_uid?: number; search?: string; limit?: number; offset?: number }) => {
    const q = new URLSearchParams();
    if (params?.source) q.set('source', params.source);
    if (params?.class_uid) q.set('class_uid', String(params.class_uid));
    if (params?.search) q.set('search', params.search);
    if (params?.limit) q.set('limit', String(params.limit));
    if (params?.offset) q.set('offset', String(params.offset));
    return apiFetch<EventListResponse>(`${API_BASE}/events?${q.toString()}`);
  },
  processAdHocLog: (log_text: string, source: string = 'ad_hoc') =>
    apiFetch<ProcessPipelineResult>(`${API_BASE}/events/process`, {
      method: 'POST',
      body: JSON.stringify({ log_text, source }),
    }),

  // Page 5: Mapping Registry
  getMappings: (params?: { source?: string; search?: string }) => {
    const q = new URLSearchParams();
    if (params?.source) q.set('source', params.source);
    if (params?.search) q.set('search', params.search);
    return apiFetch<MappingRecord[]>(`${API_BASE}/mappings?${q.toString()}`);
  },
  getMappingStats: () => apiFetch<MappingStats>(`${API_BASE}/mappings/stats`),
  createMapping: (data: {
    source: string;
    source_field: string;
    semantic_concept?: string;
    ocsf_target: string;
    vendor?: string;
    method?: string;
    confidence?: number;
  }) =>
    apiFetch<{ status: string; record: MappingRecord }>(`${API_BASE}/mappings`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  // Page 6: Raw vs Normalized Diff
  getEventComparison: (eventId: string) =>
    apiFetch<EventComparison>(`${API_BASE}/events/${eventId}/comparison`),

  // Page 7: Lineage DAG Inspector
  getLineage: (eventId: string) => apiFetch<EventLineage>(`${API_BASE}/lineage/${eventId}`),
  getRecentLineage: (limit: number = 10) =>
    apiFetch<Array<{ raw_event_id: string; source_id: string; raw_payload: string; payload_hash: string; steps_count: number; steps: any[]; created_at: string }>>(
      `${API_BASE}/lineage/recent?limit=${limit}`
    ),

  // Page 8: Benchmark Runner
  getBenchmarksManifest: () => apiFetch<{ datasets: BenchmarkDatasetInfo[] }>(`${API_BASE}/benchmarks`),
  runBenchmark: (dataset_id: string) =>
    apiFetch<BenchmarkMetricResult>(`${API_BASE}/benchmarks/run`, {
      method: 'POST',
      body: JSON.stringify({ dataset_id }),
    }),

  // Page 9: Security & Audit Logs
  getAuditLogs: (limit: number = 50) => apiFetch<AuditLogEntry[]>(`${API_BASE}/audit/logs?limit=${limit}`),
};
