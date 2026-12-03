
import React, {
  useState,
  useEffect,
  useCallback
} from 'react';

import {
  Activity,
  Shield,
  Bell,
  Globe,
  Search,
  RefreshCw
} from 'lucide-react';

const API = 'http://127.0.0.1:8000';

const pct = n =>
  n == null ? 'N/A' : `${(n * 100).toFixed(2)}%`;

const num = n =>
  n?.toLocaleString() ?? '—';

const date = n =>
  n ? new Date(n * 1000).toLocaleString() : 'N/A';


async function request(path, options) {

  const response = await fetch(
    API + path,
    options
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      typeof data.detail === 'string'
        ? data.detail
        : 'API request failed'
    );
  }

  return data;
}


// =========================================
// GEOGRAPHIC INFORMATION
// =========================================

function GeoInfo({ title, geo }) {

  const fields = [
    ['IP address', geo?.ip],
    ['IP type', geo?.ip_type],
    ['Country', geo?.country],
    ['City', geo?.city],
    ['Region', geo?.region],
    ['Organization', geo?.organization],
    ['ASN', geo?.asn ? `AS${geo.asn}` : null],
    ['Latitude', geo?.latitude],
    ['Longitude', geo?.longitude]
  ];

  return (
    <div className="v43-geo">

      <h4>
        <Globe size={16}/> {title}
      </h4>

      {fields.map(([label, value]) => (
        <div className="v43-field" key={label}>
          <span>{label}</span>
          <strong>{value ?? 'N/A'}</strong>
        </div>
      ))}

      <small>
        {geo?.status ?? 'Geolocation unavailable'}
      </small>

      {geo?.latitude != null &&
       geo?.longitude != null && (

        <a
          href={
            `https://www.openstreetmap.org/` +
            `?mlat=${geo.latitude}` +
            `&mlon=${geo.longitude}` +
            `#map=8/${geo.latitude}/${geo.longitude}`
          }
          target="_blank"
          rel="noopener noreferrer"
        >
          View approximate location
        </a>

      )}

    </div>
  );
}


// =========================================
// MAIN LIVE ALERT COMPONENT
// =========================================

export default function LiveAlerts({
  compact = false,
  query = ''
}) {

  const [live, setLive] = useState(null);

  const [summary, setSummary] = useState(null);

  const [alerts, setAlerts] = useState([]);

  const [selected, setSelected] = useState(null);

  const [severity, setSeverity] = useState('All');

  const [status, setStatus] = useState('All');

  const [search, setSearch] = useState('');

  const [error, setError] = useState('');

  const [busy, setBusy] = useState(false);


  // =======================================
  // FETCH LIVE DATA
  // =======================================

  const refresh = useCallback(async (signal) => {

    try {

      const params = new URLSearchParams({
        limit: compact ? '10' : '1000',
        severity,
        status
      });

      const [l, s, a] = await Promise.all([

        request('/api/live/status', { signal }),

        request('/api/alerts/summary', { signal }),

        request(
          '/api/alerts?' + params.toString(),
          { signal }
        )

      ]);

      if (signal?.aborted) return;

      setLive(l);

      setSummary(s);

      setAlerts(a.alerts ?? []);

      setError('');

    } catch (e) {

      if (e.name !== 'AbortError') {
        setError(e.message);
      }

    }

  }, [compact, severity, status]);


  // =======================================
  // AUTOMATIC REFRESH
  // =======================================

  useEffect(() => {

    const controller = new AbortController();

    let timer;

    async function poll() {

      await refresh(controller.signal);

      if (!controller.signal.aborted) {

        timer = setTimeout(poll, 2000);

      }

    }

    poll();

    return () => {

      controller.abort();

      clearTimeout(timer);

    };

  }, [refresh]);


  // =======================================
  // SEARCH FILTER
  // =======================================

  const filtered = alerts.filter(a => {

    const content = JSON.stringify(a).toLowerCase();

    return (
      content.includes(search.toLowerCase()) &&
      content.includes(query.toLowerCase())
    );

  });

  const active =
    filtered.find(a => a.id === selected)
    ?? filtered[0];


  // =======================================
  // UPDATE ALERT STATUS
  // =======================================

  async function changeStatus(id, newStatus) {

    setBusy(true);

    try {

      await request(
        `/api/alerts/${id}/status`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            status: newStatus
          })
        }
      );

      await refresh();

    } catch (e) {

      setError(e.message);

    } finally {

      setBusy(false);

    }

  }


  const stats = live?.stats ?? {};


  return (

    <div className="v43-container">

      <section className="panel v43-header">

        <div>

          <h3>
            <Activity size={19}/>
            Live Security Operations
          </h3>

          <small>
            SentinelAI V4.3 · Experimental AI detection
          </small>

        </div>

        <span className={
          live?.running
            ? 'v43-running'
            : 'v43-stopped'
        }>

          {!live
            ? '○ CONNECTING'
            : live.running
              ? '● CAPTURE RUNNING'
              : '● CAPTURE STOPPED'}

        </span>

      </section>

      {error && (
        <p className="error">{error}</p>
      )}

      {live?.error && (
        <p className="error">{live.error}</p>
      )}

      {/* LIVE SESSION STATISTICS */}

      <div className="kpis">

        {[
          ['Captured packets', live?.packets, Activity],
          ['Analyzed flows', stats.analyzed, Activity],
          ['Suspicious flows', stats.suspicious, Shield],
          ['Critical predictions', stats.critical, Bell]
        ].map(([label, value, Icon]) => (

          <section className="panel kpi" key={label}>

            <small>
              <Icon size={18}/> {label}
            </small>

            <strong>{num(value)}</strong>

            <small>Current capture session</small>

          </section>

        ))}

      </div>


      {/* PERSISTENT ALERT STATISTICS */}

      <div className="v43-summary">

        {[
          ['Stored alerts', summary?.total],
          ['New', summary?.new],
          ['Investigating', summary?.investigating],
          ['Resolved', summary?.resolved]
        ].map(([label, value]) => (

          <div className="panel" key={label}>

            <small>{label}</small>

            <h2>{num(value)}</h2>

          </div>

        ))}

      </div>


      {/* ALERT TABLE */}

      <section className="panel">

        <div className="v43-header">

          <div>

            <h3>
              <Bell size={18}/> Live Security Alerts
            </h3>

            <small>
              Automatic refresh every 2 seconds
            </small>

          </div>

          <button onClick={() => refresh()}>
            <RefreshCw size={15}/> Refresh
          </button>

        </div>

        {!compact && (

          <div className="v43-filters">

            <div className="v43-search">

              <Search size={16}/>

              <input
                placeholder="Search alerts or IPs..."
                value={search}
                onChange={e => setSearch(e.target.value)}
              />

            </div>

            <select
              value={severity}
              onChange={e => setSeverity(e.target.value)}
            >

              {['All', 'Critical', 'High', 'Medium']
                .map(s => (
                  <option key={s} value={s}>
                    {s === 'All' ? 'All severities' : s}
                  </option>
                ))}

            </select>

            <select
              value={status}
              onChange={e => setStatus(e.target.value)}
            >

              {['All', 'New', 'Investigating', 'Resolved']
                .map(s => (
                  <option key={s} value={s}>
                    {s === 'All' ? 'All statuses' : s}
                  </option>
                ))}

            </select>

          </div>

        )}

        <div className="tablewrap">

          <table>

            <thead>

              <tr>
                <th>ID</th>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Destination IP</th>
                <th>Country (destination)</th>
                <th>Score</th>
                <th>Severity</th>
                <th>Status</th>
              </tr>

            </thead>

            <tbody>

              {filtered.map(a => (

                <tr
                  key={a.id}
                  onClick={() => setSelected(a.id)}
                  className={
                    active?.id === a.id ? 'chosen' : ''
                  }
                >

                  <td>
                    <button
                      className="link"
                      onClick={() => setSelected(a.id)}
                    >
                      #{a.id}
                    </button>
                  </td>

                  <td>{date(a.timestamp)}</td>

                  <td>{a.src_ip}</td>

                  <td>{a.dst_ip}</td>

                  <td>
                    {a.destination_geo?.country ??
                     (a.destination_geo?.ip_type ===
                      'Non-public' ? 'Local network' : 'N/A')}
                  </td>

                  <td>{pct(a.score)}</td>

                  <td className={
                    a.severity.toLowerCase()
                  }>
                    {a.severity}
                  </td>

                  <td>{a.alert_status}</td>

                </tr>

              ))}

              {filtered.length === 0 && (

                <tr>

                  <td colSpan={8}>

                    No matching live alerts.
                    Start authorized network capture
                    from the Network page.

                  </td>

                </tr>

              )}

            </tbody>

          </table>

        </div>

        <small>
          Showing up to {compact ? 10 : 1000}
          {' '}recent matching alerts.
        </small>

      </section>


      {/* ALERT INVESTIGATION */}

      {!compact && active && (

        <section className="panel">

          <h3>Live Threat Investigation</h3>

          <h2>Security Alert #{active.id}</h2>

          <p>
            This network flow was flagged by the
            Random Forest model. Analyst verification
            is required.
          </p>

          <div className="tags">

            <span className={
              active.severity.toLowerCase()
            }>
              {active.severity}
            </span>

            <span>
              AI Score: {pct(active.score)}
            </span>

            <span>
              {active.alert_status}
            </span>

          </div>

          <div className="v43-actions">

            {['New', 'Investigating', 'Resolved']
              .map(s => (

                <button
                  key={s}
                  disabled={
                    busy || active.alert_status === s
                  }
                  onClick={() => changeStatus(active.id, s)}
                >
                  Mark {s}
                </button>

              ))}

          </div>

          <dl>

            <dt>Source</dt>
            <dd>
              {active.src_ip}:{active.src_port}
            </dd>

            <dt>Destination</dt>
            <dd>
              {active.dst_ip}:{active.dst_port}
            </dd>

            <dt>Protocol</dt>
            <dd>
              {active.protocol === 6
                ? 'TCP'
                : active.protocol === 17
                  ? 'UDP'
                  : active.protocol}
            </dd>

            <dt>Timestamp</dt>
            <dd>{date(active.timestamp)}</dd>

            <dt>Detection threshold</dt>
            <dd>{pct(active.threshold)}</dd>

          </dl>

          <h3>IP Geographic Intelligence</h3>

          <div className="v43-geo-grid">

            <GeoInfo
              title="Source IP"
              geo={active.source_geo}
            />

            <GeoInfo
              title="Destination IP"
              geo={active.destination_geo}
            />

          </div>

          <h3>Observed Network Features</h3>

          <div className="features">

            {Object.entries(active.features ?? {})
              .map(([key, value]) => (

                <div key={key}>

                  <small>{key}</small>

                  <strong>
                    {typeof value === 'number'
                      ? value.toLocaleString()
                      : String(value)}
                  </strong>

                </div>

              ))}

          </div>

          <p className="v43-warning">

            AI scores are experimental predictions,
            not confirmed attacks. IP geolocation
            is approximate and does not establish
            attacker identity.

          </p>

        </section>

      )}

    </div>

  );

}
