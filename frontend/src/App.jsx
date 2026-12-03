
import React, { useState, useEffect } from 'react';

import {
  Shield,
  LayoutDashboard,
  Search,
  Bell,
  Activity,
  BrainCircuit,
  FileText,
  Settings,
  Globe,
  Upload,
  Download
} from 'lucide-react';

import {
  MapContainer,
  TileLayer,
  CircleMarker,
  Popup
} from 'react-leaflet';

import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip
} from 'recharts';

import LiveMonitor from './LiveMonitor';
import LiveAlerts from './LiveAlerts';
import LiveThreatMap from './LiveThreatMap';


// ==========================================
// SENTINEL AI V4.4
// LIVE GEOGRAPHIC INTELLIGENCE
// ==========================================

const API = 'http://127.0.0.1:8000';

const VERSION = '4.4';

const nav = [
  ['Dashboard', LayoutDashboard],
  ['Threat Hunt', Search],
  ['Alerts', Bell],
  ['Network', Globe],
  ['AI Models', BrainCircuit],
  ['Reports', FileText],
  ['Settings', Settings]
];

const pct = n =>
  n == null ? '—' : `${(n * 100).toFixed(2)}%`;

const num = n =>
  n?.toLocaleString() ?? '—';


// ==========================================
// MAIN APPLICATION
// ==========================================

export default function App() {

  const [page, setPage] = useState('Dashboard');

  const [metrics, M] = useState(null);

  const [model, B] = useState(null);

  const [error, E] = useState('');

  const [busy, U] = useState(false);

  const [file, F] = useState(null);

  const [threshold, T] = useState(0.5);

  const [result, R] = useState(null);

  const [selected, S] = useState(null);

  const [query, Q] = useState('');

  const [severity, V] = useState('All');


  // ========================================
  // LOAD AI MODEL INFORMATION
  // ========================================

  useEffect(() => {

    Promise.all(

      ['/api/metrics', '/api/model'].map(async p => {

        const r = await fetch(API + p);

        if (!r.ok) {
          throw Error('API unavailable');
        }

        return r.json();

      })

    )

      .then(([m, b]) => {

        M(m);

        B(b);

      })

      .catch(e => {

        E(
          e.message +
          ' — start FastAPI and refresh.'
        );

      });

  }, []);


  // ========================================
  // CSV ALERT FILTERING
  // ========================================

  const alerts = (result?.alerts ?? []).filter(a =>

    (
      severity === 'All' ||
      a.severity === severity
    )

    &&

    JSON.stringify(a)
      .toLowerCase()
      .includes(query.toLowerCase())

  );

  const active =
    alerts.find(a => a.id === selected)
    || alerts[0];


  // ========================================
  // CSV NETWORK TRAFFIC ANALYSIS
  // ========================================

  async function analyze() {

    if (!file) return;

    U(true);

    E('');

    try {

      const form = new FormData();

      form.append('file', file);

      form.append('threshold', threshold);

      const r = await fetch(

        API + '/api/analyze',

        {
          method: 'POST',
          body: form
        }

      );

      const d = await r.json();

      if (!r.ok) {

        throw Error(
          d.detail || 'Analysis failed'
        );

      }

      R(d);

      S(null);

      setPage('Dashboard');

    } catch (e) {

      E(e.message);

    } finally {

      U(false);

    }

  }


  // ========================================
  // DOWNLOAD SECURITY REPORT
  // ========================================

  function download() {

    const report = {

      project: 'SentinelAI',

      version: VERSION,

      generated_at: new Date().toISOString(),

      metrics,

      result

    };

    const url = URL.createObjectURL(

      new Blob(

        [JSON.stringify(report, null, 2)],

        {
          type: 'application/json'
        }

      )

    );

    const a = document.createElement('a');

    a.href = url;

    a.download = 'sentinelai-report.json';

    a.click();

    URL.revokeObjectURL(url);

  }


  // ========================================
  // CSV UPLOAD PANEL
  // ========================================

  const upload = (

    <section className="panel upload">

      <div>

        <h3>Analyze Network Traffic</h3>

        <small>
          CSV · maximum 50 MB · 200,000 rows
        </small>

      </div>

      <input
        type="file"
        accept=".csv"
        onChange={e => F(e.target.files[0])}
      />

      <button
        disabled={!file || busy}
        onClick={analyze}
      >

        <Upload size={16}/>

        {busy ? 'Analyzing…' : 'Analyze CSV'}

      </button>

    </section>

  );


  // ========================================
  // CSV GEOGRAPHIC ANALYSIS MAP
  // ========================================

  const map = (

    <section className="panel">

      <h3>CSV Geographic Analysis</h3>

      <MapContainer

        center={[20, 0]}

        zoom={2}

        minZoom={1}

        scrollWheelZoom={false}

        style={{
          height: 260,
          width: '100%'
        }}

      >

        <TileLayer

          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"

          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'

        />

        {(result?.alerts ?? [])

          .filter(a =>
            a.latitude != null &&
            a.longitude != null
          )

          .map(a => (

            <CircleMarker

              key={a.id}

              center={[
                a.latitude,
                a.longitude
              ]}

              radius={6}

              pathOptions={{
                color: '#ff5578',
                fillColor: '#ff5578',
                fillOpacity: 0.75
              }}

              eventHandlers={{
                click: () => S(a.id)
              }}

            >

              <Popup>

                <strong>
                  CSV Flow #{a.id}
                </strong>

                <br/>

                Source: {a.src_ip || 'Unavailable'}

                <br/>

                Destination: {a.dst_ip || 'Unavailable'}

                <br/>

                AI Score: {pct(a.score)}

                <br/>

                Severity: {a.severity}

              </Popup>

            </CircleMarker>

          ))

        }

      </MapContainer>

      <small>

        This map displays coordinates from uploaded
        CSV files. Use the Live Global Threat Map
        for real-time network geographic monitoring.

      </small>

    </section>

  );


  // ========================================
  // CSV SUSPICIOUS FLOW TABLE
  // ========================================

  const table = (

    <section className="panel">

      <h3>CSV Suspicious Flows</h3>

      <small>

        {result

          ? `${num(result.suspicious)} flagged · showing up to 1,000 highest scores`

          : 'Upload a CSV to populate analysis results.'

        }

      </small>

      <div className="tablewrap">

        <table>

          <thead>

            <tr>

              <th>Flow</th>

              <th>Source IP</th>

              <th>Score</th>

              <th>Severity</th>

            </tr>

          </thead>

          <tbody>

            {alerts.map(a => (

              <tr

                key={a.id}

                onClick={() => S(a.id)}

                className={
                  active?.id === a.id
                    ? 'chosen'
                    : ''
                }

              >

                <td>

                  <button

                    className="link"

                    onClick={() => S(a.id)}

                  >

                    #{a.id}

                  </button>

                </td>

                <td>

                  {a.src_ip || 'Unavailable'}

                </td>

                <td>

                  {pct(a.score)}

                </td>

                <td
                  className={
                    a.severity.toLowerCase()
                  }
                >

                  {a.severity}

                </td>

              </tr>

            ))}

            {alerts.length === 0 && (

              <tr>

                <td colSpan={4}>

                  No matching CSV alerts.

                </td>

              </tr>

            )}

          </tbody>

        </table>

      </div>

    </section>

  );


  // ========================================
  // CSV THREAT INVESTIGATION
  // ========================================

  const investigation = (

    <div className="split investigation">

      <section className="panel">

        <h3>CSV Alert Queue</h3>

        <select

          value={severity}

          onChange={e => V(e.target.value)}

        >

          {[
            'All',
            'Critical',
            'High',
            'Medium'
          ].map(s => (

            <option key={s}>

              {s}

            </option>

          ))}

        </select>

        <div className="queue">

          {alerts.map(a => (

            <button

              key={a.id}

              className={
                'alert ' +
                (
                  active?.id === a.id
                    ? 'chosen'
                    : ''
                )
              }

              onClick={() => S(a.id)}

            >

              <span
                className={
                  a.severity.toLowerCase()
                }
              >

                {Math.round(a.score * 100)}

              </span>

              <div>

                Suspicious flow #{a.id}

                <small>

                  {a.severity} ·
                  {' '}
                  {a.src_ip || 'IP unavailable'}

                </small>

              </div>

            </button>

          ))}

        </div>

      </section>


      <section className="panel detail">

        <h3>CSV Threat Investigation</h3>

        {active ? (

          <>

            <h2>

              Suspicious Network Flow #{active.id}

            </h2>

            <p>

              The Random Forest model flagged this
              flow at the selected threshold.
              Analyst verification is required.

            </p>

            <div className="tags">

              <span
                className={
                  active.severity.toLowerCase()
                }
              >

                {active.severity}

              </span>

              <span>

                Score {pct(active.score)}

              </span>

            </div>

            <dl>

              <dt>Source IP</dt>

              <dd>

                {active.src_ip || 'Unavailable'}

              </dd>

              <dt>Destination IP</dt>

              <dd>

                {active.dst_ip || 'Unavailable'}

              </dd>

              <dt>Country (CSV input)</dt>

              <dd>

                {active.country || 'Unavailable'}

              </dd>

            </dl>

            <h3>Observed Network Features</h3>

            <div className="features">

              {Object.entries(
                active.features ?? {}
              ).map(([k, v]) => (

                <div key={k}>

                  <small>{k}</small>

                  <strong>

                    {typeof v === 'number'
                      ? v.toLocaleString()
                      : String(v)}

                  </strong>

                </div>

              ))}

            </div>

            <small>

              Score bands are illustrative,
              not confirmed incident severity
              or calibrated probabilities.

            </small>

          </>

        ) : (

          <p>

            No matching CSV alerts.
            Analyze a CSV to begin.

          </p>

        )}

      </section>

    </div>

  );


  // ========================================
  // MAIN USER INTERFACE
  // ========================================

  return (

    <div className="shell">

      {/* =================================
          SIDEBAR
          ================================= */}

      <aside>

        <div className="brand">

          <Shield
            fill="#b5ff00"
            size={27}
          />

          SentinelAI

        </div>

        <small className="subtitle">

          SECURITY OPERATIONS

        </small>

        <nav>

          {nav.map(([n, Icon]) => (

            <button

              key={n}

              className={
                page === n ? 'active' : ''
              }

              onClick={() => setPage(n)}

            >

              <Icon size={19}/>

              {n}

            </button>

          ))}

        </nav>

        <div className="sidefoot">

          V{VERSION} · Research prototype

          <br/>

          Live Geographic Intelligence

        </div>

      </aside>


      {/* =================================
          MAIN CONTENT
          ================================= */}

      <main>

        {/* TOP HEADER */}

        <header>

          <div className="search">

            <Search size={18}/>

            <input

              aria-label="Search alerts"

              placeholder="Search flows, IPs, scores…"

              value={query}

              onChange={e => Q(e.target.value)}

            />

          </div>

          <span className="status">

            {model

              ? '● AI MODEL READY'

              : '○ CONNECTING'

            }

          </span>

        </header>


        {/* ERROR MESSAGE */}

        {error && (

          <p className="error">

            {error}

          </p>

        )}


        {/* =================================
            DASHBOARD PAGE
            ================================= */}

        {page === 'Dashboard' && (

          <>

            {/* LIVE SECURITY OPERATIONS */}

            <LiveAlerts

              compact={true}

              query={query}

            />


            {/* V4.4 LIVE GLOBAL THREAT MAP */}

            <LiveThreatMap />


            {/* HISTORICAL MODEL EVALUATION */}

            <h3>

              Historical Model Evaluation

            </h3>

            <div className="kpis">

              {[

                [
                  'Evaluated flows',
                  num(metrics?.total_flows),
                  Activity
                ],

                [
                  'Detected attacks',
                  num(metrics?.detected_attacks),
                  Shield
                ],

                [
                  'Detection rate',
                  metrics
                    ? pct(metrics.recall)
                    : '—',
                  BrainCircuit
                ],

                [
                  'False alarms',
                  num(metrics?.false_alarms),
                  Bell
                ]

              ].map(([t, v, I]) => (

                <section

                  className="panel kpi"

                  key={t}

                >

                  <small>

                    <I size={18}/>

                    {t}

                  </small>

                  <strong>

                    {v}

                  </strong>

                  <small>

                    Held-out dataset evaluation

                  </small>

                </section>

              ))}

            </div>


            {/* CSV ANALYSIS */}

            <h3>Offline CSV Analysis</h3>

            {upload}

            {result && (

              <p className="status">

                Latest CSV analysis:
                {' '}
                {num(result.total)} flows
                {' '}·{' '}
                {num(result.suspicious)} suspicious
                {' '}·{' '}
                threshold {pct(result.threshold)}

              </p>

            )}


            {/* CSV MAP AND ANALYSIS RESULTS */}

            <div className="split top">

              {map}

              {table}

            </div>

            {investigation}

          </>

        )}


        {/* =================================
            THREAT HUNT PAGE
            ================================= */}

        {page === 'Threat Hunt' && (

          <>

            <LiveAlerts query={query}/>

            <h3>

              CSV Threat Analysis

            </h3>

            {upload}

            {table}

            {investigation}

          </>

        )}


        {/* =================================
            LIVE SECURITY ALERTS PAGE
            ================================= */}

        {page === 'Alerts' && (

          <>

            <LiveAlerts query={query}/>

          </>

        )}


        {/* =================================
            LIVE NETWORK MONITORING PAGE
            ================================= */}

        {page === 'Network' && (

          <>

            <LiveMonitor />

            {/* V4.4 LIVE GEOGRAPHIC MAP */}

            <LiveThreatMap />

          </>

        )}


        {/* =================================
            AI MODELS PAGE
            ================================= */}

        {page === 'AI Models' && (

          <section className="panel">

            <h2>

              Random Forest Performance

            </h2>

            <p>

              Historical evaluation using the
              held-out UNSW-NB15 dataset.

            </p>

            {metrics && (

              <div className="kpis">

                {[

                  'accuracy',

                  'precision',

                  'recall',

                  'f1_score'

                ].map(k => (

                  <div

                    className="feature"

                    key={k}

                  >

                    <small>

                      {k}

                    </small>

                    <h2>

                      {pct(metrics[k])}

                    </h2>

                  </div>

                ))}

              </div>

            )}

            {model && (

              <>

                <p>

                  {model.decision_trees}
                  {' '}
                  decision trees

                </p>

                <h3>

                  Feature Importance

                </h3>

                <ResponsiveContainer

                  width="100%"

                  height={300}

                >

                  <BarChart

                    data={model.features.map(

                      (f, i) => ({

                        name: f,

                        value:
                          model.feature_importance[i]

                      })

                    )}

                  >

                    <XAxis

                      dataKey="name"

                      stroke="#8ca9ba"

                    />

                    <YAxis

                      stroke="#8ca9ba"

                    />

                    <Tooltip/>

                    <Bar

                      dataKey="value"

                      fill="#00bde8"

                    />

                  </BarChart>

                </ResponsiveContainer>

              </>

            )}

            <small>

              Dataset evaluation performance does
              not establish live network detection
              accuracy.

            </small>

          </section>

        )}


        {/* =================================
            REPORTS PAGE
            ================================= */}

        {page === 'Reports' && (

          <section className="panel">

            <h2>

              Security Reports

            </h2>

            <p>

              Export historical AI evaluation
              metrics and the latest CSV analysis
              results, including up to 1,000 alerts.

            </p>

            <button onClick={download}>

              <Download size={16}/>

              Export JSON

            </button>

            <p>

              <small>

                Persistent live alert and geographic
                report exporting will be added in
                a future version.

              </small>

            </p>

          </section>

        )}


        {/* =================================
            SETTINGS PAGE
            ================================= */}

        {page === 'Settings' && (

          <section className="panel">

            <h2>

              Detection Settings

            </h2>

            <h3>

              CSV Analysis Threshold

            </h3>

            <label>

              Threshold: {pct(threshold)}

              <input

                type="range"

                min="0.1"

                max="0.95"

                step="0.05"

                value={threshold}

                onChange={e => T(
                  Number(e.target.value)
                )}

              />

            </label>

            <p>

              Applies to the next CSV analysis.
              Lower thresholds generally increase
              sensitivity and may increase
              false positives.

            </p>


            {/* LIVE DETECTION SETTINGS */}

            <h3>

              Live AI Detection Threshold

            </h3>

            <p>

              Configure the live detection threshold
              from the Network monitoring page.

            </p>

            <button

              onClick={() => setPage('Network')}

            >

              <Globe size={16}/>

              Open Network Settings

            </button>


            {/* GEOGRAPHIC MONITORING SETTINGS */}

            <h3>

              Geographic Intelligence

            </h3>

            <p>

              The live geographic map displays
              approximate public IP locations using
              GeoLite2 City and ASN databases.

            </p>

            <dl>

              <dt>Map provider</dt>

              <dd>OpenStreetMap</dd>

              <dt>Map engine</dt>

              <dd>React Leaflet</dd>

              <dt>Geolocation database</dt>

              <dd>GeoLite2 City and ASN</dd>

              <dt>Refresh interval</dt>

              <dd>2 seconds</dd>

              <dt>Live map data</dt>

              <dd>Latest 200 completed flows</dd>

              <dt>Private IP locations</dt>

              <dd>Not plotted</dd>

            </dl>

            <button

              onClick={() => setPage('Dashboard')}

            >

              <Globe size={16}/>

              Open Live Threat Map

            </button>


            {/* APPLICATION INFORMATION */}

            <h3>

              Application Information

            </h3>

            <dl>

              <dt>Application</dt>

              <dd>SentinelAI</dd>

              <dt>Version</dt>

              <dd>{VERSION}</dd>

              <dt>AI Model</dt>

              <dd>Random Forest</dd>

              <dt>Detection Mode</dt>

              <dd>Live and CSV Analysis</dd>

              <dt>Geolocation</dt>

              <dd>GeoLite2 City and ASN</dd>

              <dt>Alert Storage</dt>

              <dd>SQLite</dd>

              <dt>Network Capture</dt>

              <dd>Scapy and Npcap</dd>

              <dt>Backend</dt>

              <dd>FastAPI</dd>

              <dt>Frontend</dt>

              <dd>React and Vite</dd>

              <dt>Application Type</dt>

              <dd>Research Prototype</dd>

            </dl>

            <small>

              Network monitoring must be performed
              only on authorized devices and networks.
              IP geolocation does not identify an
              attacker's exact physical location.

            </small>

          </section>

        )}


        {/* =================================
            FOOTER
            ================================= */}

        <footer>

          SENTINEL AI V{VERSION} /
          DETECT · ANALYZE · PROTECT

        </footer>

      </main>

    </div>

  );

}
