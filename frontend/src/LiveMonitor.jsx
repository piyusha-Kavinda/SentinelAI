
import React, { useEffect, useState } from 'react';

const API = 'http://127.0.0.1:8000/api/live';


function GeoDetails({ title, geo }) {

  if (!geo) {
    return (
      <div className="geo-card">
        <h4>{title}</h4>
        <p>Geolocation unavailable</p>
      </div>
    );
  }

  const fields = [
    ['IP Address', geo.ip],
    ['IP Type', geo.ip_type],
    ['Country', geo.country],
    ['Country Code', geo.country_code],
    ['City', geo.city],
    ['Region', geo.region],
    ['Network Organization', geo.organization],
    ['ASN', geo.asn ? `AS${geo.asn}` : null],
    ['Latitude', geo.latitude],
    ['Longitude', geo.longitude],
    [
      'Accuracy Radius',
      geo.accuracy_radius_km == null
        ? null
        : `${geo.accuracy_radius_km} km`
    ]
  ];

  return (
    <div className="geo-card">

      <h4>{title}</h4>

      <p className="geo-status">
        {geo.status}
      </p>

      {fields.map(([label, value]) => (
        <div className="geo-field" key={label}>
          <span>{label}</span>
          <strong>{value ?? 'N/A'}</strong>
        </div>
      ))}

      {geo.latitude != null &&
       geo.longitude != null && (

        <a
          href={
            `https://www.openstreetmap.org/` +
            `?mlat=${geo.latitude}` +
            `&mlon=${geo.longitude}` +
            `#map=8/${geo.latitude}/${geo.longitude}`
          }
          target="_blank"
          rel="noopener noreferrer"
          className="geo-map-link"
        >
          View Location on Map
        </a>

      )}

    </div>
  );
}


export default function LiveMonitor() {

  const [interfaces, I] = useState([]);
  const [iface, F] = useState('');
  const [authorized, A] = useState(false);
  const [data, D] = useState({ flows: [] });
  const [error, E] = useState('');
  const [threshold, T] = useState(0.5);
  const [filter, S] = useState('All');
  const [selected, Q] = useState(null);
  const [busy, B] = useState(false);

  async function request(path, body) {

    const r = await fetch(
      API + path,
      body === undefined ? {} : {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(body)
      }
    );

    const d = await r.json();

    if (!r.ok) {
      throw Error(d.detail || 'Request failed');
    }

    return d;
  }

  useEffect(() => {

    request('/interfaces')
      .then(I)
      .catch(e => E(e.message));

    request('/status')
      .then(d => T(d.threshold ?? 0.5))
      .catch(e => E(e.message));

    let alive = true;

    async function poll() {
      try {
        const d = await request('/status');

        if (alive) {
          D(d);
        }
      } catch (e) {
        if (alive) E(e.message);
      }
    }

    poll();

    const timer = setInterval(poll, 2000);

    return () => {
      alive = false;
      clearInterval(timer);
    };

  }, []);

  async function control(path, body) {

    B(true);

    try {

      E('');

      await request(path, body);

      D(await request('/status'));

    } catch (e) {

      E(e.message);

    } finally {

      B(false);

    }
  }

  const stats = data.stats || {};

  const rows = (data.flows || []).filter(f =>
    filter === 'All' || f.status === filter
  );

  const cards = [
    ['Captured packets', data.packets, 'cyan'],
    ['Analyzed flows', stats.analyzed, 'cyan'],
    ['Normal flows', stats.normal, 'green'],
    ['Suspicious flows', stats.suspicious, 'red'],
    ['Critical alerts', stats.critical, 'red'],
    ['Active flows', data.active_flows, 'yellow'],
    ['Unclassified', stats.unclassified, 'yellow']
  ];

  return (

    <section className="panel live-ai">

      <div className="live-ai-header">

        <div>
          <h3>Live AI Threat Detection</h3>
          <small>
            SENTINEL AI V4.2 — GEOLOCATION
          </small>
        </div>

        <span className={
          data.running ? 'live-green' : 'live-red'
        }>
          {data.running ? '● CAPTURING' : '○ STOPPED'}
        </span>

      </div>

      <p>
        Authorized IPv4 TCP/UDP monitoring.
        No packet payload storage.
      </p>

      <select
        value={iface}
        disabled={data.running || busy}
        onChange={e => F(e.target.value)}
      >
        <option value="">
          Select Wi-Fi or Ethernet
        </option>

        {interfaces.map(i => (
          <option key={i.id} value={i.id}>
            {i.name}
          </option>
        ))}

      </select>

      <p>
        <label>
          <input
            type="checkbox"
            checked={authorized}
            onChange={e => A(e.target.checked)}
          />
          {' '}I am authorized to monitor this interface.
        </label>
      </p>

      <div className="live-controls">

        <button
          disabled={
            !iface ||
            !authorized ||
            data.running ||
            busy
          }
          onClick={() => {
            Q(null);
            control('/start', {
              interface: iface,
              authorized
            });
          }}
        >
          ▶ Start capture
        </button>

        <button
          disabled={busy}
          onClick={() => control('/stop', {})}
        >
          ■ Stop capture
        </button>

      </div>

      <div className="live-threshold">

        <label>
          Detection threshold:
          {' '}{Math.round(threshold * 100)}%
        </label>

        <input
          type="range"
          min="0.1"
          max="0.95"
          step="0.05"
          value={threshold}
          onChange={e => T(Number(e.target.value))}
        />

        <button
          disabled={busy}
          onClick={() => control('/threshold', {
            threshold
          })}
        >
          Apply
        </button>

        <small>
          Active threshold:
          {' '}{Math.round(
            (data.threshold ?? 0.5) * 100
          )}%
        </small>

      </div>

      <div className="live-metrics">

        {cards.map(([label, value, color]) => (

          <div className="live-metric" key={label}>

            <small>{label}</small>

            <strong className={'live-' + color}>
              {(value ?? 0).toLocaleString()}
            </strong>

          </div>

        ))}

      </div>

      <p className="live-warning">
        Experimental predictions are not confirmed attacks.
        Live feature compatibility requires validation.
      </p>

      {(error || data.error) && (
        <p className="error">
          {error || data.error}
        </p>
      )}

      <div className="live-ai-header">

        <h3>Live Network Flows</h3>

        <select
          value={filter}
          onChange={e => S(e.target.value)}
        >
          <option>All</option>
          <option>Normal</option>
          <option>Suspicious</option>
          <option>Unclassified</option>
        </select>

      </div>

      <div className="tablewrap">

        <table>

          <thead>
            <tr>
              <th>Source</th>
              <th>Destination</th>
              <th>Country</th>
              <th>City</th>
              <th>Protocol</th>
              <th>Packets</th>
              <th>AI Score</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>

          <tbody>

            {rows.map((f, i) => (

              <tr key={i}>

                <td>
                  {f.src_ip}:{f.src_port}
                </td>

                <td>
                  {f.dst_ip}:{f.dst_port}
                </td>

                <td className="geo-country">
                     {f.destination_geo?.country ??
                        (f.destination_geo?.ip_type === 'Non-public'
                        ? 'Local network'
                          : 'N/A')}
                </td>

                <td>
                     {f.destination_geo?.city ?? 'N/A'}
                </td>

                <td>
                  {f.protocol === 6
                    ? 'TCP'
                    : f.protocol === 17
                    ? 'UDP'
                    : f.protocol}
                </td>

                <td>
                  {f.features.spkts +
                   f.features.dpkts}
                </td>

                <td>
                  {f.score == null
                    ? 'N/A'
                    : (f.score * 100).toFixed(1) + '%'}
                </td>

                <td>
                  <span className={
                    'live-severity ' +
                    (f.severity || 'Unknown').toLowerCase()
                  }>
                    {f.severity || 'Unknown'}
                  </span>
                </td>

                <td>{f.status}</td>

                <td>
                  <button onClick={() => Q(f)}>
                    Investigate
                  </button>
                </td>

              </tr>

            ))}

            {rows.length === 0 && (
              <tr>
                <td colSpan="8">
                  No matching completed flows.
                </td>
              </tr>
            )}

          </tbody>

        </table>

      </div>

      {selected && (

        <div className="live-investigation">

          <div className="live-ai-header">

            <h3>Threat Investigation</h3>

            <button onClick={() => Q(null)}>
              Close
            </button>

          </div>

          <p>
            Source: {selected.src_ip}
            :{selected.src_port}
          </p>

          <p>
            Destination: {selected.dst_ip}
            :{selected.dst_port}
          </p>

          <p>
            Time: {new Date(
              selected.timestamp * 1000
            ).toLocaleString()}
          </p>

          <p>Status: {selected.status}</p>

          <p>Severity: {selected.severity}</p>

          <p>
            AI Score: {
              selected.score == null
                ? 'N/A'
                : (selected.score * 100).toFixed(2) + '%'
            }
          </p>

          {selected.classification_error && (
            <p className="error">
              {selected.classification_error}
            </p>
          )}


            <h4>IP Geographic Intelligence</h4>

            <div className="geo-grid">

            <GeoDetails
                title="Source IP Location"
                geo={selected.source_geo}
            />

            <GeoDetails
                title="Destination IP Location"
                geo={selected.destination_geo}
            />

            </div>

            <p className="geo-warning">
            IP geolocation is approximate and does not
            identify the physical location or identity
            of an attacker.
            </p>

            {selected.geo_error && (
            <p className="error">
                {selected.geo_error}
            </p>
            )}


          <h4>Extracted Network Features</h4>

          <div className="live-metrics">

            {Object.entries(
              selected.features
            ).map(([name, value]) => (

              <div className="live-metric" key={name}>

                <small>{name}</small>

                <strong className="live-cyan">
                  {Number(value).toFixed(3)}
                </strong>

              </div>

            ))}

          </div>

        </div>

      )}

      <small>
        Flows complete after 5 seconds idle
        or a 30-second active window.
        Leaving this page does not stop capture.
      </small>

    </section>

  );
}
