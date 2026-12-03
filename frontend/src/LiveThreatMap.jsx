
import React, {
  useState,
  useEffect,
  useMemo
} from 'react';

import {
  MapContainer,
  TileLayer,
  CircleMarker,
  Polyline,
  Popup
} from 'react-leaflet';

import {
  Globe,
  Shield,
  Activity,
  MapPin,
  AlertTriangle
} from 'lucide-react';

const API = 'http://127.0.0.1:8000';


// ==========================================
// SENTINEL AI V4.4
// LIVE GLOBAL THREAT MAP
// ==========================================

const COLORS = {
  Normal: '#22c55e',
  Medium: '#eab308',
  High: '#f97316',
  Critical: '#ef4444',
  Unknown: '#94a3b8'
};

const pct = n =>
  n == null
    ? 'N/A'
    : `${(n * 100).toFixed(2)}%`;


// ==========================================
// VALIDATE GEOGRAPHIC COORDINATES
// ==========================================

function validGeo(geo) {

  if (!geo) return false;

  if (
    geo.latitude == null ||
    geo.longitude == null ||
    geo.latitude === '' ||
    geo.longitude === ''
  ) {
    return false;
  }

  const lat = Number(geo.latitude);
  const lon = Number(geo.longitude);

  return (
    Number.isFinite(lat) &&
    Number.isFinite(lon) &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  );

}


function coordinates(geo) {

  return [
    Number(geo.latitude),
    Number(geo.longitude)
  ];

}


function flowColor(flow) {

  if (flow.status === 'Normal') {
    return COLORS.Normal;
  }

  return COLORS[flow.severity] || COLORS.Unknown;

}


// ==========================================
// MAIN COMPONENT
// ==========================================

export default function LiveThreatMap() {

  const [data, setData] = useState(null);

  const [error, setError] = useState('');

  const [filter, setFilter] = useState('All');

  const [showLines, setShowLines] = useState(true);

  const [lastUpdated, setLastUpdated] = useState(null);


  // ========================================
  // FETCH LIVE NETWORK DATA
  // ========================================

  useEffect(() => {

    const controller = new AbortController();

    let timer;

    async function refresh() {

      try {

        const response = await fetch(
          API + '/api/live/status',
          {
            signal: controller.signal,
            cache: 'no-store'
          }
        );

        if (!response.ok) {

          throw new Error(
            'Live monitoring API unavailable'
          );

        }

        const result = await response.json();

        if (controller.signal.aborted) return;

        setData(result);

        setLastUpdated(new Date());

        setError('');

      } catch (e) {

        if (e.name !== 'AbortError') {

          setError(e.message);

        }

      } finally {

        if (!controller.signal.aborted) {

          timer = setTimeout(refresh, 2000);

        }

      }

    }

    refresh();

    return () => {

      controller.abort();

      clearTimeout(timer);

    };

  }, []);


  // ========================================
  // FILTER NETWORK FLOWS
  // ========================================

  const flows = useMemo(() => {

    const items = data?.flows ?? [];

    return items.filter(flow => {

      if (filter === 'All') {
        return true;
      }

      if (filter === 'Normal') {
        return flow.status === 'Normal';
      }

      if (filter === 'Suspicious') {
        return flow.status === 'Suspicious';
      }

      return (
        flow.status === 'Suspicious' &&
        flow.severity === filter
      );

    });

  }, [data, filter]);


  // ========================================
  // BUILD GEOGRAPHIC MARKERS
  // ========================================

  const markers = useMemo(() => {

    const result = [];

    flows.forEach((flow, index) => {

      const endpoints = [

        {
          type: 'Source',
          ip: flow.src_ip,
          geo: flow.source_geo
        },

        {
          type: 'Destination',
          ip: flow.dst_ip,
          geo: flow.destination_geo
        }

      ];

      endpoints.forEach(endpoint => {

        if (!validGeo(endpoint.geo)) return;

        result.push({

          key:
            `${flow.timestamp}-${index}-${endpoint.type}`,

          ip: endpoint.ip,

          type: endpoint.type,

          geo: endpoint.geo,

          position: coordinates(endpoint.geo),

          color: flowColor(flow),

          status: flow.status,

          severity: flow.severity,

          score: flow.score,

          timestamp: flow.timestamp

        });

      });

    });

    return result;

  }, [flows]);


  // ========================================
  // NETWORK CONNECTION LINES
  // ========================================

  const connections = useMemo(() => {

    return flows

      .filter(flow =>

        validGeo(flow.source_geo) &&
        validGeo(flow.destination_geo)

      )

      .map((flow, index) => ({

        key: `${flow.timestamp}-${index}`,

        positions: [

          coordinates(flow.source_geo),

          coordinates(flow.destination_geo)

        ],

        color: flowColor(flow),

        source: flow.src_ip,

        destination: flow.dst_ip,

        score: flow.score

      }));

  }, [flows]);


  // ========================================
  // COUNTRY STATISTICS
  // ========================================

  const countries = useMemo(() => {

    const counts = {};

    markers.forEach(marker => {

      const country =
        marker.geo.country || 'Unknown';

      if (!counts[country]) {

        counts[country] = {

          country,

          total: 0,

          suspicious: 0

        };

      }

      counts[country].total += 1;

      if (marker.status === 'Suspicious') {

        counts[country].suspicious += 1;

      }

    });

    return Object.values(counts).sort(
      (a, b) => b.total - a.total
    );

  }, [markers]);


  const suspiciousCount = flows.filter(

    flow => flow.status === 'Suspicious'

  ).length;


  const uniqueIPs = new Set(

    markers.map(marker => marker.ip)

  ).size;


  // ========================================
  // USER INTERFACE
  // ========================================

  return (

    <section className="panel v44-map-panel">

      {/* HEADER */}

      <div className="v44-header">

        <div>

          <h3>
            <Globe size={21}/>
            Live Global Threat Map
          </h3>

          <small>
            Automatic IP geographic intelligence
          </small>

        </div>

        <span className={
          data?.running
            ? 'v44-live'
            : 'v44-stopped'
        }>

          {!data
            ? '○ CONNECTING'
            : data.running
              ? '● LIVE CAPTURE'
              : '● CAPTURE STOPPED'}

        </span>

      </div>


      {error && (

        <p className="error">

          {error} — displayed data may be stale.

        </p>

      )}


      {/* MAP STATISTICS */}

      <div className="v44-stats">

        {[
          ['Mapped public IPs', uniqueIPs, MapPin],
          ['Countries', countries.length, Globe],
          ['Suspicious flows', suspiciousCount, Shield],
          ['Recent flows', flows.length, Activity]
        ].map(([label, value, Icon]) => (

          <div className="v44-stat" key={label}>

            <small>

              <Icon size={16}/> {label}

            </small>

            <strong>

              {value.toLocaleString()}

            </strong>

          </div>

        ))}

      </div>


      {/* MAP FILTERS */}

      <div className="v44-controls">

        <select

          value={filter}

          onChange={e => setFilter(e.target.value)}

        >

          {[
            'All',
            'Normal',
            'Suspicious',
            'Medium',
            'High',
            'Critical'
          ].map(item => (

            <option key={item} value={item}>

              {item === 'All'
                ? 'All network traffic'
                : item}

            </option>

          ))}

        </select>

        <label className="v44-checkbox">

          <input

            type="checkbox"

            checked={showLines}

            onChange={e =>
              setShowLines(e.target.checked)
            }

          />

          Show connections

        </label>

      </div>


      {/* WORLD MAP */}

      <MapContainer

        center={[20, 0]}

        zoom={2}

        minZoom={1}

        scrollWheelZoom={false}

        style={{

          height: 460,

          width: '100%',

          borderRadius: '10px'

        }}

      >

        <TileLayer

          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"

          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'

        />


        {/* CONNECTION LINES */}

        {showLines && connections.map(line => (

          <Polyline

            key={line.key}

            positions={line.positions}

            pathOptions={{

              color: line.color,

              weight: 2,

              opacity: 0.65,

              dashArray: '8 8',

              className: 'v44-flow-line'

            }}

          >

            <Popup>

              <strong>Observed connection</strong>

              <br/>

              Source: {line.source}

              <br/>

              Destination: {line.destination}

              <br/>

              AI score: {pct(line.score)}

            </Popup>

          </Polyline>

        ))}


        {/* GEOGRAPHIC MARKERS */}

        {markers.map(marker => (

          <CircleMarker

            key={marker.key}

            center={marker.position}

            radius={

              marker.severity === 'Critical'
                ? 10
                : 6

            }

            pathOptions={{

              color: marker.color,

              fillColor: marker.color,

              fillOpacity: 0.75,

              weight: 2

            }}

          >

            <Popup>

              <div className="v44-popup">

                <h3>{marker.type} IP</h3>

                <strong>{marker.ip}</strong>

                <p>

                  Country:
                  {' '}
                  {marker.geo.country || 'N/A'}

                </p>

                <p>

                  City:
                  {' '}
                  {marker.geo.city || 'N/A'}

                </p>

                <p>

                  Organization:
                  {' '}
                  {marker.geo.organization ||
                   marker.geo.isp ||
                   'N/A'}

                </p>

                <p>

                  ASN:
                  {' '}
                  {marker.geo.asn ?? 'N/A'}

                </p>

                <p>

                  Status: {marker.status}

                </p>

                <p>

                  Severity: {marker.severity}

                </p>

                <p>

                  AI score: {pct(marker.score)}

                </p>

                <small>

                  Approximate IP location.
                  Not a confirmed attacker location.

                </small>

              </div>

            </Popup>

          </CircleMarker>

        ))}

      </MapContainer>


      {/* MAP LEGEND */}

      <div className="v44-legend">

        {Object.entries(COLORS).map(

          ([label, color]) => (

            <span key={label}>

              <i style={{ background: color }}/>

              {label}

            </span>

          )

        )}

      </div>


      {/* EMPTY MAP MESSAGE */}

      {markers.length === 0 && (

        <div className="v44-notice">

          <AlertTriangle size={18}/>

          <span>

            No geolocated endpoints match the
            current filter. Start authorized
            network capture and wait for
            completed flows.

          </span>

        </div>

      )}


      {/* COUNTRY STATISTICS TABLE */}

      <h3>Geographic Traffic Statistics</h3>

      <div className="tablewrap">

        <table>

          <thead>

            <tr>

              <th>Country</th>

              <th>Endpoint observations</th>

              <th>Suspicious observations</th>

              <th>Distribution</th>

            </tr>

          </thead>

          <tbody>

            {countries.map(country => (

              <tr key={country.country}>

                <td>{country.country}</td>

                <td>{country.total}</td>

                <td>{country.suspicious}</td>

                <td>

                  <div className="v44-bar">

                    <div

                      style={{

                        width:
                          `${country.total /
                            markers.length * 100}%`

                      }}

                    />

                  </div>

                  <small>

                    {(
                      country.total /
                      markers.length * 100
                    ).toFixed(1)}%

                  </small>

                </td>

              </tr>

            ))}

            {countries.length === 0 && (

              <tr>

                <td colSpan={4}>

                  No geographic data available.

                </td>

              </tr>

            )}

          </tbody>

        </table>

      </div>


      {/* FOOTER INFORMATION */}

      <div className="v44-footer">

        <small>

          Refresh interval: 2 seconds

        </small>

        <small>

          Last updated:
          {' '}
          {lastUpdated
            ? lastUpdated.toLocaleTimeString()
            : 'Waiting for data'}

        </small>

      </div>

      <p className="v44-disclaimer">

        Geographic locations are approximate.
        Private and unavailable IP locations are
        not plotted. Connection lines represent
        observed endpoint relationships, not
        physical packet routes. AI predictions
        are not confirmed cyberattacks.

      </p>

    </section>

  );

}
