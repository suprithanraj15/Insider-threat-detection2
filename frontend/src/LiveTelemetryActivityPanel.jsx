import { useCallback, useEffect, useState } from "react";

const EVENT_LIMIT = 25;
const REFRESH_INTERVAL_MS = 15000;
const EVENT_CATEGORIES = [
  "DEVICE_ACTIVITY",
  "NETWORK_CONNECTION",
  "NETWORK_BLOCKED",
  "LOGON_SUCCESS",
  "LOGON_FAILURE",
];

function activityName(event) {
  const details = event.details || {};
  const evidence = event.extracted_evidence || {};

  if (event.event_category === "DEVICE_ACTIVITY") {
    return [
      evidence.device_vendor || details.device_vendor,
      evidence.device_product || details.device_product,
    ].filter(Boolean).join(" ")
      || details.device_description
      || evidence.device_type
      || details.device_type
      || "External device";
  }

  if (event.event_category === "LOGON_SUCCESS" || event.event_category === "LOGON_FAILURE") {
    const account = details.target_user || event.user_name;
    const source = details.source_ip ? `Source ${details.source_ip}` : "";
    const workstation = details.workstation ? `Workstation ${details.workstation}` : "";
    return [
      account ? `Account ${account}` : "",
      details.logon_type ? `Logon type ${details.logon_type}` : "",
      source,
      workstation,
    ].filter(Boolean).join(" · ") || "Windows logon event";
  }

  const application = details.application || "Application unavailable";
  const source = [details.source_address, details.source_port].filter(Boolean).join(":");
  const destination = [details.destination_address, details.destination_port].filter(Boolean).join(":");
  const endpoints = source && destination ? `${source} → ${destination}` : "";
  return [application, endpoints].filter(Boolean).join(" · ");
}

function activityAction(event) {
  const details = event.details || {};
  const evidence = event.extracted_evidence || {};

  if (event.event_category === "DEVICE_ACTIVITY") {
    return evidence.device_action
      || details.device_action
      || (String(event.event_code) === "6416" ? "Recognized" : `Event ${event.event_code}`);
  }

  if (event.event_category === "LOGON_SUCCESS") return "Successful sign-in";
  if (event.event_category === "LOGON_FAILURE") return "Failed sign-in";

  return details.connection_action
    || (event.event_category === "NETWORK_BLOCKED" ? "Blocked" : "Permitted");
}

function categoryLabel(category) {
  if (category === "DEVICE_ACTIVITY") return "Device";
  if (category === "NETWORK_BLOCKED") return "Network · Blocked";
  if (category === "LOGON_SUCCESS") return "Login · Success";
  if (category === "LOGON_FAILURE") return "Login · Failure";
  return "Network · Permitted";
}

export default function LiveTelemetryActivityPanel({ refreshToken }) {
  const [filter, setFilter] = useState("ALL");
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const categories = filter === "DEVICE"
        ? ["DEVICE_ACTIVITY"]
        : filter === "NETWORK"
          ? EVENT_CATEGORIES.slice(1, 3)
          : filter === "LOGIN"
            ? EVENT_CATEGORIES.slice(3)
            : EVENT_CATEGORIES;
      const responses = await Promise.all(categories.map(async (category) => {
        const response = await fetch(
          `/api/live/events?event_category=${category}&limit=${EVENT_LIMIT}`,
        );
        if (!response.ok) {
          throw new Error(`Unable to load ${categoryLabel(category)} events (HTTP ${response.status}).`);
        }
        return response.json();
      }));
      const nextEvents = responses
        .flatMap((response) => response.events || [])
        .sort((left, right) => (
          new Date(right.event_timestamp).getTime() - new Date(left.event_timestamp).getTime()
        ));
      setEvents(nextEvents);
      setError("");
    } catch (loadError) {
      setError(loadError.message);
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [load, refreshToken]);

  const deviceCount = events.filter((event) => event.event_category === "DEVICE_ACTIVITY").length;
  const loginCount = events.filter((event) => (
    event.event_category === "LOGON_SUCCESS" || event.event_category === "LOGON_FAILURE"
  )).length;
  const networkCount = events.length - deviceCount - loginCount;

  return (
    <article className="panel">
      <div className="panel-heading">
        <div>
          <h2>Live Device, Network &amp; Login Activity</h2>
          <p>
            {events.length} recent event(s): {deviceCount} device, {networkCount} network, {loginCount} login.
            Network records without a Windows account are shown as Unattributed.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <select
            className="refresh-button"
            aria-label="Filter device and network activity"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            style={{ background: "#5B3FD6", borderColor: "#5B3FD6", cursor: "pointer" }}
          >
            <option value="ALL">Device + network + login</option>
            <option value="DEVICE">Device only</option>
            <option value="NETWORK">Network only</option>
            <option value="LOGIN">Login only</option>
          </select>
          <button className="refresh-button" onClick={load} disabled={loading}>
            {loading ? "Refreshing…" : "↻ Refresh"}
          </button>
        </div>
      </div>

      {error && <div className="notice warning">{error}</div>}

      {loading && events.length === 0 ? (
        <div className="empty-state"><strong>Loading live activity…</strong></div>
      ) : events.length === 0 ? (
        <div className="empty-state">
          <strong>No events are available for this activity filter.</strong>
          <p>Check that the Windows collector is running and that the relevant event channels are being polled.</p>
        </div>
      ) : (
        <div className="table-wrap" style={{ maxHeight: "520px", overflow: "auto" }}>
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>User</th>
                <th>Type</th>
                <th>Activity</th>
                <th>Device / Network details</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => {
                const isNetwork = event.event_category === "NETWORK_CONNECTION"
                  || event.event_category === "NETWORK_BLOCKED";
                const risk = event.risk_level
                  ? `${event.risk_level}${event.risk_score == null ? "" : ` · ${Number(event.risk_score).toFixed(0)}`}`
                  : isNetwork ? "Telemetry only" : event.processed_at ? "Not scored" : "Pending";
                const details = activityName(event);

                return (
                  <tr key={event.event_id}>
                    <td style={{ whiteSpace: "nowrap" }}>
                      {event.event_timestamp ? new Date(event.event_timestamp).toLocaleString() : "—"}
                    </td>
                    <td>{event.user_name || "Unattributed"}</td>
                    <td>{categoryLabel(event.event_category)}</td>
                    <td>{activityAction(event)}</td>
                    <td title={details} style={{ maxWidth: "420px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {details}
                    </td>
                    <td>{risk}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}
