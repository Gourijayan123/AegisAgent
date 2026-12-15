
import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ShieldCheck,
  Wifi,
  WifiOff,
  RefreshCw,
  Network,
  Server,
} from "lucide-react";

import {
  getPackets,
  getAlerts,
  getHealth,
  type Packet,
  type Alert,
} from "./services/api";

import "./App.css";

function App() {
  const [packets, setPackets] = useState<Packet[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [backendOnline, setBackendOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState("");

  const fetchDashboardData = async () => {
    try {
      const [packetData, alertData, healthData] = await Promise.all([
        getPackets(),
        getAlerts(),
        getHealth(),
      ]);

      setPackets(packetData.packets || []);
      setAlerts(alertData.alerts || []);
      setBackendOnline(healthData.status === "healthy");
      setLastUpdated(new Date().toLocaleTimeString());
    } catch (error) {
      console.error("Dashboard data error:", error);
      setBackendOnline(false);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();

    const interval = setInterval(fetchDashboardData, 3000);

    return () => clearInterval(interval);
  }, []);

  const formatTime = (timestamp: number) => {
    return new Date(timestamp * 1000).toLocaleTimeString();
  };

  return (
    <div className="dashboard">

      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={32} />
          <div>
            <h2>AegisAgent</h2>
            <span>Network Security</span>
          </div>
        </div>

        <nav>
          <div className="nav-item active">
            <Activity size={19} />
            Dashboard
          </div>

          <div className="nav-item">
            <Network size={19} />
            Packet Monitoring
          </div>

          <div className="nav-item">
            <AlertTriangle size={19} />
            Security Alerts
          </div>
        </nav>

        <div className="sidebar-bottom">
          <span>NETWORK MONITORING</span>
          <p>Live traffic analysis</p>
        </div>
      </aside>

      <main className="main-content">

        <header className="topbar">
          <div>
            <h1>Network Monitoring Dashboard</h1>
            <p>Monitor captured network traffic and security alerts.</p>
          </div>

          <div className={`connection ${backendOnline ? "online" : "offline"}`}>
            {backendOnline ? <Wifi size={17} /> : <WifiOff size={17} />}
            {backendOnline ? "Backend Connected" : "Backend Offline"}
          </div>
        </header>

        <section className="welcome">
          <div>
            <h2>Network Overview</h2>
            <p>Real-time network packet monitoring</p>
          </div>

          <button className="refresh-btn" onClick={fetchDashboardData}>
            <RefreshCw size={16} />
            Refresh
          </button>
        </section>

        <section className="stats-grid">

          <div className="stat-card">
            <div className="stat-icon blue">
              <Activity size={23} />
            </div>
            <p>Total Captured Packets</p>
            <h2>{packets.length}</h2>
            <span>Latest packets available from backend</span>
          </div>

          <div className="stat-card">
            <div className="stat-icon red">
              <AlertTriangle size={23} />
            </div>
            <p>Detected Alerts</p>
            <h2>{alerts.length}</h2>
            <span>Alerts reported by detection module</span>
          </div>

          <div className="stat-card">
            <div className="stat-icon green">
              <Server size={23} />
            </div>
            <p>Backend Status</p>
            <h2>{backendOnline ? "Online" : "Offline"}</h2>
            <span>FastAPI connection status</span>
          </div>

          <div className="stat-card">
            <div className="stat-icon purple">
              <Network size={23} />
            </div>
            <p>Protocols Observed</p>
            <h2>{new Set(packets.map((packet) => packet.protocol)).size}</h2>
            <span>Unique protocols in latest packets</span>
          </div>

        </section>

        <section className="data-section">

          <div className="section-heading">
            <div>
              <h2>Recent Network Packets</h2>
              <p>Latest captured packets from Scapy</p>
            </div>
            <span className="live-label">
              <span className="live-dot"></span>
              LIVE
            </span>
          </div>

          {loading ? (
            <p className="message">Loading packet data...</p>
          ) : packets.length === 0 ? (
            <p className="message">No packets available yet.</p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>Source Port</th>
                    <th>Destination Port</th>
                    <th>Size</th>
                  </tr>
                </thead>

                <tbody>
                  {[...packets].reverse().slice(0, 20).map((packet, index) => (
                    <tr key={`${packet.timestamp}-${index}`}>
                      <td>{formatTime(packet.timestamp)}</td>
                      <td>{packet.src_ip}</td>
                      <td>{packet.dst_ip}</td>
                      <td>
                        <span className="protocol">
                          {packet.protocol}
                        </span>
                      </td>
                      <td>{packet.src_port ?? "-"}</td>
                      <td>{packet.dst_port ?? "-"}</td>
                      <td>{packet.packet_size} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

        </section>

        <section className="data-section">

          <div className="section-heading">
            <div>
              <h2>Security Alerts</h2>
              <p>Alerts received from the detection module</p>
            </div>
          </div>

          {alerts.length === 0 ? (
            <p className="message">
              No security alerts reported by the backend.
            </p>
          ) : (
            <div className="alerts-list">
              {alerts.map((alert, index) => (
                <div className="alert-card" key={index}>
                  <AlertTriangle size={22} />

                  <div>
                    <h3>
                      {alert.incident_type || alert.alert || "Security Alert"}
                    </h3>
                    <p>{alert.description || "No additional description available."}</p>
                    <span>
                      Source: {alert.source_ip || "Not provided"}
                    </span>
                    {alert.recommendation && (
                      <p>Recommendation: {alert.recommendation}</p>
                    )}
                  </div>

                  <span className="severity">
                    {alert.severity || "Alert"}
                  </span>
                </div>
              ))}
            </div>
          )}

        </section>

        <footer className="footer">
          <span>
            <ShieldCheck size={16} />
            AegisAgent Network Monitoring
          </span>
          <span>
            Last updated: {lastUpdated || "Waiting for data"}
          </span>
        </footer>

      </main>
    </div>
  );
}

export default App;
