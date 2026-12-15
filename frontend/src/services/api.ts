
import axios from "axios";

const api = axios.create({
  baseURL: "http://127.0.0.1:8000",
  timeout: 5000,
});

// Packet information received from Scapy
export interface Packet {
  timestamp: number;
  packet_size: number;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  ttl: number;
  tcp_flags: string | null;
}

// Backend packet response
export interface PacketsResponse {
  status: string;
  total_packets: number;
  packets: Packet[];
}

// Alert information
export interface Alert {
  incident_type?: string;
  alert?: string;
  source_ip?: string;
  severity?: string;
  description?: string;
  recommendation?: string;
  status?: string;
}

// Backend alert response
export interface AlertsResponse {
  status: string;
  total_alerts: number;
  alerts: Alert[];
}

// Get captured packets
export const getPackets = async (): Promise<PacketsResponse> => {
  const response = await api.get("/packets/");
  return response.data;
};

// Get detected alerts
export const getAlerts = async (): Promise<AlertsResponse> => {
  const response = await api.get("/alerts/");
  return response.data;
};

// Check backend health
export const getHealth = async () => {
  const response = await api.get("/health");
  return response.data;
};

export default api;
