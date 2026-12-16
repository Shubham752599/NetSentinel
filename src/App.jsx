
import { useState, useEffect} from "react";
import {
  Shield, LayoutDashboard, Network, ScanSearch, Monitor,
  FileText, Settings, Bell, Search, ShieldCheck, ShieldAlert,
  Activity, Globe, ArrowUpRight, Menu, X
} from "lucide-react";
import "./App.css";
const API_BASE_URL = (
  import.meta.env.VITE_API_URL || "https://netsentinel-backend-uskp.onrender.com"
).replace(/\/$/, "");

// All dashboard API calls use cookie-based sessions. Credentials are never stored in localStorage.
function apiFetch(path, options = {}) {
  return fetch(`${API_BASE_URL}${path}`, {
    ...options,
    credentials: "include",
    headers: { ...(options.headers || {}) },
  });
}

const profileMenuItemStyle = {
  display: "block",
  width: "100%",
  padding: "10px",
  border: "none",
  borderRadius: "7px",
  background: "transparent",
  color: "#e2e8f0",
  textAlign: "left",
  cursor: "pointer",
  fontSize: "14px"
};


const navigation = [
  { name: "Dashboard", icon: LayoutDashboard },
  { name: "Network Map", icon: Network },
  { name: "Phishing Detector", icon: ScanSearch },
  { name: "Devices", icon: Monitor },
  { name: "Reports & History", icon: FileText },
  { name: "Alerts", icon: Bell },
  { name: "Settings", icon: Settings },
];


function DashboardApp({ user, onLogout }) {
  const [activePage, setActivePage] = useState("Dashboard");
  const displayName = user?.name || "NetSentinel User";
  const isAdmin = user?.role === "admin";
  const displayRole = isAdmin ? "Administrator" : "Security Analyst";
  const userInitials = displayName.split(/\s+/).filter(Boolean).slice(0, 2).map((part) => part[0]).join("").toUpperCase() || "NS";
  const [url, setUrl] = useState("");
  const [result, setResult] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [showAddDevice, setShowAddDevice] = useState(false);

const [showEditDevice, setShowEditDevice] = useState(false);
const [editingDevice, setEditingDevice] = useState(null);
const [editDeviceName, setEditDeviceName] = useState("");
const [editDeviceIP, setEditDeviceIP] = useState("");
const [editDeviceType, setEditDeviceType] = useState("Workstation");
const [editDeviceError, setEditDeviceError] = useState("");
const [isUpdatingDevice, setIsUpdatingDevice] = useState(false);

const [scanCount, setScanCount] = useState(0);
const [deviceSearch, setDeviceSearch] = useState("");
const [deviceStatus, setDeviceStatus] = useState("All");
const [isScanning, setIsScanning] = useState(false);

const [networkDevices, setNetworkDevices] = useState([]);


const fetchDevices = async () => {
  try {
    setDevicesLoading(true);
    setDevicesError("");

   const response = await apiFetch("/api/devices");

    if (!response.ok) {
      throw new Error("Failed to fetch devices");
    }

    const data = await response.json();

const formattedDevices = data.map((device) => ({
  id: device.id,
  name: device.device_name,
  ip: device.ip_address,
  type: device.device_type,
  status: device.status,
}));

setNetworkDevices(formattedDevices);

  } catch (error) {
    setDevicesError(error.message);
  } finally {
    setDevicesLoading(false);
  }
};

const fetchScans = async () => {
  try {
    setScansLoading(true);
    setScansError("");

    const response = await apiFetch("/api/scans");

    if (!response.ok) {
      throw new Error("Failed to fetch scan history");
    }

    const data = await response.json();
    setScanHistory(data);

  } catch (error) {
    setScansError(error.message);
  } finally {
    setScansLoading(false);
  }
};


useEffect(() => {
  fetchDevices();
}, []);


const [scanHistory, setScanHistory] = useState([]);
const [reportSearch, setReportSearch] = useState("");
const [reportFilter, setReportFilter] = useState("All");
const [scansLoading, setScansLoading] = useState(true);
const [scansError, setScansError] = useState("");

const [devicesLoading, setDevicesLoading] = useState(true);
const [devicesError, setDevicesError] = useState("");


const [notificationsEnabled, setNotificationsEnabled] = useState(true);
const [compactMode, setCompactMode] = useState(false);
const [emailReports, setEmailReports] = useState(false);
const [settingsSaved, setSettingsSaved] = useState(false);

const [notificationsOpen, setNotificationsOpen] = useState(false);
const [profileMenuOpen, setProfileMenuOpen] = useState(false);
const [showProfile, setShowProfile] = useState(false);
const [newDeviceName, setNewDeviceName] = useState("");
const [newDeviceIP, setNewDeviceIP] = useState("");
const [newDeviceType, setNewDeviceType] = useState("Workstation");
const [isAddingDevice, setIsAddingDevice] = useState(false);
const [addDeviceError, setAddDeviceError] = useState("");

const [alerts, setAlerts] = useState([]);
const [alertsLoading, setAlertsLoading] = useState(true);
const [alertsError, setAlertsError] = useState("");
const [alertSearch, setAlertSearch] = useState("");
const [alertFilter, setAlertFilter] = useState("All");
const [showAddAlert, setShowAddAlert] = useState(false);
const [newAlertTitle, setNewAlertTitle] = useState("");
const [newAlertMessage, setNewAlertMessage] = useState("");
const [newAlertSeverity, setNewAlertSeverity] = useState("Medium");

const handleAddDevice = async () => {
  if (!newDeviceName.trim() || !newDeviceIP.trim()) {
    setAddDeviceError("Please enter device name and IP address.");
    return;
  }

  try {
    setIsAddingDevice(true);
    setAddDeviceError("");

    const response = await apiFetch("/api/devices", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        device_name: newDeviceName.trim(),
        ip_address: newDeviceIP.trim(),
        device_type: newDeviceType,
      }),
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(data.error || data.message || "Failed to add device.");
    }

    setNewDeviceName("");
    setNewDeviceIP("");
    setNewDeviceType("Workstation");

    await fetchDevices();

  } catch (error) {
    setAddDeviceError(error.message || "Something went wrong.");
  } finally {
    setIsAddingDevice(false);
  }
};


const [discoveredDevices, setDiscoveredDevices] = useState([]);
const [networkScanTime, setNetworkScanTime] = useState("");
const [isNetworkScanning, setIsNetworkScanning] = useState(false);
const [networkScanMessage, setNetworkScanMessage] = useState("");
const [autoRefresh, setAutoRefresh] = useState(false);


const scanNetwork = async () => {
  setIsNetworkScanning(true);
  setNetworkScanMessage("");

  try {
    const response = await apiFetch("/api/network/devices");

    const data = await response.json();

    if (!response.ok) {

      throw new Error(data.message || "Failed to fetch cloud devices.");
    }

    const currentDevices = (data.devices || []).map((device, index) => ({
      ...device,
      id: `cloud-${device.mac_address}`,
      name: `Discovered Device ${index + 1}`,
      ip: device.ip_address,
      type: "Network Device",
      entry_type: "Cloud Scanner",
      status: device.status || "Seen",
      mac: device.mac_address,

    }));


    setDiscoveredDevices(currentDevices);

    if (currentDevices.length > 0) {
      setNetworkScanTime(currentDevices[0].last_seen || "");



      setNetworkScanMessage(

        `Cloud devices loaded successfully. ${currentDevices.length} device(s) found.`
      );
    } else {
      setNetworkScanTime("");

      setNetworkScanMessage("No cloud-discovered devices found yet.");
    }

    await fetchAlerts();


  } catch (error) {
    setNetworkScanMessage(`Error: ${error.message}`);
  } finally {
    setIsNetworkScanning(false);
  }
};
// Page open hone par cloud devices load honge
useEffect(() => {
  scanNetwork();
}, []);

// Auto Monitoring
useEffect(() => {
  if (!autoRefresh) return;

  const interval = setInterval(() => {
    scanNetwork();
  }, 15000);

  return () => clearInterval(interval);
}, [autoRefresh]);


  async function fetchAlerts() {
    try {
      setAlertsLoading(true);

      setAlertsError("");
      const response = await apiFetch("/api/alerts");

      if (!response.ok) {
        throw new Error("Failed to fetch alerts");

      }

      const data = await response.json();
      setAlerts(data);
    } catch (error) {
      setAlertsError(error.message);
    } finally {
      setAlertsLoading(false);
    }

  }

const handleAddAlert = async (event) => {
  event.preventDefault();

  if (!newAlertTitle.trim()) {
    alert("Please enter an alert title.");
    return;
  }

  try {
    const response = await apiFetch("/api/alerts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: newAlertTitle,
        message: newAlertMessage,
        severity: newAlertSeverity,
      }),
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Failed to add alert");
    }

    setNewAlertTitle("");
    setNewAlertMessage("");
    setNewAlertSeverity("Medium");
    setShowAddAlert(false);

    await fetchAlerts();
  } catch (error) {
    alert(error.message);
  }
};

const handleMarkAlertRead = async (alertId) => {
  try {
    const response = await apiFetch(`/api/alerts/${alertId}/read`, { method: "PUT" });

    if (!response.ok) {
      throw new Error("Failed to update alert");
    }

    await fetchAlerts();
  } catch (error) {
    alert(error.message);
  }
};

const handleDeleteAlert = async (alertId) => {
  if (!window.confirm("Delete this alert?")) return;

  try {
    const response = await apiFetch(`/api/alerts/${alertId}`, { method: "DELETE" });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Failed to delete alert");
    }

    setAlerts((previous) =>
      previous.filter((item) => item.id !== alertId)
    );
  } catch (error) {
    alert(error.message);
  }
};

useEffect(() => {
  fetchAlerts();
}, []);


const downloadCSV = () => {
  if (scanHistory.length === 0) {
    alert("No scan records available to download.");
    return;
  }

  const headers = [
    "Activity",
    "URL",
    "Result",
    "Scanned At"
  ];

  const rows = scanHistory.map((scan) => [
    "URL Format Check",
    scan.url,
    scan.result,
    scan.scanned_at
  ]);

  const csvContent = [
    headers,
    ...rows
  ]
    .map((row) =>
      row.map((value) =>
        `"${String(value ?? "").replace(/"/g, '""')}"`
      ).join(",")
    )
    .join("\n");

  const blob = new Blob(
    [csvContent],
    { type: "text/csv;charset=utf-8;" }
  );

  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);

  link.href = url;
  link.download = "NetSentinel_Report.csv";
  link.click();

  URL.revokeObjectURL(url);
};


useEffect(() => {
  fetchScans();
}, []);

const handleDeleteDevice = async (deviceId) => {
  const confirmDelete = window.confirm(
    "Are you sure you want to delete this device?"
  );

  if (!confirmDelete) return;

  try {
    const response = await apiFetch(`/api/devices/${deviceId}`, { method: "DELETE" });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Failed to delete device");
    }

    setNetworkDevices((previousDevices) =>
      previousDevices.filter((device) => device.id !== deviceId)
    );

    if (selectedDevice?.id === deviceId) {
      setSelectedDevice(null);
    }

    alert("Device deleted successfully!");

  } catch (error) {
    alert(error.message);
  }
};

const handleDeleteScan = async (scanId) => {
  const confirmDelete = window.confirm(
    "Are you sure you want to delete this scan record?"
  );

  if (!confirmDelete) return;

  try {
    const response = await apiFetch(`/api/scans/${scanId}`, { method: "DELETE" });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Failed to delete scan");
    }

    setScanHistory((previousScans) =>
      previousScans.filter((scan) => scan.id !== scanId)
    );

    alert("Scan record deleted successfully!");

  } catch (error) {
    alert(error.message);
  }
};


const handleUpdateDevice = async () => {
  if (!editDeviceName.trim() || !editDeviceIP.trim() || !editDeviceType) {
    setEditDeviceError("Please fill all device fields.");
    return;
  }

  try {
    setIsUpdatingDevice(true);
    setEditDeviceError("");

    const response = await apiFetch(`/api/devices/${editingDevice.id}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          device_name: editDeviceName,
          ip_address: editDeviceIP,
          device_type: editDeviceType,
        }),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Failed to update device");
    }

    setNetworkDevices((previousDevices) =>
      previousDevices.map((device) =>
        device.id === editingDevice.id
          ? {
              ...device,
              name: editDeviceName,
              ip: editDeviceIP,
              type: editDeviceType,
            }
          : device
      )
    );

    setSelectedDevice(null);
    setShowEditDevice(false);
    setEditingDevice(null);

    alert("Device updated successfully!");

  } catch (error) {
    setEditDeviceError(error.message);
  } finally {
    setIsUpdatingDevice(false);
  }
};







const checkUrl = async (event) => {
  event.preventDefault();

  const enteredUrl = url.trim();
  setResult("");

  if (!enteredUrl) {
    setResult("Please enter a website URL.");
    return;
  }

  let parsedUrl;

  try {
    parsedUrl = new URL(
      enteredUrl.match(/^https?:\/\//i)
        ? enteredUrl
        : `https://${enteredUrl}`
    );

    if (
      !parsedUrl.hostname.includes(".") ||
      parsedUrl.hostname.startsWith(".") ||
      parsedUrl.hostname.endsWith(".")
    ) {
      setResult("Please enter a valid website URL.");
      return;
    }
  } catch {
    setResult("Invalid URL. Please enter a valid website address.");
    return;
  }

  setIsScanning(true);

  try {
    const response = await apiFetch("/api/predict", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          url: parsedUrl.href,
        }),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Prediction failed.");
    }

    const confidence =
      data.confidence !== null && data.confidence !== undefined
        ? `${Number(data.confidence).toFixed(2)}%`
        : null;

    if (data.is_phishing) {
      setResult(
        `⚠️ PHISHING DETECTED! ${
          confidence
            ? `ML confidence: ${confidence}. `
            : ""
        }Avoid opening this suspicious URL.`
      );
    } else if (data.detection_method === "trusted_domain_allowlist") {
      setResult(
        "✅ Trusted-domain match. This hostname matches the configured trusted-domain list. However, this does not guarantee that every page or link is safe."
      );
    } else {
      setResult(
        `No phishing pattern detected. ${
          confidence
            ? `ML confidence: ${confidence}. `
            : ""
        }This does not guarantee that the website is safe.`
      );
    }

    await fetchScans();
    await fetchAlerts();

  } catch (error) {
    setResult(`Error: ${error.message}`);
  } finally {
    setIsScanning(false);
  }
};

  return (
    <div className="app-shell">
      <aside className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon"><Shield size={25} /></div>
          <div>
            <h2>Net<span>Sentinel</span></h2>
            <p>NETWORK SECURITY</p>
          </div>
          <button className="close-menu" onClick={() => setMenuOpen(false)}>
            <X size={20} />
          </button>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <nav className="navigation">
          {navigation.map(({ name, icon: Icon }) => (
            <button
              key={name}
              className={`nav-item ${activePage === name ? "active" : ""}`}
              onClick={() => {
                setActivePage(name);
                setMenuOpen(false);
              }}
            >
              <Icon size={19} />
              <span>{name}</span>
              {name === "Phishing Detector" && <span className="nav-dot" />}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot" />
            <div><strong>System Status</strong><small>Frontend running</small></div>
          </div>
          <button
            type="button"
            className="profile"
            onClick={() => setShowProfile(true)}
            style={{
              width: "100%",
              border: "none",
              background: "transparent",
              color: "inherit",
              textAlign: "left",
              cursor: "pointer",
              font: "inherit"
            }}
            aria-label="Open account profile"
          >
            <div className="avatar">{userInitials}</div>
            <div><strong>{displayName}</strong><small>{displayRole}</small></div>
          </button>
        </div>
      </aside>

      {menuOpen && <button className="mobile-overlay" onClick={() => setMenuOpen(false)} aria-label="Close menu" />}

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-button" onClick={() => setMenuOpen(true)} aria-label="Open menu">
              <Menu size={22} />
            </button>
            <div className="breadcrumb">Workspace <span>/</span> {activePage}</div>
          </div>
          <div className="topbar-actions">
            <div className="connection"><span className="status-dot" /> Local dashboard</div>
            
<div className="notification-wrapper">
  <button
    className="icon-button"
    aria-label="Notifications"
    aria-expanded={notificationsOpen}
    onClick={() => setNotificationsOpen((open) => !open)}
  >
    <Bell size={19} />
    <span className="notification-dot" />
  </button>

  {notificationsOpen && (
    <div className="notification-popover">
      <div className="notification-popover-heading">
        <strong>Notifications</strong>
        {isAdmin && (
          <button
            type="button"
            className="text-button"
            onClick={() => setShowAddAlert(true)}
          >
            + Add Alert
          </button>
        )}
      </div>

      <div className="notification-item">
        <ShieldAlert size={18} />
        <div>
          <strong>Device needs review</strong>
          <p>192.168.1.35 — sample device</p>
        </div>
      </div>

      <div className="notification-item">
        <Activity size={18} />
        <div>
          <strong>Dashboard ready</strong>
          <p>NetSentinel frontend demo is running.</p>
        </div>
      </div>

      <p className="notification-demo-note">
        Sample notifications only. No live security alerts are connected.
      </p>
    </div>
  )}
</div>

            <div style={{ position: "relative" }}>
              <button
                type="button"
                className="top-avatar"
                onClick={() => setProfileMenuOpen((open) => !open)}
                aria-label="Open account menu"
                aria-expanded={profileMenuOpen}
                style={{ cursor: "pointer", font: "inherit" }}
              >
                {userInitials}
              </button>

              {profileMenuOpen && (
                <div
                  role="menu"
                  style={{
                    position: "absolute",
                    top: "calc(100% + 12px)",
                    right: 0,
                    width: "210px",
                    padding: "10px",
                    border: "1px solid #263548",
                    borderRadius: "12px",
                    background: "#111a27",
                    boxShadow: "0 12px 30px rgba(0,0,0,0.35)",
                    zIndex: 1000
                  }}
                >
                  <div style={{ padding: "8px 10px", borderBottom: "1px solid #263548", marginBottom: "6px" }}>
                    <strong style={{ display: "block" }}>{displayName}</strong>
                    <small style={{ color: "#94a3b8" }}>{displayRole}</small>
                  </div>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setShowProfile(true);
                      setProfileMenuOpen(false);
                    }}
                    style={profileMenuItemStyle}
                  >
                    View Profile
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setActivePage("Settings");
                      setProfileMenuOpen(false);
                    }}
                    style={profileMenuItemStyle}
                  >
                    Settings
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => setProfileMenuOpen(false)}
                    style={profileMenuItemStyle}
                  >
                    Close Menu
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={onLogout}
                    style={{ ...profileMenuItemStyle, color: "#fca5a5" }}
                  >
                    Log Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {showProfile && (
          <div
            onClick={() => setShowProfile(false)}
            style={{
              position: "fixed",
              inset: 0,
              background: "rgba(2, 6, 23, 0.72)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              padding: "20px",
              zIndex: 2000
            }}
          >
            <section
              role="dialog"
              aria-modal="true"
              aria-labelledby="profile-dialog-title"
              onClick={(event) => event.stopPropagation()}
              style={{
                width: "100%",
                maxWidth: "420px",
                padding: "26px",
                border: "1px solid #263548",
                borderRadius: "18px",
                background: "#111a27",
                color: "#e2e8f0",
                boxShadow: "0 20px 60px rgba(0,0,0,0.45)"
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
                <h2 id="profile-dialog-title" style={{ margin: 0 }}>Profile Details</h2>
                <button
                  type="button"
                  onClick={() => setShowProfile(false)}
                  aria-label="Close profile"
                  style={{ ...profileMenuItemStyle, width: "auto", fontSize: "20px", padding: "4px 8px" }}
                >
                  ×
                </button>
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: "14px", margin: "24px 0" }}>
                <div className="avatar" style={{ width: "54px", height: "54px", display: "grid", placeItems: "center", borderRadius: "12px", fontWeight: 700 }}>
                  {userInitials}
                </div>
                <div>
                  <strong style={{ display: "block", fontSize: "17px" }}>{displayName}</strong>
                  <span style={{ color: "#94a3b8", fontSize: "13px" }}>{displayRole}</span>
                </div>
              </div>

              <div style={{ borderTop: "1px solid #263548", paddingTop: "14px", lineHeight: 1.9, fontSize: "14px" }}>
                <p style={{ margin: "4px 0" }}><strong>Project:</strong> NetSentinel</p>
                <p style={{ margin: "4px 0" }}><strong>Email:</strong> {user?.email}</p>
                <p style={{ margin: "4px 0" }}><strong>Role:</strong> {displayRole}</p>
                <p style={{ margin: "4px 0" }}><strong>Account type:</strong> Registered account</p>
              </div>

              <button
                type="button"
                className="primary-button"
                onClick={() => setShowProfile(false)}
                style={{ marginTop: "20px", width: "100%" }}
              >
                Done
              </button>
            </section>
          </div>
        )}

        <section className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="status-dot" /> SECURITY OPERATIONS CENTER</div>
              <h1>{activePage}</h1>
              <p>Monitor your network. Identify threats. Stay informed.</p>
            </div>
            <div className="date-chip"><Activity size={16} /> Live UI preview</div>
          </div>

          {activePage === "Dashboard" ? (
            <>
              <div className="welcome-banner">
                <div className="banner-content">
                  <div className="banner-tag"><ShieldCheck size={15} /> SECURITY OVERVIEW</div>
                  <h2>Your network, <span>in focus.</span></h2>
                  <p>A unified workspace for network visibility and phishing threat analysis.</p>
                </div>
                <div className="banner-art"><Shield size={112} strokeWidth={0.8} /></div>
              </div>

              
<div className="section-heading">
  <div>
    <h2>Security overview</h2>
    <p>Live metrics from your database</p>
  </div>
  <span className="demo-badge">DATABASE DATA</span>
</div>

<div className="metrics-grid">
  <Metric
    icon={Monitor}
    label="Network devices"
    value={networkDevices.length}
    detail="Total devices tracked"
    tone="blue"
  />

  <Metric
    icon={Activity}
    label="Network status"
    value={`${networkDevices.filter((device) => device.status === "Online").length} Online`}
    detail={`${networkDevices.length} total devices`}
    tone="green"
  />

  <Metric
    icon={ShieldAlert}
    label="Phishing checks"
    value={scanHistory.length}
    detail="Saved URL scan records"
    tone="orange"
  />

  <Metric
    icon={ShieldCheck}
    label="Threat alerts"
    value={alerts.length}
    detail={`${alerts.filter((alert) => !alert.is_read).length} unread alerts`}
    tone="purple"
  />
</div>


              <div className="content-grid">
                <section className="panel network-panel">
                  <div className="panel-heading">
                    <div><h2><Network size={18} /> Network topology</h2><p>Illustrative network layout</p></div>
                    <button className="text-button" onClick={() => setActivePage("Network Map")}>Explore map <ArrowUpRight size={15} /></button>
                  </div>
                 
<div className="network-canvas">
  <div className="network-lines">
    <svg viewBox="0 0 600 270" preserveAspectRatio="none">
      <path d="M300 54 L150 120 M300 54 L450 120 M150 120 L90 205 M150 120 L230 205 M450 120 L380 205 M450 120 L520 205" />
    </svg>
  </div>

  <div className="network-node router-node">
    <Globe size={24} />
    <span>Router</span>
    <small>Gateway</small>
  </div>

  {networkDevices
    .filter((device) => device.type?.toLowerCase() !== "router")
    .slice(0, 5)
    .map((device, index) => {
      const nodeClasses = [
        "node-two",
        "node-three",
        "node-four",
        "node-five",
        "node-six"
      ];

      return (
        <div
          key={device.id}
          className={`network-node ${nodeClasses[index]}`}
          title={`${device.name} - ${device.ip}`}
        >
          <Monitor size={20} />
          <span>{device.name}</span>
          <small>{device.ip}</small>
        </div>
      );
    })}
</div>

                  <div className="panel-footer"><span><span className="legend-dot" /> Gateway</span><span><span className="legend-dot device-legend" /> Sample devices</span><span>Not a live scan</span></div>
                </section>

                <section className="panel phishing-panel">
                  <div className="panel-heading">
                    <div><h2><ShieldCheck size={18} /> Phishing detector</h2><p>URL analysis interface</p></div>
                    <span className="mini-label">ML READY*</span>
                  </div>
                  <div className="detector-intro"><div className="detector-icon"><ScanSearch size={24} /></div><p>Enter a URL to prepare a phishing check.</p></div>
                  <form onSubmit={checkUrl} className="url-form">
                    <label htmlFor="url-input">Website URL</label>
                    <div className="url-input-wrap"><Globe size={17} /><input id="url-input" value={url} onChange={(e) => { setUrl(e.target.value); setResult(""); }} placeholder="https://example.com" /></div>
                    <button
  type="submit"
  className="primary-button"
  disabled={isScanning}
>
  <ScanSearch size={17} />
  {isScanning ? "Checking..." : "Check URL"}
</button>
                  </form>
                  {result && <div className="result-message">{result}</div>}
                  <p className="disclaimer">*The ML model is not connected yet. This form does not determine whether a URL is safe.</p>
                </section>
              </div>

              <section className="panel activity-panel">
                <div className="panel-heading">
                  <div><h2><Activity size={18} /> Recent activity</h2><p>Example entries for layout preview</p></div>
                  <button className="text-button" onClick={() => setActivePage("Reports & History")}>View history <ArrowUpRight size={15} /></button>
                </div>
                <div className="empty-activity"><Search size={22} /><span>Live activity will appear here after backend integration.</span></div>
              </section>
            </>
          
) : activePage === "Network Map" ? (
  <section className="network-map-page">
    <div className="network-map-heading">
      <div>
        <h2>Interactive Network Map</h2>
        <p>Click any device to view its details.</p>
      </div>

      <button
  className="scan-button"
  onClick={scanNetwork}
  disabled={isNetworkScanning}
>
  {isNetworkScanning ? "Scanning..." : "Scan Network"}
</button>
<button
  className="scan-button"
  onClick={() => setAutoRefresh((previous) => !previous)}
>
  {autoRefresh ? "Stop Monitoring" : "Start Auto Monitoring"}
</button>
    </div>

    <div className="interactive-network">
      <svg
  className="network-connections"
  viewBox="0 0 100 100"
  preserveAspectRatio="none"
  aria-hidden="true"
>
  {discoveredDevices.length > 0 ? (
    discoveredDevices.map((device, index) => (
      <line
        key={device.ip_address}
        x1="50"
        y1="18"
        x2={20 + (index % 4) * 20}
        y2={35 + Math.floor(index / 4) * 25}
      />
    ))
  ) : (
    <>
      <line x1="50" y1="18" x2="25" y2="52" />
      <line x1="50" y1="18" x2="75" y2="52" />
      <line x1="50" y1="18" x2="50" y2="82" />
    </>
  )}
</svg>

      {(discoveredDevices.length > 0
  ? discoveredDevices.map((device, index) => ({
      id: `discovered-${device.ip_address}`,
      name: `Discovered Device ${index + 1}`,
      ip: device.ip_address,
      type: "Network Device",
      status: device.status,
      mac: device.mac_address,
      left: `${20 + (index % 4) * 20}%`,
      top: `${35 + Math.floor(index / 4) * 25}%`,
    }))
  : networkDevices
).map((device) => (
  <button
    key={device.id}
    className={`network-node ${
      selectedDevice?.id === device.id ? "selected" : ""
    } ${device.status === "Review" ? "needs-review" : ""}`}
    style={{ left: device.left, top: device.top }}
    onClick={() => setSelectedDevice(device)}
  >
    <strong>{device.name}</strong>
    <small>{device.ip}</small>
    <span>{device.status}</span>
  </button>
))}
    </div>

    <p className="network-map-note">
  {networkScanMessage ||
    "Click Scan Network to discover devices available in your ARP cache."}
</p>

<div className="panel">
  <h3>Discovered Network Devices</h3>

  <p>
    Total discovered devices: <strong>{discoveredDevices.length}</strong>
  </p>

  {networkScanTime && (
    <p>
      Last scan: {new Date(networkScanTime).toLocaleString()}
    </p>
  )}

  {discoveredDevices.length === 0 ? (
    <p>No devices discovered yet. Click Scan Network.</p>
  ) : (
    <div className="devices-table-wrap">
      <table className="devices-table">
        <thead>
          <tr>
            <th>IP Address</th>
            <th>MAC Address</th>
            <th>Status</th>
            <th>Entry Type</th>
          </tr>
        </thead>

        <tbody>
          {discoveredDevices.map((device) => (
            <tr key={device.ip_address}>
              <td>{device.ip_address}</td>
              <td>{device.mac_address}</td>
              <td>{device.status}</td>
              <td>{device.entry_type}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )}
</div>

    {selectedDevice && (
      <section className="panel device-details">
        <button
          className="text-button"
          onClick={() => setSelectedDevice(null)}
        >
          Close details ✕
        </button>

        <h2>{selectedDevice.name}</h2>
        <p>IP Address: {selectedDevice.ip}</p>
        <p>Device Type: {selectedDevice.type}</p>
<p>Status: {selectedDevice.status}</p>
<p>MAC Address: {selectedDevice.mac || "Not available"}</p>
<p>
  Source: {selectedDevice.mac ? "Live ARP Cache Discovery" : "Database"}
</p>
      </section>
    )}



  </section>


) : activePage === "Devices" ? (
  <section className="devices-page">
    
<div className="devices-heading">
  <div>
    <h2>Manage Alerts</h2>
    <p>Create, search and manage your network security alerts.</p>
  </div>

  <div className="devices-heading-actions">
    <span className="device-count">
      {networkDevices.length} Devices
    </span>

    {isAdmin && (
      <button
        className="add-device-btn"
        onClick={() => setShowAddDevice(true)}
      >
        + Add Device
      </button>
    )}
  </div>
</div>

    <div className="device-toolbar">
      <input
        className="device-search-input"
        type="text"
        placeholder="Search by name, IP or type..."
        value={deviceSearch}
        onChange={(e) => setDeviceSearch(e.target.value)}
      />

      <select
        value={deviceStatus}
        onChange={(e) => setDeviceStatus(e.target.value)}
      >
        <option value="All">All Statuses</option>
        <option value="Online">Online</option>
        <option value="Review">Needs Review</option>
      </select>
    </div>
    {devicesLoading && (
  <p className="network-map-note">
    Loading devices from database...
  </p>
)}

{devicesError && (
  <p className="network-map-note">
    Error loading devices: {devicesError}
  </p>
)}

    <div className="devices-table-wrap">
      <table className="devices-table">
        <thead>
          <tr>
            <th>Device Name</th>
            <th>IP Address</th>
            <th>Device Type</th>
            <th>Status</th>
            <th>Action</th>
          </tr>
        </thead>

        <tbody>
          {networkDevices
            .filter((device) => {
              const search = deviceSearch.toLowerCase();

              const matchesSearch =
                device.name.toLowerCase().includes(search) ||
                device.ip.toLowerCase().includes(search) ||
                device.type.toLowerCase().includes(search);

              const matchesStatus =
                deviceStatus === "All" ||
                device.status === deviceStatus;

              return matchesSearch && matchesStatus;
            })
            .map((device) => (
              <tr key={device.id}>
                <td>{device.name}</td>
                <td>{device.ip}</td>
                <td>{device.type}</td>

                <td>
                  <span
                    className={`status-badge ${
                      device.status === "Online"
                        ? "status-online"
                        : "status-review"
                    }`}
                  >
                    {device.status === "Review"
                      ? "Needs Review"
                      : device.status}
                  </span>
                </td>

                
<td>
  <button
    className="text-button"
    onClick={() => setSelectedDevice(device)}
  >
    View Details
  </button>

{isAdmin && (
  <>
    <button
      className="text-button"
      onClick={() => {
        setEditingDevice(device);
        setEditDeviceName(device.name);
        setEditDeviceIP(device.ip);
        setEditDeviceType(device.type);
        setEditDeviceError("");
        setShowEditDevice(true);
      }}
    >
      Edit
    </button>
    <button
      className="text-button"
      onClick={() => handleDeleteDevice(device.id)}
      style={{ color: "#ef4444", marginLeft: "12px" }}
    >
      Delete
    </button>
  </>
)}
</td>

              </tr>
            ))}

          {networkDevices.filter((device) => {
            const search = deviceSearch.toLowerCase();

            const matchesSearch =
              device.name.toLowerCase().includes(search) ||
              device.ip.toLowerCase().includes(search) ||
              device.type.toLowerCase().includes(search);

            const matchesStatus =
              deviceStatus === "All" ||
              device.status === deviceStatus;

            return matchesSearch && matchesStatus;
          }).length === 0 && (
            <tr>
              <td colSpan={5} className="empty-devices">
                No matching devices found.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>

    <p className="network-map-note">
      Demo data only. Live network scanning is not connected.
    </p>

    {selectedDevice && (
      <section className="panel device-details">
        <button
          className="text-button"
          onClick={() => setSelectedDevice(null)}
        >
          Close details ✕
        </button>

        <h2>{selectedDevice.name}</h2>
        <p>IP Address: {selectedDevice.ip}</p>
        <p>Device Type: {selectedDevice.type}</p>
        <p>Status: {selectedDevice.status}</p>
        <p>Source: MySQL Database</p>
      </section>
    )}
    {isAdmin && showAddDevice && (
  <div className="device-modal-overlay">
    <div className="device-modal">
      <div className="device-modal-header">
        <h2>Add New Device</h2>

        <button
          className="modal-close-btn"
          onClick={() => setShowAddDevice(false)}
        >
          ✕
        </button>
      </div>

      <p>Add a device to your network database.</p>

      <div className="device-form">
        <label>Device Name</label>
        <input
          type="text"
          placeholder="Enter device name"
          value={newDeviceName}
          onChange={(e) => setNewDeviceName(e.target.value)}
        />

        <label>IP Address</label>
        <input
          type="text"
          placeholder="Example: 192.168.1.25"
          value={newDeviceIP}
          onChange={(e) => setNewDeviceIP(e.target.value)}
        />

        <label>Device Type</label>
        <select
          value={newDeviceType}
          onChange={(e) => setNewDeviceType(e.target.value)}
        >
          <option value="Workstation">Workstation</option>
          <option value="Router">Router</option>
          <option value="Server">Server</option>
          <option value="Mobile">Mobile</option>
          <option value="Other">Other</option>
        </select>

        {addDeviceError && (
          <p className="device-form-error">{addDeviceError}</p>
        )}

        
<button
  className="add-device-btn"
  type="button"
  onClick={handleAddDevice}
  disabled={isAddingDevice}
>
  {isAddingDevice ? "Saving..." : "Save Device"}
</button>

      </div>
    </div>
  </div>
)}

{isAdmin && showEditDevice && (
  <div className="device-modal-overlay">
    <div className="device-modal">
      <div className="device-modal-header">
        <h2>Edit Device</h2>

        <button
          className="modal-close-btn"
          onClick={() => setShowEditDevice(false)}
        >
          ✕
        </button>
      </div>

      <p>Update device information.</p>

      <div className="device-form">
        <label>Device Name</label>
        <input
          type="text"
          value={editDeviceName}
          onChange={(e) => setEditDeviceName(e.target.value)}
        />

        <label>IP Address</label>
        <input
          type="text"
          value={editDeviceIP}
          onChange={(e) => setEditDeviceIP(e.target.value)}
        />

        <label>Device Type</label>
        <select
          value={editDeviceType}
          onChange={(e) => setEditDeviceType(e.target.value)}
        >
          <option value="Workstation">Workstation</option>
          <option value="Router">Router</option>
          <option value="Server">Server</option>
          <option value="Mobile">Mobile</option>
          <option value="Other">Other</option>
        </select>

        {editDeviceError && (
          <p className="device-form-error">{editDeviceError}</p>
        )}

        <button
          className="add-device-btn"
          type="button"
          onClick={handleUpdateDevice}
          disabled={isUpdatingDevice}
        >
          {isUpdatingDevice ? "Updating..." : "Update Device"}
        </button>
      </div>
    </div>
  </div>
)}

  
  </section>

) : activePage === "Alerts" ? (
  <section className="devices-page">
    <div className="devices-heading">
      <div>
        <h2>Security Alerts</h2>
        <p>Monitor and manage network security alerts.</p>
      </div>

      {isAdmin && (
        <button
          className="text-button"
          onClick={() => setShowAddAlert(!showAddAlert)}
        >
          + Add Alert
        </button>
      )}
    </div>

    <div className="report-stats">
      <div className="panel report-stat">
        <span>Total Alerts</span>
        <h2>{alerts.length}</h2>
      </div>
      <div className="panel report-stat">
        <span>Unread Alerts</span>
        <h2>{alerts.filter(a => !a.is_read).length}</h2>
      </div>
      <div className="panel report-stat">
        <span>High Severity</span>
        <h2>{alerts.filter(a => a.severity === "High").length}</h2>
      </div>
    </div>

    
{isAdmin && showAddAlert && (
  <form className="panel alert-form" onSubmit={handleAddAlert}>
    <h3>Create Security Alert</h3>

    <div className="alert-form-group">
      <label>Alert Title</label>
      <input
        type="text"
        className="alert-input"
        value={newAlertTitle}
        onChange={(e) => setNewAlertTitle(e.target.value)}
        placeholder="Enter alert title"
        required
      />
    </div>

    <div className="alert-form-group">
      <label>Description</label>
      <textarea
        className="alert-input alert-textarea"
        value={newAlertMessage}
        onChange={(e) => setNewAlertMessage(e.target.value)}
        placeholder="Describe the security alert..."
        rows={4}
      />
    </div>

    <div className="alert-form-group">
      <label>Severity Level</label>
      <select
        className="alert-input"
        value={newAlertSeverity}
        onChange={(e) => setNewAlertSeverity(e.target.value)}
      >
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
      </select>
    </div>

    <button type="submit" className="alert-save-btn">
      Save Alert
    </button>
  </form>
)}


    <div className="panel alert-list-panel">
  <div className="alert-list-heading">
    <div>
      <h3>Recent Security Alerts</h3>
      <p>View, search and manage your security alerts.</p>
    </div>
    <span className="alert-total-badge">{alerts.length} Alerts</span>
  </div>

      <input
        className="alert-search-input"
        placeholder="Search alerts..."
        value={alertSearch}
        onChange={(e) => setAlertSearch(e.target.value)}
      />

      <select
        className="alert-filter-select"
        value={alertFilter}
        onChange={(e) => setAlertFilter(e.target.value)}
      >
        <option value="All">All Severity</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
      </select>

      {alertsLoading ? (
        <p>Loading alerts...</p>
      ) : alertsError ? (
        <p>{alertsError}</p>
      ) : alerts.filter((a) => {
        const matchesSearch =
          a.title.toLowerCase().includes(alertSearch.toLowerCase()) ||
          (a.message || "").toLowerCase().includes(alertSearch.toLowerCase());

        const matchesSeverity =
          alertFilter === "All" || a.severity === alertFilter;

        return matchesSearch && matchesSeverity;
      }).length === 0 ? (
        <p>No alerts found.</p>
      ) : (
        alerts
          .filter((a) => {
            const matchesSearch =
              a.title.toLowerCase().includes(alertSearch.toLowerCase()) ||
              (a.message || "").toLowerCase().includes(alertSearch.toLowerCase());

            return matchesSearch &&
              (alertFilter === "All" || a.severity === alertFilter);
          })
          .map((item) => (
            <div className="alert-card" key={item.id}>
              <h3>{item.title}</h3>
              <p>{item.message}</p>
              <p className={`alert-severity severity-${item.severity.toLowerCase()}`}>
  {item.severity} Severity
</p>
              <p>{new Date(item.created_at).toLocaleString()}</p>
              <p>{item.is_read ? "Read" : "Unread"}</p>

              {!item.is_read && (
                <button
                  className="text-button"
                  onClick={() => handleMarkAlertRead(item.id)}
                >
                  Mark as Read
                </button>
              )}

              {isAdmin && (
                <button
                  className="text-button"
                  onClick={() => handleDeleteAlert(item.id)}
                >
                  Delete
                </button>
              )}
            </div>
          ))
      )}
    </div>
  </section>
 
) : activePage === "Reports & History" ? (
  <section className="reports-page">
    <div className="devices-heading">
      <div>
        <h2>Security Activity Overview</h2>
        <p>Review your network security activity and scan history.</p>
      </div>

      <span className="device-count">Live Records</span>
      <button
  className="text-button"
  onClick={downloadCSV}
>
  Download CSV
</button>
    </div>

    
<div className="report-stats">
  <div className="panel report-stat">
    <span>Total Activities</span>
    <h2>{scanHistory.length}</h2>
  </div>

  <div className="panel report-stat">
    <span>URL Checks</span>
    <h2>{scanHistory.length}</h2>
  </div>

  <div className="panel report-stat">
    <span>Devices Tracked</span>
    <h2>{networkDevices.length}</h2>
  </div>
</div>


    <div className="panel report-history-panel">
      <h3>Recent Activity</h3>

<input
  type="text"
  placeholder="Search by URL..."
  value={reportSearch}
  onChange={(e) => setReportSearch(e.target.value)}
/>

<select
  value={reportFilter}
  onChange={(e) => setReportFilter(e.target.value)}
>
  <option value="All">All Results</option>
  <option value="Valid URL (Demo)">Valid URL (Demo)</option>
</select>

<button
  className="text-button"
  onClick={() => {
    setReportSearch("");
    setReportFilter("All");
  }}
>
  Clear Filters
</button>




      <div className="devices-table-wrap">
        <table className="devices-table">
          <thead>
            <tr>
              <th>Activity</th>
              <th>Details</th>
              <th>Status</th>
              <th>Record Type</th>
              <th>Scanned At</th>
              <th>Action</th>
            </tr>
          </thead>

          
<tbody>
  {scansLoading ? (
    <tr>
      <td colSpan={5}>Loading scan history...</td>
    </tr>
  ) : scansError ? (
    <tr>
      <td colSpan={6}>{scansError}</td>
    </tr>
  ) : scanHistory.length === 0 ? (
    <tr>
      <td colSpan={6}>No scan history available.</td>
    </tr>
  ) : (
    scanHistory
  
.filter((scan) => {
  const matchesSearch = scan.url
    .toLowerCase()
    .includes(reportSearch.toLowerCase());

  const matchesFilter =
    reportFilter === "All" ||
    scan.result === reportFilter;

  return matchesSearch && matchesFilter;
})

  .map((scan) => (
      <tr key={scan.id}>
        <td>URL Format Check</td>
        <td>{scan.url}</td>
        <td>
          <span className="status-badge status-online">
            {scan.result}
          </span>
        </td>
        <td>MySQL</td>
        <td>
          {new Date(scan.scanned_at).toLocaleString()}
        </td>

<td>
  {isAdmin && (
    <button
      className="text-button"
      onClick={() => handleDeleteScan(scan.id)}
    >
      Delete
    </button>
  )}
</td>

      </tr>
    ))
  )}
</tbody>

        </table>
      </div>

      <p className="network-map-note">
        These are sample records for the frontend. Real activity history
        and report generation are not connected yet.
      </p>
    </div>
 
  </section>
) : activePage === "Settings" ? (
  <section className="settings-page">
    <div className="devices-heading">
      <div>
        <h2>Settings</h2>
        <p>Manage your dashboard preferences.</p>
      </div>
      <span className="device-count">Preferences</span>
    </div>

    <div className="panel settings-panel">
      <h3>Notifications</h3>
      <p className="settings-description">
        Choose whether dashboard notifications are enabled.
      </p>

      <label className="settings-option">
        <span>
          <strong>Enable notifications</strong>
          <small>Show notification preferences in the dashboard.</small>
        </span>
        <input
          type="checkbox"
          checked={notificationsEnabled}
          onChange={(e) => {
            setNotificationsEnabled(e.target.checked);
            setSettingsSaved(false);
          }}
        />
      </label>

      <div className="settings-divider" />

      <h3>Dashboard preferences</h3>

      <label className="settings-option">
        <span>
          <strong>Compact layout</strong>
          <small>Save your compact-view preference.</small>
        </span>
        <input
          type="checkbox"
          checked={compactMode}
          onChange={(e) => {
            setCompactMode(e.target.checked);
            setSettingsSaved(false);
          }}
        />
      </label>

      <div className="settings-divider" />

      <h3>Reports</h3>

      <label className="settings-option">
        <span>
          <strong>Email report preference</strong>
          <small>Save whether you want email reports in a future version.</small>
        </span>
        <input
          type="checkbox"
          checked={emailReports}
          onChange={(e) => {
            setEmailReports(e.target.checked);
            setSettingsSaved(false);
          }}
        />
      </label>

      <button
        className="primary-button settings-save-button"
        onClick={() => setSettingsSaved(true)}
      >
        Save Preferences
      </button>

      {settingsSaved && (
        <p className="settings-success" role="status">
          Preferences saved for this session.
        </p>
      )}

      <p className="network-map-note">
        Frontend demo only. Preferences are not stored permanently, and
        email notifications are not connected.
      </p>
    </div>
  </section>
) : (
  <section className="panel placeholder-panel">
    <div className="placeholder-icon">
      <Shield size={32} />
    </div>

    <h2>{activePage}</h2>
    <p>This section is ready for the next frontend implementation step.</p>

    {activePage === "Phishing Detector" && (
      <form onSubmit={checkUrl} className="url-form standalone-form">
        <label htmlFor="url-input-page">Website URL</label>

        <div className="url-input-wrap">
          <Globe size={17} />
          <input
            id="url-input-page"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              setResult("");
            }}
            placeholder="https://example.com"
          />
        </div>

        
<button
  type="submit"
  className="primary-button"
  disabled={isScanning}
>
  {isScanning ? (
    <>Checking URL...</>
  ) : (
    <>
      <ScanSearch size={17} /> Check URL
    </>
  )}
</button>


        {result && (
  <div className="result-card" role="status">
    <ShieldCheck size={22} />
    <div>
      <strong>URL Check Result</strong>
      <p>{result}</p>
    </div>
  </div>
)}

        <p className="disclaimer">
  AI-powered URL analysis using a trained Machine Learning model.
  Predictions are indicative and do not guarantee website safety.
</p>
      </form>
    )}
  </section>
)}
          <footer className="footer"><span>NetSentinel <span className="footer-muted">· Frontend prototype</span></span><span>Network monitoring & phishing detection</span></footer>
        </section>
      </main>
    </div>
  );
}

function Metric({ icon: Icon, label, value, detail, tone }) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${tone}`}><Icon size={20} /></div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      <div className="metric-detail">{detail}</div>
    </div>
  );
}

function AuthScreen({ onAuthenticated, connectionError }) {
  const [mode, setMode] = useState("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event) => {
    event.preventDefault();
    setError("");

    if (mode === "signup") {
      if (!name.trim()) return setError("Please enter your full name.");
      if (password.length < 8) return setError("Password must be at least 8 characters.");
      if (password !== confirmPassword) return setError("Passwords do not match.");
    }

    if (!email.trim() || !password) return setError("Enter your email and password.");

    setBusy(true);
    try {
      const response = await apiFetch(`/api/auth/${mode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          email: email.trim(),
          password,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.message || "Authentication failed.");
      onAuthenticated(data.user);
    } catch (requestError) {
      setError(requestError.message || "Could not connect to NetSentinel.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="auth-brand-mark"><Shield size={28} /></div>
        <div className="auth-brand-name">Net<span>Sentinel</span></div>
        <p className="auth-subtitle">Network Security Operations Center</p>
        <h1>{mode === "login" ? "Welcome back" : "Create your account"}</h1>
        <p className="auth-intro">{mode === "login" ? "Sign in to securely access your network dashboard." : "Register to start monitoring your network with NetSentinel."}</p>

        {connectionError && <div className="auth-alert">{connectionError}</div>}
        {error && <div className="auth-alert" role="alert">{error}</div>}

        <div className="auth-tabs" role="tablist" aria-label="Authentication options">
          <button type="button" className={mode === "login" ? "active" : ""} onClick={() => { setMode("login"); setError(""); }}>Login</button>
          <button type="button" className={mode === "signup" ? "active" : ""} onClick={() => { setMode("signup"); setError(""); }}>Sign Up</button>
        </div>

        <form className="auth-form" onSubmit={submit}>
          {mode === "signup" && (
            <label>Full name
              <input autoComplete="name" value={name} onChange={(event) => setName(event.target.value)} placeholder="Your name" maxLength={80} required />
            </label>
          )}
          <label>Email address
            <input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" maxLength={255} required />
          </label>
          <label>Password
            <input type="password" autoComplete={mode === "login" ? "current-password" : "new-password"} value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 8 characters" maxLength={128} required />
          </label>
          {mode === "signup" && (
            <label>Confirm password
              <input type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Re-enter password" maxLength={128} required />
            </label>
          )}
          <button className="auth-submit" type="submit" disabled={busy}>
            {busy ? "Please wait..." : mode === "login" ? "Login to Dashboard" : "Create Account"}
          </button>
        </form>

        <p className="auth-security-note"><span /> Passwords are securely hashed. Login sessions use protected HTTP-only cookies.</p>
        <p className="auth-footnote">Public sign-ups receive a standard user role. Administrator access is granted separately.</p>
      </section>
    </main>
  );
}

function App() {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [connectionError, setConnectionError] = useState("");

  useEffect(() => {
    let active = true;
    apiFetch("/api/auth/me")
      .then(async (response) => {
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.message || "Could not verify your session.");
        if (active && data.authenticated) setUser(data.user);
      })
      .catch((error) => {
        if (active) setConnectionError(`Backend connection issue: ${error.message}`);
      })
      .finally(() => {
        if (active) setCheckingSession(false);
      });
    return () => { active = false; };
  }, []);

  const handleLogout = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } finally {
      setUser(null);
    }
  };

  if (checkingSession) {
    return <main className="auth-loading"><div className="auth-spinner" /><p>Checking secure session...</p></main>;
  }

  if (!user) {
    return <AuthScreen onAuthenticated={(nextUser) => { setConnectionError(""); setUser(nextUser); }} connectionError={connectionError} />;
  }

  return <DashboardApp user={user} onLogout={handleLogout} />;
}

export default App;
