
// ==========================================
// SENTINEL - LINUX FIREWALL MANAGEMENT
// ==========================================


// ==========================================
// 1. SYSTEM STATUS
// ==========================================

async function loadStatus() {

    try {

        const response = await fetch("/api/status");
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Status unavailable");
        }

        document.getElementById("firewallStatus").textContent =
            data.firewall;

        document.getElementById("openPorts").textContent =
            data.open_ports;

        document.getElementById("connections").textContent =
            data.connections;

        const rulesList = document.getElementById("rulesList");

        rulesList.replaceChildren();

        if (data.rules.length === 0) {

            const li = document.createElement("li");
            li.textContent = "No firewall rules found.";
            rulesList.appendChild(li);

        } else {

            data.rules.forEach(rule => {

                const li = document.createElement("li");
                li.textContent = rule;
                rulesList.appendChild(li);

            });

        }

    } catch (error) {

        console.error("Status error:", error);

    }

}


// ==========================================
// 2. FIREWALL CONTROL
// ==========================================

async function controlFirewall(action) {

    const message = document.getElementById("actionMessage");

    const confirmation = confirm(
        `Are you sure you want to ${action} the firewall?`
    );

    if (!confirmation) return;

    try {

        message.textContent = "Processing firewall request...";

        const response = await fetch(
            `/api/firewall/${action}`,
            {
                method: "POST"
            }
        );

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Firewall operation failed");
        }

        message.textContent =
            `Firewall ${action} successful. Status: ${data.firewall}`;

        await loadStatus();
        await loadSecurityLogs();

    } catch (error) {

        message.textContent = error.message;

    }

}


// ==========================================
// 3. PORT MANAGEMENT
// ==========================================

async function managePort(action) {

    const portInput = document.getElementById("portNumber");
    const message = document.getElementById("portMessage");

    const port = portInput.value.trim();

    if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {

        message.textContent =
            "Enter a valid port between 1 and 65535.";

        return;

    }

    if (!confirm(`${action.toUpperCase()} TCP port ${port}?`)) {
        return;
    }

    try {

        message.textContent = "Processing port request...";

        const response = await fetch("/api/ports", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                action: action,
                port: port
            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Port operation failed");
        }

        message.textContent = data.message;

        await loadStatus();
        await loadSecurityLogs();

    } catch (error) {

        message.textContent = error.message;

    }

}


// ==========================================
// 4. IP ADDRESS MANAGEMENT
// ==========================================

// Load blocked IP addresses from UFW

async function loadBlockedIPs() {

    const tableBody =
        document.getElementById("blockedIpTableBody");

    const count =
        document.getElementById("blockedIpCount");

    try {

        const response = await fetch("/api/blocked-ips");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.message || "Unable to load blocked IP addresses."
            );
        }

        const blockedRules = data.blocked_ips || [];

        count.textContent = blockedRules.length;

        tableBody.replaceChildren();

        if (blockedRules.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 2;
            cell.textContent = "No blocked IP addresses found.";

            row.appendChild(cell);
            tableBody.appendChild(row);

            return;

        }

        blockedRules.forEach(rule => {

            const row = document.createElement("tr");

            const ruleCell = document.createElement("td");
            ruleCell.textContent = rule;

            const actionCell = document.createElement("td");

            // Extract an IP address from the UFW rule.
            const ipMatch = rule.match(
                /\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]*[0-9a-fA-F]\b/
            );

            if (ipMatch) {

                const ip = ipMatch[0];

                const unblockButton =
                    document.createElement("button");

                unblockButton.textContent = "Unblock";

                unblockButton.addEventListener("click", () => {
                    unblockIp(ip);
                });

                actionCell.appendChild(unblockButton);

            } else {

                actionCell.textContent =
                    "IP address not detected";

            }

            row.appendChild(ruleCell);
            row.appendChild(actionCell);

            tableBody.appendChild(row);

        });

    } catch (error) {

        console.error("Blocked IP error:", error);

        count.textContent = "—";

        tableBody.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 2;
        cell.textContent = "Error: " + error.message;

        row.appendChild(cell);
        tableBody.appendChild(row);

    }

}


// Block a public IP address

async function blockIp() {

    const input = document.getElementById("ipAddress");
    const message = document.getElementById("ipMessage");

    const ip = input.value.trim();

    if (!ip) {

        message.textContent = "Please enter an IP address.";

        return;

    }

    if (!confirm(`Are you sure you want to block ${ip}?`)) {
        return;
    }

    try {

        message.textContent = "Processing IP blocking request...";

        const response = await fetch("/api/ip/block", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                ip: ip
            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.message || "IP blocking failed."
            );
        }

        message.textContent = data.message;

        input.value = "";

        await loadBlockedIPs();
        await loadSecurityLogs();
        await loadStatus();

    } catch (error) {

        message.textContent = error.message;

    }

}


// Unblock an existing IP address

async function unblockIp(ip) {

    const message = document.getElementById("ipMessage");

    if (!confirm(`Are you sure you want to unblock ${ip}?`)) {
        return;
    }

    try {

        message.textContent = `Unblocking ${ip}...`;

        const response = await fetch("/api/ip/unblock", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                ip: ip
            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.message || "IP unblocking failed."
            );
        }

        message.textContent = data.message;

        await loadBlockedIPs();
        await loadSecurityLogs();
        await loadStatus();

    } catch (error) {

        message.textContent = error.message;

    }

}


// ==========================================
// 5. NETWORK CONNECTION MONITOR
// ==========================================

async function loadNetworkConnections() {

    const tableBody =
        document.getElementById("networkTableBody");

    const message =
        document.getElementById("networkMessage");

    try {

        const response = await fetch("/api/network/connections");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Network monitoring failed");
        }

        const connections = data.connections;

        const established = connections.filter(
            conn => conn.status === "ESTABLISHED"
        ).length;

        const listening = connections.filter(
            conn => conn.status === "LISTEN"
        ).length;

        document.getElementById("totalConnections").textContent =
            data.total;

        document.getElementById("establishedConnections").textContent =
            established;

        document.getElementById("listeningConnections").textContent =
            listening;

        tableBody.replaceChildren();

        if (connections.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 7;
            cell.textContent = "No network connections found.";

            row.appendChild(cell);
            tableBody.appendChild(row);

        } else {

            connections.forEach(conn => {

                const row = document.createElement("tr");

                const values = [
                    conn.protocol,
                    conn.local_ip || "N/A",
                    conn.local_port || "N/A",
                    conn.remote_ip || "N/A",
                    conn.remote_port || "N/A",
                    conn.status,
                    conn.process
                ];

                values.forEach(value => {

                    const cell = document.createElement("td");

                    cell.textContent = value;

                    row.appendChild(cell);

                });

                tableBody.appendChild(row);

            });

        }

        message.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        message.textContent =
            "Network monitoring error: " + error.message;

        tableBody.replaceChildren();

    }

}


// ==========================================
// 6. AUTOMATIC THREAT DETECTION
// ==========================================

async function loadThreats() {

    const message =
        document.getElementById("threatMessage");

    const tableBody =
        document.getElementById("threatTableBody");

    try {

        const response = await fetch("/api/threats");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Threat detection failed");
        }

        document.getElementById("totalThreats").textContent =
            data.total_threats;

        document.getElementById("highThreats").textContent =
            data.high;

        document.getElementById("mediumThreats").textContent =
            data.medium;

        tableBody.replaceChildren();

        if (data.threats.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.textContent = "No suspicious activity detected.";

            row.appendChild(cell);
            tableBody.appendChild(row);

            message.textContent =
                "Network monitoring is active.";

        } else {

            data.threats.forEach(threat => {

                const row = document.createElement("tr");

                const values = [
                    threat.type,
                    threat.severity,
                    threat.source,
                    threat.port ?? "N/A",
                    threat.description
                ];

                values.forEach((value, index) => {

                    const cell = document.createElement("td");

                    cell.textContent = value;

                    if (index === 1) {

                        cell.classList.add(
                            threat.severity === "HIGH"
                                ? "threat-high"
                                : "threat-medium"
                        );

                    }

                    row.appendChild(cell);

                });

                tableBody.appendChild(row);

            });

            message.textContent =
                data.total_threats + " potential threat(s) detected.";

        }

    } catch (error) {

        message.textContent =
            "Threat detection error: " + error.message;

        tableBody.replaceChildren();

    }

}


// ==========================================
// 7. SECURITY ACTIVITY LOGS
// ==========================================

async function loadSecurityLogs() {

    const message =
        document.getElementById("logsMessage");

    const tableBody =
        document.getElementById("securityLogsBody");

    try {

        const response = await fetch("/api/logs");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Unable to load security logs");
        }

        const records = data.logs;

        const successful = records.filter(
            log => log.status === "SUCCESS"
        ).length;

        const failed = records.filter(
            log => log.status === "FAILED"
        ).length;

        document.getElementById("totalSecurityLogs").textContent =
            data.total;

        document.getElementById("successfulLogs").textContent =
            successful;

        document.getElementById("failedLogs").textContent =
            failed;

        tableBody.replaceChildren();

        if (records.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.textContent = "No security logs available.";

            row.appendChild(cell);
            tableBody.appendChild(row);

        } else {

            records.forEach(log => {

                const row = document.createElement("tr");

                const values = [
                    log.id,
                    log.event_type,
                    log.description,
                    log.status,
                    new Date(log.timestamp).toLocaleString()
                ];

                values.forEach(value => {

                    const cell = document.createElement("td");

                    cell.textContent = value;

                    row.appendChild(cell);

                });

                tableBody.appendChild(row);

            });

        }

        message.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        message.textContent =
            "Security logs error: " + error.message;

        tableBody.replaceChildren();

    }

}


// ==========================================
// 8. INITIALIZE SENTINEL DASHBOARD
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

    loadStatus();

    loadBlockedIPs();

    loadNetworkConnections();

    loadThreats();

    loadSecurityLogs();

    // Automatic refresh intervals

    setInterval(loadStatus, 5000);

    setInterval(loadBlockedIPs, 10000);

    setInterval(loadNetworkConnections, 5000);

    setInterval(loadThreats, 10000);

    setInterval(loadSecurityLogs, 10000);

});
