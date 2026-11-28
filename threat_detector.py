
import psutil
import ipaddress
import socket
import time

from collections import Counter


# Existing detection threshold
MAX_CONNECTIONS_PER_IP = 30

# Port scan detection settings
PORT_SCAN_THRESHOLD = 8
PORT_SCAN_WINDOW_SECONDS = 60

# Store recently observed destination ports per remote IP
port_scan_history = {}

# Commonly sensitive service ports
SENSITIVE_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    5900: "VNC"
}


def is_exposed_address(address):
    """Check whether a listening service is bound beyond loopback."""

    if not address:
        return False

    try:
        ip = ipaddress.ip_address(address.split("%")[0])
        return not ip.is_loopback and not ip.is_unspecified

    except ValueError:
        return False


def get_network_connections():
    """Retrieve current TCP and UDP network connections."""

    try:
        return psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []


def detect_port_scans(connections):
    """
    Detect a remote IP accessing multiple local TCP ports
    within a short time window.

    Uses currently visible connections, not every packet.
    """

    current_time = time.monotonic()

    visible_states = {
        "SYN_RECV",
        "ESTABLISHED",
        "CLOSE_WAIT",
        "FIN_WAIT1",
        "FIN_WAIT2",
        "TIME_WAIT"
    }

    for conn in connections:

        if conn.type != socket.SOCK_STREAM:
            continue

        if not conn.raddr or not conn.laddr:
            continue

        if conn.status not in visible_states:
            continue

        remote_ip = conn.raddr.ip
        local_port = conn.laddr.port

        try:
            address = ipaddress.ip_address(
                remote_ip.split("%")[0]
            )

            if (
                address.is_loopback
                or address.is_unspecified
                or address.is_multicast
            ):
                continue

        except ValueError:
            continue

        if remote_ip not in port_scan_history:
            port_scan_history[remote_ip] = {}

        # Record when this destination port was last observed.
        port_scan_history[remote_ip][local_port] = current_time

    threats = []

    # Remove old observations and identify scanners.
    for remote_ip in list(port_scan_history):

        recent_ports = {
            port: timestamp
            for port, timestamp in port_scan_history[remote_ip].items()
            if current_time - timestamp <= PORT_SCAN_WINDOW_SECONDS
        }

        if recent_ports:
            port_scan_history[remote_ip] = recent_ports
        else:
            del port_scan_history[remote_ip]
            continue

        port_count = len(recent_ports)

        if port_count >= PORT_SCAN_THRESHOLD:

            severity = (
                "HIGH" if port_count >= 15 else "MEDIUM"
            )

            threats.append({
                "type": "POSSIBLE PORT SCAN",
                "severity": severity,
                "source": remote_ip,
                "description": (
                    f"Remote IP {remote_ip} accessed "
                    f"{port_count} different local TCP ports "
                    f"within {PORT_SCAN_WINDOW_SECONDS} seconds."
                ),
                "count": port_count
            })

    return threats


def detect_threats():

    connections = get_network_connections()

    threats = []

    # ------------------------------------------
    # 1. Detect excessive connections per IP
    # ------------------------------------------

    remote_ip_counts = Counter()

    for conn in connections:

        if conn.raddr:

            remote_ip = conn.raddr.ip

            try:
                ip = ipaddress.ip_address(
                    remote_ip.split("%")[0]
                )

                if ip.is_global:
                    remote_ip_counts[remote_ip] += 1

            except ValueError:
                continue

    for ip, count in remote_ip_counts.items():

        if count >= MAX_CONNECTIONS_PER_IP:

            threats.append({
                "type": "EXCESSIVE CONNECTIONS",
                "severity": "HIGH",
                "source": ip,
                "description": (
                    f"{count} active connections detected "
                    f"from remote IP {ip}."
                ),
                "count": count
            })

    # ------------------------------------------
    # 2. Detect possible port scans
    # ------------------------------------------

    threats.extend(detect_port_scans(connections))

    # ------------------------------------------
    # 3. Detect services exposed on all interfaces
    # ------------------------------------------

    for conn in connections:

        if conn.status != "LISTEN" or not conn.laddr:
            continue

        local_ip = conn.laddr.ip
        local_port = conn.laddr.port

        try:
            ip = ipaddress.ip_address(
                local_ip.split("%")[0]
            )
        except ValueError:
            continue

        if ip.is_unspecified:

            threats.append({
                "type": "NETWORK EXPOSURE",
                "severity": "MEDIUM",
                "source": local_ip,
                "description": (
                    f"Service listening on all interfaces "
                    f"at port {local_port}."
                ),
                "port": local_port
            })

        # --------------------------------------
        # 4. Detect sensitive exposed services
        # --------------------------------------

        elif not ip.is_loopback and local_port in SENSITIVE_PORTS:

            service = SENSITIVE_PORTS[local_port]

            threats.append({
                "type": "SENSITIVE SERVICE EXPOSED",
                "severity": "HIGH",
                "source": local_ip,
                "description": (
                    f"{service} service listening on "
                    f"{local_ip}:{local_port}."
                ),
                "port": local_port
            })

    return threats


def get_threat_summary():

    threats = detect_threats()

    high = sum(
        1 for threat in threats
        if threat["severity"] == "HIGH"
    )

    medium = sum(
        1 for threat in threats
        if threat["severity"] == "MEDIUM"
    )

    return {
        "success": True,
        "total_threats": len(threats),
        "high": high,
        "medium": medium,
        "threats": threats
    }
