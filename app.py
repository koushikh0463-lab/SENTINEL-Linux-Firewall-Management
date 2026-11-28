
import ipaddress
import socket
from urllib.parse import urlsplit

import psutil
from flask import Flask, jsonify, render_template, request

import firewall
import logs
import threat_detector


# ==========================================
# SENTINEL APPLICATION INITIALIZATION
# ==========================================

app = Flask(__name__)
logs.initialize_database()

active_threats = set()


# ==========================================
# LOCAL REQUEST VALIDATION
# ==========================================

def local_request_allowed():
    try:
        remote_ip = ipaddress.ip_address(request.remote_addr)

        if not remote_ip.is_loopback:
            return False

    except (ValueError, TypeError):
        return False

    origin = request.headers.get("Origin")

    if not origin:
        return True

    try:
        parsed_origin = urlsplit(origin)

        if parsed_origin.scheme not in ("http", "https"):
            return False

        hostname = parsed_origin.hostname

        if not hostname:
            return False

        if hostname.lower() == "localhost":
            return True

        origin_ip = ipaddress.ip_address(hostname)
        return origin_ip.is_loopback

    except ValueError:
        return False


# ==========================================
# PUBLIC IP VALIDATION
# ==========================================

def validate_public_ip(ip):
    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            return None, "Only public IP addresses are allowed."

        return address, None

    except ValueError:
        return None, "Invalid IP address."


# ==========================================
# NETWORK CONNECTION COLLECTION
# ==========================================

def collect_network_connections():
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []

    results = []

    for conn in connections:
        local_ip = conn.laddr.ip if conn.laddr else ""
        local_port = conn.laddr.port if conn.laddr else ""

        remote_ip = conn.raddr.ip if conn.raddr else ""
        remote_port = conn.raddr.port if conn.raddr else ""

        if conn.type == socket.SOCK_STREAM:
            protocol = "TCP"
        elif conn.type == socket.SOCK_DGRAM:
            protocol = "UDP"
        else:
            protocol = "UNKNOWN"

        process_name = "Unknown"

        if conn.pid:
            try:
                process_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        results.append({
            "protocol": protocol,
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "status": conn.status,
            "process": process_name
        })

    return results


# ==========================================
# 1. DASHBOARD
# ==========================================

@app.route("/")
def index():
    return render_template("index.html")


# ==========================================
# 2. SYSTEM STATUS
# ==========================================

@app.route("/api/status")
def system_status():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    try:
        connections = collect_network_connections()

        listening_ports = {
            conn["local_port"]
            for conn in connections
            if conn["status"] == "LISTEN"
        }

        return jsonify({
            "success": True,
            "firewall": firewall.get_firewall_status(),
            "open_ports": len(listening_ports),
            "connections": len(connections),
            "events": logs.get_log_count(),
            "rules": firewall.get_firewall_rules()
        })

    except Exception as error:
        return jsonify({
            "success": False,
            "message": str(error)
        }), 500


# ==========================================
# 3. FIREWALL MANAGEMENT
# ==========================================

@app.route("/api/firewall/<action>", methods=["POST"])
def control_firewall(action):
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    if action not in ("enable", "disable"):
        return jsonify({
            "success": False,
            "message": "Invalid firewall action."
        }), 400

    result = (
        firewall.enable_firewall()
        if action == "enable"
        else firewall.disable_firewall()
    )

    if not result["success"]:
        logs.add_log(
            "FIREWALL",
            f"Failed to {action} firewall: {result.get('error', '')}",
            "FAILED"
        )

        return jsonify({
            "success": False,
            "message": result.get("error", "Firewall operation failed."),
            "firewall": firewall.get_firewall_status()
        }), 500

    current_status = firewall.get_firewall_status()

    logs.add_log(
        "FIREWALL",
        f"Firewall {action} operation completed. Status: {current_status}",
        "SUCCESS"
    )

    return jsonify({
        "success": True,
        "message": f"Firewall {action} successful.",
        "firewall": current_status
    })


# ==========================================
# 4. PORT MANAGEMENT
# ==========================================

@app.route("/api/ports", methods=["POST"])
def manage_ports():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    data = request.get_json(silent=True) or {}

    action = str(data.get("action", "")).strip().lower()
    port = str(data.get("port", "")).strip()

    if action not in ("allow", "deny"):
        return jsonify({
            "success": False,
            "message": "Action must be allow or deny."
        }), 400

    if not firewall.validate_port(port):
        return jsonify({
            "success": False,
            "message": "Enter a valid port between 1 and 65535."
        }), 400

    result = firewall.manage_port(action, port)

    if not result["success"]:
        logs.add_log(
            "PORT",
            f"Failed to {action} TCP port {port}: {result.get('error', '')}",
            "FAILED"
        )

        return jsonify({
            "success": False,
            "message": result.get("error", "Port operation failed.")
        }), 500

    logs.add_log(
        "PORT",
        f"TCP port {port} {action.upper()} operation completed.",
        "SUCCESS"
    )

    return jsonify({
        "success": True,
        "message": f"TCP port {port} {action} operation successful."
    })


# ==========================================
# 5. BLOCKED IP LIST
# ==========================================

@app.route("/api/blocked-ips")
def get_blocked_ips():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    result = firewall.manage_ip("list")

    if not result["success"]:
        return jsonify({
            "success": False,
            "message": result.get("error", "Unable to retrieve firewall rules."),
            "blocked_ips": [],
            "total": 0
        }), 500

    blocked_rules = []

    for line in result.get("output", "").splitlines():
        if "DENY IN" not in line.upper():
            continue

        for token in line.split():
            candidate = token.strip(" ,;")

            try:
                address = ipaddress.ip_address(candidate)

                if address.is_global:
                    blocked_rules.append(line.strip())
                    break

            except ValueError:
                continue

    return jsonify({
        "success": True,
        "blocked_ips": blocked_rules,
        "total": len(blocked_rules)
    })


# ==========================================
# 6. BLOCK IP ADDRESS
# ==========================================

@app.route("/api/ip/block", methods=["POST"])
def block_ip():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()

    address, error = validate_public_ip(ip)

    if error:
        return jsonify({
            "success": False,
            "message": error
        }), 400

    ip = str(address)
    result = firewall.manage_ip("block", ip)

    if not result["success"]:
        logs.add_log(
            "IP MANAGEMENT",
            f"Failed to block IP {ip}",
            "FAILED"
        )

        return jsonify({
            "success": False,
            "message": result.get("error", "IP blocking failed.")
        }), 500

    logs.add_log(
        "IP MANAGEMENT",
        f"Blocked public IP address {ip}",
        "SUCCESS"
    )

    return jsonify({
        "success": True,
        "message": f"IP address {ip} blocked successfully."
    })


# ==========================================
# 7. UNBLOCK IP ADDRESS
# ==========================================

@app.route("/api/ip/unblock", methods=["POST"])
def unblock_ip():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()

    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            raise ValueError(
                "Only public IP addresses can be unblocked."
            )

    except ValueError as error:
        return jsonify({
            "success": False,
            "message": str(error) or "Invalid public IP address."
        }), 400

    result = firewall.manage_ip("unblock", str(address))

    if not result["success"]:
        logs.add_log(
            "IP MANAGEMENT",
            f"Failed to unblock IP {ip}: {result.get('error', '')}",
            "FAILED"
        )

        return jsonify({
            "success": False,
            "message": result.get("error", "IP unblocking failed.")
        }), 500

    logs.add_log(
        "IP MANAGEMENT",
        f"Unblocked public IP address {ip}",
        "SUCCESS"
    )

    return jsonify({
        "success": True,
        "message": f"IP address {ip} unblocked successfully."
    })


# ==========================================
# 8. NETWORK CONNECTION MONITORING
# ==========================================

@app.route("/api/network/connections")
def network_connections():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    connections = collect_network_connections()

    return jsonify({
        "success": True,
        "total": len(connections),
        "connections": connections
    })


# ==========================================
# 9. THREAT DETECTION
# ==========================================

@app.route("/api/threats")
def detect_network_threats():
    global active_threats

    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    try:
        result = threat_detector.get_threat_summary()
        current_threats = set()

        for threat in result["threats"]:
            fingerprint = (
                threat["type"],
                threat["source"],
                threat.get("port", 0)
            )

            current_threats.add(fingerprint)

            if fingerprint not in active_threats:
                logs.add_log(
                    "THREAT",
                    f"[{threat['severity']}] {threat['description']}",
                    "FAILED"
                )

        active_threats = current_threats

        return jsonify(result)

    except Exception as error:
        return jsonify({
            "success": False,
            "message": str(error),
            "total_threats": 0,
            "high": 0,
            "medium": 0,
            "threats": []
        }), 500


# ==========================================
# 10. SECURITY ACTIVITY LOGS
# ==========================================

@app.route("/api/logs")
def get_security_logs():
    if not local_request_allowed():
        return jsonify({
            "success": False,
            "message": "Request origin not allowed."
        }), 403

    records = logs.get_logs(100)

    return jsonify({
        "success": True,
        "total": logs.get_log_count(),
        "logs": records
    })


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
