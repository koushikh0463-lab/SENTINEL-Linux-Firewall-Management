
import subprocess
import re


def run_ufw(arguments):
    try:
        result = subprocess.run(
            ["sudo", "-n", "/usr/sbin/ufw"] + arguments,
            capture_output=True,
            text=True,
            timeout=10
        )

        return {
            "success": result.returncode == 0,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except Exception as error:
        return {
            "success": False,
            "output": "",
            "error": str(error)
        }


def get_firewall_status():
    result = run_ufw(["status", "verbose"])

    if not result["success"]:
        return "Unavailable"

    if "Status: active" in result["output"]:
        return "Active"

    if "Status: inactive" in result["output"]:
        return "Inactive"

    return "Unknown"


def get_firewall_rules():
    result = run_ufw(["status", "numbered"])

    if not result["success"]:
        return []

    return [
        line.strip()
        for line in result["output"].splitlines()
        if re.match(r"^\[\s*\d+\]", line.strip())
    ]


def validate_port(port):
    port = str(port)

    if not port.isdigit():
        return False

    try:
        number = int(port)
        return 1 <= number <= 65535
    except ValueError:
        return False


def manage_port(action, port):
    if action not in ("allow", "deny"):
        return {
            "success": False,
            "error": "Invalid port action."
        }

    if not validate_port(port):
        return {
            "success": False,
            "error": "Enter a valid port between 1 and 65535."
        }

    try:
        result = subprocess.run(
            [
                "sudo", "-n",
                "/usr/local/sbin/firewall-port-control",
                action,
                str(int(port))
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        return {
            "success": result.returncode == 0,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except Exception as error:
        return {
            "success": False,
            "error": str(error)
        }


def enable_firewall():
    return run_ufw(["--force", "enable"])


def disable_firewall():
    return run_ufw(["--force", "disable"])

def manage_ip(action, ip=None):

    if action not in ("block", "unblock", "list"):
        return {
            "success": False,
            "error": "Invalid IP management action."
        }

    if action == "list":
        arguments = ["list"]
    else:
        if not ip:
            return {
                "success": False,
                "error": "IP address is required."
            }

        arguments = [action, str(ip)]

    try:
        result = subprocess.run(
            [
                "sudo",
                "-n",
                "/usr/local/sbin/sentinel-ip-control"
            ] + arguments,
            capture_output=True,
            text=True,
            timeout=10
        )

        return {
            "success": result.returncode == 0,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except Exception as error:
        return {
            "success": False,
            "error": str(error)
        }
