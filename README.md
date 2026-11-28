# 🛡️ SENTINEL – Linux Firewall and Port Access Management System

**A Python and Flask-based Linux security management system for firewall administration, network monitoring, IP access control, and basic threat detection.**

## 📌 Project Overview

SENTINEL is a Linux-based firewall management and network security monitoring application developed using Python, Flask, UFW, and SQLite.

It provides a web-based dashboard that allows users to monitor firewall status, manage port access, block or unblock public IP addresses, observe network connections, identify suspicious network activity, and maintain security event logs.

The project aims to simplify essential Linux firewall administration through a centralized dashboard.

## 🎯 Project Objectives

- Simplify Linux firewall management.
- Monitor active network connections.
- Manage incoming port access.
- Block and unblock public IP addresses.
- Identify potentially suspicious network activity.
- Maintain security logs for monitoring and analysis.
- Provide a user-friendly security dashboard.

## ✨ Key Features

### 1. Firewall Management
- View firewall status.
- Enable and disable UFW.
- Display configured firewall rules.

### 2. Port Access Management
- Allow specific ports.
- Deny specific ports.
- Validate port numbers before execution.

### 3. IP Address Management
- Block public IP addresses.
- Unblock previously blocked IP addresses.
- Display blocked IP information.
- Validate IP addresses before applying firewall rules.

### 4. Network Monitoring
- Monitor active network connections.
- Display connection states.
- Identify established and listening connections.

### 5. Basic Threat Detection
- Detect unusually high connection counts.
- Identify possible port-scanning activity.
- Highlight potentially sensitive listening services.

### 6. Security Event Logging
- Store security events using SQLite.
- Record firewall management activities.
- Display successful and unsuccessful operations.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Flask | Web application framework |
| UFW | Linux firewall management |
| SQLite | Security event storage |
| psutil | Network connection monitoring |
| HTML5 | Dashboard structure |
| CSS3 | Dashboard styling |
| JavaScript | Frontend interactions |
| Kali Linux | Development and testing environment |
| Git and GitHub | Version control |

## 🏗️ Project Structure

```text
Linux-Firewall-Management/
│
├── app.py
├── firewall.py
├── logs.py
├── scanner.py
├── threat_detector.py
├── README.md
├── .gitignore
│
├── database/
│   └── sentinel.db
│
├── templates/
│   └── index.html
│
└── static/
    ├── favicon.svg
    ├── script.js
    └── style.css
```

The local SQLite database is generated during application execution and is excluded from GitHub.

## ⚙️ System Requirements

- Linux operating system (Kali Linux or compatible distribution)
- Python 3
- pip
- Git
- UFW firewall
- Administrative privileges for firewall operations

## 🚀 Installation and Execution

### Step 1: Clone the repository

```bash
git clone https://github.com/koushikh0463-lab/SENTINEL-Linux-Firewall-Management.git
```

### Step 2: Navigate to the project

```bash
cd SENTINEL-Linux-Firewall-Management
```

### Step 3: Create a virtual environment

```bash
python3 -m venv venv
```

### Step 4: Activate the environment

```bash
source venv/bin/activate
```

### Step 5: Install dependencies

```bash
pip install Flask
