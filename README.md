<img width="1511" height="727" alt="Screenshot 2026-12-13 193148" src="https://github.com/user-attachments/assets/72f4cdae-d52b-4261-bd28-7a80a475b0bb" />
<img width="1765" height="861" alt="Screenshot 2026-12-13 193117" src="https://github.com/user-attachments/assets/022e66a4-e23a-4bcb-9185-dddd264f6586" />

demo data
<img width="1515" height="917" alt="Screenshot 2026-12-13 193411" src="https://github.com/user-attachments/assets/95cb3d99-4006-4321-bca8-1f146980818a" />
<img width="1516" height="856" alt="Screenshot 2026-12-13 193338" src="https://github.com/user-attachments/assets/0635eb82-d2cf-4755-b262-3f1b8fbe3e7a" />





# 🛡️ SOC Sentinel – Mini SIEM

SOC Sentinel is a Python-based Mini SIEM tool that collects, analyzes, and detects suspicious activities from system logs. It helps SOC analysts identify potential threats and investigate security incidents through an interactive dashboard.

## 🚀 Features

- Supports Linux, Windows, Apache/Nginx, and Firewall logs.
- Log parsing and normalization.
- 9 rule-based threat detection mechanisms.
- Brute Force and Password Spraying detection.
- Incident correlation and risk scoring.
- MITRE ATT&CK mapping.
- SQLite database for storing alerts and incidents.
- Interactive Streamlit dashboard.
- Automated testing with Pytest.

## 🛠️ Tech Stack

- Python
- Streamlit
- SQLite
- Pandas
- Plotly
- PyYAML
- Pytest

## ⚙️ Installation

**1. Clone the repository**

```bash
git clone https://github.com/rajesh0125/SOC-Sentinel
cd SOC-Sentinel
```

**2. Create virtual environment**

```bash
python -m venv venv
venv\Scripts\activate
```

**3. Install dependencies**

```bash
pip install -r requirements.txt
```

**4. Run the project**

```bash
python main.py --demo
```

**5. Launch dashboard**

```bash
streamlit run dashboard/app.py
```

Open: `http://localhost:8501`

## 📊 Dashboard Preview

The dashboard provides:

- Security overview and event statistics.
- Security alerts and incidents.
- Risk scores and severity levels.
- Detection rules and audit trail.

## 🧪 Testing

```bash
pytest
```

Includes 40 automated test cases.

## 📈 Windows Log Analysis

Tested using personal Windows Security logs.

| Metric | Result |
|---|---:|
| Total Events | 129 |
| Security Alerts | 15 |
| Monitored Hosts | 1 |
| Active Rules | 9/9 |
| Highest Risk Score | 15 |
| Highest Severity | Low |

## 🔮 Future Improvements

- Real-time log monitoring.
- VirusTotal and AbuseIPDB integration.
- Email alerts.
- Advanced threat detection.
- Docker deployment.

## 👨‍💻 Author

**Rajesh Gupta**

B.Tech – Computer Science Engineering

Cybersecurity | SOC Operations | SIEM | Threat Detection

---

⭐ If you find this project useful, give it a star!
