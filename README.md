# TANGEDCO OT/ICS Threat Detection SIEM

A working SOC lab detecting simulated cyberattacks against an OT/ICS environment modeled after TANGEDCO (Tamil Nadu Generation and Distribution Corporation), a critical power utility.

The lab covers the full detection pipeline: a synthetic SCADA data generator, syslog ingestion into Wazuh, custom detection rules mapped to MITRE ATT&CK for ICS, and a live triage dashboard.

![Dashboard preview](docs/screenshots/dashboard_preview.png)

---

## Architecture

```
SCADA Simulator (Python)
        │ UDP syslog :514
        ▼
Wazuh Manager (analysisd)
        │ custom rules (local_rules.xml)
        ▼
Alert Engine → /var/ossec/logs/alerts/alerts.log
        │
        ▼
Streamlit Dashboard (:8501) — live threat visualization
```

## MITRE ATT&CK for ICS coverage

| Technique | Name | Severity | Status |
|---|---|---|---|
| T0855 | Unauthorized Command Message | HIGH (level 12) | Detected |
| T0856 | Spoof Reporting Message | HIGH (level 14) | Detected |
| T0814 | Denial of Control | CRITICAL (level 15) | Detected |
| T0840 | Network Connection Enumeration | MEDIUM | Known gap |
| T0878 | Alarm Suppression | HIGH | Known gap |

The two gaps are listed deliberately: honest coverage mapping is how real detection engineering teams track backlog. Closing them is the roadmap.

## Dataset

Synthetic SCADA dataset modeled on the BATADAL competition format:
- **720 hours** of simulated power-utility sensor data
- 3 tank levels (L_T1–L_T3), 2 pump flow rates + status (F_PU1, F_PU2), 3 junction pressures (P_J1–P_J3)
- **33 labeled attack events** across 3 scenarios

## Attack scenarios

**T0855 — Unauthorized Command (hours 200–215).** Adversary sends unauthorized Modbus write commands forcing pump PU1 offline; tank levels drop as distribution is disrupted.

**T0856 — Spoof Reporting (hours 400–410).** Adversary injects false sensor readings; junction pressures appear abnormally stable, masking a real pressure-drop event from operators.

**T0814 — Denial of Control (hours 600–608).** All pump actuators become unresponsive; PU1 and PU2 go offline simultaneously.

## Repository structure

```
tangedco-ot-ics-siem/
├── datasets/
│   └── ics_train.csv              # 720-hour SCADA simulation with labeled attacks
├── ingestion/
│   ├── generate_dataset.py        # Synthetic dataset generator
│   └── ingest_to_wazuh.py         # UDP syslog ingestion to Wazuh
├── detection/
│   └── rules/
│       └── local_rules.xml        # Custom Wazuh rules (MITRE ATT&CK for ICS)
├── dashboard/
│   └── app.py                     # Streamlit dashboard
└── README.md
```

## Setup & run

```bash
# 1. Install Wazuh
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
sudo bash wazuh-install.sh -a -i

# 2. Install Python dependencies
pip3 install pandas streamlit plotly requests

# 3. Generate the dataset
cd ingestion && python3 generate_dataset.py

# 4. Deploy detection rules
sudo cp detection/rules/local_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager

# 5. Ingest attack data
python3 ingestion/ingest_to_wazuh.py

# 6. Launch the dashboard
streamlit run dashboard/app.py
```

## Tech stack

Wazuh 4.7.5 · custom XML detection rules · Python 3 syslog ingestion · Streamlit + Plotly · synthetic BATADAL-format SCADA data

## Related

[TANGEDCO OT/ICS SOC Lab](https://github.com/Ashwatha4502/tangedco-ot-security) — the full-stack companion project (Wazuh + TheHive + MISP, ML anomaly detection over a full year of grid data).

---

**Ashwatha Narayan Raman** · MS Cybersecurity, Northeastern University
[LinkedIn](https://linkedin.com/in/ashwathanarayan) · raman.as@northeastern.edu
