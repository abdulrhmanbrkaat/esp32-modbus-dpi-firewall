# OT Modbus TCP Deep Packet Inspection (DPI) Firewall

A hardware-in-the-loop **Transparent Proxy & Deep Packet Inspection (DPI) Firewall** prototype built on the **ESP32** to protect Industrial Control Systems (ICS/SCADA) operating over **Modbus TCP (Port 502)**.
![Architecture Diagram](modbus_dpi_firewall_explained.jpeg)
---

## 📌 Overview
Legacy industrial protocols like **Modbus TCP** were designed for reliability and speed—not security. They lack native authentication and encryption, meaning any unauthorized device on the network can send write commands to manipulate PLC coils or holding registers.

This prototype acts as an **inline security gateway** between the **Master/HMI** and the **Slave/PLC**, inspecting packets at the application layer in real time before forwarding them.

## ✨ Key Features
* **Inline Transparent Proxy:** Intercepts Modbus TCP traffic on Port `502`.
* **Application-Layer DPI:** Parses the MBAP header and PDU to inspect **Modbus Function Codes**.
* **Zero-Trust Command Filtering:**
  * **ALLOWED (Read-Only):** `FC 0x01`, `0x02`, `0x03`, `0x04` (Read Coils/Inputs/Registers).
  * **BLOCKED (Unauthorized Writes):** `FC 0x05`, `0x06`, `0x0F`, `0x10`, etc.
* **Standard Modbus Exception Handling:** Returns a compliant Modbus Exception response (`Function Code | 0x80`, Exception `0x01`) instead of dropping the TCP session abruptly.
* **Real-Time Telemetry & Hardware Alarms:** Displays live `ALLOW`/`BLOCK` counters, blocked function codes, and attacker source IP (`SRC IP`) on an **I2C OLED display**, paired with visual/auditory alerts.
* **Forensic Audit Logging:** Logs every allowed and blocked event to a local **MicroSD card** (`/security_log.csv`) for post-incident analysis.

---

## 🏗️ System Architecture
```text
[ HMI / Master / Attacker ]
            |
     Modbus TCP (Port 502)
            v
+-----------------------------------+
|  ESP32 Inline DPI Firewall        |
|  - Parse Function Code (Byte 7)   |
|  - Allow Read (0x01 - 0x04)       |
|  - Block Write & Send Exc (0x01)  |
|  - OLED Telemetry + LED/Buzzer    |
|  - CSV Log to MicroSD Card        |
+-----------------------------------+
            |
    Filtered Safe Traffic
            v
     [ Slave / PLC ]
