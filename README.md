#  Network Traffic Security Analyzer

##  Overview
This project is a Python-based network traffic analyzer that captures live packets and detects potential credential leaks in unencrypted HTTP traffic.

##  Features
- Packet sniffing using Scapy
- Deep Packet Inspection (DPI)
- Detection of sensitive keywords (username, password, login)
- Logs detected credentials to file
- Works on real network interfaces

##  Technologies Used
- Python
- Scapy

##  How It Works
1. Captures packets from network interface
2. Filters HTTP traffic
3. Extracts payload data
4. Detects credential-related keywords
5. Logs suspicious data

##  Disclaimer
This tool is for educational purposes only. Use only on authorized networks.

## key Learning
This project demonstrates how unencrypted HTTP traffic can expose sensitive information, highlighting the importance of HTTPS.