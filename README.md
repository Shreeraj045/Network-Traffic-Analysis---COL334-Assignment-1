# Network Traffic Analysis - COL334 Assignment 1

## Overview
This project analyzes network traffic patterns and performance characteristics by examining real-world network measurements. The assignment covers two main areas: basic network measurement tools (ping, traceroute) and network traffic capture/analysis using packet captures of HTTP vs HTTPS website visits.

## Project Structure
```
Submission Folder/
├── README.md                 # This file
├── report.pdf               # Detailed analysis report
├── traffic_analysis.py      # Python script for performance analysis
├── http.pcap                # HTTP traffic capture
└── https.pcap               # HTTPS traffic capture
```

## Assignment Components

### Part 1: Network Measurement Tools
- **Ping Analysis**: Examined latency characteristics for google.com and craigslist.com
- **Protocol Analysis**: ICMP protocol usage and network stack positioning
- **IPv6 Testing**: Attempted IPv6 connectivity testing
- **Packet Size Analysis**: Maximum ping packet size determination
- **Traceroute Analysis**: Network path discovery and hop analysis
- **Geolocation**: IP address geolocation using reverse DNS and MaxMind database
- **AS Mapping**: Autonomous System identification and Internet architecture analysis

### Part 2: Network Traffic Analysis
- **Packet Capture**: Wireshark captures of HTTP and HTTPS traffic to www.httpvshttps.com
- **DNS Analysis**: DNS query/response timing analysis
- **HTTP Request Analysis**: Number and structure of HTTP requests
- **TCP Connection Analysis**: Connection establishment and reuse patterns
- **Performance Analysis**: Programmatic throughput and RTT analysis using Python

## Prerequisites

### Required Software
```bash
# Python packages
pip install scapy matplotlib numpy pandas

# System tools (usually pre-installed on macOS/Linux)
ping
traceroute
whois

# Optional but recommended
wireshark
tshark
```

### Python Dependencies
- `scapy` - Packet parsing and analysis
- `matplotlib` - Plotting and visualization
- `numpy` - Numerical computations
- `pandas` - Data manipulation
- `argparse` - Command-line argument parsing

## Usage

### Traffic Analysis Script

The `traffic_analysis.py` script provides comprehensive network performance analysis capabilities:

#### Basic Syntax
```bash
python traffic_analysis.py --file <pcap_file> --client <client_ip> --server <server_ip> [options]
```

#### Generate Download Throughput Plot
```bash
python traffic_analysis.py --file http.pcap --client <your_ip> --server <server_ip> --throughput --down
```
*Output: `down_throughput.png`*

#### Generate Upload Throughput Plot
```bash
python traffic_analysis.py --file http.pcap --client <your_ip> --server <server_ip> --throughput --up
```
*Output: `up_throughput.png`*

#### Generate RTT Analysis Plot
```bash
python traffic_analysis.py --file http.pcap --client <your_ip> --server <server_ip> --rtt
```
*Output: `rtt.png`*

#### Example Commands
```bash
# Analyze HTTP traffic
python traffic_analysis.py --file http.pcap --client 192.168.1.100 --server 104.21.35.117 --throughput --down
python traffic_analysis.py --file http.pcap --client 192.168.1.100 --server 104.21.35.117 --throughput --up
python traffic_analysis.py --file http.pcap --client 192.168.1.100 --server 104.21.35.117 --rtt

# Analyze HTTPS traffic
python traffic_analysis.py --file https.pcap --client 192.168.1.100 --server 104.21.35.117 --throughput --down
python traffic_analysis.py --file https.pcap --client 192.168.1.100 --server 104.21.35.117 --throughput --up
python traffic_analysis.py --file https.pcap --client 192.168.1.100 --server 104.21.35.117 --rtt
```

### Script Features

#### Throughput Analysis
- **Download Throughput**: Measures data flow from server to client
- **Upload Throughput**: Measures data flow from client to server
- **Time Windows**: Calculates throughput over 1-second sliding windows
- **Units**: Results displayed in Mbps (Megabits per second)
- **Statistics**: Provides min, max, average, and standard deviation

#### RTT Analysis
- **Uplink RTT**: Measures round-trip time for client-initiated traffic
- **Packet Matching**: Correlates TCP sequence/acknowledgment numbers
- **Timing Precision**: Microsecond-level timing accuracy
- **Visualization**: Scatter plot with statistical overlay

#### Advanced Features
- **Multi-Protocol Support**: Handles both IPv4 and IPv6 traffic
- **Traffic Filtering**: Isolates specific client-server conversations
- **Statistical Analysis**: Comprehensive statistics for all metrics
- **Professional Plots**: High-quality visualizations with annotations

## Key Findings

### DNS Performance
- **HTTP**: ~89.24ms DNS resolution time
- **HTTPS**: ~44.78ms DNS resolution time
- Multiple DNS queries observed for load balancing

### HTTP vs HTTPS Comparison
- **HTTP**: Visible content, multiple HTTP requests, connection reuse
- **HTTPS**: Encrypted content, no visible HTTP traffic, TLS handshake overhead
- **Security Trade-off**: HTTPS provides encryption at the cost of slight performance overhead

### Network Performance
- Throughput patterns show bursty behavior typical of web browsing
- RTT measurements reveal network latency characteristics
- TCP connection reuse improves efficiency in both protocols

## Analysis Methodology

### Traffic Isolation
1. **IP Filtering**: Extract packets between specific client-server pairs
2. **Protocol Filtering**: Separate different types of traffic (DNS, HTTP, TCP)
3. **Direction Analysis**: Distinguish upload vs download traffic

### Performance Metrics
1. **Throughput Calculation**: 
   - Aggregate bytes transferred in 1-second windows
   - Convert to Mbps for standardized comparison
   - Plot time-series data with statistical overlays

2. **RTT Measurement**:
   - Track TCP sequence numbers for outgoing packets
   - Match with corresponding ACK packets
   - Calculate time difference for round-trip analysis

### Data Visualization
- High-resolution plots (300 DPI) for publication quality
- Statistical annotations (mean, min, max, standard deviation)
- Professional styling with grids and legends
- Clear axis labels and titles

## Educational Value

This project demonstrates:
- **Network Protocol Understanding**: How protocols work at different layers
- **Performance Analysis**: Quantitative network performance measurement
- **Security Implications**: Trade-offs between HTTP and HTTPS
- **Tool Usage**: Practical experience with network analysis tools
- **Data Analysis**: Programming skills for network data processing

## Technical Implementation

### Packet Processing Pipeline
1. **PCAP Loading**: Read packet capture files using Scapy
2. **Traffic Filtering**: Extract relevant client-server communications
3. **Protocol Analysis**: Parse TCP, IP, and application-layer protocols
4. **Metric Calculation**: Compute throughput and RTT measurements
5. **Visualization**: Generate professional plots with statistical analysis

### Error Handling
- Graceful handling of malformed packets
- Validation of command-line arguments
- Informative error messages for troubleshooting

## Future Enhancements

Potential improvements for this analysis framework:
- **Protocol Support**: Add UDP and other protocol analysis
- **Real-time Analysis**: Live packet capture and analysis
- **Advanced Metrics**: Jitter, packet loss, and congestion analysis
- **Machine Learning**: Anomaly detection and traffic classification
- **Web Interface**: Dashboard for interactive analysis

## Academic Context

**Course**: COL334/672 - Computer Networks  
**Institution**: IIT Delhi  
**Semester**: Diwali'25  
**Assignment**: Network Traffic Analysis and Measurement Tools

## Author

Shreeraj (2023CS50048)

## License

This project is for educational purposes as part of COL334 coursework at IIT Delhi.

---

For detailed analysis results, methodology, and screenshots, please refer to the accompanying `report.pdf` file.
