import argparse
import sys
from scapy.all import rdpcap, IP, IPv6, TCP
import matplotlib.pyplot as plt
import numpy as np                          
import pandas as pd
from collections import defaultdict
import time

def load_pcap(filename):
    try:
        packets = rdpcap(filename)
        return packets
    except Exception as e:
        print(f"Error loading PCAP file: {e}")
        sys.exit(1)

def get_packet_ips(pkt):
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    return None, None

def filter_traffic(packets, client_ip, server_ip):
    filtered_packets = []
    for pkt in packets:
        src_ip, dst_ip = get_packet_ips(pkt)
        if src_ip and dst_ip:
            if ((src_ip == client_ip and dst_ip == server_ip) or 
                (src_ip == server_ip and dst_ip == client_ip)):
                filtered_packets.append(pkt)
    return filtered_packets

def calculate_throughput(packets, client_ip, server_ip, direction='down'):
    if not packets:
        print("No packets to analyze.")
        return [], []
    
    packet_data = []
    base_time = packets[0].time
    for pkt in packets:
        src_ip, dst_ip = get_packet_ips(pkt)
        if not src_ip or not dst_ip:
            continue
        if direction == 'down':
            if src_ip == server_ip and dst_ip == client_ip:
                packet_data.append((pkt.time - base_time, len(pkt)))
        else:  # direction == 'up'
            if src_ip == client_ip and dst_ip == server_ip:
                packet_data.append((pkt.time - base_time, len(pkt)))

    if not packet_data:
        print("No packets found for the given direction.")
        return [], []
    
    times = []
    throughput = []
    max_time = max([t[0] for t in packet_data])
    window_size = 1.0  # 1 second windows
    
    for window_start in np.arange(0, max_time + window_size, window_size):
        window_end = window_start + window_size
        window_bytes = sum(bytes for t, bytes in packet_data if window_start <= t < window_end)
        if window_bytes > 0: 
            times.append(window_start + window_size / 2)
            throughput_mbps = (window_bytes * 8) / (1024 * 1024)  
            throughput.append(throughput_mbps)
    return times, throughput

def calculate_rtt(packets, client_ip, server_ip):
    if not packets:
        print("No packets to analyze.")
        return [], []
    
    sent_packets = {}
    times, rtts = [], []
    start_time = packets[0].time
    
    for pkt in packets:
        src_ip, dst_ip = get_packet_ips(pkt)
        if not src_ip or not dst_ip or TCP not in pkt:
            continue
            
        tcp = pkt[TCP]
        if src_ip == client_ip and dst_ip == server_ip:
            # Store packets with data (excluding pure ACKs)
            if len(pkt[TCP].payload) > 0 or tcp.flags & 0x02 :  # SYN flag
                key = (tcp.sport, tcp.dport, tcp.seq)
                sent_packets[key] = pkt.time
                
        # Server responding to client (acknowledgment)
        elif src_ip == server_ip and dst_ip == client_ip:
            # Look for ACK packets
            if tcp.flags & 0x10:  # ACK flag
                ack_num = tcp.ack
                for (sport, dport, seq), send_time in list(sent_packets.items()):
                    if dport == tcp.sport and sport == tcp.dport:
                        if ack_num >= seq and ack_num <= seq + 1500: 
                            rtt = pkt.time - send_time
                            if rtt > 0:  
                                times.append(pkt.time - start_time)
                                rtts.append(rtt) 
                                del sent_packets[(sport, dport, seq)]
                            break
    return times, rtts

def calculate_stats(values):
    if not values:
        return {}
    return {'count': len(values), 'min': min(values), 'max': max(values), 'avg': sum(values) / len(values), 'std': (sum([(x - sum(values) / len(values))**2 for x in values]) / len(values))**0.5}

def add_stats_box(stats, unit, position=(0.02, 0.98)):
    stats_text = f'Statistics:\n'
    stats_text += f'Count: {stats["count"]}\n'
    stats_text += f'Min: {stats["min"]:.2f} {unit}\n'
    stats_text += f'Max: {stats["max"]:.2f} {unit}\n'
    stats_text += f'Avg: {stats["avg"]:.2f} {unit}\n'
    stats_text += f'Std Dev: {stats["std"]:.2f} {unit}'
    plt.text(position[0], position[1], stats_text, transform=plt.gca().transAxes, 
             fontsize=10, verticalalignment='top', bbox=dict(boxstyle='round', 
             facecolor='wheat', alpha=0.8))

def apply_plot_styling(xlabel, ylabel, title):
    plt.xlabel(xlabel, fontsize=12, fontweight='bold')
    plt.ylabel(ylabel, fontsize=12, fontweight='bold')
    plt.title(title, fontsize=14, fontweight='bold', pad=20)
    plt.grid(True, linestyle='--', alpha=0.3, color='gray')
    plt.minorticks_on()
    plt.grid(True, which='minor', linestyle=':', alpha=0.2, color='gray')
    plt.legend(loc='upper right')
    plt.tight_layout()

def plot_throughput(times, throughputs, filename, direction):
    if not times or not throughputs or len(times) != len(throughputs):
        print("Warning: Empty or mismatched data provided for throughput plot")
        return
    
    plt.figure(figsize=(14, 8))
    plt.plot(times, throughputs, 'b-', linewidth=2, alpha=0.7, label='Throughput')
    plt.scatter(times, throughputs, c='blue', s=40, alpha=0.7, 
                edgecolors='black', linewidth=0.3, zorder=5)

    stats = calculate_stats(throughputs)
    plt.axhline(y=stats['avg'], color='red', linestyle='--', alpha=0.8, 
                label=f'Average: {stats["avg"]:.2f} Mbps')
    
    add_stats_box(stats, 'Mbps')

    direction_label = "Download" if direction == "down" else "Upload"
    apply_plot_styling('Time (seconds)', 'Throughput (Mbps)', 
                      f'{direction_label} Throughput Analysis Over Time')
    
    plt.savefig(filename, dpi=300, bbox_inches='tight', facecolor='white')
    plt.close()
    
    print(f"Saved {direction_label.lower()} throughput plot to {filename}")

def plot_rtt(times, rtts, filename):
    if not times or not rtts or len(times) != len(rtts):
        print("Warning: Empty or mismatched data provided for RTT plot")
        return
    plt.figure(figsize=(14, 8))
    rtts_ms = [r * 1000 for r in rtts]
    plt.scatter(times, rtts_ms, c='blue', s=40, alpha=0.7, 
                edgecolors='black', linewidth=0.5)
    stats = calculate_stats(rtts_ms)
    plt.axhline(y=stats['avg'], color='red', linestyle='--', alpha=0.8, 
                label=f'Average RTT: {stats["avg"]:.2f} ms')
    add_stats_box(stats, 'ms')
    apply_plot_styling('Time (seconds)', 'RTT (milliseconds)', 
                      'Round-Trip Time Analysis Over Time')
    plt.savefig(filename, dpi=300, bbox_inches='tight', facecolor='white')
    plt.close()
    print(f"RTT plot saved to {filename}")

def main():
    parser = argparse.ArgumentParser(description='Network Traffic Analysis')
    parser.add_argument('--file', required=True, help='PCAP file to analyze')
    parser.add_argument('--client', required=True, help='Client IP address')
    parser.add_argument('--server', required=True, help='Server IP address')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--throughput', action='store_true', help='Calculate throughput')
    group.add_argument('--rtt', action='store_true', help='Calculate RTT')
    parser.add_argument('--down', action='store_true', help='Download throughput (server to client)')
    parser.add_argument('--up', action='store_true', help='Upload throughput (client to server)')
    args = parser.parse_args()
    
    packets = load_pcap(args.file)
    filtered_packets = filter_traffic(packets, args.client, args.server)
    
    if args.throughput:
        if args.down:
            times, throughputs = calculate_throughput(filtered_packets, args.client, args.server, 'down')
            plot_throughput(times, throughputs, 'down_throughput.png', 'down')
        elif args.up:
            times, throughputs = calculate_throughput(filtered_packets, args.client, args.server, 'up')
            plot_throughput(times, throughputs, 'up_throughput.png', 'up')
        else:
            print("Please specify --down or --up for throughput analysis")
            sys.exit(1)
    
    elif args.rtt:
        times, rtts = calculate_rtt(filtered_packets, args.client, args.server)
        plot_rtt(times, rtts, 'rtt.png')

if __name__ == "__main__":
    main()