#!/bin/bash
# usage: ./analyze.sh Q [port]   -> compact summary, also saves readable pcaps
Q=$1; P=${2:-80}
row(){ printf "%-8s %6s %6s\n" "$1" \
 "$(tcpdump -nn -r $Q-s1_dump.pcap "$2" 2>/dev/null | wc -l)" \
 "$(tcpdump -nn -r $Q-l1_dump.pcap "$2" 2>/dev/null | wc -l)"; }
file $Q-l1_dump.pcap $Q-s1_dump.pcap | cut -c1-45
grep "Ports:" $Q-s1-nmap_out.txt | cut -c1-700
grep "Nmap done" $Q-s1-nmap_out.txt | cut -c1-110
printf "%-8s %6s %6s\n" count S1 L1
row all "len > 0"
row SYN "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
row SYN/ACK "tcp[tcpflags] == (tcp-syn|tcp-ack)"
row RST "tcp[tcpflags] & tcp-rst != 0"
row UDP "udp"
row ICMP "icmp"
row ARP "arp"
echo "first/last SYN on S1 (epoch s):"
tcpdump -nn -tt -r $Q-s1_dump.pcap 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | sed -n '1p;$p' | cut -d' ' -f1
echo "== port $P on S1"; tcpdump -nn -tttt -S -r $Q-s1_dump.pcap "port $P" 2>/dev/null | head -4 | cut -c1-175
echo "== port $P on L1"; tcpdump -nn -tttt -S -r $Q-l1_dump.pcap "port $P" 2>/dev/null | head -4 | cut -c1-175
tcpdump -nn -tttt -r $Q-s1_dump.pcap > extras/$Q-s1_dump_readable.txt 2>/dev/null
tcpdump -nn -tttt -r $Q-l1_dump.pcap > extras/$Q-l1_dump_readable.txt 2>/dev/null
ls -lh $Q-*.pcap | awk '{print $5, $9}'
