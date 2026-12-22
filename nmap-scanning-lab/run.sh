#!/bin/bash

Q=$1; ARGS=$2; WHY=$3

L1_IP=10.1.0.38
S1_IP=10.1.0.40
IFACE=eth0

echo "$L1_IP" > "$Q-l1-ip.txt"
echo "$S1_IP" > "$Q-s1-ip.txt"
cat > "$Q-s1-nmap.txt" <<EOF
Command run on S1: nmap $ARGS --reason -oG - $L1_IP
Why: $WHY
EOF

ssh L1 "tcpdump -i $IFACE -B 32768 -U -s 0 -w - 'not (port 22 and not host $S1_IP)' 2>/dev/null" > "$Q-l1_dump.pcap" &
PID1=$!
ssh S1 "tcpdump -i $IFACE -B 32768 -U -s 0 -w - 'not (port 22 and not host $L1_IP)' 2>/dev/null" > "$Q-s1_dump.pcap" &
PID2=$!
sleep 3

date -u +"start %F %T.%N UTC" > "extras/$Q-timing.txt"
ssh S1 "nmap $ARGS --reason -oG - -oN /tmp/normal.txt $L1_IP" > "$Q-s1-nmap_out.txt"
date -u +"end   %F %T.%N UTC" >> "extras/$Q-timing.txt"
ssh S1 "cat /tmp/normal.txt" > "extras/$Q-s1-nmap_normal.txt"

sleep 3
ssh L1 "pkill -INT -x tcpdump"
ssh S1 "pkill -INT -x tcpdump"
wait $PID1 $PID2

cp "$Q-s1-nmap.txt" "$Q-l1-nmap.txt"
cp "$Q-s1-nmap_out.txt" "$Q-l1-nmap_out.txt"
touch "$Q-result.txt"
[ -f "$Q-l1-install.txt" ] || cp 1-l1-install.txt "$Q-l1-install.txt"

file "$Q-l1_dump.pcap" "$Q-s1_dump.pcap"
echo "Done"
