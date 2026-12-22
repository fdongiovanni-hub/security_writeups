# Practical Task 3: Observing nmap scans

## 1. Goal

Use nmap from scanner S1 against listener L1 while recording traffic with tcpdump on both machines, then correlate the captures.

## 2. Environment

- **L1 (listener):** Debian 12, hostname L1, IP `10.1.0.38`, interface `eth0`
- **S1 (scanner):** Debian 12, hostname S1, IP `10.1.0.40`, interface `eth0`
- Both VMs were created in OpenNebula from template CST2025 and are on the same private network (`10.0.0.0/8`).
- Tools on S1: nmap 7.93, tcpdump 4.99.3
- Connectivity check: ping from S1 to L1 worked, 0% packet loss.

## 3. Services on L1

To have something to scan, I installed and configured these services on L1 with the script `1-l1-install.txt` (run as root):

| Port | Service | Description |
|---|---|---|
| 21/tcp | proftpd | FTP, anonymous login enabled on purpose |
| 22/tcp | sshd | SSH (already present, used for management) |
| 25/tcp | postfix | SMTP mail server |
| 80/tcp | nginx | HTTP web server |
| 1883/tcp | mosquitto | MQTT broker, no authentication |
| 6379/tcp | redis | Key-value database, no password, listening on all interfaces |
| 123/udp | chrony | NTP time server |
| 161/udp | snmpd | SNMP, community "public" |

## 4. Method

Every experiment is run from my laptop with `run.sh Q "nmap options" "why"`. The script:

1. starts `tcpdump` on L1 and on S1 at the same time and sends the packets over SSH into `Q-l1_dump.pcap` and `Q-s1_dump.pcap` (full packets, bigger buffer `-B 32768`);
2. runs `nmap <options> --reason -oG - 10.1.0.38` on S1 and saves the result;
3. waits 3 seconds for late replies and stops both captures;
4. creates the other files of the experiment (IPs, command and reason, copies, timing).

The capture filter ignores my own SSH session but keeps SSH traffic between S1 and L1, so scans of port 22 are visible. Scanning is limited to the IP of L1. `analyze.sh Q port` prints a short summary (packet counts, SYN/RST counts, one example packet on each side) and saves a readable text version of each pcap in `extras/`.

What I observed:

- **ARP:** to talk to a machine on the same subnet, S1 must know its MAC address. S1 broadcast an ARP request ("who has 10.1.0.38?") and L1 replied with its MAC. `nmap -sn` uses ARP on the local subnet instead of ping because a firewall cannot block ARP. This pair appears in both captures.
- **Reverse DNS:** nmap asked the DNS server `10.1.0.1` for the name of `10.1.0.38` (answer: NXDomain, no name). This appears only in S1's capture, because L1 is not part of that conversation.
- **Background traffic:** ARP packets from the gateway `10.1.0.1` appear in both captures. They are not part of the scan.
- **Clock offset:** the same ARP request is at 17:51:41.808 on S1 and 17:51:41.498 on L1, so the clocks differ by about 0.3 s. I keep this in mind when correlating timestamps.

## 5. Experiments

### Mandatory experiments (10 scans, at least 2 with `--script`)

| Q | Command | Type | Purpose | Main finding |
|---|---|---|---|---|
| 1 | `-sn` | basic | Host discovery | ARP used instead of ping, no ports probed (0.09 s) |
| 2 | `-sS` | basic | SYN scan, top 1000 ports | Half-open handshake; 4 open ports found; 1883 and 6379 missed (0.25 s) |
| 3 | `-sU -p 53,123,161,162,1900` | basic (UDP) | UDP scan | 123 and 161 open (real replies); others closed via ICMP port unreachable (0.20 s) |
| 4 | `-sS -p 21 --script=ftp-anon,ftp-syst` | **script** | FTP scripts | Anonymous login allowed; USER/PASS readable in the pcap; ftp-syst printed nothing |
| 5 | `-sT -p 21,22,23,25,80,81,1883,6379` | basic | TCP connect scan | Full handshake, new source port per connection (0.15 s) |
| 6 | `-sV -p 21,22,25,80,1883,6379` | basic | Version detection | Exact programs and versions found; nmap sends real requests (20.66 s) |
| 7 | `-sS -p 80 --script=http-title,http-headers,http-methods` | **script** | Web scripts | Title, headers and methods read from nginx. 0.59 s. Port 80/tcp is open. http-title: "Welcome to nginx!" |
| 8 | `-sS -p-` | basic | All 65535 ports | Finds 1883 and 6379 (2.99 s); L1's capture lost about 2.8% of the SYN |
| 9 | `-O` | basic | OS detection | No exact OS match; 60 extra unusual probes (12.27 s) |
| 10 | `-sN -p 21,22,23,25,80,81,1883,6379` | basic | NULL scan | Open ports silent (open\|filtered), closed ports answer RST (1.37 s) |

### Extra experiments

| Extra | Q | Command | Type | What is compared | Main finding |
|---|---|---|---|---|---|
| 1. Firewall | 11 | `-sS -p 21,25,80,1883` | firewall | Allow, REJECT and DROP at once | 21 open, 25 closed (instant RST), 80 filtered (no reply, one retry after 1.1 s) |
| 1. Firewall | 12 | `-sA -p 21,25,80,1883` | firewall | Same rules, ACK scan | 21, 25, 1883 unfiltered, 80 filtered; the REJECT on 25 goes unnoticed |
| 2. Service on/off | 13 | `-sS -sV -p 80` | service stopped | nginx stopped vs Q6 (running) | Port 80 closed (open in Q6); one SYN and one RST/ACK, no data (0.80 s) |
| 3. Odd port | 14 | `-sS -p 3306` | non-standard port | nginx on 3306, no version detection | Open, but nmap says "mysql" (guessed from the port number) |
| 3. Odd port | 15 | `-sV -p 3306` | non-standard port | Same port with version detection | nmap finds nginx 1.22.1 (11.80 s) |
| 4. Speed | 16 | `-sS -T2 -p 1-100` | timing | Slow scan | Same 4 open ports; 40.63 s, about 0.4 s between probes |
| 4. Speed | 17 | `-sS -T5 -p 1-100` | timing | Fast scan | Same 4 open ports; 0.19 s, 100 probes in about 7 ms |
| 5. HTTP vs HTTPS | 18 | `-sV -p 80,443 --script=http-title,ssl-cert` | **script**, encryption | Plain vs encrypted | Port 80: 45 readable lines; port 443: 0; certificate visible (12.89 s) |

Script scans: Q4, Q7, Q18. Extras: 5 groups (Q11-12, Q13, Q14-15, Q16-17, Q18).


## 6. Problems and solutions

1. `ssh-copy-id` failed with "Permission denied". The VMs only accept the SSH key registered in OpenNebula, and I had overwritten that key on my laptop.
   **Solution:** I found the old key in the Windows folder of my laptop, copied it to `~/.ssh/id_old`, and configured `~/.ssh/config` so `ssh L1` and `ssh S1` use it.
2. The user `fedo3015` has no passwordless sudo.
   **Solution:** I logged in as root with the same key, as the task describes.
3. `apt` could not find nmap and tcpdump on S1 because the package list was empty.
   **Solution:** run `apt-get update` first.
4. The clock offset between L1 and S1 changes (0.32 s in Q1, about 0.6 s in Q2-Q6, 0.93 s in Q7...).
   **Solution:** compare time gaps within each machine, and match packets by ports and sequence numbers.
5. `Q-l1-ip.txt` and `Q-s1-ip.txt` contained the variable names instead of the addresses.
   **Solution:** added the missing `$` in `run.sh` and rewrote the files.
6. Q8 (all ports) capture on L1 lost packets: S1 recorded all 65535 SYN, L1 only 63692.
   **Solution:** I added a bigger buffer (`-B 32768`) to `run.sh`. It fixed S1 but not L1, so I report the difference in the result file.
7. During Q16 the SSH connections to the VMs timed out.
   **Solution:** I stopped the script, deleted the incomplete files, checked that both VMs were reachable and ran the experiment again.

## 7. Changes made to L1 during the extras (and restored)

- Q11-12: iptables rules on ports 25 and 80, removed with iptables -F.
- Q13: nginx stopped, then started again.
- Q14-15: nginx also listening on port 3306, removed at the end.
- Q18: self-signed certificate and HTTPS on port 443, removed at the end.

## 8. Summary of conclusions

- The SYN scan (Q2) never completes the handshake. The connect scan (Q5) does, with a new source port each time.
- Without `-sV` nmap names a service from the port number (Q14), with `-sV` it asks the service (Q6, Q15).
- UDP has no handshake: open ports reply, closed ports send ICMP "port unreachable" (Q3).
- NULL scan: open ports stay silent, so nmap says open|filtered (Q10).
- A DROP rule gives "filtered" (no reply), a REJECT with reset looks like a closed port, and an ACK scan does not notice the REJECT (Q11-12).
- Speed changes only the timing: 40.63 s with `-T2` against 0.19 s with `-T5`, same result (Q16-17).
- HTTP and FTP can be read in the pcap, HTTPS cannot (Q4, Q18).
- Both captures contain the same scan packets (same ports, sequence numbers and flags). L1 also records traffic of other machines, and in the very fast scan of Q8 its capture lost about 2.8% of the packets.

## 9. Files

- `readme.txt`: copy of this README. `init.txt`: packages and services installed. `L1_ip`, `S1_ip`: the two private IPs.
- `run.sh`: runs one experiment. `analyze.sh`: makes a quick summary of one experiment.
- `1-l1-install.txt`: script that installed the services on L1. For Q11-Q18 the file contains the commands I ran on L1.
- For every Q: the files listed in the INDEX table.
- `extras/`: timing, readable nmap output, readable pcaps, install log, `ss` output.

## some concepts that I learned
- NULL scan (-sN): TCP packets with no flags. Closed ports reply RST, open ports stay silent.
- All-ports scan (-p-): scans ports 1 to 65535, so it finds services outside the default top 1000.
- OS detection (-O): nmap sends unusual packets and compares the replies with a list of known systems.
- open|filtered: nmap's answer when there is no reply and it cannot tell whether the port is open or blocked.
- ICMP: protocol for error and control messages (ping uses it). "Port unreachable" is the message a machine sends when a UDP packet reaches a closed port.
- Port states for UDP: reply = open, ICMP port unreachable = closed, silence = open|filtered.
- NTP (clock synchronisation protocol; port 123).
- IP id field: a number in the IP header, handy to prove two lines in different pcaps are the same packet when UDP has no sequence numbers.
- Raw packets: nmap crafts packets itself, so the scanner's kernel replies with ICMP errors to the answers (the 4 extra ICMP on S1).
- NSE (Nmap Scripting Engine): scripts that speak a service's real protocol (--script=name).
- FTP commands and reply codes: USER, PASS, SYST, STAT, PASV, LIST; replies 220 banner, 331 password needed, 230 logged in, 530 not logged in, 227 passive mode.
- Connect scan (-sT): nmap asks the operating system to open a normal and complete connection to each port.
- Banner: the greeting a service sends when you connect (e.g. "220 ProFTPD"). Not seen in Q5 because the connection was closed immediately. I expected to see banners in Q5, but there were none.
- Version detection (-sV): nmap connects to each open port and asks "who are you?" to find the real program and version, instead of guessing from the port number.
- Capture loss: with very fast traffic, tcpdump can miss packets. A bigger buffer (-B 32768) fixed S1 but not L1.
- Fingerprint: the raw list of how L1 answered nmap's unusual packets. nmap prints it when it finds no match.
- Firewall (iptables): a list of rules on L1 that decides what happens to incoming packets.
- ALLOW: the packet goes through. REJECT: the packet is refused and a reply is sent. DROP: the packet is thrown away with no reply.
- filtered: nmap's word for "no reply, probably a firewall".
- ACK scan (-sA): sends packets with only the ACK flag. It shows whether a firewall is in the way, not whether a port is open.
- unfiltered: the ACK got a reply (RST), so nothing blocked it.
- tcpdump records packets before the firewall, so dropped packets still appear in L1's pcap.
- I removed the rules after the test (iptables -F).
- Background traffic: L1's capture also contains packets between other machines on the shared network (for example a connection to port 389 between 10.0.1.24 and 10.0.1.14), which are not part of the scan.
- Closed port: nothing listens, so the operating system answers a SYN with RST. nmap reports "closed".
- nmap has a built-in table that links port numbers to usual services (3306 = mysql). Without -sV it only uses this table.
- With -sV it talks to the service and identifies what it really is, even on an unusual port
- Timing templates (-T0 to -T5): they control how fast nmap sends probes and how long it waits. -T2 is polite and slow, -T5 is the fastest. The result is the same, but the speed on the wire is different (about 0.4 s between probes against about 0.07 ms). The number of probes nmap sends each second (about 2.5 for -T2, about 14000 for -T5).
- HTTPS = HTTP inside TLS encryption. The content cannot be read by someone capturing the traffic.
- Certificate: a document that identifies the server.
- ssl-cert: nmap script that reads the certificate.

## INDEX

### Files produced for each experiment Q

| File | Content |
|---|---|
| `Q-l1-ip.txt`, `Q-s1-ip.txt` | IP of L1 / S1 |
| `Q-s1-nmap.txt` | The nmap command I ran + why |
| `Q-s1-nmap_out.txt` | nmap's result (ports found), grepable format |
| `Q-l1-nmap.txt`, `Q-l1-nmap_out.txt` | Identical copies of the two files above (required by the task) |
| `Q-s1_dump.pcap` | Recording of the packets on S1 |
| `Q-l1_dump.pcap` | Recording of the packets on L1 |
| `Q-result.txt` | My written analysis |
| `extras/Q-timing.txt` | Start and end time of the scan |
| `extras/Q-s1-nmap_normal.txt` | nmap result in human-readable format |
| `Q-l1-install.txt` | Commands run on L1 to prepare that scan (for the extras) or the service install script (Q1) |

### Useful commands

| Command | What it does |
|---|---|
| `ls 2-*` | List all files of experiment 2 |
| `tcpdump -nn -r x.pcap` | Print every packet as text (`-r` read from file, `-nn` do not resolve names) |
| `tcpdump -nn -tttt -r x.pcap` | Same, with full date and time |
| `tcpdump -nn -tttt -S -r x.pcap` | Same, with real TCP sequence numbers (proves two lines are the same packet) |
| `tcpdump -nn -r x.pcap \| wc -l` | Count the packets |
| `tcpdump -nn -r x.pcap 'port 80'` | Only packets to or from port 80 |
| `tcpdump -nn -r x.pcap 'tcp[tcpflags] & (tcp-syn\|tcp-ack) == tcp-syn'` | Only SYN packets (probes) |
| `tcpdump -nn -r x.pcap 'tcp[tcpflags] == (tcp-syn\|tcp-ack)'` | Only SYN/ACK packets (open ports answering) |
| `tcpdump -nn -r x.pcap 'src host 10.1.0.38 and tcp[tcpflags] & tcp-rst != 0'` | Only RST packets sent by L1 (closed ports answering) |
| `tcpdump -nn -r x.pcap 'not tcp'` | Everything that is not TCP (ARP, DNS...), useful to spot background traffic |
| `tcpdump -nn -v -r x.pcap icmp` | Only ICMP packets (error messages like "port unreachable") |
| `tcpdump -nn -A -r x.pcap 'udp port 161'` | Show packet content as text |