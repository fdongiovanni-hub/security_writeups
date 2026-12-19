## 2. Environment

- L1 (listener): Debian 12, hostname L1, IP 10.1.0.38, interface eth0
- S1 (scanner): Debian 12, hostname S1, IP 10.1.0.40, interface eth0
- Both VMs were created in OpenNebula from template CST2025 and are on the same
  private network (10.0.0.0/8).
- Tools on S1: nmap 7.93, tcpdump 4.99.3
- Connectivity check: ping from S1 to L1 worked, 0% packet loss.

## 3. Services on L1

To have something to scan, I installed and configured these services on L1
with the script 1-l1-install.txt (run as root):

- 21/tcp   proftpd   FTP, anonymous login enabled on purpose
- 22/tcp   sshd      SSH (already present, used for management)
- 25/tcp   postfix   SMTP mail server
- 80/tcp   nginx     HTTP web server
- 1883/tcp mosquitto MQTT broker, no authentication
- 6379/tcp redis     key-value database, no password, listening on all interfaces
- 123/udp  chrony    NTP time server
- 161/udp  snmpd     SNMP, community "public"

## 4. Method
Dry run (Q=0, nmap -sn): both captures were valid pcap files.

What I observed:
- ARP: to talk to a machine on the same subnet, S1 must know its MAC address.
  S1 broadcast an ARP request ("who has 10.1.0.38?") and L1 replied with its
  MAC. nmap -sn uses ARP on the local subnet instead of ping because a
  firewall cannot block ARP. This pair appears in both captures.
- Reverse DNS: nmap asked the DNS server 10.1.0.1 for the name of 10.1.0.38
  (answer: NXDomain, no name). This appears only in S1's capture, because L1
  is not part of that conversation.
- Background traffic: ARP packets from the gateway 10.1.0.1 appear in both
  captures. They are not part of the scan.
- Clock offset: the same ARP request is at 17:51:41.808 on S1 and 17:51:41.498
  on L1, so the clocks differ by about 0.3 s. I keep this in mind when
  correlating timestamps.

# 5. Expertiments
Q  | command | purpose        | main finding
1  | -sn     | host discovery | ARP used instead of ping, no ports probed


## 6. Problems and solutions

1. ssh-copy-id failed with "Permission denied". The VMs only accept the SSH key
   registered in OpenNebula, and I had overwritten that key on my laptop.
   Solution: I found the old key in the Windows folder of my laptop, copied it
   to ~/.ssh/id_old, and configured ~/.ssh/config so "ssh L1" and "ssh S1" use it.
2. The user fedo3015 has no passwordless sudo. Solution: I logged in as root
   with the same key, as the task describes.
3. apt could not find nmap and tcpdump on S1 because the package list was empty.
   Solution: run "apt-get update" first.

## 7. Files
run.sh is the automation script
