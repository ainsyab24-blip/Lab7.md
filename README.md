# IKB21403 Vulnerability Analysis - Chapter 5: Enumeration Lab Report

**Name:** AINSYA BATRISYA BINTI ABDULLAH  
**Student ID:** 52215125921  
**Class:** L01-B01 
**Course:** IKB21403 Vulnerability Analysis  
**Date:** 12 December 2026

## 1. Introduction and Scope

This report documents 10 enumeration challenges from the Chapter 5 lab. For each one I give the command used, my findings, the screenshot evidence, and an interpretation with limitations.

**Challenges completed:** 2, 5, 7, 9, 10, 11, 12, 13, 16, 17

**Scope and ethics:** All testing was done in a private lab: a Kali Linux attacker VM and a deliberately vulnerable Metasploitable 2 victim VM on the same isolated virtual network (UTM Shared Network) on my own Mac. Only enumeration was performed. No exploits were run, no passwords were guessed, and nothing outside the lab was scanned. The only logins attempted were the anonymous FTP login (Challenge 10) and SMTP VRFY queries (Challenge 7), both of which are part of the lab tasks.

## 2. Lab Environment

| Item | Details |
|---|---|
| Host machine | Apple Silicon Mac, UTM virtualisation |
| Attacker VM | Kali Linux (ARM64, kali-rolling), IP 192.168.64.3/24, user kali |
| Victim VM | Metasploitable 2 (Ubuntu-based), IP 192.168.64.12/24, hostname metasploitable |
| Network | UTM Shared Network, subnet 192.168.64.0/24 (both VMs on the same subnet) |
| Tools | nmap (banner shows v7.991), ping, nc (netcat), ftp, enum4linux, showmount (nfs-common 3.1.1) |
| Date of testing | 12 December 2026 |

Note: Metasploitable first received 192.168.128.4. After I changed both VMs to the same UTM network mode its address became 192.168.64.12. Every result below was collected against 192.168.64.12.

![Metasploitable 2: ifconfig shows inet addr 192.168.64.12](images/env_metasploitable_ip.png)

*Metasploitable 2: ifconfig shows inet addr 192.168.64.12*

![Kali: ip a shows 192.168.64.3/24, and ping to 192.168.64.12 gets 0% packet loss](images/env_kali_ip_ping.png)

*Kali: ip a shows 192.168.64.3/24, and ping to 192.168.64.12 gets 0% packet loss*

![Kali: ftp, enum4linux and showmount are installed](images/env_tools_installed.png)

*Kali: ftp, enum4linux and showmount are installed*

## 3. Challenges

### Challenge 2: Fast Nmap Scan

**Objective:** Quickly find open ports on the target using Nmap's fast mode (top 100 ports).

**Command(s):**

```bash
nmap -F 192.168.64.12
```

**Evidence:**

![Challenge 2: nmap -F output](images/c02_nmap_fast_scan.png)

*Challenge 2: nmap -F output*

**Findings:**

- Host is up (latency 0.0014s). Scan finished in 0.72 seconds.
- 100 ports were scanned: 82 closed, **18 open**.
- Open ports: 21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 (netbios-ssn), 445 (microsoft-ds), 513 (login), 514 (shell), 2049 (nfs), 2121 (ccproxy-ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11), 8009 (ajp13).
- MAC address 1E:F1:D2:F2:2C:B9 (vendor shown as Unknown, which is normal for a virtual NIC).

**Interpretation / Analysis:** The target exposes a very large attack surface for one machine. Several services are old or send data in clear text, and file-sharing and databases are reachable from the network.

**Limitations:**

- -F only checks the 100 most common ports. In Challenge 16 later, 5 more open ports were found that -F missed.
- An open port only shows that something is listening, and does not prove the service is vulnerable.

### Challenge 5: TTL OS Fingerprinting

**Objective:** Guess the operating system family from the TTL value in ICMP replies.

**Command(s):**

```bash
ping -c 4 192.168.64.12
```

**Evidence:**

![Challenge 5: ping replies with ttl=64](images/c05_ttl_fingerprint.png)

*Challenge 5: ping replies with ttl=64*

**Findings:**

- 4 packets transmitted, 4 received, 0% packet loss.
- Every reply shows **ttl=64**.
- Round-trip time min/avg/max = 0.691 / 0.786 / 1.018 ms.

**Interpretation / Analysis:** TTL 64 points to Linux/Unix. This can be supported by Challenge 17 later.

**Limitations:**

- TTL is only a hint. The default value can be changed by the administrator, so it cannot prove the OS.
- The TTL seen by the attacker is the starting value minus the number of router hops. Since both VMs are on the same subnet, the value 64 is the original one.

### Challenge 7: SMTP VRFY / EXPN

**Objective:** Check whether the mail server confirms which usernames exist.

**Command(s):**

```bash
nc 192.168.64.12 25
VRFY root
VRFY msfadmin
VRFY fakeuser123
QUIT
```

**Evidence:**

![Challenge 7: SMTP banner and VRFY responses](images/c07_smtp_vrfy.png)

*Challenge 7: SMTP banner and VRFY responses*

**Findings:**

- Banner: `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)`.
- `VRFY root` returned `252 2.0.0 root`.
- `VRFY msfadmin` returned `252 2.0.0 msfadmin`.
- `VRFY fakeuser123` returned `550 5.1.1 <fakeuser123>: Recipient address rejected: User unknown in local recipient table`.
- `QUIT` returned `221 2.0.0 Bye`.

**Interpretation / Analysis:** The server answers differently for real and non-existent users, so an attacker can tell which usernames are valid.

**Limitations:**

- Since I only tested 3 names, I cannot say how many valid users exist.
- A hardened server would disable VRFY or answer 252/502 for every name, and the test would then reveal nothing.

### Challenge 9: FTP Banner

**Objective:** Grab the FTP banner and record the software version.

**Command(s):**

```bash
nc 192.168.64.12 21
```

**Evidence:**

![Challenge 9: FTP banner 220 (vsFTPd 2.3.4)](images/c09_ftp_banner.png)

*Challenge 9: FTP banner 220 (vsFTPd 2.3.4)*

**Findings:**

- Banner returned: `220 (vsFTPd 2.3.4)`.
- **Version noted: vsFTPd 2.3.4.**

**Interpretation / Analysis:** The FTP server tells every visitor its exact software and version before any login. vsFTPd 2.3.4 is a version publicly known to have shipped with a malicious backdoor in a tampered download.

**Limitations:**

- Banners could be edited or faked, so the version is not proof on its own. It was confirmed independently by Challenge 16.
- Knowing the version does not show this particular installation is affected.

### Challenge 10: Anonymous FTP Login

**Objective:** Test whether the FTP server accepts the anonymous user, and list readable directories.

**Command(s):**

```bash
ftp 192.168.64.12
(username: anonymous, any password)
ls
pwd
bye
```

**Evidence:**

![Challenge 10: anonymous FTP login, ls and pwd](images/c10_ftp_anonymous.png)

*Challenge 10: anonymous FTP login, ls and pwd*

**Findings:**

- Server replied `331 Please specify the password.` then `230 Login successful.` for user `anonymous`.
- Remote system type is UNIX; binary transfer mode.
- `ls` completed (`150 Here comes the directory listing.` / `226 Directory send OK.`) but **no files or directories were listed**.
- `pwd` returned `Remote directory: /`.

**Interpretation / Analysis:** Anonymous FTP is enabled, so anyone on the network can log in without an account. The root directory was empty, so no data was exposed in this test, but it is still a misconfiguration. FTP also sends everything unencrypted.

**Limitations:**

- I only listed the top directory and did not test whether uploads are allowed.
- An empty listing could also mean files exist but are not readable by the anonymous user.

### Challenge 11: SMB NSE Enumeration

**Objective:** Use Nmap scripts to learn the OS, Samba version, workgroup and users from the SMB service.

**Command(s):**

```bash
nmap --script smb-os-discovery -p445 192.168.64.12
nmap --script smb-enum-users -p445 192.168.64.12
```

**Evidence:**

![Challenge 11: smb-os-discovery and smb-enum-users](images/c11_smb_nse.png)

*Challenge 11: smb-os-discovery and smb-enum-users*

**Findings:**

- Port 445/tcp is open (microsoft-ds).
- `smb-os-discovery` results: **OS: Unix (Samba 3.0.20-Debian)**, computer name `metasploitable`, domain name `localdomain`, FQDN `metasploitable.localdomain`, NetBIOS computer name blank, system time 2026-12-12T08:43:10-05:00.
- `smb-enum-users` showed the port as open but **returned no user list** in its output.

**Interpretation / Analysis:** Without any credentials, the SMB service revealed the OS type, the exact Samba version (3.0.20-Debian, an old release), the host name and the domain. The second script did not return the user list that the lab expected, but the usernames were obtained through enum4linux in Challenge 12.

**Limitations:**

- smb-enum-users returned nothing. The exact reason is not confirmed. It may be how the script works against this old Samba version, or how the server limits anonymous access.
- The NetBIOS computer name field was empty, so that detail is not available from this scan.
- Only port 445 was queried.

### Challenge 12: Enum4linux

**Objective:** Run a full enumeration of users, groups, shares and NetBIOS information.

**Command(s):**

```bash
enum4linux -a 192.168.64.12
```

**Evidence:**

![Challenge 12: share enumeration and share mapping](images/c12_enum4linux_shares.png)

*Challenge 12: share enumeration and share mapping*

![Challenge 12: user list returned by enum4linux](images/c12_enum4linux_users.png)

*Challenge 12: user list returned by enum4linux*

**Findings:**

- Workgroup `WORKGROUP`, master browser `METASPLOITABLE`; server comment shows Samba 3.0.20-Debian.
- Shares found: `print$` (Disk, Printer Drivers), `tmp` (Disk, comment "oh noes!"), `opt` (Disk), `IPC$` (IPC) and `ADMIN$` (IPC).
- Share mapping test: `//tmp` Mapping **OK**, Listing **OK**, Writing N/A. `print$`, `opt` and `ADMIN$` were DENIED. `IPC$` gave NT_STATUS_NETWORK_ACCESS_DENIED when listing.
- 35 user accounts were listed (visible in my screenshot), including root, msfadmin, user, service, postgres, mysql, ftp, sshd, postfix, proftpd, telnetd, tomcat55, www-data, bind, daemon, backup and others.
- Domain SID: S-1-5-21-1042354039-2475377354-766472396; RID cycling also listed local users and groups (daemon, bin, sys, adm, lp, mail, proxy and more).
- The printer section returned: No printers returned.

**Interpretation / Analysis:** The SMB service allows anonymous (null session) enumeration. An attacker gets a full list of account names, including privileged ones such as root and msfadmin, which can become targets for password guessing. The tmp share can also be accessed and listed without logging in, which is a data-exposure risk.

**Limitations:**

- This is only a listing. I did not log in, read files or test write access (Writing is N/A), so the real impact of the tmp share is not confirmed.
- The output is very long, so my screenshots only show the users and the shares. Other sections, such as the password policy, were not captured.
- The tool printed a "Can't understand response" error on one query (IPC$), so that part is incomplete.
- RID cycling shows account names but not their privilege levels.

### Challenge 13: NFS Exports

**Objective:** List the directories the target shares over NFS.

**Command(s):**

```bash
showmount -e 192.168.64.12
```

**Evidence:**

![Challenge 13: showmount export list](images/c13_nfs_exports.png)

*Challenge 13: showmount export list*

**Findings:**

- Export list for 192.168.64.12: `/ *`
- NFS (port 2049) was also seen open in Challenges 2 and 16.

**Interpretation / Analysis:** The entire root filesystem (/) is exported and * means any host may mount it. This is a critical misconfiguration. Depending on the export options, a remote user could read sensitive files such as /etc/passwd and possibly change the system.

**Limitations:**

- showmount only shows which paths are exported and to whom, not the options (read-only or read-write, root_squash).
- I did not mount the share, so I cannot confirm what is readable or writable.

### Challenge 16: Version Detection

**Objective:** Identify the software and version behind every open port.

**Command(s):**

```bash
nmap -sV 192.168.64.12
```

**Evidence:**

![Challenge 16: nmap -sV service versions](images/c16_version_detection.png)

*Challenge 16: nmap -sV service versions*

**Findings:**

- 23 open ports on the default top 1000 (977 closed). Scan took 13.26 seconds.
- Service info: hosts `metasploitable.localdomain` and `irc.Metasploitable.LAN`; OS: Unix, Linux.

| Port | Service | Version detected |
|---|---|---|
| 21 | ftp | vsftpd 2.3.4 |
| 22 | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111 | rpcbind | 2 (RPC #100000) |
| 139, 445 | netbios-ssn | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 512 | exec | netkit-rsh rexecd |
| 513 | login | (no version shown) |
| 514 | tcpwrapped | (no version shown) |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| 1524 | bindshell | Metasploitable root shell |
| 2049 | nfs | 2-4 (RPC #100003) |
| 2121 | ftp | ProFTPD 1.3.1 |
| 3306 | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432 | postgresql | PostgreSQL DB 8.3.0 - 8.3.7 |
| 5900 | vnc | VNC (protocol 3.3) |
| 6000 | X11 | (access denied) |
| 6667 | irc | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180 | http | Apache Tomcat/Coyote JSP engine 1.1 |

**Interpretation / Analysis:** Nearly every service is an old release (for example OpenSSH 4.7, Apache 2.2.8, MySQL 5.0.51a, PostgreSQL 8.3 and BIND 9.4.2), well past end of life. Nmap also identified port 1524 as a "Metasploitable root shell" listener. These details tell an attacker which public vulnerabilities to look up. Version detection also corrected the earlier guess for port 2121 (ProFTPD, not ccproxy-ftp).

**Limitations:**

- Detection relies on banners and probe responses, which can be wrong or deliberately changed.
- Samba is only shown as a range (3.X - 4.X). The exact release (3.0.20-Debian) came from smb-os-discovery in Challenge 11.
- Only the top 1000 TCP ports were scanned, and UDP services such as SNMP were not covered.
- An old version suggests a risk but does not prove a working exploit exists. I did not test any of these services.

### Challenge 17: OS Detection

**Objective:** Use Nmap OS fingerprinting to guess the target's operating system.

**Command(s):**

```bash
sudo nmap -O 192.168.64.12
```

**Evidence:**

![Challenge 17: nmap -O OS detection](images/c17_os_detection.png)

*Challenge 17: nmap -O OS detection*

**Findings:**

- Device type: general purpose.
- Running: **Linux 2.6.X**; OS CPE `cpe:/o:linux:linux_kernel:2.6`.
- OS details: **Linux 2.6.9 - 2.6.33**.
- Network distance: 1 hop (same subnet). Scan took 2.07 seconds.

**Interpretation / Analysis:** Nmap fingerprints the TCP/IP behaviour of the target and matches it to Linux kernel 2.6.x. This agrees with the TTL result (64) in Challenge 5 and with the old software versions found in Challenge 16. A 2.6 kernel is very old and no longer supported.

**Limitations:**

- OS detection is a guess, not a fact. The lab expects an accuracy percentage, but this scan printed a single match range (Linux 2.6.9 - 2.6.33) instead of a list of guesses with percentages.
- The range is wide, so the exact kernel version and Linux distribution cannot be determined from this alone.
- The target runs in a virtual machine, which can sometimes change TCP/IP fingerprints.

## 4. Summary of Findings

| Challenge | Key result |
|---|---|
| 2 Fast Nmap Scan | 18 open ports in top 100 (5 more found later by -sV) |
| 5 TTL Fingerprinting | ttl=64, so Linux/Unix |
| 7 SMTP VRFY | VRFY confirms valid users (252) vs unknown (550); Postfix |
| 9 FTP Banner | vsFTPd 2.3.4 |
| 10 Anonymous FTP | Anonymous login allowed; root directory empty |
| 11 SMB NSE | Unix, Samba 3.0.20-Debian, domain localdomain; no user list from script |
| 12 Enum4linux | 35 users, shares print$/tmp/opt/IPC$/ADMIN$; tmp accessible anonymously |
| 13 NFS Exports | / exported to * (everyone) |
| 16 Version Detection | 23 services, almost all outdated |
| 17 OS Detection | Linux 2.6.9 - 2.6.33 |

## 5. Risk Assessment and Recommendations

| Finding | Risk | Suggested fix |
|---|---|---|
| NFS exports / to everyone (C13) | Critical | Remove the export or restrict to named hosts, read-only, with root_squash |
| Bindshell on 1524 reported as root shell (C16) | Critical | Disable the service and close the port |
| vsftpd 2.3.4 with known backdoor (C9, C16) | High | Upgrade to a current, trusted vsftpd release |
| Outdated services across the host (C16) | High | Patch or replace end-of-life software |
| Clear-text legacy services: telnet, r-services, VNC, X11 (C2, C16) | High | Disable them and use SSH instead |
| SMB null session and user list; tmp share open (C11, C12) | High | Disable anonymous access (restrict anonymous), restrict shares, upgrade Samba |
| Anonymous FTP enabled (C10) | Medium | Disable anonymous login unless required |
| SMTP VRFY reveals valid users (C7) | Medium | Set disable_vrfy_command = yes in Postfix |
| Banners expose software and versions (C7, C9, C16) | Low | Minimise banner information; keep software patched |

## 6. Conclusion

I completed 10 enumeration challenges (2, 5, 7, 9, 10, 11, 12, 13, 16 and 17) against a Metasploitable 2 VM. Using only unauthenticated enumeration, I identified the operating system (Linux 2.6.x), 23 open services with their versions, 35 user accounts, SMB shares, a fully exported NFS filesystem, and the fact that anonymous FTP and SMTP user verification are enabled. The main lesson is that enumeration alone can expose enough detail for an attacker to plan the next step, and that each tool has limits: `nmap -F` missed ports, the TTL and `-O` results are guesses, and `smb-enum-users` returned nothing while enum4linux succeeded on the same service. Combining several tools and cross-checking their results gives a more reliable picture than any single scan.
