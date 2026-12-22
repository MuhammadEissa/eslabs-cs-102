# Session 05 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O5.1 — Extract network IOCs (IPs, domains, user agents, file hashes) from a PCAP with Wireshark and Zeek** (Apply).
- **O5.2 — Differentiate C2 beaconing from benign web traffic using timing, size and destination patterns** (Analyse).
- **O5.3 — Build a Sigma detection rule for a given ATT&CK technique and validate it against sample logs** (Create).

**Alignment.** NICE Framework Work Role PD-WRL-001 Defensive Cybersecurity · CompTIA CySA+ CS0-004 Domain 1.0 Security Operations, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST CSF 2.0 Detect function: DE.CM Continuous Monitoring and DE.AE Adverse Event Analysis (NIST, 2024) · MITRE ATT&CK v19: T1071.001 Application Layer Protocol: Web Protocols, T1071.004 Application Layer Protocol: DNS, T1105 Ingress Tool Transfer and T1568.002 Domain Generation Algorithms · Sigma.

**Where this session sits.** Session 04 followed an intrusion through host and SIEM logs. Endpoints, however, can be blind, misconfigured or under the attacker's control; the network is harder to lie to. This session moves the investigation onto the wire. You will read a packet capture with Wireshark and turn it into Zeek logs, pull out the indicators another team can block or hunt for, separate a command-and-control beacon from the many things on a network that also call home on a timer, and then write a detection in Sigma, the vendor-neutral rule format, and prove it with test data before it reaches a SIEM.

## 1. Three kinds of network evidence

A SOC sees the network through three lenses. They differ in detail, cost and how long they can be kept.

| Evidence | What it holds | Strengths | Limits |
|---|---|---|---|
| Full packet capture (PCAP) | Every byte of every packet the sensor saw | Ground truth; files and payloads can be recovered | Very large; encrypted payloads stay encrypted; usually kept for days, not months |
| Network metadata (Zeek logs, NetFlow, firewall logs) | One record per connection, DNS query, HTTP request, file or certificate | Small, fast to search, kept for months; ideal for hunting and baselining | No payload beyond what the parser extracted; depends on what the sensor saw |
| IDS alerts (Suricata, Snort) | A record when a packet or flow matches a signature | Immediate, specific | Only finds what a signature describes; noisy without tuning |

The three work together. An IDS alert or a SIEM rule points you to a time and a host; metadata tells you what the host talked to before and after; the PCAP, if it was kept, settles what was actually transferred. In this session you start from a PCAP, generate metadata from it with Zeek, and finish by writing a rule.

**Placement matters.** A sensor sees only the traffic that crosses it. A sensor at the internet edge sees workstations talking to the internet, but usually after network address translation (NAT), so many internal hosts can appear behind one address unless the sensor sits inside the NAT. A sensor between user and server networks sees lateral movement that the edge sensor never will. When a capture "shows nothing", first ask where it was taken.

## 2. Reading a PCAP with Wireshark

Wireshark is the standard graphical packet analyser; `tshark` is its command-line twin. Both read the same capture files and use the same **display filters**. Capture filters (set before recording) decide what is saved; display filters (applied while reading) decide what is shown. In this course you only read captures, so you need display filters.

| Display filter | Shows |
|---|---|
| `ip.addr == 192.0.2.10` | Packets to or from one address |
| `dns` | DNS queries and responses |
| `http.request` | HTTP requests (method, host, URI, user agent) |
| `http.user_agent contains "PowerShell"` | HTTP requests whose User-Agent contains a string |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Connection attempts (first packet of each TCP handshake) |
| `tls.handshake.extensions_server_name` | TLS Client Hellos that name a server (SNI) |

Four Wireshark views do most of the work in an investigation:

1. **Statistics → Protocol Hierarchy.** What kinds of traffic the capture contains, by volume. A capture that is mostly plain HTTP from a modern office is already unusual.
2. **Statistics → Conversations.** Who talked to whom, how much and for how long. Sort by packets or bytes to find the big transfers, or by count to find the chatty pairs.
3. **Statistics → Endpoints.** Every address in the capture: the start of your IP indicator list.
4. **File → Export Objects → HTTP.** Files transferred over unencrypted HTTP, which you can save and hash.

The same questions on the command line, which is easier to paste into a report:

```bash
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -Y 'http.request' -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host -e http.request.uri -e http.user_agent
tshark -r capture.pcap -Y 'dns.flags.response == 0' -T fields -e frame.time_epoch -e ip.src -e dns.qry.name
```

**Handle extracted files as live malware.** A file exported from a capture of malicious traffic may be real malicious code. Export it only inside your isolated analysis VM, never open or run it, hash it immediately (`sha256sum` on Linux, `Get-FileHash` in PowerShell), and delete it when the lab is over. A hash is safe to share; the file is not.

## 3. Zeek: turning packets into logs

Zeek is an open-source network security monitor. Instead of showing packets, it parses protocols and writes one log per activity type, each a tab-separated text file with a header that names its fields. Run against a capture file, it produces the same logs a live sensor would:

```bash
mkdir zeek-out && cd zeek-out
zeek -C -r ../capture.pcap frameworks/files/hash-all-files
ls
```

`-r` reads a capture file; `-C` tells Zeek to ignore bad checksums, which are common in captures taken on the sending host because of checksum offloading; `frameworks/files/hash-all-files` loads a script that adds MD5, SHA-1 and SHA-256 hashes to `files.log` (Zeek Project, n.d.-b). Load that one script explicitly rather than the whole site policy (`local`): the default site policy also loads a script that looks every file hash up in Team Cymru's Malware Hash Registry over DNS, which is an outbound lookup you do not want from an analysis VM (Zeek Project, n.d.-c).

The logs this session uses, and the fields that matter:

| Log | One record per | Key fields |
|---|---|---|
| `conn.log` | Connection (TCP, UDP or ICMP flow) | `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state` |
| `dns.log` | DNS query and its answer | `query`, `qtype_name`, `rcode_name`, `answers`, `TTLs` |
| `http.log` | HTTP request and response | `method`, `host`, `uri`, `user_agent`, `status_code`, `response_body_len`, `resp_fuids`, `resp_mime_types` |
| `files.log` | File seen on the wire | `fuid`, `uid`, `source`, `mime_type`, `filename`, `seen_bytes`, `md5`, `sha1`, `sha256` |

Four details save hours:

- **`orig` and `resp`.** The originator is whoever opened the connection, the responder whoever answered. For outbound web traffic, `id.orig_h` is the internal client and `id.resp_h` the server.
- **`uid` joins logs.** Every connection gets a unique ID; the DNS, HTTP and file records for that connection carry the same `uid`. `resp_fuids` in `http.log` names the file IDs (`fuid`) in `files.log`, which is where the hashes are.
- **`conn_state`** summarises how a connection went. Zeek documents, among others: `S0` "connection attempt seen, no reply"; `SF` "normal establishment and termination"; `REJ` "connection attempt rejected" (Zeek Project, n.d.-a). Many `S0` records to many addresses look like scanning; `REJ` means a host actively refused.
- **`orig_bytes` and `resp_bytes`** count payload bytes, not packet headers. A beacon that receives "no tasking" often has a tiny or zero `resp_bytes`, again and again.

**Reading the logs.** `zeek-cut` (installed with Zeek) prints selected columns by name: `zeek-cut ts id.orig_h id.resp_h id.resp_p service < conn.log`. Without Zeek, any tool that reads tab-separated text works: skip lines starting with `#`, and take column numbers from the `#fields` line. In `awk`, `$3` is the third field; the lab gives you ready-made commands.

**MIME types come from content, not names.** Zeek identifies a file's type from its first bytes, so a Windows executable is labelled `application/x-dosexec` whatever its URL claims; Zeek's own documentation uses that type in its file-extraction example (Zeek Project, n.d.-b). An executable delivered as `report.txt` is a classic trick, and it is exactly the kind of mismatch the lab asks you to notice.

## 4. Indicators of compromise and what they are worth

An **indicator of compromise (IOC)** is an observable value that points to malicious activity: an IP address, a domain name, a URL, a user agent string, a file hash, a certificate fingerprint. O5.1 asks you to extract them from a capture; doing it well means recording each one with the context that makes it usable.

| IOC | Where in Zeek | Context to record |
|---|---|---|
| IP address and port | `conn.log` `id.resp_h`, `id.resp_p` | First and last time seen, which internal hosts talked to it, how often |
| Domain name | `dns.log` `query`, `http.log` `host` | What it resolved to, how many internal hosts asked, TTL |
| URL path and host | `http.log` `host`, `uri` | Method, status code, body size |
| User agent | `http.log` `user_agent` | Whether it matches the software the host actually runs |
| File hash | `files.log` `sha256` (with `md5`, `sha1`) | MIME type, size, the URL that delivered it |

**The Pyramid of Pain.** David Bianco's model ranks indicators by how much it costs an attacker when defenders use them: from the bottom, hash values, IP addresses, domain names, network and host artefacts, tools, and tactics, techniques and procedures (TTPs) at the top (Bianco, 2013). A hash changes if one bit of the file changes; an IP address or domain is cheap to replace. A user agent, a URL pattern or a distinctive protocol habit (a network artefact) is more annoying to change, and a behaviour (a TTP) is the most expensive of all. The practical lesson: extract every IOC, share them, block them, but **write detections as high up the pyramid as you can**. The Sigma rule in the lab targets a behaviour, not a single address.

**Sharing IOCs safely.** When indicators go into a report, a ticket or a chat, write them so that nobody clicks them by accident: replace the `http` scheme with `hxxp`, and write `example[.]com` instead of `example.com`. This is called defanging. Keep the original values in a machine-readable list for the tools that will block or hunt for them.

## 5. Beaconing: telling C2 from normal traffic

Once malware runs, it usually needs instructions. Most families do not keep a connection open; they **beacon**: they contact their command-and-control (C2) server at intervals, ask whether there is work, and go quiet again. ATT&CK files the common channels under **T1071 Application Layer Protocol**, with web protocols as T1071.001 and DNS as T1071.004; MITRE notes that adversaries use web protocols to "avoid detection/network filtering by blending in with existing traffic" (MITRE, n.d.-a).

Blending in is the problem. A normal office network is full of software that also calls home on a timer: operating system and antivirus updates, time synchronisation, telemetry, chat clients, monitoring agents. Periodicity alone is not evidence. Analysts look at three families of features together.

**Timing.** For one internal host and one destination, sort the connection times and compute the gaps between consecutive connections (inter-arrival times). A beacon produces gaps clustered around a set interval. Malware authors add **jitter**, a random variation, precisely to break naive "exactly every 60 seconds" detections; a beacon with 20% jitter at 60 seconds produces gaps between about 48 and 72 seconds. The median gap estimates the interval, and the spread of the gaps relative to it measures the jitter. Human browsing produces gaps from seconds to hours with no centre.

**Size.** A beacon that receives no tasking sends nearly the same request every time and receives nearly the same answer. Look at `orig_bytes` and `resp_bytes`: dozens of connections with almost identical sizes, punctuated by an occasional larger response (when the operator sends a command), are a strong sign. Web browsing produces sizes all over the range.

**Destination and protocol.** Who else talks to this destination? Software deployed across the estate calls home from many hosts at once; an implant on one workstation calls home from that workstation alone. Then look at the details: a domain nobody else resolves, a destination addressed by a bare IP address, plain HTTP where everything else is TLS, a user agent that claims a browser the host does not run, or a URL with an identifier that never changes.

| Feature | Typical beacon | Typical benign periodic traffic | Typical browsing |
|---|---|---|---|
| Interval | Regular, with jitter | Regular, often very little jitter | Irregular |
| Internal clients per destination | One or a few | Many (every managed host) | Varies |
| Request size | Nearly constant | Nearly constant | Varies widely |
| Destination | Rare domain, bare IP, new infrastructure | Known vendor, documented in the asset's software inventory | Many sites |
| Protocol details | Odd or outdated user agent, fixed URI with an ID, plain HTTP | Vendor client user agent, usually TLS | Browser user agent |

**Measuring timing consistently.** Teams that want comparable answers agree on a method. The lab uses a simple one: for each internal host, destination address and port with at least 10 connections, sort the connection start times, take the gaps between them, and report the **median** gap as the interval and **(maximum gap − minimum gap) ÷ (2 × median) × 100** as the jitter percentage. A low jitter percentage marks a pair as periodic; whether it is malicious is decided by the other features.

**Pitfalls that hide or fake a beacon:**

- **Long intervals.** A beacon every six hours produces four connections a day; a two-hour capture shows none or one. Hunting for slow beacons needs days of metadata, not a short PCAP.
- **Connection reuse.** HTTP keep-alive can carry several requests in one TCP connection, so `conn.log` shows fewer, longer connections than `http.log` has requests. Compute timing on the log that matches the beacon's unit.
- **Proxies and NAT.** Behind a proxy, every workstation's web traffic appears to come from the proxy; the proxy's own logs then become the evidence.
- **Sleep and work patterns.** Many implants beacon only during working hours, or speed up while an operator is active. A sudden change in interval is itself a lead.
- **Encrypted channels.** Over TLS you lose the URI and user agent, but not the timing, sizes, server name (SNI) and certificate. The behavioural features still work.

## 6. From observation to detection: IDS signatures and detection engineering

**Signatures on the wire.** Network IDS engines such as Suricata and Snort match rules against packets and parsed protocol fields. A Suricata rule names an action, the protocol, the direction and a set of conditions; Suricata's documentation, for example, shows rules that match on the HTTP User-Agent through the `http.user_agent` keyword (Open Information Security Foundation, n.d.). The shape, with an illustrative value:

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Outdated browser user agent from a workstation"; flow:established,to_server; http.user_agent; content:"MSIE 6.0"; sid:1000001; rev:1;)
```

IDS rules are powerful but tied to one engine and to network sensors. Much detection work today happens in the SIEM, over logs from many sources, which is where Sigma comes in.

**Detection engineering** treats detections as code: each rule starts from a written requirement (what behaviour, in which data, with which known exceptions), is tested against data that should and should not match, is reviewed, versioned and deployed, and is tuned from the triage results that Session 04 described. A rule nobody tested is a hypothesis.

## 7. Sigma: one rule format for many SIEMs

**Sigma** is an open, generic signature format for log events, maintained by the SigmaHQ project. A Sigma rule is a YAML file that describes what to look for in a log source; converters turn it into the query language of a specific SIEM (Splunk SPL, Microsoft Sentinel KQL, Elastic and others). Write once, deploy many times, and share detections between teams that use different products.

The specification (version 2.1.0 at the time of writing) defines the structure. Only a few sections are required: `title`, `logsource` and `detection` (SigmaHQ, n.d.-a). A typical rule:

```yaml
title: Short, specific description of what is detected
id: <a new UUID>
status: test
description: One or two sentences that say what the rule detects and why it matters.
references:
    - https://attack.mitre.org/techniques/<ID>/
author: <your name>
date: 2026-10-13
tags:
    - attack.command-and-control
    - attack.<technique ID in lower case, for example t1071.001>
logsource:
    product: zeek
    service: http
detection:
    selection:
        <field>|<modifier>: <value>
    filter:
        <field>|<modifier>: <value>
    condition: selection and not filter
falsepositives:
    - Known, documented cases where the rule fires on legitimate activity
level: medium
```

**How detection logic is read.** The rules in the specification are short and worth knowing exactly (SigmaHQ, n.d.-a):

- In a **map** (field: value pairs under one name), all elements are joined with a logical AND.
- In a **list**, items are joined with a logical OR; a field given a list of values matches any of them.
- **All values are treated as case-insensitive strings**, and `*` and `?` are wildcards; regular expressions are case-sensitive by default.
- The `condition` combines the named search identifiers with `and`, `or`, `not`, brackets, and forms such as `1 of selection_*` or `all of them`.

**Value modifiers** change how a value is compared (SigmaHQ, n.d.-b):

| Modifier | Meaning |
|---|---|
| `contains` | The value appears anywhere in the field |
| `startswith` / `endswith` | The value appears at the start / end of the field |
| `re` | The value is a regular expression (case-sensitive by default) |
| `cidr` | The value is a network range, IPv4 or IPv6, such as `10.0.0.0/8` |
| `all` | Every value in the list must match, instead of any one |

**Log sources and field names.** `logsource` tells the converter which data the rule needs, by `category` (for example `process_creation`), `product` (for example `windows` or `zeek`) and `service` (for example `http`). Field names should match the log source; SigmaHQ's own Zeek rules use a mix of Zeek's names (`id.orig_h`, `resp_mime_types`) and generic web-proxy names (`c-uri`, `c-useragent`), which a **processing pipeline** maps to the real field names of your SIEM at conversion time (SigmaHQ, n.d.-c; SigmaHQ, n.d.-d). Before you deploy, check the converted query: a field the pipeline does not know is a field the query will never match.

**Converting.** The reference command-line tool is `sigma-cli`, installed with `pip` or `pipx` (package `sigma-cli`). Backends for each SIEM are plugins:

```bash
python3 -m pip install sigma-cli
sigma plugin install splunk
sigma list pipelines
sigma convert -t splunk -p <pipeline> rule.yml
```

**Tags link rules to ATT&CK.** Tags are namespaced with a dot; `attack.t1234` refers to technique T1234 (SigmaHQ, n.d.-a). Tag the technique the rule detects, not every technique in the incident, and check the ID on attack.mitre.org for the current version.

## 8. Testing a rule before it goes live

O5.3 says "validate it against sample logs". Validation is a small, disciplined experiment:

1. **Write the requirement first**, in one or two sentences: the behaviour, the data, and the exclusions. Everything you test comes from it.
2. **Build a test table.** For each sample event, decide **before** you run anything whether the requirement says it should match. Include clear positives, clear negatives and edge cases: a value with different letter case, a port number where you expect a bare address, a file whose name lies about its type, an internal server that the requirement excludes, an IPv6 address when the requirement says IPv4.
3. **Run the rule** against the samples (converted query in a SIEM, or the same logic expressed in a tool such as `jq`) and compare the result with the table.
4. **Investigate every disagreement.** A missed positive is a false negative in the making; an unexpected match is a false positive. Fix the rule, or, if the requirement was wrong, fix the requirement and say so.
5. **Record the test** with the rule: which samples, which result. The next analyst who changes the rule reruns it.

Two kinds of mistake come up again and again:

- **Matching names instead of content.** A rule on URLs ending in `.exe` misses an executable delivered as `.txt` and fires on an error page served at a `.exe` URL. Matching the MIME type Zeek detected from the content is more robust.
- **Patterns that are too loose.** A rule that treats "starts with a digit" as "is an IP address" also matches host names like `198-51-100-23.cdn.example`. Anchor regular expressions at both ends and test them on look-alikes.

**What Sigma cannot do.** A standard Sigma rule judges one event at a time. It cannot see that connections arrive every 60 seconds; timing detections need aggregation over many events (SigmaHQ has a separate correlation specification for this, and SIEMs have their own scheduled searches). That is why a good network detection programme pairs per-event rules, like the lab's, with periodic hunts for beacons, like the lab's timing analysis.

## Case study

**SUNBURST: C2 designed to blend in (FireEye, 2020).** On 13 December 2020, FireEye published its analysis of a supply-chain attack in which trojanised updates of the SolarWinds Orion IT monitoring platform delivered a backdoor it named SUNBURST (FireEye, 2020). ATT&CK records the wider operation as the SolarWinds Compromise under **T1195.002 Compromise Software Supply Chain** (MITRE, n.d.-c). FireEye's write-up has since been updated to attribute the activity to APT29.

The network behaviour is the reason this case belongs in a traffic analysis session. According to FireEye, "after an initial dormant period of up to two weeks", the malware retrieved and executed commands. It "masquerades its network traffic as the Orion Improvement Program (OIP) protocol", and "the C2 traffic to the malicious domains is designed to mimic normal SolarWinds API communications". The backdoor first resolved a subdomain of an attacker-controlled domain, built with a domain generation algorithm from a victim identifier and an encoding of the victim's own domain name (ATT&CK T1568.002 describes the technique); the DNS response returned a CNAME record pointing to a C2 domain, and the backdoor then communicated "via HTTP to third party servers" using "HTTP GET or HTTP POST requests" (FireEye, 2020). ATT&CK lists SUNBURST under **T1071.004** for using DNS for C2 traffic designed to mimic normal SolarWinds API communications (MITRE, n.d.-b).

FireEye's recommendations for defenders included isolating SolarWinds servers until reviewed and to "block Internet egress from servers or other endpoints with SolarWinds software" (FireEye, 2020).

**Lessons for network analysis and detection engineering:**

1. **Know what each server should talk to.** A monitoring server that calls an internet domain no other host uses is a lead, however legitimate the traffic looks. Destination baselines per server role are a detection in themselves.
2. **Protocol mimicry defeats content signatures, not behaviour.** The traffic was designed to look like the vendor's own protocol. Features such as which hosts talk to a destination, when the communication started and what the DNS resolution chain looked like remain available to a defender who logs them.
3. **Dormancy defeats short captures.** A two-week sleep means the evidence lives in months of metadata, not in a two-hour PCAP. Retention of Zeek, DNS and proxy logs is part of detection.
4. **Egress control is a hardening control.** Servers that never need general internet access should not have it; the recommendation to block egress echoes Session 03.

**Discussion.** Your Zeek data shows one server making HTTPS connections every 30 to 40 minutes to a cloud-hosted domain that no other host contacts, with constant request sizes. The server's owner says it is "probably the monitoring agent". What evidence would confirm or refute that, and what would you do in the meantime?

## Key terms

| Term | Definition |
|---|---|
| PCAP | A file of captured packets, read with tools such as Wireshark, tshark and Zeek |
| Display filter | A Wireshark or tshark expression that selects which packets are shown |
| Zeek | An open-source network security monitor that turns traffic into protocol logs |
| `uid` / `fuid` | Zeek's connection ID (joins conn, dns, http and files records) and file ID (joins http and files) |
| `conn_state` | Zeek's summary of how a connection went, such as `S0`, `SF` or `REJ` |
| Indicator of compromise (IOC) | An observable value, such as an IP, domain, user agent or hash, that points to malicious activity |
| Pyramid of Pain | Bianco's ranking of indicators by the cost to the attacker when defenders use them |
| Beaconing | Periodic contact from an implant to its command-and-control server |
| Jitter | Random variation added to a beacon's interval to make it look less regular |
| Inter-arrival time | The gap between consecutive connections from one host to one destination |
| Sigma | An open, generic YAML format for SIEM detection rules, converted to each SIEM's query language |
| Processing pipeline | The Sigma conversion step that maps generic field names and log sources to a specific SIEM's |
| Value modifier | A Sigma suffix such as `contains`, `endswith`, `re` or `cidr` that changes how a value is matched |
| Defanging | Rewriting indicators (`hxxp`, `[.]`) so they cannot be clicked by accident |

## Summary

- PCAP is ground truth, metadata is what you can keep and hunt in, and IDS alerts point you to a time and a host; a sensor sees only the traffic that crosses it.
- Wireshark's Conversations, Endpoints, Protocol Hierarchy and HTTP object export, or the same queries in tshark, give you the first view of a capture; treat exported files as live malware and hash them.
- `zeek -C -r capture.pcap frameworks/files/hash-all-files` produces conn, dns, http and files logs with hashes; join them on `uid` and `fuid`, and avoid the default site policy's external hash lookups in an analysis VM.
- Record each IOC with its context; extract them all, but write detections as high on the Pyramid of Pain as you can.
- Beacons show regular timing with jitter, nearly constant sizes and a destination few hosts use; benign periodic traffic is regular too, so destination and protocol features decide.
- A Sigma rule is title, log source and detection logic; maps are AND, lists are OR, values are case-insensitive, modifiers refine matches, and pipelines map field names at conversion.
- Validate a rule against a test table written from the requirement before you run it, with positives, negatives and edge cases; per-event rules cannot see timing.

## References

Bianco, D. J. (2013, March 1). *The pyramid of pain*. Enterprise Detection & Response. Retrieved October 13, 2026, from https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

FireEye. (2020, December 13). *Highly evasive attacker leverages SolarWinds supply chain to compromise multiple global victims with SUNBURST backdoor*. Google Cloud Threat Intelligence. Retrieved October 13, 2026, from https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor

MITRE. (n.d.-a). *Application layer protocol: Web protocols (T1071.001)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1071/001/

MITRE. (n.d.-b). *Application layer protocol: DNS (T1071.004)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1071/004/

MITRE. (n.d.-c). *Supply chain compromise: Compromise software supply chain (T1195.002)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1195/002/

MITRE. (n.d.-d). *Dynamic resolution: Domain generation algorithms (T1568.002)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1568/002/

MITRE. (n.d.-e). *Ingress tool transfer (T1105)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1105/

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

Open Information Security Foundation. (n.d.). *HTTP keywords*. Suricata documentation. Retrieved October 13, 2026, from https://docs.suricata.io/en/latest/rules/http-keywords.html

SigmaHQ. (n.d.-a). *Sigma rules specification* (Version 2.1.0). GitHub. Retrieved October 13, 2026, from https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md

SigmaHQ. (n.d.-b). *Sigma appendix: Value modifiers*. GitHub. Retrieved October 13, 2026, from https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md

SigmaHQ. (n.d.-c). *sigma-cli* [Computer software]. GitHub. Retrieved October 13, 2026, from https://github.com/SigmaHQ/sigma-cli

SigmaHQ. (n.d.-d). *Sigma rules: Zeek network rules* (rules/network/zeek). GitHub. Retrieved October 13, 2026, from https://github.com/SigmaHQ/sigma/tree/master/rules/network/zeek

Zeek Project. (n.d.-a). *base/protocols/conn/main.zeek* [Source code and field documentation]. GitHub. Retrieved October 13, 2026, from https://github.com/zeek/zeek/blob/master/scripts/base/protocols/conn/main.zeek

Zeek Project. (n.d.-b). *files.log* (Zeek documentation, logs reference). GitHub. Retrieved October 13, 2026, from https://github.com/zeek/zeek/blob/master/doc/reference/logs/files.rst

Zeek Project. (n.d.-c). *site/local.zeek and policy/frameworks/files/detect-MHR.zeek* [Source code]. GitHub. Retrieved October 13, 2026, from https://github.com/zeek/zeek/blob/master/scripts/policy/frameworks/files/detect-MHR.zeek
