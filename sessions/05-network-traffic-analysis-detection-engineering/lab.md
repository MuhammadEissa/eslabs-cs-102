# Lab 05 — PCAP, Zeek and a Sigma rule

## Objectives

In two and a half hours you analyse network traffic the way a SOC does: you turn a capture into Zeek logs, extract indicators of compromise, decide which periodic traffic is command-and-control beaconing and which is not, and then write and test a Sigma rule. You can work on a public packet capture in Wireshark and Zeek on your own analysis VM (the tool route), or on the synthetic Zeek logs attached to this lesson (the evidence-pack route). Both routes answer the same questions (N1–N4, S1–S2) and are submitted through the **Lab 05 deliverable**. The Sigma part uses the same test set, `lab05_sigma_samples.json`, on both routes.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O5.1 | Extract network IOCs (IPs, domains, user agents, file hashes) from a PCAP with Wireshark and Zeek | Apply | Steps 1–4, N1–N2 |
| O5.2 | Differentiate C2 beaconing from benign web traffic using timing, size and destination patterns | Analyse | Step 5, N3–N4 |
| O5.3 | Build a Sigma detection rule for a given ATT&CK technique and validate it against sample logs | Create | Steps 6–7, S1–S2 |

Mapping: NICE Work Role PD-WRL-001 Defensive Cybersecurity · CySA+ CS0-004 Domain 1.0 Security Operations · NIST CSF 2.0 DE.CM and DE.AE · MITRE ATT&CK v19 T1071.001 Web Protocols, T1105 Ingress Tool Transfer · Sigma. The concepts behind every step are in the Session 05 notes.

## Safety

> **Scope and authorisation**
>
> - Work only on your own isolated analysis VM (tool route) or on the evidence pack on your own computer. Do not capture traffic on an employer's or anyone else's network: recording other people's traffic without authorisation is illegal in most jurisdictions, including the UAE.
> - The public capture on the tool route contains **real malicious traffic and real internet addresses**. Analyse it only inside your analysis VM, with no route to your home or work network if you can avoid it. Do not look up, resolve, scan, browse to or block-test any address, domain or URL from the capture or the pack.
> - Files exported from a malicious capture may be **live malware**. Never open or run them; hash them and delete them at the end of the lab. Do not upload them, or their hashes, to online sandboxes or reputation services.
> - Run Zeek with only the scripts the lab names. Do not load the default site policy (`local`), which performs outbound hash lookups.
> - The evidence pack is synthetic: internal hosts use private (RFC 1918) addresses, and external addresses and names come from documentation ranges and reserved domains.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab VM and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** 150 minutes (Steps 1–4 and N1–N2: 55 minutes; Step 5 and N3–N4: 45 minutes; Steps 6–7 and S1–S2: 50 minutes). If you have no analysis VM, go straight to the next section; Steps 6 and 7 apply to both routes.

### Environment

| Item | Value |
|---|---|
| Analysis VM | Linux VM (for example Ubuntu or Kali) with no shared folders and a host-only or isolated network |
| Wireshark and tshark | Current stable release from your distribution or wireshark.org; `capinfos` comes with it |
| Zeek | A current release from zeek.org or your distribution's packages; `zeek-cut` comes with it |
| sigma-cli | `python3 -m pip install sigma-cli` (or `pipx install sigma-cli`), then `sigma plugin install splunk` |
| Capture | A public capture from the Stratosphere Laboratory datasets (https://www.stratosphereips.org/datasets-overview), chosen by your instructor. Ask for its file name, source URL and SHA-256 hash before you start, or use the evidence pack |

Record your actual output in the worksheet: tool-route answers are graded against your own pasted evidence. Different Zeek and Wireshark versions can print slightly different fields; use what your build prints.

### Step 1 — Verify and describe the capture (≈10 min)

```bash
sha256sum capture.pcap
capinfos capture.pcap
```

Expected: `<sha256>  capture.pcap`, which must equal the hash your instructor gave you (stop and ask if it does not), then a summary with lines such as `Number of packets: <count>`, `First packet time: <time>`, `Last packet time: <time>` and `Capture duration: <seconds>`. Some dataset files are compressed or password-protected; ask your instructor how to unpack yours.

### Step 2 — First look in Wireshark and tshark (≈15 min)

Open the capture in Wireshark and look at **Statistics → Protocol Hierarchy**, **Statistics → Conversations** (IPv4 and TCP tabs) and **Statistics → Endpoints**. Then record the same views as text:

```bash
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -q -z conv,tcp | head -30
tshark -r capture.pcap -q -z endpoints,ip | head -30
```

Expected: a protocol tree with `<protocol> frames:<count> bytes:<count>` lines, then conversation rows as `<address A>:<port> <-> <address B>:<port> <frames> <bytes> ...`, then endpoint rows as `<address> <packets> <bytes> ...`. Describe the traffic mix in two sentences for N1.

### Step 3 — Generate Zeek logs (≈10 min)

```bash
mkdir -p ~/lab05/zeek && cd ~/lab05/zeek
zeek -C -r ../capture.pcap frameworks/files/hash-all-files
ls -1 *.log
```

Expected: a list of log files that includes `conn.log`, `dns.log` and, if the capture has unencrypted web traffic, `http.log` and `files.log`. Missing `http.log` is a finding (no plain HTTP was seen), not an error.

### Step 4 — Extract indicators (≈20 min)

Top destinations, rare DNS names, web hosts and user agents, and files with hashes:

```bash
zeek-cut id.orig_h id.resp_h id.resp_p proto service < conn.log | sort | uniq -c | sort -rn | head -20
zeek-cut query id.orig_h < dns.log | sort -u | cut -f1 | sort | uniq -c | sort -n | head -20
zeek-cut host user_agent < http.log | sort | uniq -c | sort -n | head -20
zeek-cut ts id.orig_h host uri method status_code resp_mime_types resp_fuids < http.log | head -40
zeek-cut fuid mime_type seen_bytes md5 sha256 < files.log | sort -u -k2,2 | head -20
```

Expected, in order: `<count> <orig_h> <resp_h> <resp_p> <proto> <service>` rows (busiest first); `<number of clients> <query>` rows (names asked by the fewest internal hosts first); `<count> <host> <user agent>` rows (rarest first); `<ts> <orig_h> <host> <uri> <method> <status> <mime types> <file IDs>` rows; `<fuid> <mime type> <bytes> <md5> <sha256>` rows. Build the N2 indicator table from these: every value with the log and command it came from, and its context (first time seen, which internal hosts, how often).

### Step 5 — Find periodic traffic and judge it (≈45 min)

**The timing method** (use it exactly; the pack route uses the same one). For each combination of internal host, external destination address and destination port with at least 10 connections in `conn.log`:

1. Sort the connection start times (`ts`) and compute the gaps between consecutive connections, in seconds.
2. **Interval** = the median gap (for an even number of gaps, the mean of the two middle values), rounded to the nearest second.
3. **Jitter** = (max − min) ÷ (2 × median) × 100, where max and min are the largest and smallest gap, rounded to the nearest whole percent.
4. A pair is **periodic** when its jitter is 20% or less. Periodic is not the same as malicious: decide that from size, destination and protocol features (notes, section 5).

This loop applies the method to every pair. It runs in Bash or zsh; `zeek-cut` comes with Zeek.

```bash
zeek-cut id.orig_h id.resp_h id.resp_p < conn.log | awk -F'\t' '$2 !~ /^(10|192\.168)\./ && $2 !~ /^172\.(1[6-9]|2[0-9]|3[01])\./' \
  | sort | uniq -c | awk '$1 >= 10 { print $2 "\t" $3 "\t" $4 }' > pairs.txt
while IFS=$'\t' read -r o r p; do
  zeek-cut ts id.orig_h id.resp_h id.resp_p < conn.log \
    | awk -F'\t' -v o="$o" -v r="$r" -v p="$p" '$2 == o && $3 == r && $4 == p { print $1 }' \
    | sort -n | awk 'NR > 1 { print $1 - prev } { prev = $1 }' | sort -n \
    | awk -v pair="$o -> $r:$p" '{ a[NR] = $1 } END { m = (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2;
        printf "%.0f%%\t%s\tconnections %d\tinterval %.0f\n", 100 * (a[NR] - a[1]) / (2 * m), pair, NR + 1, m }'
done < pairs.txt | sort -n
```

Expected: one row per pair as `<jitter>% <orig_h> -> <resp_h>:<resp_p> connections <count> interval <seconds>`, most regular first. For each periodic pair, gather the evidence that decides it:

```bash
zeek-cut id.orig_h id.resp_h id.resp_p < conn.log | awk -F'\t' -v r="<DEST_IP>" -v p="<PORT>" '$2 == r && $3 == p { print $1 }' | sort -u | wc -l
zeek-cut id.orig_h id.resp_h orig_bytes resp_bytes < conn.log | awk -F'\t' -v o="<HOST>" -v r="<DEST_IP>" '$1 == o && $2 == r { print $3 "\t" $4 }' | sort | uniq -c | sort -rn | head
zeek-cut query answers < dns.log | awk -F'\t' -v r="<DEST_IP>" 'index($2, r)' | sort | uniq -c
zeek-cut id.orig_h id.resp_h host uri user_agent status_code < http.log | awk -F'\t' -v r="<DEST_IP>" '$2 == r' | sort | uniq -c | head
```

Expected, in order: `<number of internal hosts>` that talk to that destination and port; `<count> <orig_bytes> <resp_bytes>` rows (how uniform the sizes are); `<count> <query> <answers>` rows (which names resolve to the address); `<count> <orig_h> <resp_h> <host> <uri> <user agent> <status>` rows (empty for TLS traffic).

### Step 6 — Write the Sigma rule (both routes, ≈25 min)

The rule detects **T1105 Ingress Tool Transfer** in Zeek HTTP logs. The detection requirement is:

> Alert when a host receives a Windows executable (Zeek MIME type application/x-dosexec) over HTTP from a server that the request names by a bare IPv4 address in the Host header, with or without a port. Do not alert when the responding server is internal (10.0.0.0/8).

Write `lab05_rule.yml` with `title`, `id` (a new UUID: `python3 -c 'import uuid; print(uuid.uuid4())'`), `status: test`, `description`, `references`, `author`, `date`, `tags` (the ATT&CK tactic and technique), `logsource` (`product: zeek`, `service: http`), `detection`, `falsepositives` and `level`. Use Zeek field names (`host`, `resp_mime_types`, `id.resp_h`). The modifiers you need are in the notes, section 7. Then check and convert it:

```bash
sigma check lab05_rule.yml
sigma convert -t splunk --without-pipeline lab05_rule.yml
```

Expected: `sigma check` reports the rule without errors (it may print style suggestions; read them), and `sigma convert` prints one Splunk search, such as `<field>=<value> ...`. If conversion fails, paste the error and explain it. Evidence-pack learners without sigma-cli write the rule and explain how each part of the detection maps to the requirement.

### Step 7 — Validate the rule against the test set (both routes, ≈25 min)

`lab05_sigma_samples.json` holds Zeek-style HTTP events, each with a `sample` ID. **Before** you test anything, fill the expected column of a test table from the requirement alone:

| Sample | host | id.resp_h | resp_mime_types | Expected (match / no match) and why | Actual | Agree? |
|---|---|---|---|---|---|---|
| `<sample ID>` | `<host>` | `<address>` | `<types>` | `<your decision>` | `<result>` | `<yes / no>` |

```bash
jq -r '.samples[] | [.sample, .host, ."id.resp_h", (.resp_mime_types | join(",")), .uri] | @tsv' lab05_sigma_samples.json
```

Expected: `<sample ID> <host> <address> <mime types> <uri>` rows. Then express your rule's logic as a `jq` condition and run it, so that the Actual column comes from your rule, not from your expectations. This example is a deliberately naive rule, matching on the file name instead of the content; replace the condition with your own:

```bash
jq -r '.samples[] | select(.uri | endswith(".exe")) | .sample' lab05_sigma_samples.json
```

Expected: one `<sample ID>` per line for every sample the condition matches. Compare with your Expected column; explain every disagreement, fix your rule (or the condition that mirrors it) and rerun until they agree. Tool-route learners with a Splunk instance may instead upload the samples (one JSON event per line) and run the converted search; say which method you used.

### Analysis questions (graded)

Answer each question with the values **and** the commands that produced them. A correct value without its command or working earns half the points for that question.

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| N1 | Describe the capture or log set: hash check (tool route), time span, number of connections, main protocols and services, and the busiest internal hosts. | Steps 1–3 or P0–P1 | O5.1 | 10 |
| N2 | Build an indicator table with at least eight indicators covering IP addresses, domains, URLs, user agents and file hashes, each with the log and command it came from and its context. Defang them. | Step 4 or P2–P4 | O5.1 | 20 |
| N3 | List every pair with at least 10 connections that the timing method marks as periodic, with connections, interval and jitter. | Step 5 or P5 | O5.2 | 15 |
| N4 | For each periodic pair (or group of pairs to the same destination), decide: beacon or benign periodic traffic. Justify each decision with at least three features from timing, size, destination and protocol, and map the beacon to an ATT&CK v19 technique. | Step 5 or P5–P6 | O5.2 | 20 |
| S1 | Your Sigma rule (full YAML) for the requirement, with the `sigma check` and `sigma convert` output, or, without sigma-cli, an explanation of each detection element. | Step 6 | O5.3 | 15 |
| S2 | Your completed test table for every sample, the command that produced the Actual column, and an explanation of every disagreement you found and fixed. | Step 7 | O5.3 | 20 |

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `zeek` reports bad checksums or writes almost no logs | Checksum offloading in the capture | Keep `-C` on the command line |
| No `files.log` hashes | The hash script was not loaded | Add `frameworks/files/hash-all-files` to the `zeek` command |
| `zeek-cut: command not found` | Zeek's `bin` directory is not on the PATH | Use the full path, or the `zcut` function from the pack section |
| `sigma: command not found` after `pip install` | The user scripts directory is not on the PATH | Use `python3 -m sigma` or install with `pipx` |
| `sigma convert` asks for a processing pipeline | The backend expects one | Use `--without-pipeline` as shown, or choose one from `sigma list pipelines`, and say which |
| The timing loop prints nothing | No external pair reaches 10 connections | Report that no pair qualifies, with the content of `pairs.txt` and the command that made it |

## No tools? Use the evidence pack

The pack is two hours of Zeek logs from the user network of the fictional Gulf Meridian Bank, in Zeek's tab-separated format with a subset of the standard fields: `lab05_conn.log`, `lab05_dns.log`, `lab05_http.log` and `lab05_files.log`, plus the Sigma test set `lab05_sigma_samples.json`, all attached to this lesson. The logs are what Step 3 would produce from a capture, so on this route you start at Step 4. Times are Unix epoch seconds (UTC); internal workstations are in 10.20.40.0/24 and the internal DNS server is 10.20.10.10.

You need a Bash or zsh shell with `awk`, `sort` and `uniq` (macOS and Linux have them; on Windows use WSL or Git Bash), and **jq** (https://jqlang.org) for the Sigma test set. Without Zeek installed, define this small replacement for `zeek-cut` in your shell first; it prints the named columns of a Zeek log:

```bash
zcut() { awk -F'\t' -v cols="$1" 'BEGIN { n = split(cols, want, " ") }
  /^#fields/ { for (i = 2; i <= NF; i++) pos[$i] = i - 1; next } /^#/ { next }
  { line = ""; for (j = 1; j <= n; j++) line = line (j > 1 ? "\t" : "") $(pos[want[j]]); print line }' "$2"; }
```

**P0. Check the files.**

```bash
head -8 lab05_conn.log
for f in lab05_conn.log lab05_dns.log lab05_http.log lab05_files.log; do printf '%s\t' "$f"; grep -vc '^#' "$f"; done
jq '.synthetic, (.samples | length)' lab05_sigma_samples.json
```

Expected: the Zeek header (`#separator`, `#fields`, `#types` and others), then `<file> <record count>` rows, then `true` and `<sample count>`.

**P1 (N1). Time span, services and busiest hosts.**

```bash
zcut "ts" lab05_conn.log | sort -n | sed -n '1p;$p'
zcut "proto service" lab05_conn.log | sort | uniq -c | sort -rn
zcut "id.orig_h" lab05_conn.log | sort | uniq -c | sort -rn | head -10
```

Expected: the first and last `<epoch time>` (convert them with `date -u -r <epoch>` on macOS or `date -u -d @<epoch>` on Linux), then `<count> <proto> <service>` rows, then `<count> <internal host>` rows.

**P2 (N2). Destinations and rare DNS names.**

```bash
zcut "id.orig_h id.resp_h id.resp_p service" lab05_conn.log | sort | uniq -c | sort -rn | head -20
zcut "query id.orig_h" lab05_dns.log | sort -u | cut -f1 | sort | uniq -c | sort -n
zcut "query answers TTLs" lab05_dns.log | sort | uniq -c | sort -n
```

Expected: `<count> <orig_h> <resp_h> <resp_p> <service>` rows; `<number of clients> <query>` rows, names asked by the fewest hosts first; `<count> <query> <answers> <TTLs>` rows.

**P3 (N2). Web hosts, user agents and requests.**

```bash
zcut "host user_agent" lab05_http.log | sort | uniq -c | sort -n
zcut "ts id.orig_h host uri method status_code resp_mime_types resp_fuids" lab05_http.log | awk -F'\t' '$7 != "(empty)"' | sort -t$'\t' -k3,3 -u
```

Expected: `<count> <host> <user agent>` rows, rarest first; then one example row per web host as `<ts> <orig_h> <host> <uri> <method> <status> <mime types> <file IDs>`.

**P4 (N2). Files and hashes.**

```bash
zcut "ts fuid id.orig_h id.resp_h mime_type seen_bytes sha256" lab05_files.log | awk -F'\t' '$5 != "text/html"' | sort -t$'\t' -k5,5 -k7,7 -u
```

Expected: one row per distinct file type and hash as `<ts> <fuid> <orig_h> <resp_h> <mime type> <bytes> <sha256>`. Join a `fuid` back to `http.log` (`resp_fuids`) to find the URL and user agent that delivered the file.

**P5 (N3). Periodic pairs.** Run the Step 5 timing loop with `zcut "<fields>" lab05_conn.log` in place of `zeek-cut <fields> < conn.log`:

```bash
zcut "id.orig_h id.resp_h id.resp_p" lab05_conn.log | awk -F'\t' '$2 !~ /^(10|192\.168)\./ && $2 !~ /^172\.(1[6-9]|2[0-9]|3[01])\./' \
  | sort | uniq -c | awk '$1 >= 10 { print $2 "\t" $3 "\t" $4 }' > pairs.txt
while IFS=$'\t' read -r o r p; do
  zcut "ts id.orig_h id.resp_h id.resp_p" lab05_conn.log \
    | awk -F'\t' -v o="$o" -v r="$r" -v p="$p" '$2 == o && $3 == r && $4 == p { print $1 }' \
    | sort -n | awk 'NR > 1 { print $1 - prev } { prev = $1 }' | sort -n \
    | awk -v pair="$o -> $r:$p" '{ a[NR] = $1 } END { m = (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2;
        printf "%.0f%%\t%s\tconnections %d\tinterval %.0f\n", 100 * (a[NR] - a[1]) / (2 * m), pair, NR + 1, m }'
done < pairs.txt | sort -n
```

Expected: `<jitter>% <orig_h> -> <resp_h>:<resp_p> connections <count> interval <seconds>` rows, most regular first. Many rows can share one destination: that is a finding in itself.

**P6 (N4). The deciding features.** For each periodic destination, replace the placeholders and run:

```bash
zcut "id.orig_h id.resp_h id.resp_p" lab05_conn.log | awk -F'\t' -v r="<DEST_IP>" -v p="<PORT>" '$2 == r && $3 == p { print $1 }' | sort -u | wc -l
zcut "id.orig_h id.resp_h orig_bytes resp_bytes" lab05_conn.log | awk -F'\t' -v o="<HOST>" -v r="<DEST_IP>" '$1 == o && $2 == r { print $3 "\t" $4 }' | sort | uniq -c | sort -rn | head
zcut "query answers" lab05_dns.log | awk -F'\t' -v r="<DEST_IP>" 'index($2, r)' | sort | uniq -c
zcut "id.orig_h id.resp_h host uri user_agent status_code" lab05_http.log | awk -F'\t' -v r="<DEST_IP>" '$2 == r' | sort | uniq -c | head
```

Expected: `<number of internal hosts>`; `<count> <orig_bytes> <resp_bytes>` rows; `<count> <query> <answers>` rows; `<count> <orig_h> <resp_h> <host> <uri> <user agent> <status>` rows (no rows for TLS traffic). Check also what the beaconing host did shortly **before** its first beacon (P3 and P4 rows from the same host).

**P7 (S1–S2).** Do Steps 6 and 7 above; they are the same on both routes.

**Spreadsheet instead of a shell.** Each `.log` file is tab-separated text: open it in a spreadsheet, delete the lines that start with `#` except `#fields` (remove the word `#fields` from that line so it becomes the header), and use filters and pivot tables. For the timing method, filter one host, destination and port, sort by `ts`, add a gap column (`=A3-A2`), and use `MEDIAN`, `MIN` and `MAX` on it.

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. Why does the lab run Zeek with `-C`, and why does it load `frameworks/files/hash-all-files` instead of the default site policy?
2. A file in `http.log` was requested as a `.txt` URL but Zeek labels it `application/x-dosexec`. Which one do you believe, and why?
3. Where on the Pyramid of Pain do a SHA-256 hash, a domain and a fixed user agent sit? Which would you rather detect, and why?
4. Why is a low jitter percentage not enough to call traffic a beacon? Name the feature in your data that best separated the beacon from the benign periodic traffic.
5. Why would a beacon with a six-hour interval be invisible in this lab, and what data would you need to find it?
6. What does `resp_bytes` tell you about a beacon that receives no tasking, and what does an occasional larger response suggest?
7. Compare `cidr: 10.0.0.0/8` and `startswith: '10.'` for the internal-server exclusion in your rule. When are they equivalent, and when would a string prefix fail (think of other private ranges, IPv6, and how the backend compares values)?
8. Why can a standard Sigma rule not detect beaconing by itself? What would you use instead?

## Deliverable checklist

Submit the **Lab 05 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used; on the tool route the capture's file name, source URL, your `sha256sum` output and your Wireshark, Zeek and sigma-cli versions (`tshark --version`, `zeek --version`, `sigma version`).
- N1–N4: each answer with the commands that produced it and their output pasted as text.
- S1: the full Sigma rule in YAML, with `sigma check` and `sigma convert` output (or the explanation, without sigma-cli).
- S2: the completed test table, the command behind the Actual column, and every disagreement explained.
- Answers to checkpoint questions 1–8.
- Confirmation that you did not look up, resolve, contact or upload any address, domain, URL, file or hash from the capture or the pack, and that you deleted any exported files.
