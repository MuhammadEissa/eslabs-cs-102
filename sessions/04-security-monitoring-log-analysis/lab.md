# Lab 04 — Splunk hunts: brute force and suspicious processes

## Objectives

In three hours you hunt Windows authentication abuse and suspicious process execution, correlate host and network evidence into one timeline, then triage three alerts. You can work on Splunk with the BOTSv3 dataset (the tool route) or on the synthetic evidence pack `lab04_events.json` attached to this lesson (the evidence-pack route). Both routes ask the same hunt questions (H1–H6) and the same triage exercise (A1–A3), and both are submitted through the **Lab 04 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O4.1 | Write SPL searches that detect brute-force logons and suspicious process creation in BOTSv3 | Apply | Steps 3–6, H1–H4 |
| O4.2 | Correlate Windows Security, Sysmon and firewall events to reconstruct an attacker's actions | Analyse | Step 7, H5–H6 |
| O4.3 | Triage SIEM alerts as true or false positive with a written justification | Evaluate | Alert triage, A1–A3 |

The network side of O4.2 comes from three places: DNS records (Splunk Stream), Sysmon network connections and firewall logs. BOTSv3 includes Cisco ASA firewall events (sourcetype `cisco:asa`), and the evidence pack includes ASA-style firewall records, so Step 7 ends with a firewall pivot. The method is the same for all three: join on host, address and time.

Mapping: NICE Work Role PD-WRL-001 Defensive Cybersecurity · CySA+ CS0-004 Domain 1.0 Security Operations · NIST CSF 2.0 DE.CM (Continuous Monitoring) and DE.AE (Adverse Event Analysis) · MITRE ATT&CK v19 T1110 Brute Force and T1059.001 Command and Scripting Interpreter: PowerShell. The concepts behind every step are in the Session 04 notes.

## Safety

> **Scope and authorisation**
>
> - Work only on your own isolated lab VM (Splunk with BOTSv3) or on the evidence pack on your own computer. Do not run these searches against an employer's SIEM or any real organisation's logs without written authorisation.
> - BOTSv3 is a public, synthetic training dataset; the evidence pack is synthetic too. Its internal hosts use private (RFC 1918) addresses and its external addresses and domains come from ranges and names reserved for documentation. Do **not** look up, resolve, scan or browse to any address or domain you find in either dataset.
> - Decode base64 on your own machine: a local command, PowerShell's decoding methods, or a downloaded copy of CyberChef. Do not paste command lines into online decoders or sandboxes, and **never run a decoded command**.
> - `lab04_events.json` holds an inert synthetic encoded PowerShell command (it points to a reserved `.example` name that does not exist). Some antivirus products flag or quarantine the file anyway. If yours does, restore it from quarantine as a known training file, or work on the copy inside an isolated lab VM; do not turn your antivirus off.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab VM and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** 180 minutes (Steps 1–7 with the hunt questions: 135 minutes; alert triage: 45 minutes). If you have no Splunk with BOTSv3, go straight to the next section.

### Environment

| Item | Value |
|---|---|
| Platform | Splunk Enterprise with BOTSv3 pre-indexed (ask your instructor which Splunk version to use; newer versions can change field extractions) |
| Index | `botsv3` |
| Time range | All time: add `earliest=0` to every search (the dataset is historical) |
| Sourcetypes used | `wineventlog` (Windows Security), `xmlwineventlog:microsoft-windows-sysmon/operational` (Sysmon), `stream:http`, `stream:dns` |
| Add-ons required | Splunk Add-on for Microsoft Windows 4.8.4 · Microsoft Sysmon Add-on 8.0.0 · Splunk Stream Add-on 7.1.2 · CIM 4.11.0 (the versions BOTSv3 was built with) |
| Optional, for the firewall pivot in Step 7 | Splunk Add-on for Cisco ASA 3.3.0 (the version listed for BOTSv3) |
| Licence | Pre-indexed data does not count against licence volume |

Setup (before you start, on your own Splunk): download BOTSv3 from GitHub, verify the MD5, extract it to `$SPLUNK_HOME/etc/apps`, install the add-ons above, restart Splunk, then run the smoke test in Step 1.

Each step gives the search and the **shape** of a correct result. Record your actual values in the worksheet: they are graded against your own pasted output. Field names come from the Windows and Sysmon add-ons and can differ by add-on version; Step 2 checks them, and if a name differs on your build, use the name your Step 2 discovery shows.

### Step 1 — Smoke test: what data is there? (≈10 min)

```spl
index=botsv3 earliest=0
| stats count BY sourcetype
| sort - count
```

Expected: a table with one row per sourcetype in the form `<sourcetype> <count>`, largest first, which includes `wineventlog`, `xmlwineventlog:microsoft-windows-sysmon/operational`, `stream:dns` and `stream:http`. If any of the four is missing, stop and check the add-on install.

### Step 2 — Field discovery (≈15 min)

```spl
index=botsv3 earliest=0 sourcetype=wineventlog
| stats count BY EventCode
| sort - count
| head 20
```

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
| fieldsummary
| search field IN (EventCode, Image, ParentImage, CommandLine, User, DestinationIp, DestinationPort)
| table field count distinct_count
```

Expected: the top 20 Windows Security EventCodes as `<EventCode> <count>` rows; note whether 4624 and 4625 are present. Then one row per Sysmon field as `<field> <count> <distinct_count>`. All seven Sysmon fields should show a non-zero count; a missing field means its name differs on this build.

### Step 3 — Failed logons by source (T1110) (≈20 min)

```spl
index=botsv3 earliest=0 sourcetype=wineventlog EventCode=4625
| eval target_user=mvindex(Account_Name, -1)
| stats count AS failures dc(target_user) AS users_tried values(target_user) AS users BY Source_Network_Address host
| where failures >= 5
| sort - failures
```

Expected: one row per source address and host in the form `<Source_Network_Address> <host> <failures> <users_tried> <users>`, with failures ≥ 5. Many users from one source suggests password spraying; many failures on one user suggests brute force. `mvindex(..., -1)` is used because 4625 events carry two Account_Name values (subject, then target).

If Step 2 showed few or no 4625 events, run the Linux SSH variant:

```spl
index=botsv3 earliest=0 sourcetype=linux_secure "Failed password"
| rex "Failed password for (invalid user )?(?<user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failures dc(user) AS users_tried BY src_ip host
| sort - failures
```

### Step 4 — Failures followed by a success (≈20 min)

```spl
index=botsv3 earliest=0 sourcetype=wineventlog (EventCode=4625 OR EventCode=4624)
| eval target_user=mvindex(Account_Name, -1), outcome=if(EventCode=4624, "success", "failure")
| stats count(eval(outcome="failure")) AS failures count(eval(outcome="success")) AS successes min(_time) AS first_seen max(_time) AS last_seen BY target_user host
| where failures >= 5 AND successes > 0
| convert ctime(first_seen) ctime(last_seen)
```

Expected: zero or more rows in the form `<target_user> <host> <failures> <successes> <first_seen> <last_seen>`. These are accounts that failed repeatedly and also logged on, the highest-priority brute-force outcome. The search counts every success for the account on that host, not only successes after the failures, so check the order of events before you call it a compromise. An empty result is a valid finding and must be recorded as such.

### Step 5 — Rare parent → child processes (≈20 min)

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1
| stats count BY ParentImage Image
| sort count
| head 20
```

Expected: the 20 least common pairs, as `<ParentImage> <Image> <count>` rows, rarest first. Flag Office apps or browsers spawning `cmd.exe` or `powershell.exe`, and any binary running from a user-writable path. Rare is a reason to look, not a verdict: an updater that runs twice a month is rare too.

### Step 6 — Encoded PowerShell (T1059.001) (≈20 min)

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1 Image="*\\powershell.exe" (CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*")
| table _time host User ParentImage CommandLine
| sort _time
```

Expected: zero or more rows in the form `<_time> <host> <User> <ParentImage> <CommandLine>`. Check each row: the wildcard `*-enc*` also matches any longer parameter that starts with those letters, so confirm that the command line really carries an encoded command (a parameter followed by a long base64 string) before you decode it. Decode offline, for example CyberChef "From Base64" then "Decode text" with UTF-16LE, or in PowerShell:

```powershell
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('<base64 string>'))
```

`Unicode` in .NET means UTF-16LE, the encoding PowerShell requires for `-EncodedCommand`. Record what each decoded command does; do not run it.

### Step 7 — Correlate into one host timeline (≈30 min)

Pick the host from Step 4 or Step 6 and replace `<HOST>`.

```spl
index=botsv3 earliest=0 host="<HOST>" (sourcetype=wineventlog OR sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational")
| eval activity=case(EventCode=4624, "logon success", EventCode=4625, "logon failure", like(sourcetype, "xmlwineventlog%") AND EventCode=1, "process: ".Image, like(sourcetype, "xmlwineventlog%") AND EventCode=3, "connection: ".DestinationIp.":".DestinationPort, true(), "EventCode ".EventCode)
| table _time sourcetype EventCode activity
| sort _time
```

```spl
index=botsv3 earliest=0 host="<HOST>" (sourcetype=wineventlog OR sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational")
| timechart span=1h count BY sourcetype
```

Expected: an ordered timeline as `<_time> <sourcetype> <EventCode> <activity>` rows, plus an hourly chart (describe it in words) that shows the burst. Then pivot to network evidence with the host IP from Sysmon EventCode 3:

```spl
index=botsv3 earliest=0 sourcetype=stream:dns src_ip="<HOST_IP>"
| stats count BY query
| sort - count
```

Expected: one row per DNS name the host asked for, as `<query> <count>`, most frequent first. The rare names at the bottom are usually more interesting than the common ones at the top. On some builds the field appears as `query{}` instead of `query`; use the name your field discovery shows.

Finally, check what the firewall saw for the same address (added for CS102; optional if your instructor's dry run found no `cisco:asa` events for these hosts):

```spl
index=botsv3 earliest=0 sourcetype=cisco:asa "<HOST_IP>"
| table _time action src_ip src_port dest_ip dest_port
| sort _time
```

Expected: zero or more rows in the form `<_time> <action> <src_ip> <src_port> <dest_ip> <dest_port>`. Field names come from the Cisco ASA add-on; if a column is empty, read the address and port from `_raw`. An empty result is a finding too: it means this host's traffic did not cross that firewall, and you record it as such.

**Correlation tip.** Logon events are written on the host that was logged on *to*. If the attacking machine is a workstation, its failed logons appear on the target server with the workstation's address in `Source_Network_Address`. Join the two sides on that address and on time, not on `host`.

### Hunt questions (graded)

Answer each question with the value **and** the SPL that produced it. A correct value without its query earns half the points for that question.

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| H1 | How many distinct sourcetypes does `botsv3` contain, and which has the most events? | Step 1 | O4.1 | 5 |
| H2 | Which source address generated the most failed logons, and how many distinct accounts did it try? Is this brute force or password spraying? Justify in one sentence. | Step 3 | O4.1 | 11 |
| H3 | Name every account with ≥ 5 failures followed by a success, the host involved, and the first-seen time. For each, give the successful logon that came after the failures and its source address. If there are none, say so and show the query. | Step 4 | O4.1 | 10 |
| H4 | Which rare parent → child process pair in Step 5 is most suspicious, and why? | Step 5 | O4.1 | 10 |
| H5 | For any encoded PowerShell found, give the host, user, parent process and decoded intent of the command. | Step 6 | O4.2 | 16 |
| H6 | Write a 5-line timeline (time · source · event · ATT&CK technique) of the host you investigated, including one network indicator from DNS. | Step 7 | O4.2 | 16 |

Mini-challenge (ungraded): rewrite H2's query with `timechart` to show failures per hour.

### Alert triage (O4.3, ≈45 min)

You receive three alert cards. Classify each as **True positive** (the rule matched, and the activity is malicious or unauthorised), **Benign true positive** (the rule matched real activity that is authorised or harmless) or **False positive** (the rule fired, but the activity is not what the rule is meant to detect). Justify each call with at least two pieces of evidence and a recommended next action.

| Alert | Detection logic (fires on) | Card filled from |
|---|---|---|
| A1 — Multiple failed logons | ≥ 5 × EventCode 4625 for one account within 1 h | Step 3 / 4 top result |
| A2 — Encoded PowerShell | Sysmon EventCode 1, `powershell.exe` with `-enc` | Step 6 result, or a benign admin script if none |
| A3 — Rare process pair | Parent/child pair seen < 3 times | Step 5 result chosen to be benign (e.g. a software updater) |

On the tool route, ask your instructor for the card values (host, account or process, time) from their own BOTSv3 run before you start, or use the evidence-pack cards. Evidence-pack cards are in the next section.

**Triage write-up template (one per alert):**

| Field | Your entry |
|---|---|
| Classification | True positive / Benign true positive / False positive |
| Evidence 1 (query + result) |  |
| Evidence 2 (query + result) |  |
| Scope (hosts, users, time window) |  |
| ATT&CK technique (v19) |  |
| Severity and escalation decision | Escalate to Tier 2 / close / tune rule |
| Recommended next action |  |

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Searches return 0 events | Time picker defaults to last 24 h | Add `earliest=0` or set All time |
| `index=botsv3` unknown | App not extracted to `$SPLUNK_HOME/etc/apps`, or Splunk not restarted | Re-extract, restart Splunk |
| `EventCode`, `Image` or `CommandLine` empty | Windows or Sysmon add-on missing or a different version | Install the add-on versions in the environment table; re-run Step 2 |
| `Account_Name` shows two values | Expected for 4624/4625: subject + target | Use `mvindex(Account_Name, -1)` |
| Step 3 empty | Few Windows 4625 events in the dataset | Use the `linux_secure` SSH variant |
| Backslashes break the `Image` filter | Escaping in the search bar | Use `Image="*\\powershell.exe"` or `Image="*powershell.exe"` |
| `stream:dns` `query` field empty | Field extracted as `query{}` on this build | Replace `query` with `query{}` |
| Slow searches | All-time searches over the full index | Narrow by sourcetype and host first; use the `tstats` command for counts |

## No tools? Use the evidence pack

The evidence pack `lab04_events.json` (attached to this lesson) is one synthetic day, in UTC, of BOTSv3-style events from the fictional Gulf Meridian Bank: Windows Security (`wineventlog`: 4624, 4625, 4688), Sysmon (EventCode 1 process creation and 3 network connection) and Splunk Stream DNS (`stream:dns`), plus firewall records. It holds more than 2,000 events in a JSON object: `synthetic`, `description`, `organisation`, `timezone` and an `events` array with one event per line. Field names match the Lab 4 SPL, and `Account_Name` in logon events holds two values, subject then target, as the Splunk Windows add-on extracts them. The pack also holds Cisco ASA-style firewall records (`cisco:asa`) from the bank's firewall `GMB-FW-01`, which sits at the internet edge and between the user and server networks; they use the field names `action`, `src_interface`, `src_ip`, `src_port`, `dest_interface`, `dest_ip` and `dest_port`.

Use **jq** (free, for Windows, macOS and Linux, from https://jqlang.org), a spreadsheet, or your own Splunk. The commands below were written for jq 1.7 in a Bash or zsh shell; in Windows PowerShell, put the filter in a file and run `jq -r -f filter.jq lab04_events.json` to avoid quoting problems. Every pack step mirrors the tool step with the same number, and you answer H1–H6 from the pack instead of BOTSv3 (for H1, count the pack's sourcetypes). Paste the command and its output for each answer.

**P0. Check the file.**

```bash
jq '.synthetic, (.events | length)' lab04_events.json
```

Expected: two lines, `true` and `<event count>`.

**P1 (Step 1). Events per sourcetype.**

```bash
jq -r '.events | group_by(.sourcetype) | map([length, .[0].sourcetype])
  | sort_by(-.[0]) | .[] | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<count> <sourcetype>` rows, largest first. The pack has no `stream:http`.

**P2 (Step 2). EventCodes and Sysmon fields.**

```bash
jq -r '[.events[] | select(.sourcetype == "wineventlog") | .EventCode] | group_by(.)
  | map([length, .[0]]) | sort_by(-.[0]) | .[] | map(tostring) | join("\t")' lab04_events.json
jq -r '[.events[] | select(.sourcetype == "xmlwineventlog:microsoft-windows-sysmon/operational") | keys[]]
  | group_by(.) | map([.[0], length]) | .[] | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<count> <EventCode>` rows, then `<field> <count>` rows for every Sysmon field. Network fields such as `DestinationIp` exist only on EventCode 3 events, so their counts are lower.

**P3 (Step 3). Failed logons by source and host.**

```bash
jq -r '[.events[] | select(.sourcetype == "wineventlog" and .EventCode == 4625)]
  | group_by([.Source_Network_Address, .host])
  | map({src: .[0].Source_Network_Address, host: .[0].host, failures: length,
         users: ([.[].Account_Name[-1]] | unique)})
  | map(select(.failures >= 5)) | sort_by(-.failures) | .[]
  | [.failures, .src, .host, (.users | length), (.users | join(","))]
  | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<failures> <source address> <host> <users_tried> <users>` rows, highest first. `.Account_Name[-1]` is jq's version of `mvindex(Account_Name, -1)`. Then find the attack window for each source and account:

```bash
jq -r '[.events[] | select(.sourcetype == "wineventlog" and .EventCode == 4625)]
  | group_by([.Source_Network_Address, .Account_Name[-1]]) | map(select(length >= 5))
  | sort_by(-length) | .[]
  | [length, .[0].Source_Network_Address, .[0].Account_Name[-1], (map(._time) | min), (map(._time) | max)]
  | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<failures> <source address> <account> <first failure> <last failure>` rows. Divide the failures by the length of the window: dozens of attempts in a few minutes is a tool, not a person.

**P4 (Step 4). Failures followed by a success.**

```bash
jq -r '[.events[] | select(.sourcetype == "wineventlog" and (.EventCode == 4624 or .EventCode == 4625))]
  | group_by([.Account_Name[-1], .host])
  | map({user: .[0].Account_Name[-1], host: .[0].host,
         failures: (map(select(.EventCode == 4625)) | length),
         successes: (map(select(.EventCode == 4624)) | length),
         first_seen: (map(._time) | min), last_seen: (map(._time) | max)})
  | map(select(.failures >= 5 and .successes > 0)) | .[]
  | [.user, .host, .failures, .successes, .first_seen, .last_seen]
  | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<account> <host> <failures> <successes> <first_seen> <last_seen>` rows. As in Splunk, `successes` counts every success, so list the successful logons for each account (replace `<account>`) and check which came **after** the failures and from which address:

```bash
jq -r --arg u "<account>" '.events[] | select(.sourcetype == "wineventlog" and .EventCode == 4624
  and .Account_Name[-1] == $u) | [._time, .host, .Source_Network_Address, .Logon_Type]
  | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<_time> <host> <source address> <logon type>` rows in time order.

**P5 (Step 5). Rare parent → child pairs.**

```bash
jq -r '[.events[] | select(.sourcetype == "xmlwineventlog:microsoft-windows-sysmon/operational" and .EventCode == 1)]
  | group_by([.ParentImage, .Image]) | map([length, .[0].ParentImage, .[0].Image])
  | sort_by(.[0]) | .[:20][] | map(tostring) | join("\t")' lab04_events.json
```

Expected: up to 20 `<count> <ParentImage> <Image>` rows, rarest first.

**P6 (Step 6). Encoded PowerShell.**

```bash
jq -r '.events[] | select(.sourcetype == "xmlwineventlog:microsoft-windows-sysmon/operational" and .EventCode == 1)
  | select((.Image | endswith("\\powershell.exe")) and (.CommandLine | test("-enc|-EncodedCommand"; "i")))
  | [._time, .host, .User, .ParentImage, .CommandLine] | join("\t")' lab04_events.json
```

Expected: `<_time> <host> <User> <ParentImage> <CommandLine>` rows. Decide for each row whether it really carries an encoded command, then decode the base64 string on macOS or Linux (or use the PowerShell line in Step 6):

```bash
echo '<base64 string>' | base64 -d | iconv -f UTF-16LE -t UTF-8; echo
```

Expected: the decoded PowerShell command as plain text. Read it; do not run it.

**P7 (Step 7). Host timeline, network pivot and DNS.** Replace `<HOST>` with the host from P4 or P6.

```bash
jq -r --arg h "<HOST>" '.events[] | select(.host == $h and (.sourcetype == "wineventlog"
    or .sourcetype == "xmlwineventlog:microsoft-windows-sysmon/operational"))
  | [._time, .sourcetype, .EventCode,
     (if .EventCode == 4624 then "logon success" elif .EventCode == 4625 then "logon failure"
      elif .EventCode == 1 then "process: \(.Image)"
      elif .EventCode == 3 then "connection: \(.DestinationIp):\(.DestinationPort)"
      else "EventCode \(.EventCode)" end)] | map(tostring) | join("\t")' lab04_events.json
jq -r --arg h "<HOST>" '.events[] | select(.host == $h) | ._time[0:13]' lab04_events.json | sort | uniq -c
```

Expected: `<_time> <sourcetype> <EventCode> <activity>` rows in time order, then `<count> <date>T<hour>` rows (the hourly profile; describe the burst in words). Take the host's address from the `SourceIp` of its Sysmon EventCode 3 events, replace `<HOST_IP>`, and follow that address everywhere it appears: as a logon source on other hosts, as a Sysmon source, and as a DNS client.

```bash
jq -r --arg ip "<HOST_IP>" '.events[] | select(.Source_Network_Address == $ip or .SourceIp == $ip or .src_ip == $ip)
  | [._time, .sourcetype, .host, (.EventCode // .action // ""), (.Account_Name[-1]? // .query // .DestinationIp // "\(.dest_ip):\(.dest_port)")]
  | map(tostring) | join("\t")' lab04_events.json
jq -r --arg ip "<HOST_IP>" '[.events[] | select(.sourcetype == "stream:dns" and .src_ip == $ip) | .query]
  | group_by(.) | map([length, .[0]]) | sort_by(-.[0]) | .[] | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<_time> <sourcetype> <host> <EventCode or firewall action> <account, DNS name or destination>` rows, then `<count> <query>` rows. For a DNS name to count as an indicator, check how many other hosts asked for it.

Then list what the firewall recorded for the address, and summarise it by destination:

```bash
jq -r --arg ip "<HOST_IP>" '.events[] | select(.sourcetype == "cisco:asa" and (.src_ip == $ip or .dest_ip == $ip))
  | [._time, .action, .src_interface, "\(.src_ip):\(.src_port)", .dest_interface, "\(.dest_ip):\(.dest_port)"]
  | map(tostring) | join("\t")' lab04_events.json
jq -r --arg ip "<HOST_IP>" '[.events[] | select(.sourcetype == "cisco:asa" and .src_ip == $ip)]
  | group_by([.dest_ip, .dest_port, .action]) | map([length, .[0].action, .[0].dest_ip, .[0].dest_port, (map(._time) | min), (map(._time) | max)])
  | sort_by(.[4]) | .[] | map(tostring) | join("\t")' lab04_events.json
```

Expected: `<_time> <action> <src_interface> <src_ip>:<src_port> <dest_interface> <dest_ip>:<dest_port>` rows, then `<count> <action> <dest_ip> <dest_port> <first> <last>` rows in time order. Compare them with the host's Sysmon EventCode 3 events and with the failed logons on the server: which firewall records describe the same connections, and what does the firewall add?

**Spreadsheet instead of jq.** Convert the pack to CSV once, then use filters and pivot tables (rows: parent and image; values: count) to repeat P1–P7. Excel can also open the JSON file directly through its Get Data (Power Query) JSON import.

```bash
jq -r '["_time","sourcetype","host","EventCode","account","Logon_Type","Source_Network_Address","User","ParentImage","Image","CommandLine","SourceIp","DestinationIp","DestinationPort","src_ip","query","action","dest_ip","dest_port"] as $h
  | $h, (.events[] | .account = (.Account_Name[-1]? // "") | [$h[] as $k | .[$k] // ""]) | @csv' lab04_events.json > lab04_events.csv
```

Expected: a CSV file with one header row and one row per event; `account` holds the last `Account_Name` value.

**Your own Splunk without BOTSv3.** Convert the pack to one JSON event per line and rename the three fields that clash with Splunk's own metadata, then upload `lab04_events.ndjson` with Settings → Add Data → Upload into a new index such as `lab04`:

```bash
jq -c '.events[] | .time = ._time | .log_source = .sourcetype | .src_host = .host
  | del(._time, .sourcetype, .host)' lab04_events.json > lab04_events.ndjson
```

In the Lab 4 searches, replace `index=botsv3` with your index, `sourcetype=` with `log_source=` and `host=` with `src_host=`. If Splunk does not take event times from the `time` field automatically, set the timestamp field in the Add Data timestamp settings. Check with Step 1 that every event arrived before you trust any count.

**Evidence-pack alert cards.** These are the cards for the triage exercise on the pack route. Each card tells you where the alert fired; finding and judging the evidence is your job.

| Card | Rule | Fired on |
|---|---|---|
| A1 — Multiple failed logons | ≥ 5 × EventCode 4625 for one account within 1 h | Host `GMB-FS-01`, one account, between 08:00 and 09:00 UTC on 15 September 2026 |
| A2 — Encoded PowerShell | Sysmon EventCode 1, `powershell.exe` with `-enc` in the command line | Host `GMB-WS-0131`, user `GMB\nkaram`, 06:31 UTC on 15 September 2026 |
| A3 — Rare process pair | Parent/child pair seen < 3 times | `agentupdater.exe` → `msiexec.exe`, seen twice, on hosts `GMB-WS-0108` and `GMB-WS-0126` |

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. Why does every Lab 4 search include `earliest=0`, and what would you see without it?
2. Why does Step 3 use `mvindex(Account_Name, -1)`? Which account would you count if you used the first value instead?
3. Your Step 3 or P3 top row: brute force or password spraying? Name the ATT&CK v19 sub-technique and give the threshold (count and window) you would set for an alert on it.
4. Step 4 counts every success, not only those after the failures. Show, with your own evidence, which successful logon followed the failures and from which address.
5. Why can Step 6's `*-enc*` wildcard return command lines that are not encoded commands? Rewrite the condition so it matches only real encoded commands.
6. Which field lets you link a workstation's Sysmon events to failed logons recorded on a server? Why does joining on `host` alone miss the link?
7. Why is a rare parent → child pair a lead and not a verdict? Give one benign and one malicious reason a pair can be rare.
8. Windows Security 4688 also records new processes. What does Sysmon EventCode 1 give you that 4688 might not, and what configuration does 4688 need before it records command lines?
9. Firewall pivot: paste the firewall records that match (a) the outbound connection of the host that ran encoded PowerShell and (b) the burst of failed logons, each as `<_time> <action> <src_ip> -> <dest_ip>:<dest_port>` (for a burst, give the count and the first and last time). What does the firewall confirm or add that the Sysmon and Windows Security events alone do not? On the tool route, an empty firewall result with its search is a valid answer.

## Deliverable checklist

Submit the **Lab 04 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used (tool route or evidence pack), and for the tool route your Splunk version and the add-on versions shown in Apps.
- H1–H6: each answer with the SPL (or jq command) that produced it and its output pasted as text.
- The decoded text of every encoded command you found, with its intent in one sentence.
- The five-line timeline for H6, with an ATT&CK v19 technique per line checked on attack.mitre.org.
- Three completed triage write-ups (A1, A2, A3), each with two pieces of evidence, a classification and a next action.
- Answers to checkpoint questions 1–9.
- Confirmation that you looked up, resolved or contacted none of the addresses or domains in the data and ran none of the decoded commands.
