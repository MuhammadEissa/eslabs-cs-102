# Lab 07 — Evidence and timeline

## Objectives

In two and a half hours you work an incident the way a first responder and an investigator do: preserve and hash evidence with a chain-of-custody record, reconstruct what the attacker did as a UTC timeline from several artefact sources, and turn the timeline into containment and eradication actions mapped to NIST SP 800-61 Rev. 3. You can stage and investigate a small simulated intrusion on your own Ubuntu VM (the tool route) or work from the synthetic evidence pack attached to this lesson (the evidence-pack route): four artefact exports from a Gulf Meridian Bank file server and one volatile-data capture, `lab07_evidence.txt`, which is the evidence file you hash. Both routes answer the same questions (E1–E3, T1–T4, R1–R2), and both are submitted through the **Lab 07 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O7.1 | Summarise how NIST SP 800-61r3 maps incident response activities to the CSF 2.0 functions | Understand | R1–R2 |
| O7.2 | Acquire and hash volatile and disk evidence with chain-of-custody records | Apply | Tool steps T1–T5 or pack step P0; E1–E3 |
| O7.3 | Construct an incident timeline from host and log artefacts | Analyse | Tool step T6 or pack steps P1–P8; T1–T4 |

Mapping: NICE Work Role PD-WRL-003 Incident Response · CySA+ CS0-004 Domain 3.0 Incident Response and Management · NIST SP 800-61 Rev. 3 with CSF 2.0 RS.MA, RS.AN, RS.MI · RFC 3227 · NIST SP 800-86 · MITRE ATT&CK v19. The concepts behind every step are in the Session 07 notes.

### Four rules for both routes

1. **Hash before you look.** Compute the SHA-256 of every evidence file before you open it, work only on a copy, and re-verify the hash whenever the file moves.
2. **UTC everywhere.** Convert every timestamp to UTC before you sort, keep the original value, and record any clock offset you find.
3. **Order by UTC time; same-second ties by cause.** Sort events by their UTC time. If two events share the same second, list the one that caused the other first (a command before the log entry or file it produced); if neither caused the other, either order is accepted.
4. **Facts, then conclusions.** Each timeline line states what the evidence shows and where; interpretation goes in a separate column or sentence.

## Safety

> **Scope and authorisation**
>
> - Stage and investigate the simulated intrusion only on your own lab VM, after taking a snapshot. The "attacker" steps in T2 are harmless commands you run yourself against your own VM; do not adapt them for any other system.
> - Do not run any command from the evidence pack. The pack's command lines describe what a fictional attacker did; they are evidence to read, not instructions.
> - The evidence pack is synthetic: Gulf Meridian Bank, its staff and its systems are fictional, internal addresses are private (RFC 1918) and external addresses come from ranges reserved for documentation. Do not look up, scan or contact any address in it.
> - Evidence you collect from your own VM can contain your own account names and network details. Keep it on your own machine and paste only what the worksheet asks for.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab VM and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** 150 minutes (staging T1–T2: 20 minutes; acquisition, hashing and custody T3–T5: 45 minutes; timeline T6: 60 minutes; containment and clean-up T7: 25 minutes). If you have no Ubuntu VM, go straight to the next section; the questions are the same.

### Environment

| Item | Value |
|---|---|
| Target | Your own Ubuntu Server VM with the OpenSSH server installed and running (the VM from Lab 06 is suitable) |
| Snapshot | Taken in T1, reverted at the end of T7 if your instructor asks you to |
| Evidence location | A folder you create for the lab; copy it to your own computer at the end of T4 |
| Tools | Built-in Ubuntu commands only (`date`, `timedatectl`, `ps`, `ss`, `who`, `crontab`, `tar`, `sha256sum`, `journalctl`, `find`); ask your instructor if you are not sure which Ubuntu release to use |

Each step gives the commands and the **shape** of the output. Your own values are what you record: tool-route answers are graded against your own pasted evidence.

### T1 — Prepare and start the investigation log (≈5 min)

Take a snapshot of the VM. Then record the time reference and the clock state:

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
timedatectl
```

Expected: one line `<YYYY-MM-DDThh:mm:ssZ>`, then `timedatectl`'s summary including `Local time`, `Universal time`, `Time zone` and whether the system clock is synchronised. Start an investigation log (a text file on your own computer) with one line per action: `<UTC time> <what you did> <why>`. Every later step adds lines to it.

### T2 — Stage the simulated intrusion (≈15 min)

You play the attacker first, then the investigator. As your normal user, create a small "finance share" with harmless files:

```bash
sudo mkdir -p /srv/lab07/finance
for i in 1 2 3; do echo "synthetic finance record $i" | sudo tee /srv/lab07/finance/q3-$i.txt > /dev/null; done
sudo chmod -R a+rX /srv/lab07
```

Create the account the "attacker" will use, and give it a password you choose for this lab only:

```bash
sudo useradd -m -s /bin/bash lab07svc
sudo passwd lab07svc
```

Fail a logon once on purpose, then log on over SSH as `lab07svc` (enter a wrong password at the first attempt, then the correct one):

```bash
ssh lab07svc@127.0.0.1
```

Inside that session, run the "attacker" steps exactly as written, then log out:

```bash
whoami; id; uname -a
tar -czf /tmp/.c.tgz -C /srv/lab07 finance
mkdir -p ~/.cache/.u
printf '#!/bin/sh\ndate -u >> "$HOME/.cache/.u/beat.log"\n' > ~/.cache/.u/u.sh
chmod +x ~/.cache/.u/u.sh
(crontab -l 2>/dev/null; echo '*/10 * * * * $HOME/.cache/.u/u.sh') | crontab -
rm /tmp/.c.tgz
exit
```

Expected: your user and group IDs and the kernel line, no other output, then the SSH session closes. The staged intrusion now has discovery, collection into an archive in a hidden temporary file, a scheduled job for persistence (a harmless script that writes the date), and deletion of the archive. Wait at least ten minutes before T6 so that the scheduled job runs at least once.

### T3 — Capture volatile evidence (≈15 min)

Now switch roles. Following the order of volatility, capture the volatile state into one text file, then hash it immediately:

```bash
mkdir -p ~/lab07-evidence && cd ~/lab07-evidence
{
  echo "Collected by: <your name>"
  echo "Collection started (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Host clock: $(date +%Y-%m-%dT%H:%M:%S%z)"
  timedatectl
  echo "=== PROCESSES ==="; ps -eo pid,ppid,user,lstart,args
  echo "=== CONNECTIONS ==="; sudo ss -tanp
  echo "=== USERS ==="; who -a
  echo "=== CRONTAB lab07svc ==="; sudo crontab -l -u lab07svc
} > volatile.txt 2>&1
sha256sum volatile.txt | tee volatile.sha256
```

Expected: no output from the capture block, then one line `<64 hex characters>  volatile.txt`. Do not open `volatile.txt` until the hash is recorded in your investigation log.

### T4 — Acquire the files as a logical backup, hash and verify (≈15 min)

Collect the evidence that lives on disk as a logical backup (NIST SP 800-86's term: files and folders, not free space), then hash it:

```bash
cd ~/lab07-evidence
sudo tar --numeric-owner -cpf logical.tar -C / srv/lab07 home/lab07svc var/spool/cron/crontabs
sha256sum logical.tar | tee logical.sha256
```

Expected: possibly a note from `tar` that it is removing the leading `/` from member names, then one line `<64 hex characters>  logical.tar`. Copy the folder to your own computer (shared folder, `scp`, or your hypervisor's file transfer), then re-verify on the copy:

```bash
sha256sum -c volatile.sha256 logical.sha256
```

Expected: `volatile.txt: OK` and `logical.tar: OK`. On macOS use `shasum -a 256 -c`; on Windows PowerShell compare the output of `Get-FileHash <file>` with the recorded value by eye, all 64 characters.

Optional (if your instructor has attached a small second virtual disk to your VM): take a bit stream image of it with `sudo dd if=<device> of=disk.img bs=4M status=progress`, then hash both the device and the image with `sudo sha256sum <device> disk.img` and confirm the two values are identical.

### T5 — Chain-of-custody record (≈15 min)

Fill one chain-of-custody record per evidence item (`volatile.txt`, `logical.tar`, and `disk.img` if you made one), using the fields in the notes (section 6): case reference, item and description, source, collected by and when (UTC), method and tool, SHA-256, storage location, and one transfer line for the copy to your computer with the hash re-verified. Expected: one completed table per item, in the format of the worksheet.

### T6 — Build the timeline (≈60 min)

Use the evidence you collected and the system's logs. Replace `<start>` with a UTC time a few minutes before you began T2, in the form `YYYY-MM-DD hh:mm`.

```bash
sudo journalctl --utc -o short-iso --since "<start>" | grep -E 'sshd|sudo|useradd|passwd|CRON|crontab'
sudo env TZ=UTC find /srv/lab07 /home/lab07svc /tmp -newermt "<start> UTC" -printf '%TY-%Tm-%TdT%TH:%TM:%TSZ %p\n' 2>/dev/null | sort
sudo cat /home/lab07svc/.bash_history
```

Expected: journal lines in the form `<timestamp with offset> <host> <program>[<pid>]: <message>` (look for failed and accepted SSH logons, account creation, crontab changes and the scheduled job running); file lines as `<UTC time> <path>`; and the attacker account's shell history, one command per line, written when the session ended. Some messages may appear under slightly different program names on your Ubuntu release; widen the `grep` if a step you know you ran is missing.

Then write the timeline: at least ten lines, in UTC, from your own failed logon to the most recent run of the scheduled job, each with its source and an ATT&CK v19 technique where one applies. Note which actions left **no** trace in the logs and how you found them instead (for example, the deleted archive).

### T7 — Contain, eradicate and clean up (≈25 min)

Write R1 (containment and eradication actions for your own staged intrusion, each tied to a timeline line). Then carry them out and record the commands in your investigation log:

```bash
sudo crontab -r -u lab07svc
sudo userdel -r lab07svc
sudo rm -rf /srv/lab07
```

Expected: possibly a note that the mail spool was not found; no other output. Confirm with `sudo crontab -l -u lab07svc` (expected: an error that the user does not exist). Finally, revert the snapshot if your instructor asks you to.

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ssh lab07svc@127.0.0.1` is refused | OpenSSH server not installed or not running | `sudo apt install openssh-server`, then retry |
| `journalctl` shows nothing for your user | Not run with `sudo`, or `<start>` is in local time | Use `sudo` and a UTC start time; check with `date -u` |
| No `CRON` lines | The job has not run yet, or cron logs under another name | Wait ten minutes; widen the `grep` to `cron` |
| `.bash_history` is empty | The session ended abnormally, or history was disabled | Record that as a finding: shell history is not reliable evidence |
| Hash check fails after copying | The file changed in transit (line endings, a text-mode transfer) | Copy again in binary mode; never open evidence in an editor before hashing |

## No tools? Use the evidence pack

The evidence pack comes from the fictional Gulf Meridian Bank's finance file server, on 22 September 2026. It has five files, attached to this lesson:

| File | What it is | Time column |
|---|---|---|
| `lab07_logon.csv` | Windows Security logon events from the file server and the bank's VPN gateway, exported from the SIEM (which received each event as it was written): `time_utc`, `host`, `event_id` (4624, 4625, 4634, 1102, or `vpn_auth` / `vpn_logout`), `logon_type`, `account`, `logon_id`, `source_ip`, `assigned_ip` (VPN only), `result` | UTC |
| `lab07_process.csv` | Process creation from the server's EDR: `time_utc`, `host`, `pid`, `ppid`, `logon_id`, `user`, `image`, `command_line` | UTC |
| `lab07_file.csv` | File events from the EDR console export: `time_local`, `host`, `pid`, `action`, `path`, `size_bytes` | **Local time (UTC+4)**, with the offset written in each value |
| `lab07_network.csv` | Network connections from the EDR: `time_utc`, `end_utc` (blank if still open at export), `host`, `pid`, `process`, `direction`, `local_ip`, `local_port`, `remote_ip`, `remote_port`, `bytes_out`, `bytes_in` | UTC |
| `lab07_evidence.txt` | The volatile-data capture a CSIRT responder took from the server later that day: header with the case reference, collector and clock readings, then process list, network connections, logged-on users and scheduled tasks | As stated in the file |

No CSV field contains a comma or a quote, so every file opens in a spreadsheet and works with `awk`. The commands below were tested with the `awk` that ships with macOS (GNU awk gives the same output) in a Bash or zsh shell; on Windows use WSL, or a spreadsheet with filters. Paste each command and its output for your answers. Replace placeholders such as `<PID>` with values you found in the previous step.

**Evidence-pack alert card.** This is where the investigation starts.

| Card | Rule | Fired on |
|---|---|---|
| L7 — Large outbound transfer | One connection sends more than 300 MB to an address outside the bank's networks | Host `GMB-FS-02`, more than 300 MB to an external address between 10:00 and 11:00 UTC on 22 September 2026 |

**P0. Hash the evidence file before anything else (E1–E2).**

```bash
sha256sum lab07_evidence.txt
cp lab07_evidence.txt lab07_evidence_work.txt
sha256sum lab07_evidence.txt lab07_evidence_work.txt
```

Expected: `<64 hex characters>  lab07_evidence.txt`, then the same value for both the original and your working copy. On macOS use `shasum -a 256`; in PowerShell, `Get-FileHash .\lab07_evidence.txt` (the hash is shown in upper case, which is the same value). Open only the working copy from now on. Hash the four CSV files too and record them as items in your chain of custody.

**P1. The alert's connection.**

```bash
awk -F, 'NR>1 && $3=="GMB-FS-02" && $6=="out" && $11+0>300000000 {print $1, $2, $4, $5, $9":"$10, $11}' lab07_network.csv
```

Expected: `<start> <end> <pid> <process> <remote address>:<port> <bytes_out>` rows. Not every large transfer leaves the bank: decide which row matches the card (external address, inside the window) and note why the others do not.

**P2. Connection → process → logon session.**

```bash
awk -F, -v pid=<PID> 'NR>1 && $3==pid {print $1, $3, $4, $5, $6, $7}' lab07_process.csv
awk -F, -v id=<LOGON_ID> 'NR>1 && $6==id {print $1, $2, $3, $4, $5, $7, $9}' lab07_logon.csv
```

Expected: `<time> <pid> <ppid> <logon_id> <user> <image>` for the process (check that its time is before the connection's start, since process IDs are reused), then `<time> <host> <event_id> <logon_type> <account> <source_ip> <result>` rows for every logon event in that session.

**P3. Session source → VPN.**

```bash
awk -F, -v ip=<SOURCE_IP> 'NR>1 && $8==ip {print $1, $2, $3, $5, $7, $8, $9}' lab07_logon.csv
awk -F, -v ext=<EXTERNAL_IP> 'NR>1 && $7==ext {print $1, $2, $3, $5, $8, $9}' lab07_logon.csv
```

Expected: the VPN event(s) that assigned the session's source address, as `<time> <host> <event_id> <account> <external address> <assigned address> <result>`; then every VPN event from that external address, as `<time> <host> <event_id> <account> <assigned address> <result>`.

**P4. Everything the session ran.**

```bash
awk -F, -v id=<LOGON_ID> 'NR>1 && $5==id {print $1, $3, $4, $8}' lab07_process.csv
awk -F, -v id=<LOGON_ID> 'NR>1 && $5==id {print $3}' lab07_process.csv > session_pids.txt
```

Expected: `<time> <pid> <ppid> <command line>` rows in time order, then a file with one process ID per line.

**P5. File events, converted to UTC.** The file export is in local time (UTC+4). Convert it once, keeping the original file unchanged:

```bash
awk -F, -v OFS=, 'NR>1 {h = substr($1,12,2) - 4; t = (h < 0) ? "CHECK-DATE " $1 : substr($1,1,11) sprintf("%02d", h) substr($1,14,6) "Z"; print t, $2, $3, $4, $5, $6}' lab07_file.csv > lab07_file_utc.csv
awk -F, 'NR==FNR {p[$1]=1; next} ($3 in p) {print $1, $3, $4, $5, $6}' session_pids.txt lab07_file_utc.csv
```

Expected: no output from the first command (it writes `lab07_file_utc.csv`; a row marked `CHECK-DATE` would need its date moved back one day by hand), then `<time UTC> <pid> <action> <path> <size_bytes>` rows for the session's processes.

**P6. Network events of the session.**

```bash
awk -F, -v ip=<SOURCE_IP> 'NR==FNR {p[$1]=1; next} FNR>1 && (($4 in p) || $9==ip) {print $1, $2, $4, $5, $6, $9":"$10, $11}' session_pids.txt lab07_network.csv
```

Expected: `<start> <end> <pid> <process> <direction> <remote address>:<port> <bytes_out>` rows: the session's own connections and any connection with the session's source address.

**P7. What ran later from a file the session created.** A file dropped during the session can be started later by something else, in another logon session. For each executable the session created (P5), search by path. The path goes in an environment variable because `awk -v` would treat the backslashes as escapes:

```bash
P='<full path from P5>' awk -F, 'NR>1 && $7==ENVIRON["P"] {print $1, $3, $4, $5, $6, $8}' lab07_process.csv
awk -F, -v pid=<PID> 'NR>1 && $4==pid {print $1, $2, $5, $9":"$10, $11}' lab07_network.csv
```

Expected: `<time> <pid> <ppid> <logon_id> <user> <command line>` rows for every process started from that path, then the network rows of any such process in the form `<start> <end> <process> <remote address>:<port> <bytes_out>`.

**P8. The volatile capture.** Read your working copy of `lab07_evidence.txt`. Record the two clock readings in its header and work out the host's clock offset from UTC (`<seconds>`, fast or slow). Then find, in its process list, connection list and scheduled tasks, anything that matches what P7 found.

**Spreadsheet instead of awk.** Import the four CSV files into one workbook. In the file sheet, add a UTC column with `=DATEVALUE(LEFT(A2,10))+TIMEVALUE(MID(A2,12,8))-4/24` (local date and time minus four hours), formatted as date and time. Then filter each sheet on the identifiers you pivot on (process ID, logon ID, address) and copy the matching rows into one timeline sheet sorted by UTC time.

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. Why do you compute the hash of an evidence file before you open it, and what could change its hash without anyone intending to tamper with it?
2. RFC 3227 says "proceed from the volatile to the less volatile". Put these in collection order and justify one choice: disk image, process list, firewall logs held centrally, network connections.
3. What is the difference between a logical backup and a bit stream image, and when does NIST SP 800-86 say you should take the image?
4. Why is a process ID on its own not a safe join key between the process and network exports? What do you add to make the join safe?
5. Which identifier links a Windows logon event to the processes started in that session, and why does it miss the process the scheduled task started?
6. The file export is in local time and the others in UTC. What happens to your timeline if you forget to convert, for one concrete event pair?
7. The attacker cleared the Security log. Why do the pack's logon events still show what happened, and what did the clearing itself leave behind?
8. In NIST SP 800-61 Rev. 3, which CSF 2.0 functions are "preparation" and which are incident response, and where do lessons learned go?

## Deliverable checklist

Submit the **Lab 07 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used, and for the tool route your Ubuntu release and the `timedatectl` output from T1.
- E1–E3: the SHA-256 values with the commands that produced them, the verification of your working copy or transferred copy, and a complete chain-of-custody record for the evidence file(s).
- T1: the pivot chain from the alert to the attacker's entry point, one line per pivot with the identifier used.
- T2: the timeline in UTC (at least 15 lines on the pack route, at least 10 on the tool route), each line with time, source, host, event and ATT&CK v19 technique where one applies.
- T3: persistence: what ran after the attacker left, how you found it, and how the volatile capture confirms it.
- T4: the time normalisation you applied (time zone conversion and clock offset), with one example.
- R1: containment and eradication actions, each tied to a timeline line. R2: your investigation mapped to CSF 2.0 functions and subcategories as NIST SP 800-61 Rev. 3 describes them.
- Answers to checkpoint questions 1–8.
- Confirmation that you ran no command from the evidence pack and contacted no address from it.
