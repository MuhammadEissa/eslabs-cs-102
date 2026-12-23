# Lab 03 — CIS baselines on Windows Server and Ubuntu

## Objectives

In two and a half hours you apply a server hardening baseline, prove each setting with command output, and then investigate drift across a server estate. Part A is where the routes differ: on the tool route you harden your own Windows Server and Ubuntu VMs; on the evidence-pack route you work from the assessment records in the pack. Part B (drift analysis) and Part C (regulatory mapping) use the evidence pack on both routes, because no learner has an eight-server bank estate at home. Tool-route learners also run a short drift drill on their own VMs. Everything is submitted through the **Lab 03 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O3.1 | Apply a CIS Benchmark baseline to Windows Server and Ubuntu hosts | Apply | Part A (Steps 1–5), A1 |
| O3.2 | Investigate configuration drift by comparing assessment output against the approved baseline | Analyse | Part B (P3–P5), Step 6, B1–B5 |
| O3.3 | Identify the endpoint-hardening requirements in CBUAE ISR and the UAE IA Standard that a baseline must evidence | Remember | Part C (P6), C1 |

The baseline is the fictional Gulf Meridian Bank's approved server baseline, `lab03_baseline.json`, attached to this lesson. Its controls are written in the bank's own words and informed by CIS Benchmark topics. Each control carries two mapping columns: `banking_mapping` (UAE IA Standard and CBUAE ISR control areas) and `healthcare_mapping` (ADHICS domains). Choose one sector and use its column: for banking, work as Gulf Meridian Bank; for healthcare, read the same estate as the fictional Al Noor Health and use the ADHICS column.

Mapping: NICE Work Role PD-WRL-007 Vulnerability Analysis · CySA+ CS0-004 Domain 2.0 Vulnerability Management · NIST CSF 2.0 PR.PS-01 · CIS Benchmarks · UAE IA Standard, CBUAE ISR, ADHICS. The concepts behind every step are in the Session 03 notes.

## Safety

> **Scope and authorisation**
>
> - Work only on your own isolated lab VMs or on the evidence pack on your own computer. Do not change or assess the configuration of an employer's, university's or anyone else's systems without written authorisation; hardening changes can break services.
> - **Take a snapshot of both VMs before Step 1.** Several settings (SSH password login, the host firewall, lockout and NTLM levels) can lock you out of a VM if applied in the wrong order. Restoring a snapshot is the fix.
> - On Ubuntu, keep your VM console (or one working SSH session) open while you change SSH and firewall settings, and test a new login before you close it.
> - The evidence pack is synthetic. Its internal addresses are private (RFC 1918) addresses; do not try to reach them.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab VMs and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** 150 minutes (Part A, Steps 1–5: 70 minutes; Step 6 drift drill: 15 minutes; Part B on the evidence pack: 45 minutes; Part C: 20 minutes). If you have no lab VMs, skip to the next section: it covers Parts A to C on the evidence pack.

### Environment

| Item | Value |
|---|---|
| Windows VM | Windows Server 2022 (evaluation edition is fine), stand-alone (not domain-joined), PowerShell run as Administrator |
| Ubuntu VM | Ubuntu Server 24.04 LTS, a user with `sudo` |
| Network | Host-only or NAT network between your own VMs; no bridging onto a work network |
| Baseline | `lab03_baseline.json` (this lesson); read it with any text editor or `jq` |
| Benchmarks (optional reading) | The CIS Benchmark PDFs for your two OS versions, from the CIS website (free PDF download); cite name, version and recommendation numbers exactly as printed |

You apply the bank's baseline, not a whole CIS Benchmark. The commands below set and check the controls in `lab03_baseline.json`. Record your actual output in the worksheet: tool-route answers are graded against your own pasted evidence. If a command prints something different on your build (a newer PowerShell module, a different Ubuntu image), use what your system prints and say so.

### Step 1 — Before-state evidence, Windows Server (≈10 min)

Open PowerShell as Administrator and run:

```powershell
New-Item -ItemType Directory -Force C:\Lab03 | Out-Null
& {
  Get-Date -Format o; hostname
  net accounts
  secedit /export /cfg C:\Lab03\secpol.inf | Out-Null
  Select-String -Path C:\Lab03\secpol.inf -Pattern 'MinimumPasswordLength|PasswordComplexity|LockoutBadCount|LmCompatibilityLevel'
  Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol
  Get-LocalUser -Name Guest | Select-Object Name, Enabled
  auditpol /get /subcategory:"Logon"
  auditpol /get /subcategory:"Process Creation"
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue | Select-Object ProcessCreationIncludeCmdLine_Enabled
  Get-NetFirewallProfile -Profile Domain | Select-Object Name, Enabled
  Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' | Select-Object UserAuthentication
  Get-WinEvent -ListLog Security | Select-Object LogName, MaximumSizeInBytes
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object InactivityTimeoutSecs
  winrm get winrm/config/service/auth
} *>&1 | Out-File -Encoding utf8 C:\Lab03\before.txt
Get-Content C:\Lab03\before.txt
```

Expected: a text file with the time, the host name and one block per check, in the forms `<setting name> <value>` and `<property> : <value>`. A property that prints empty means the value is not set, so Windows uses its default; record it as `not set`. Note each control's starting value: some defaults already meet the baseline.

### Step 2 — Before-state evidence, Ubuntu (≈10 min)

```bash
{
  date -u +%FT%TZ; hostname
  sudo sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) '
  sysctl net.ipv4.ip_forward kernel.randomize_va_space
  sudo ufw status | head -1
  systemctl is-enabled auditd; systemctl is-active auditd
  stat -c '%a %U %G' /etc/shadow
  apt-config dump | grep 'APT::Periodic::Unattended-Upgrade'
  grep -E '^\s*minlen' /etc/security/pwquality.conf
  timedatectl show -p NTPSynchronized
} 2>&1 | tee ~/lab03-before.txt
```

Expected: one line per check, such as `<keyword> <value>`, `<parameter> = <value>`, `Status: <state>`, `<state>` and `<mode> <owner> <group>`. Errors such as "No such file" or "not-found" are evidence too: they mean a package (for example `auditd` or `libpam-pwquality`) is not installed yet. Keep them.

### Step 3 — Apply the baseline, Windows Server (≈20 min)

```powershell
net accounts /minpwlen:14 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Disable-LocalUser -Name Guest
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
Set-NetFirewallProfile -Profile Domain -Enabled True
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
wevtutil sl Security /ms:201326592
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs -Value 900 -Type DWord
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
```

Two controls are set in the **Local Security Policy** console (`secpol.msc`), because no single built-in command sets them cleanly:

1. Account Policies → Password Policy → **Password must meet complexity requirements** → Enabled.
2. Local Policies → Security Options → **Network security: LAN Manager authentication level** → "Send NTLMv2 response only. Refuse LM & NTLM".

Expected: each command returns without an error (most print nothing; `net accounts` and `auditpol` print a success message). If a command fails, record the error and the control ID; that is a candidate exception, not a reason to skip the evidence.

### Step 4 — Apply the baseline, Ubuntu (≈20 min)

Before you disable SSH password logins, make sure you can log in with a key, or work on the VM console.

```bash
# SSH: a drop-in that is read first (sshd uses the first value it obtains)
sudo tee /etc/ssh/sshd_config.d/01-baseline.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 4
X11Forwarding no
EOF
sudo sshd -t && sudo systemctl restart ssh

# Kernel parameters
printf 'net.ipv4.ip_forward = 0\nkernel.randomize_va_space = 2\n' | sudo tee /etc/sysctl.d/60-baseline.conf
sudo sysctl --system >/dev/null

# Host firewall: allow SSH first, then enable
sudo ufw allow OpenSSH
sudo ufw --force enable

# Audit daemon, password quality, updates, time
sudo apt-get install -y auditd libpam-pwquality unattended-upgrades
sudo systemctl enable --now auditd
sudo sed -i -E 's/^#? *minlen *=.*/minlen = 14/' /etc/security/pwquality.conf
grep -q '^minlen' /etc/security/pwquality.conf || echo 'minlen = 14' | sudo tee -a /etc/security/pwquality.conf
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | sudo tee /etc/apt/apt.conf.d/20auto-upgrades
sudo timedatectl set-ntp true

# Shadow file permissions (640 root:shadow or stricter)
sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow
```

Expected: no errors; `sshd -t` prints nothing when the syntax is valid; `ufw` reports that the firewall is active and enabled on system start-up. Open a **new** SSH session (or log in again on the console) before you close the old one.

### Step 5 — After-state evidence and the comparison table (≈10 min)

Run Step 1 again with the output file `C:\Lab03\after.txt`, and Step 2 again with `~/lab03-after.txt`. Then build one table per platform:

| Control ID | Expected (from the baseline) | Before | After | Meets the rule? |
|---|---|---|---|---|
| `<control ID>` | `<expected>` | `<before value>` | `<after value>` | `<yes / no>` |

Expected: one row for every control of that platform in `lab03_baseline.json`. Any "no" in the After column needs a reason (an error you recorded, a setting your build does not have) and is a drift finding on your own VM.

### Step 6 — Drift drill (≈15 min)

Drift is easiest to understand when you cause it. Make one unapproved change on each VM, collect evidence again, compare, then restore.

Windows (simulates an administrator "temporarily" removing the lockout):

```powershell
net accounts /lockoutthreshold:0
# re-run the Step 1 block with the output file C:\Lab03\drill.txt, then:
Compare-Object (Get-Content C:\Lab03\after.txt) (Get-Content C:\Lab03\drill.txt)
net accounts /lockoutthreshold:5
```

Ubuntu (simulates a vendor package that drops its own SSH settings in place):

```bash
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-vendor.conf
sudo sshd -t && sudo systemctl restart ssh
# re-run the Step 2 block with tee ~/lab03-drill.txt, then:
diff ~/lab03-after.txt ~/lab03-drill.txt
sudo rm /etc/ssh/sshd_config.d/00-vendor.conf && sudo systemctl restart ssh
```

Expected: `Compare-Object` prints lines marked `<=` (only in the first file) and `=>` (only in the second); `diff` prints `<` and `>` lines. Besides the timestamp lines, exactly one setting per platform should differ. Note **why** the Ubuntu change wins even though your own drop-in still says `no`: answer it in checkpoint 3.

Then do Part B and Part C with the evidence pack (P3–P6 in the next section).

## No tools? Use the evidence pack

The pack has two files, both attached to this lesson:

- `lab03_baseline.json`: the bank's approved baseline (`baseline_id`, `approved`, `owner`), its exception register (`exceptions`: `id`, `host`, `control`, `reason`, `status`, `approved_by`, `expires`) and its `controls` (`id`, `platform`, `title`, `check`, `expected`, `rule`, `severity`, `topic`, `banking_mapping`, `healthcare_mapping`). The `rule` field states the expected value in a form a script can test: `eq` (equal to `value`), `min` and `max` (at least or at most `value`), `range` (between `min` and `max`), `oneOf` (one of the listed values) and `modeAtMost` (a Linux permission mode with no bit set that `value` does not set).
- `lab03_assessment.json`: one scripted assessment run (`assessment_date`) over eight servers. Each host has `host`, `platform`, `ip`, `role`, `assessed_at` and `results`, one per control of its platform: `control`, `actual` (the parsed value, or null), `evidence` (the line the check printed) and, when the check failed, `error`.

**The assessment rule.** Use it exactly; your answers are marked against it.

1. A result **meets the rule** when its `actual` value satisfies the control's `rule`. Types matter: `false` is not `"False"`.
2. A result that does not meet the rule is **drift**, unless the exception register holds an exception for that host and that control whose status is `approved` and which expires on or after the assessment date. Then it is **compliant by exception**. An exception that has expired, or that is still `requested`, does not count.
3. A result whose `actual` is null is **not evidenced**: neither compliant nor drift. List it separately; it needs a working check.
4. **Compliance** for a host = (results that meet the rule + results compliant by exception) ÷ (controls for that host's platform), as a percentage rounded to the nearest whole percent. Drift and not evidenced both count against it.
5. A control is **systemic** when it is drift on every assessed host of its platform.

Use **jq** (free, for Windows, macOS and Linux, from https://jqlang.org) or a spreadsheet. The commands were written for jq 1.7 in a Bash or zsh shell; in Windows PowerShell, put the filter in a file and run `jq -r -f filter.jq <file>`. Paste each command and its output into the worksheet.

**P0. Check the files.**

```bash
jq '.synthetic, (.controls | length), (.exceptions | length)' lab03_baseline.json
jq '.synthetic, .assessment_date, (.hosts | length)' lab03_assessment.json
```

Expected: `true`, `<control count>`, `<exception count>`, then `true`, `"<date>"`, `<host count>`.

**P1. The baseline.**

```bash
jq -r '.controls[] | [.id, .platform, .severity, .title, .expected] | @tsv' lab03_baseline.json
```

Expected: `<control ID> <platform> <severity> <title> <expected>` rows.

**P2 (Part A, pack route). One host's evidence.** List the hosts, pick one Windows and one Ubuntu host, and print each one's evidence:

```bash
jq -r '.hosts[] | [.host, .platform, .role, .assessed_at] | @tsv' lab03_assessment.json
jq -r --arg h "<HOST>" '.hosts[] | select(.host == $h) | .results[]
  | [.control, (.actual | tostring), (.evidence // ("(no output: " + .error + ")"))] | @tsv' lab03_assessment.json
```

Expected: `<host> <platform> <role> <assessed_at>` rows, then `<control ID> <actual> <evidence line>` rows for the host you chose. For A1, build the Step 5 table for your two hosts with the Before column replaced by the evidence line, and add the command you would run on that host to check each control (from the `check` field and the notes).

**P3 (Part B). Compare every result with its rule.** This helper does the mechanical comparison; the classification is your job.

```bash
jq -r --slurpfile b lab03_baseline.json '
  ($b[0].controls | map({(.id): .}) | add) as $c
  | .hosts[] | .host as $h | .results[]
  | $c[.control].rule as $r | .actual as $a
  | (if $a == null then "NO VALUE"
     elif $r.op == "eq" then (if $a == $r.value then "meets" else "FAILS" end)
     elif $r.op == "min" then (if $a >= $r.value then "meets" else "FAILS" end)
     elif $r.op == "max" then (if $a <= $r.value then "meets" else "FAILS" end)
     elif $r.op == "range" then (if $a >= $r.min and $a <= $r.max then "meets" else "FAILS" end)
     elif $r.op == "oneOf" then (if any($r.value[]; . == $a) then "meets" else "FAILS" end)
     else "CHECK BY HAND" end) as $v
  | [$h, .control, $c[.control].severity, $v, ($a | tostring), $c[.control].expected] | @tsv' lab03_assessment.json > lab03_compare.tsv
grep -v 'meets' lab03_compare.tsv
```

Expected: `<host> <control ID> <severity> <FAILS | NO VALUE | CHECK BY HAND> <actual> <expected>` rows, for every result that does not plainly meet its rule. For each `CHECK BY HAND` row, compare the permission modes bit by bit (notes, section 4). Then apply rules 2 to 4 of the assessment rule to every remaining row.

**P4 (Part B). The exception register and the assessment date.**

```bash
jq -r '.exceptions[] | [.id, .host, .control, .status, (.expires // "-"), .reason] | @tsv' lab03_baseline.json
jq -r '.assessment_date' lab03_assessment.json
```

Expected: `<exception ID> <host> <control ID> <status> <expires> <reason>` rows, then `<date>`. Decide for each exception whether it makes its result compliant by exception under rule 2, and say why.

**P5 (Part B). Patterns and counts.**

```bash
jq -r '.hosts[] | .platform' lab03_assessment.json | sort | uniq -c
awk -F'\t' '$4 == "FAILS" { print $2 }' lab03_compare.tsv | sort | uniq -c | sort -rn
```

Expected: `<count> <platform>` rows (hosts per platform), then `<count> <control ID>` rows, most frequent first. A control that fails on as many hosts as its platform has is a candidate for systemic drift (rule 5); confirm that none of those failures is excused by an exception.

**P6 (Part C). The mapping columns.**

```bash
jq -r '.controls[] | [.id, .severity, .banking_mapping, .healthcare_mapping] | @tsv' lab03_baseline.json
```

Expected: `<control ID> <severity> <banking mapping> <healthcare mapping>` rows. Use the column for the sector you chose.

**Spreadsheet instead of jq.** Excel can open each JSON file through Get Data → From File → From JSON (Power Query); expand `controls`, `exceptions` and `hosts` → `results` into tables, then join results to controls on the control ID with a lookup and add a column with your verdict. Or run P3 once and open `lab03_compare.tsv` in any spreadsheet.

**Part B questions (both routes, on the evidence pack).**

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| B1 | For every host in the assessment, list its drift (control IDs), its results compliant by exception, its not-evidenced results, and its compliance percentage under the assessment rule. | P3–P4 | O3.2 | 20 |
| B2 | For each exception in the register, state whether it makes its result compliant by exception on the assessment date, and why. | P4 | O3.2 | 10 |
| B3 | Which controls are systemic drift? For each, give the most likely root cause and the one change that would fix it on every host. | P5 | O3.2 | 10 |
| B4 | List the five drift findings you would fix first, in order, and justify the order with severity, the host's role and its exposure. | B1 | O3.2 | 10 |
| B5 | Describe your drift detection method: the command or comparison that found the drift, with its output. Tool route: your Step 6 drill (the change, the comparison output and how you restored the baseline). Evidence pack: your P3 and P5 commands, and how you classified the `CHECK BY HAND` and `NO VALUE` rows. | Step 6 or P3–P5 | O3.2 | 15 |

**Part C question.**

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| C1 | Choose five drift findings from B1. For each, give the control, the mapping from your sector's column, and the evidence an examiner would expect to see once it is fixed. Then name the five kinds of evidence a baseline programme must be able to show (notes, section 8). | P6 | O3.3 | 10 |

**Part A question.**

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| A1 | Tool route: your Step 5 tables for both VMs (every baseline control, before and after, with the command output). Evidence pack: the P2 tables for one Windows and one Ubuntu host, with the check command for each control. In both routes, name one control where the configured value and the effective value can differ, and how you checked the effective value. | Steps 1–5 or P2 | O3.1 | 25 |

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. What is the difference between a benchmark and a baseline? Why does the bank's baseline not copy a CIS Benchmark word for word?
2. Why does the baseline say "5 or fewer, but not 0" for the account lockout threshold, rather than simply "5 or fewer"?
3. In the Step 6 drill (or, on the pack route, in the notes' description of `sshd` drop-ins), why does a setting in `00-vendor.conf` beat the same setting in `01-baseline.conf`? Which command shows the value the SSH server actually uses?
4. Explain why a `/etc/shadow` mode of 600 meets "640 or more restrictive" while 644 and 660 do not.
5. An exception's status is `approved` but its expiry date has passed. What is the result, and who should act?
6. Why is "not evidenced" kept separate from drift? What would you do about it?
7. One control drifts on every host of a platform. What does that tell you that a single-host drift does not, and why does it matter for servers built next month?
8. Which Windows setting from this baseline must be enabled before the Session 04 process hunts can see command lines in event 4688?

## Deliverable checklist

Submit the **Lab 03 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used for Part A, and on the tool route the Windows Server and Ubuntu versions (`winver` or `Get-ComputerInfo`, and `lsb_release -a`).
- A1: the comparison tables with command output pasted as text.
- B1–B5: each answer with the command or comparison that produced it and its output.
- C1: the five mapped findings and the five kinds of evidence, using your sector's mapping column (banking or ADHICS).
- Answers to checkpoint questions 1–8.
- Confirmation that you changed and assessed only your own lab VMs and restored your snapshots or the baseline after the drill.
