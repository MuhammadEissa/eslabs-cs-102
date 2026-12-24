# How this course works

## Welcome

Cybersecurity 102 — Intermediate Cyber Defence Practitioner is a 40-hour, hands-on intermediate course. It is on demand and self-paced: you study the notes and do the labs in your own time, and every lesson has a video. Only the Session 10 capstone is scheduled: it is a team simulation, and your instructor sets the date. Each session combines concept notes, a real-world case study and a lab, and about 55% of the time is lab work. This lesson explains how the course works on the academy. Read it before Session 1.

## How the course is organised

The course has 12 modules, shown in this order:

- **Start here** — this lesson and the pre-test, in two parts: **Pre-test — part 1** and **Pre-test — part 2**.
- **Session 01** to **Session 09** — one module per session. Each module holds:
    - **Session NN notes** — the reading for the session: objectives, numbered sections, a case study, key terms, a summary and references.
    - **Lab NN** — the lab instructions, with the lab's evidence-pack files to download under the lesson.
    - **Session NN quiz** — 5 questions on the session.
    - **Lab NN deliverable** — the practical where you submit your lab answers. Lab 02 is a practice lab and has no deliverable.
- **Session 10** — the capstone: **Session 10 notes: capstone briefing**, the **Capstone — incident simulation** lesson and the **Capstone report** practical.
- **Final exam** — the rules for the final exam and its two parts.

Work through the modules in this order, at your own pace. Allow about 4 hours for each session: the notes with their case study, the lab and the quiz. Lab time varies from 1 to 3.5 hours by session. Session 10 is almost entirely the capstone simulation: when you have finished Session 09, ask for a date under **Lesson questions** on the Capstone lesson, and your instructor puts you in a team.

## Your lab environment and the two routes

You need a laptop with 16 GB RAM, 100 GB free disk space and virtualisation enabled in BIOS/UEFI, so that you can run lab virtual machines (VMs). Each lab tells you which VMs or tools it uses; ask your instructor if you are not sure which version to use.

Every graded lab has two routes, and you can complete it either way:

- **The tool route** uses real tools on your own isolated VMs or on the course's lab environment: for example Splunk, Zeek and Wireshark, a Sigma rule converter, a vulnerability scanner, or ATT&CK Navigator. Tool-route answers are judged against your own evidence: the searches, commands and output you paste, not a fixed answer.
- **The evidence pack** uses synthetic files attached to the lab lesson, from the fictional Gulf Meridian Bank (or, if you choose the healthcare sector, Al Noor Health). You analyse them with jq, command-line tools or a spreadsheet, as each lab explains. Evidence-pack answers are judged against the pack.

Each lab's evidence pack is an independent synthetic scenario at the same fictional bank: host addresses and external addresses are not consistent between packs, so do not link incidents across labs.

Labs 08 and 09 use one evidence pack for both routes; the difference is the tool you analyse it with. In the capstone, your instructor releases the evidence during the scheduled simulation.

## Lab safety and the law

- Work only on your own isolated lab VMs and the files provided in the course.
- Never scan, probe, test or log in to any system you do not own. Unauthorised access to systems is a crime under UAE Federal Decree-Law No. 34 of 2021.
- Never look up, resolve or browse to an address or domain from the evidence, never run a command or file you find in it, and never upload course files or confidential data to online services or AI assistants.
- The evidence packs are synthetic, and the organisations and people in them are fictional.

## How you are assessed

Your course grade combines four parts:

| Component | Weight | What it is |
| --- | --- | --- |
| Post-test (final exam) | 10% | 40 questions in two parts, closed-book, first attempt at each part |
| Session quizzes | 15% | 9 quizzes of 5 questions, one per session 01–09, open-book |
| Lab deliverables | 40% | 8 graded lab deliverables (Labs 01 and 03–09), marked by your instructor |
| Capstone | 35% | Team simulation, CISO panel and your individual Capstone report |

To pass the course you need **at least 70% overall and at least 70% on the capstone**. The academy does not calculate this weighted result: your instructor calculates and confirms it from your quiz scores, lab marks, capstone mark and your first attempt at each final-exam part.

The academy issues your ESLabs Academy certificate of completion when you have completed every lesson, passed every quiz (the pre-test parts, the session quizzes and the final-exam parts, each at its pass mark) and had every practical (the 8 lab deliverables and the Capstone report) reviewed by your instructor with a score of at least 70%.

### The pre-test

- The pre-test has 40 questions in two parts of 20, on the same blueprint as the final exam but with different questions.
- Each part has a pass mark of 1%, so any attempt completes it: it records your starting point, it is not graded, and it does not count towards your course grade.
- Take it before you start Session 1, closed-book, so that it measures what you know now. Comparing it with your final exam shows your progress.

### Quizzes

- Each session quiz has 5 multiple-choice questions and a pass mark of 80%. Take it when you have finished the session's notes and lab, open-book, before you start the next session.
- The academy shuffles the order of the questions and of the answer options for every attempt, so your options may appear in a different order from another learner's.
- Each question has an explanation you can read after you submit. Use it to review.

### Lab deliverables and the Capstone report

- Each lab ends with a deliverable checklist. Submit your answers in the **Lab NN deliverable** practical for that session; submit your capstone report in the **Capstone report** practical.
- Practical submissions are text only. Copy the worksheet template from the practical, fill it in, and paste searches, commands and their output as text. You cannot attach screenshots or images, so describe anything you cannot paste.
- Each worksheet asks which route you used. Keep the searches or commands with every answer: a correct value without the working that produced it earns half the points.
- Never paste passwords, keys or other secrets from your own systems.
- The practical page shows the evaluation criteria and points your instructor uses.

### Final exam

- The final exam is the post-test, in the separate **Final exam** module at the end of the course: 40 questions in two parts of 20, **Final exam — part 1** and **Final exam — part 2**, each with a pass mark of 70%.
- **Only your first attempt at each part counts** towards your course grade. The academy lets you retake a part and shows the explanations after each attempt, so later attempts are for review only.
- Read the **Final exam: rules and readiness** lesson before you start.

## CySA+ and this course

The course uses CompTIA CySA+ CS0-004 as its reference blueprint and covers its four domains: Security Operations, Vulnerability Management, Incident Response and Management, and Reporting and Communication. It is not CySA+ exam preparation: it builds the hands-on base that makes CySA+ a natural next step. The certificate of completion is an ESLabs Academy certificate, not a CompTIA certification. Check the [CompTIA CySA+ page](https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/) for the current exam before you book.

## Getting help

- Ask questions in the discussion area of a lesson.
- Your instructor reviews every lab deliverable and the Capstone report, and gives feedback on each.
- If a lab step does not work, note the exact error message and ask your instructor. Do not weaken a security control to make a step work.
