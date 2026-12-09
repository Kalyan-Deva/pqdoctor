# Security policy

pqdoctor is a security tool. It sends hand-made TLS, QUIC, DTLS and SSH handshakes to servers and reads their
replies, so people depend on its parsing, on its handling of keys and certificates, and on the verdict it reports.
A bug in any of these can matter, and private reports are very welcome.

## Reporting a vulnerability

Please **don't open a public issue, discussion or pull request** for a vulnerability.

Report it privately through GitHub. On this repository, go to **Security → Advisories → Report a vulnerability**
(GitHub's private vulnerability reporting). Only the maintainers can see the report.

Helpful to include:

- the pqdoctor version (`pqdoctor --version`) and how you installed it (npm, apt, or built from source);
- the operating system and architecture;
- the command you ran and what happened, with the smallest input that shows it (a server config, a captured
  reply, a file);
- what you think the impact is.

Please leave out real hostnames, keys or captured traffic that belong to someone else, unless they are needed to show
the problem.

## In scope

- The `pqdoctor` command and library in this repository, at the latest release and on `main`.
- Parsing of anything a remote server sends (handshake replies, certificates, alerts, DNS answers): crashes, hangs,
  runaway memory, or wrong results from crafted input.
- A wrong verdict that a server can cause on purpose, for example being reported as post-quantum when it isn't.
- Handling of local files that pqdoctor reads or writes (configs, history, reports), including what
  `pqdoctor fix --write` and `--apply` change on disk.
- `pqdoctor devices` scanning outside the ranges it was given, or outside private ranges without `--allow-public`.
- The release packages on npm and apt.pqdoctor.com, where the problem is in code from this repository or in
  how we package it.

## Out of scope

- Findings about third-party servers that pqdoctor reports on. Those belong to the server's owner.
- Vulnerabilities in dependencies that pqdoctor doesn't expose. Please report those upstream, though we'd still
  like to hear about ones that affect pqdoctor.
- Running pqdoctor against systems you don't own or aren't authorised to test.
- Denial of service that needs the attacker to already control the machine pqdoctor runs on.
- Commands in the released binaries whose source isn't in this repository (see the README). Report those the same
  way and say which command; they're handled privately.

## What to expect

These are goals, not promises; this is a small project.

| Step | Goal |
|---|---|
| Acknowledge your report | within 3 working days |
| First assessment (confirmed or not, rough severity) | within 10 working days |
| Fix or mitigation for a confirmed, serious issue | within 30 days; we'll tell you if it will take longer |
| Public advisory | after a fixed release is out, coordinated with you |

We'll keep you updated in the advisory thread and credit you in the advisory if you'd like (tell us the name to use).
We won't share any of your details without asking.

## Supported versions

Only the latest release gets security fixes. Please upgrade before reporting, if you can.

| Version | Supported |
|---|---|
| latest release | yes |
| older releases | no |

## Safe harbour

We won't pursue or support legal action against you for your research if you act in good faith: you test only
systems you own or are allowed to test, you avoid privacy violations and disruption, and you give us reasonable
time to fix the issue before telling anyone else.
