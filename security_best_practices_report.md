# Security Best Practices Report

Review date: 2026-07-05

Scope reviewed: `wifi.py`, a Python/Scapy command-line tool for passive WPA/WPA2 handshake capture. No web framework is present, and the installed security-guidance bundle does not include a plain Python CLI reference, so this review applies general secure-coding and defensive wireless-assessment practices.

## Current Code Status

Since this report was first written, the code has been improved to require `--bssid` unless `--allow-any` is explicit, validate BSSID/timeout/output/log inputs, best-effort restrict output/log file permissions, prune stale partial sessions, cap active sessions, and handle bad interface errors cleanly. Remaining higher-value work is stronger EAPOL replay-counter validation and tighter packet filtering.
## Executive Summary

The tool is small and compiles successfully, but it needs stronger guardrails before company use. The most important risks are accidental out-of-scope capture, weak protection of captured PCAP/log files, unreliable handshake-completion logic, and unbounded in-memory session tracking on busy or hostile wireless traffic.

For a company vulnerability-assessment workflow, make the tool explicit about authorization and target scope, protect capture artifacts as sensitive data, validate user input, and add bounded session handling plus tests.

## Critical Findings

### C-1: The default behavior can capture out-of-scope networks

Impact: The tool can accidentally capture handshake material and device identifiers from networks or clients outside the company's authorization scope.

Evidence:

- `wifi.py:530-535` makes `--bssid` optional and defaults to "any".
- `wifi.py:537-540` says `--ssid` is only an informational label.
- `wifi.py:242-243` filters only by BSSID when a BSSID is supplied.
- `wifi.py:262` stores the user-provided SSID label without proving that packets belong to that SSID.

Recommendation:

Require a specific `--bssid` by default, or require an explicit `--allow-any` flag for broad capture. If SSID targeting is supported, learn SSID-to-BSSID mapping from beacon/probe traffic and filter by verified BSSID, not by a label supplied on the command line. Add a short authorization/scope warning at startup and document that the tool is only for company-owned or explicitly approved networks.

## High Findings

### H-1: Captured PCAPs and logs are written without restrictive permissions

Evidence:

- `wifi.py:95` creates a log file through `logging.FileHandler` with default OS permissions.
- `wifi.py:479` writes captured handshake packets with `wrpcap`.

Why this matters:

PCAPs can contain handshake material, SSIDs, BSSIDs, and client MAC addresses. Logs also include SSIDs and device identifiers. On shared systems, default permissions may expose company network metadata to unintended users.

Recommendation:

Create output directories with restrictive permissions where supported, for example `0700`, and capture/log files with `0600`. Store artifacts under a predictable `captures/` directory unless the operator explicitly overrides it. Consider a `--redact` option for logs that masks client MAC addresses.

### H-2: Handshake completion can be a false positive

Evidence:

- `wifi.py:112` stores only message numbers in `messages_seen`.
- `wifi.py:119` treats a session as complete when message numbers 1 through 4 have been seen.
- `wifi.py:267-268` appends packets and message numbers without tying them to replay counters, key data, nonces, or a strict time window.
- `wifi.py:273-278` immediately treats that state as a complete handshake.

Why this matters:

On noisy wireless networks, retransmissions or packets from different attempts can be mixed into one apparent session. That can produce invalid captures and misleading assessment results.

Recommendation:

Track EAPOL replay counters, sender direction, nonce presence, and a short session time window. Expire old partial sessions. Add unit tests with crafted Scapy packets for valid handshakes, duplicate frames, mixed replay counters, and out-of-order packets.

## Medium Findings

### M-1: Session tracking is unbounded and can grow under load

Evidence:

- `wifi.py:215` keeps all partial sessions in `_sessions`.
- `wifi.py:258-264` creates a new session for each BSSID/client pair.
- `wifi.py:268` appends packets to each session.
- There is no maximum session count, packet count, or expiry path for stale partial sessions.

Why this matters:

A busy or intentionally noisy environment can cause memory growth and degrade the tool during an assessment.

Recommendation:

Add a session TTL, maximum number of active sessions, maximum packets per session, and periodic cleanup. Log when sessions are dropped due to limits.

### M-2: CLI input is not validated enough for safe operation

Evidence:

- `wifi.py:524-559` defines `--interface`, `--bssid`, `--ssid`, `--timeout`, `--output`, and `--log` without strong validation.
- `wifi.py:584-586` creates the output directory directly from user input.

Why this matters:

Typos can silently produce bad captures, broad captures, or unexpected file writes. This matters more because operators often run packet capture tools with elevated privileges.

Recommendation:

Validate BSSID format, timeout range, and output path type. Reject negative or very large timeouts unless explicitly allowed. Fail early when the output path exists but is not a directory. Print a clear warning when running without a BSSID.

### M-3: The sniffer processes more traffic than necessary

Evidence:

- `wifi.py:438-443` calls `sniff` without a Scapy `lfilter` or capture filter.
- `wifi.py:232-239` processes auth/association frames even though only EAPOL frames are needed for handshake capture.

Why this matters:

Data minimization is a security control. Processing less traffic reduces accidental collection of network metadata and improves performance.

Recommendation:

Use an `lfilter` that only passes EAPOL frames and the minimum management frames required for verified SSID/BSSID mapping. Keep `store=False`, which is already correctly set at `wifi.py:441`.

## Low Findings

### L-1: Project hygiene makes the tool harder to review and reproduce

Evidence:

- The workspace contains `venv/` and `.venv/` directories.
- There is no `requirements.txt`, lock file, README, or `.gitignore` in the project root.

Recommendation:

Add a `.gitignore` that excludes virtual environments and capture artifacts. Add pinned dependencies, for example Scapy and Rich versions, in `requirements.txt`. Add a README that states prerequisites, authorization rules, supported OS expectations, and where sensitive artifacts are stored.

### L-2: The source file contains mojibake in comments and UI strings

Evidence:

- Many decorative comments and Rich strings display as mojibake, for example around `wifi.py:103`, `wifi.py:433`, and `wifi.py:480`.

Recommendation:

Save the file consistently as UTF-8 or replace decorative Unicode with ASCII. This is not a security flaw, but it makes review and maintenance harder.

## Beginner-Friendly Next Steps

1. First fix scope control: require `--bssid` or add an explicit `--allow-any` flag.
2. Then protect artifacts: create capture and log files with restrictive permissions and document retention.
3. Add input validation for BSSID, timeout, output path, and log path.
4. Add stale-session cleanup and a maximum number of active sessions.
5. Add a `requirements.txt`, `.gitignore`, and README.
6. Add tests for EAPOL message parsing and session completion.

## Verification Performed

- `.\venv\Scripts\python.exe -m py_compile wifi.py` completed successfully.
- `.\venv\Scripts\python.exe -m pip freeze` shows `scapy==2.7.0` and `rich==14.3.3`.
