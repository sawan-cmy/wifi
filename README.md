# Company Wi-Fi Handshake Capture Tool

This project is a defensive Wi-Fi assessment helper. It passively captures WPA/WPA2 4-way handshake packets from an approved wireless access point so the security team can verify whether company Wi-Fi configuration and password policy are strong enough.

## What To Tell A Senior

We are not trying to pull passwords from the air. A WPA/WPA2 handshake does not reveal the Wi-Fi password directly. It only gives us material that can be used in an authorized audit to check whether a weak passphrase might be guessable offline.

The main security goal is to confirm that company Wi-Fi uses strong configuration:

- Approved company BSSID is tested, not random nearby networks.
- WPS is disabled.
- WPA2/WPA3 settings are correct.
- The passphrase is long and not guessable.
- Captured PCAP files are protected because they contain sensitive network metadata.

## Authorization Rule

Run this only on company-owned networks or networks where written permission exists. Do not capture traffic from neighboring, public, employee-home, or third-party Wi-Fi networks.

The tool now requires `--bssid` by default. Broad capture requires the explicit `--allow-any` flag and should only be used when the assessment scope allows it.

## Safe Example

```bash
sudo python wifi.py -i wlan0mon -b AA:BB:CC:DD:EE:FF -s CompanyWiFi -o ./captures -t 120
```

Use the BSSID from the approved access point inventory or from a controlled discovery step.

## Broad Capture Example

```bash
sudo python wifi.py -i wlan0mon --allow-any -o ./captures -t 120
```

Use this only when your senior or security lead explicitly approves broad wireless monitoring for the test area.

## What This Tool Does Not Do

- It does not recover Wi-Fi passwords.
- It does not crack captured handshakes.
- It does not disconnect clients.
- It does not attack networks.

## Handling Output Files

Treat `.pcap` and log files as sensitive. They may include BSSID, client MAC addresses, SSID names, timestamps, and handshake packets. Keep them in a restricted folder, share them only with authorized reviewers, and delete them when the assessment retention period ends.

## Current Improvement List

See `security_best_practices_report.md` for the full review. The highest priority items are scope control, output protection, stronger handshake validation, and limits for stale partial sessions.
## Quick Check

Run the small assert-based check before demoing changes:

```bash
python check_wifi.py
```