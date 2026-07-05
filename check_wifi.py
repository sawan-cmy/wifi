from argparse import Namespace
import logging

import wifi


def args(**overrides):
    values = {
        "interface": "wlan0mon",
        "bssid": "",
        "allow_any": False,
        "timeout": 60,
        "output": "",
        "log": "",
    }
    values.update(overrides)
    return Namespace(**values)


def exits(message_part, **overrides):
    try:
        wifi.validate_args(args(**overrides))
    except SystemExit as exc:
        assert message_part in str(exc)
    else:
        raise AssertionError("expected validation failure")


valid = args(bssid="AA:BB:CC:DD:EE:FF")
wifi.validate_args(valid)
assert valid.bssid == "aa:bb:cc:dd:ee:ff"

wifi.validate_args(args(allow_any=True))
exits("Refusing broad capture")
exits("Invalid --bssid", bssid="not-a-mac")
exits("Invalid --timeout", bssid="AA:BB:CC:DD:EE:FF", timeout=0)

handler = wifi.PacketHandler(
    target_bssid="",
    target_ssid="",
    on_complete=lambda session: None,
    logger=logging.getLogger("check_wifi"),
    stats=wifi.CaptureStats(),
)
handler._sessions[("ap", "client")] = wifi.HandshakeSession("ap", "client", "", last_seen=0)
handler._prune_sessions(wifi.SESSION_TTL_SECONDS + 1)
assert handler._sessions == {}

print("check_wifi: ok")