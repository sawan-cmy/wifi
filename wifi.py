"""
wifi.py - WPA/WPA2 4-Way Handshake Capture Tool
=================================================
A professional-grade passive handshake capture utility built on Scapy.

Usage
-----
    sudo python wifi.py -i wlan0mon -b AA:BB:CC:DD:EE:FF -s MyNetwork

Requirements
------------
    pip install scapy rich

Author  : Security Research Team
Version : 2.0.0
License : MIT
"""

from __future__ import annotations

import argparse
import datetime
import logging
import re
import signal
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Set

try:
    from scapy.all import (
        EAPOL,
        Dot11,
        Dot11AssoReq,
        Dot11Auth,
        sniff,
        wrpcap,
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

# Constants

__version__  = "2.0.0"
__author__   = "Security Research Team"
__tool_name__= "WiFi Handshake Capture"

BANNER = """
WiFi Handshake Capture Tool v{version}
Authorized company Wi-Fi assessment only.
"""

EAPOL_COMPLETE_SET: frozenset[int] = frozenset({1, 2, 3, 4})
BSSID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
MAX_TIMEOUT_SECONDS = 3600
SESSION_TTL_SECONDS = 30
MAX_ACTIVE_SESSIONS = 256

# Logging


def chmod_private(path: Path, mode: int) -> None:
    # ponytail: chmod is best-effort on Windows; use ACLs if this becomes a Windows hardening tool.
    try:
        path.chmod(mode)
    except OSError:
        pass

def setup_logging(log_file: Optional[str] = None, verbose: bool = False) -> logging.Logger:
    """Configure structured logging to console and optional file."""
    logger = logging.getLogger("wifi_capture")
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    fmt = logging.Formatter(
        "[%(asctime)s] %(levelname)-8s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG if verbose else logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
        chmod_private(Path(log_file), 0o600)

    return logger


# Data Models

@dataclass
class HandshakeSession:
    """Tracks the state of a single WPA 4-way handshake session."""

    bssid: str
    client: str
    ssid: str
    messages_seen: Set[int] = field(default_factory=set)
    packets: list = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def is_complete(self) -> bool:
        return EAPOL_COMPLETE_SET.issubset(self.messages_seen)

    @property
    def progress_str(self) -> str:
        return "".join(
            f"[M{i}]" if i in self.messages_seen else f"[  ]"
            for i in range(1, 5)
        )

    @property
    def session_key(self) -> tuple[str, str]:
        return (self.bssid.lower(), self.client.lower())

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen


@dataclass
class CaptureStats:
    """Aggregated statistics for the capture session."""

    total_packets: int = 0
    eapol_packets: int = 0
    auth_packets: int = 0
    assoc_packets: int = 0
    partial_handshakes: int = 0
    complete_handshakes: int = 0
    start_time: float = field(default_factory=time.time)

    @property
    def elapsed(self) -> float:
        return time.time() - self.start_time

    @property
    def pps(self) -> float:
        elapsed = self.elapsed
        return self.total_packets / elapsed if elapsed > 0 else 0.0


# EAPOL Parsing

def get_eapol_message_number(packet) -> Optional[int]:
    """
    Parse the Key Info field from an EAPOL-Key frame to determine
    which message in the 4-way handshake (1-4) this packet belongs to.

    Key Info bit layout (RFC 3748 / IEEE 802.11i):
        Bit 6  = Install
        Bit 7  = Key ACK
        Bit 8  = Key MIC
        Bit 9  = Secure
    """
    if not packet.haslayer(EAPOL):
        return None

    raw = bytes(packet[EAPOL])
    if len(raw) < 7:
        return None

    key_info = (raw[5] << 8) | raw[6]
    key_ack  = bool(key_info & 0x0080)
    key_mic  = bool(key_info & 0x0100)
    secure   = bool(key_info & 0x0200)
    install  = bool(key_info & 0x0040)

    if     key_ack and not key_mic:               return 1  # ANonce from AP
    if     key_mic and not key_ack and not secure: return 2  # SNonce + MIC from client
    if     key_ack and key_mic and secure:         return 3  # GTK from AP
    if     key_mic and not key_ack and secure:     return 4  # Final ACK from client
    return None


# Packet Handler

class PacketHandler:
    """
    Stateful packet processor that tracks 4-way handshake sessions
    and fires a callback when a complete handshake is detected.
    """

    def __init__(
        self,
        target_bssid: str,
        target_ssid: str,
        on_complete: Callable[[HandshakeSession], None],
        logger: logging.Logger,
        stats: CaptureStats,
        console: Optional["Console"] = None,
    ):
        self.target_bssid  = target_bssid.lower() if target_bssid else None
        self.target_ssid   = target_ssid
        self.on_complete   = on_complete
        self.logger        = logger
        self.stats         = stats
        self.console       = console
        self._sessions: dict[tuple, HandshakeSession] = {}
        self._lock         = threading.Lock()

    def __call__(self, pkt) -> None:
        self.stats.total_packets += 1

        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt[Dot11]
        bssid  = dot11.addr3
        src    = dot11.addr2
        dst    = dot11.addr1

        if not bssid:
            return

        if pkt.haslayer(Dot11Auth):
            self.stats.auth_packets += 1
            self.logger.debug("AUTH frame  BSSID=%-18s SRC=%s", bssid, src)

        if pkt.haslayer(Dot11AssoReq):
            self.stats.assoc_packets += 1
            self.logger.debug("ASSOC frame BSSID=%-18s SRC=%s", bssid, src)

        if self.target_bssid and bssid.lower() != self.target_bssid:
            return

        if not pkt.haslayer(EAPOL):
            return

        self.stats.eapol_packets += 1
        msg_num = get_eapol_message_number(pkt)
        if msg_num is None:
            return

        client = (dst if msg_num in (1, 3) else src) or "ff:ff:ff:ff:ff:ff"
        key = (bssid.lower(), client.lower())
        now = time.time()
        complete_session = None

        with self._lock:
            self._prune_sessions(now)
            if key not in self._sessions:
                if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
                    oldest_key = min(self._sessions, key=lambda k: self._sessions[k].last_seen)
                    del self._sessions[oldest_key]
                self._sessions[key] = HandshakeSession(
                    bssid=bssid,
                    client=client,
                    ssid=self.target_ssid,
                )
                self.stats.partial_handshakes += 1

            session = self._sessions[key]
            if msg_num not in session.messages_seen:
                session.packets.append(pkt)
            session.messages_seen.add(msg_num)
            session.last_seen = now
            if session.is_complete:
                self.stats.complete_handshakes += 1
                complete_session = self._sessions.pop(key)

        self._log_eapol(session, msg_num)
        if complete_session:
            self.on_complete(complete_session)

    def _prune_sessions(self, now: float) -> None:
        # ponytail: TTL/cap prevents memory growth; replay-counter validation is the next upgrade.
        stale_keys = [
            key for key, session in self._sessions.items()
            if now - session.last_seen > SESSION_TTL_SECONDS
        ]
        for key in stale_keys:
            del self._sessions[key]

    def _log_eapol(self, session: HandshakeSession, msg_num: int) -> None:
        self.logger.info(
            "EAPOL M%d  BSSID=%-18s  Client=%-18s  Progress=%s",
            msg_num, session.bssid, session.client, session.progress_str,
        )


# Output / Reporting

class Reporter:
    """Handles all user-facing output, using Rich when available."""

    def __init__(self, console: Optional["Console"], logger: logging.Logger):
        self.console = console
        self.logger  = logger

    def print_banner(self) -> None:
        banner = BANNER.format(version=__version__)
        if self.console:
            self.console.print(
                Panel(banner, style="bold cyan", border_style="bright_blue"),
                justify="center",
            )
        else:
            print(banner)

    def print_config(self, bssid: str, ssid: str, interface: str, timeout: int, output_file: Optional[str]) -> None:
        if self.console:
            t = Table(title="Capture Configuration", box=box.ROUNDED, border_style="bright_blue")
            t.add_column("Parameter", style="cyan", no_wrap=True)
            t.add_column("Value",     style="green")
            t.add_row("Interface",   interface)
            t.add_row("Target BSSID", bssid or "[dim]any[/]")
            t.add_row("Target SSID",  ssid  or "[dim]any[/]")
            t.add_row("Timeout",      f"{timeout}s")
            t.add_row("PCAP Output",  output_file or "[dim]none[/]")
            self.console.print(t)
            self.console.print()
        else:
            print(f"  Interface : {interface}")
            print(f"  BSSID     : {bssid or 'any'}")
            print(f"  SSID      : {ssid  or 'any'}")
            print(f"  Timeout   : {timeout}s")
            print(f"  Output    : {output_file or 'none'}")
            print()

    def print_success(self, session: HandshakeSession) -> None:
        msg = (
            f"\n[+] WPA 4-Way Handshake Captured!\n"
            f"    SSID   : {session.ssid or '(unknown)'}\n"
            f"    BSSID  : {session.bssid}\n"
            f"    Client : {session.client}\n"
            f"    Time   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"    Duration: {session.duration:.2f}s\n"
        )
        if self.console:
            self.console.print(Panel(msg, title="SUCCESS", style="bold green", border_style="bright_green"))
        else:
            print(msg)
        self.logger.info(
            "COMPLETE  SSID=%s BSSID=%s Client=%s",
            session.ssid, session.bssid, session.client,
        )

    def print_stats(self, stats: CaptureStats) -> None:
        if self.console:
            t = Table(title="Capture Summary", box=box.SIMPLE_HEAVY, border_style="bright_blue")
            t.add_column("Metric",  style="cyan")
            t.add_column("Value",   style="white", justify="right")
            t.add_row("Elapsed",            f"{stats.elapsed:.1f}s")
            t.add_row("Total Packets",      str(stats.total_packets))
            t.add_row("Packets / sec",      f"{stats.pps:.1f}")
            t.add_row("EAPOL Frames",       str(stats.eapol_packets))
            t.add_row("Auth Frames",        str(stats.auth_packets))
            t.add_row("Assoc Frames",       str(stats.assoc_packets))
            t.add_row("Partial Handshakes", str(stats.partial_handshakes))
            t.add_row("Complete Handshakes",str(stats.complete_handshakes))
            self.console.print(t)
        else:
            print(f"\n--- Summary ---")
            print(f"  Elapsed          : {stats.elapsed:.1f}s")
            print(f"  Total Packets    : {stats.total_packets}")
            print(f"  EAPOL Frames     : {stats.eapol_packets}")
            print(f"  Auth Frames      : {stats.auth_packets}")
            print(f"  Assoc Frames     : {stats.assoc_packets}")
            print(f"  Partial/Complete : {stats.partial_handshakes}/{stats.complete_handshakes}")


# Core Capture

class HandshakeCapture:
    """
    Orchestrates packet capture, session management, PCAP saving,
    and graceful shutdown.
    """

    def __init__(
        self,
        interface:  str,
        bssid:      str        = "",
        ssid:       str        = "",
        timeout:    int        = 60,
        output:     str        = "",
        log_file:   str        = "",
        verbose:    bool       = False,
        stop_on_first: bool    = True,
    ):
        self.interface     = interface
        self.bssid         = bssid
        self.ssid          = ssid
        self.timeout       = timeout
        self.output        = output
        self.stop_on_first = stop_on_first

        self.logger  = setup_logging(log_file or None, verbose)
        self.console = Console() if RICH_AVAILABLE else None
        self.stats   = CaptureStats()
        self.reporter= Reporter(self.console, self.logger)

        self._stop_event    = threading.Event()
        self._captured: list[HandshakeSession] = []

    # Public API

    def run(self) -> int:
        """
        Start the capture.  Returns the number of complete handshakes found.
        """
        if not SCAPY_AVAILABLE:
            self._fatal("Scapy is not installed.  Run:  pip install scapy")

        self.reporter.print_banner()
        self.reporter.print_config(
            self.bssid, self.ssid, self.interface, self.timeout, self.output
        )

        # Register SIGINT / SIGTERM for graceful shutdown
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, self._handle_signal)
            except (OSError, ValueError):
                pass  # Windows may not support all signals

        handler = PacketHandler(
            target_bssid=self.bssid,
            target_ssid =self.ssid,
            on_complete =self._on_complete,
            logger      =self.logger,
            stats       =self.stats,
            console     =self.console,
        )

        if self.console:
            self.console.rule("[bold cyan]Listening...[/]")
        else:
            print("[*] Listening for packets...")

        try:
            sniff(
                iface       = self.interface,
                prn         = handler,
                store       = False,
                timeout     = self.timeout,
                stop_filter = lambda _: self._stop_event.is_set(),
            )
        except PermissionError:
            self._fatal("Permission denied - run as root / administrator.")
        except (OSError, ValueError) as exc:
            self._fatal(f"Cannot open interface '{self.interface}': {exc}")

        self.reporter.print_stats(self.stats)

        if self._captured:
            self.logger.info("Capture complete. %d handshake(s) found.", len(self._captured))
        else:
            self.logger.warning("No complete handshake captured within %ds.", self.timeout)
            if self.console:
                self.console.print("[bold yellow][-] Timeout reached - no complete handshake captured.[/]")
            else:
                print("[-] Timeout reached - no complete handshake.")

        return len(self._captured)

    # Internal helpers

    def _on_complete(self, session: HandshakeSession) -> None:
        self._captured.append(session)
        self.reporter.print_success(session)
        self._save_pcap(session)
        if self.stop_on_first:
            self._stop_event.set()

    def _save_pcap(self, session: HandshakeSession) -> None:
        if not self.output:
            return
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = session.bssid.replace(":", "")
        path = Path(self.output) / f"handshake_{safe}_{ts}.pcap"
        try:
            wrpcap(str(path), session.packets)
            chmod_private(path, 0o600)
            self.logger.info("PCAP saved -> %s", path)
            if self.console:
                self.console.print(f"[green]  [*] PCAP saved -> {path}[/]")
        except Exception as exc:
            self.logger.error("Failed to save PCAP: %s", exc)

    def _handle_signal(self, signum, frame) -> None:
        self.logger.info("Signal %d received - shutting down...", signum)
        self._stop_event.set()

    @staticmethod
    def _fatal(message: str) -> None:
        logging.getLogger("wifi_capture").critical(message)
        sys.exit(1)


# CLI / Entry Point

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog        = "wifi.py",
        description = f"{__tool_name__} v{__version__} - Passively capture WPA/WPA2 4-way handshakes.",
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = """
Examples
--------
  # Monitor any AP on wlan0mon, stop after 120 s. Requires explicit broad-capture approval.
  sudo python wifi.py -i wlan0mon --allow-any -t 120

  # Capture handshake for a specific AP and save the PCAP
  sudo python wifi.py -i wlan0mon -b AA:BB:CC:DD:EE:FF -s HomeNetwork -o ./captures/

  # Verbose logging to file
  sudo python wifi.py -i wlan0mon --verbose --log wifi.log

Prerequisites
-------------
  Your adapter must be in monitor mode, e.g.:
    sudo ip link set wlan0 down
    sudo iw dev wlan0 set type monitor
    sudo ip link set wlan0 up
        """,
    )

    parser.add_argument(
        "-i", "--interface",
        required=True,
        metavar="IFACE",
        help="Wireless interface in monitor mode (e.g. wlan0mon).",
    )
    parser.add_argument(
        "-b", "--bssid",
        default="",
        metavar="MAC",
        help="Target AP BSSID e.g. AA:BB:CC:DD:EE:FF (required unless --allow-any is used).",
    )
    parser.add_argument(
        "--allow-any",
        action="store_true",
        help="Allow broad capture without --bssid. Use only with written authorization.",
    )
    parser.add_argument(
        "-s", "--ssid",
        default="",
        metavar="NAME",
        help="Target SSID (informational label only).",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=60,
        metavar="SEC",
        help="Capture timeout in seconds (default: 60).",
    )
    parser.add_argument(
        "-o", "--output",
        default="",
        metavar="DIR",
        help="Directory to save captured PCAP files.",
    )
    parser.add_argument(
        "--log",
        default="",
        metavar="FILE",
        help="Write structured logs to this file.",
    )
    parser.add_argument(
        "--no-stop",
        action="store_true",
        help="Continue capturing after the first complete handshake.",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable DEBUG-level logging.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return parser.parse_args()




def validate_args(args: argparse.Namespace) -> None:
    if args.bssid:
        args.bssid = args.bssid.lower()
        if not BSSID_RE.fullmatch(args.bssid):
            raise SystemExit("Invalid --bssid. Expected format AA:BB:CC:DD:EE:FF.")
    elif not args.allow_any:
        raise SystemExit(
            "Refusing broad capture: provide --bssid for the approved company AP, "
            "or pass --allow-any only when broad capture is explicitly authorized."
        )

    if args.timeout <= 0 or args.timeout > MAX_TIMEOUT_SECONDS:
        raise SystemExit(f"Invalid --timeout. Use 1..{MAX_TIMEOUT_SECONDS} seconds.")

    if args.output:
        out_dir = Path(args.output)
        if out_dir.exists() and not out_dir.is_dir():
            raise SystemExit("Invalid --output. Path exists but is not a directory.")

    if args.log:
        log_path = Path(args.log)
        if log_path.exists() and log_path.is_dir():
            raise SystemExit("Invalid --log. Path exists but is a directory.")
        if not log_path.parent.exists():
            raise SystemExit("Invalid --log. Parent directory does not exist.")

def main() -> int:
    args = parse_args()
    validate_args(args)

    # Validate output directory
    if args.output:
        out_dir = Path(args.output)
        out_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(out_dir, 0o700)

    capture = HandshakeCapture(
        interface     = args.interface,
        bssid         = args.bssid,
        ssid          = args.ssid,
        timeout       = args.timeout,
        output        = args.output,
        log_file      = args.log,
        verbose       = args.verbose,
        stop_on_first = not args.no_stop,
    )

    return capture.run()


if __name__ == "__main__":
    sys.exit(main())
