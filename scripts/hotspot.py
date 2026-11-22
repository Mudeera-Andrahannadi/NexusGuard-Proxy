"""Show IPv4 TCP/UDP metadata seen in both directions on a Windows hotspot."""
import argparse
from collections import OrderedDict, deque
from datetime import datetime, timezone
from ipaddress import IPv4Interface
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time

if __package__:
    from .site_names import observed_site
else:
    from site_names import observed_site

OUTPUT = Path(__file__).resolve().parents[1] / "data" / "hotspot.json"
MAX_FLOWS = 1000


def observe(packet, interface, flows):
    """Classify one IPv4 packet and update its device/destination traffic counters.

    The input is the raw packet, hotspot IPv4 interface, and ordered flow history.
    The packet's addresses, TCP/UDP ports, declared IP length, and protocol update
    byte and packet totals in the outbound or inbound direction. Returns an outbound
    flow key for domain lookup and scan detection, or None for inbound/unrelated packets.
    """
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return
    header = (packet[0] & 15) * 4
    if header < 20 or len(packet) < header + 4 or int.from_bytes(packet[6:8], "big") & 8191:
        return
    protocol = {6: "TCP", 17: "UDP"}.get(packet[9])
    source = IPv4Interface(socket.inet_ntoa(packet[12:16])).ip
    destination = IPv4Interface(socket.inet_ntoa(packet[16:20])).ip
    source_is_client = source in interface.network and source != interface.ip
    destination_is_client = destination in interface.network and destination != interface.ip
    if not protocol or source_is_client == destination_is_client:
        return
    source_port = int.from_bytes(packet[header:header + 2], "big")
    destination_port = int.from_bytes(packet[header + 2:header + 4], "big")
    total_bytes = int.from_bytes(packet[2:4], "big")
    client = source if source_is_client else destination
    remote = destination if source_is_client else source
    remote_port = destination_port if source_is_client else source_port
    direction = "outbound" if source_is_client else "inbound"
    key = (str(client), str(remote), remote_port, protocol)
    now = datetime.now(timezone.utc).isoformat()
    flow = flows.setdefault(key, {
        "client": str(client), "destination": str(remote), "port": remote_port,
        "protocol": protocol, "firstSeen": now, "lastSeen": now,
        "outboundBytes": 0, "inboundBytes": 0,
        "outboundPackets": 0, "inboundPackets": 0,
    })
    flow[direction + "Bytes"] += total_bytes
    flow[direction + "Packets"] += 1
    flow["lastSeen"] = now
    flows.move_to_end(key)
    if len(flows) > MAX_FLOWS:
        flows.popitem(last=False)
    return key if source_is_client else None


def detect_ports(key, recent, alerts, now):
    """Record a TCP destination port and raise a short-lived port-scan alert if needed.

    The flow key supplies a client IP, remote IP, remote port, and protocol. The
    ordered recent-port map is pruned to a ten-second window and the alert map stores
    client IPs with their monotonic expiry times.
    """
    client, dest, port, protocol = key
    if protocol != "TCP":
        return
    pair = (client, dest)
    ports = recent.setdefault(pair, OrderedDict())
    recent.move_to_end(pair)
    while ports and next(iter(ports.values())) <= now - 10:
        ports.popitem(last=False)
    ports[port] = now
    ports.move_to_end(port)
    if len(ports) >= 20:
        alerts[client] = now + 60
        alerts.move_to_end(client)
        ports.popitem(last=False)
    if len(recent) > 2000:
        recent.popitem(last=False)
    if len(alerts) > 200:
        alerts.popitem(last=False)


def poll_devices(interface, state):
    """Refresh connected hotspot device metadata every ten seconds.

    The interface supplies the gateway IP to the PowerShell helper. Its JSON result
    contains device names, MAC addresses, and current IP addresses, stored in state.
    A failed query marks the device list unavailable instead of stopping packet capture.
    """
    script = Path(__file__).with_name("hotspot-clients.ps1")
    while True:
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                 str(script), str(interface.ip)], capture_output=True, timeout=15, check=True)
            devices = json.loads(result.stdout.decode("utf-8-sig"))
            state["devices"] = devices if isinstance(devices, list) else None
        except (OSError, ValueError, subprocess.SubprocessError):
            state["devices"] = None
        time.sleep(10)


def main():
    """Parse the hotspot subnet, restore its history, and capture packets continuously.

    Reads the configured IPv4 interface and prior JSON snapshot, then writes updated
    device, domain, alert, and per-destination traffic data to data/hotspot.json.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface", type=IPv4Interface, help="hotspot IPv4/prefix")
    interface = parser.parse_args().interface
    if interface.network.prefixlen == 32:
        parser.error("Include the hotspot subnet prefix, for example /24.")
    flows = OrderedDict()
    try:
        previous = json.loads(OUTPUT.read_text(encoding="utf-8"))
        same_interface = previous.get("interface") == str(interface)
        history = previous.get("sites", []) if same_interface else []
        saved_flows = previous.get("flows", []) if same_interface else []
        for saved in saved_flows[-MAX_FLOWS:]:
            if isinstance(saved, dict) and all(field in saved for field in
                    ("client", "destination", "port", "protocol", "firstSeen", "lastSeen",
                     "outboundBytes", "inboundBytes", "outboundPackets", "inboundPackets")):
                key = (saved["client"], saved["destination"], saved["port"], saved["protocol"])
                flows[key] = saved
        if same_interface and not saved_flows:
            for row in previous.get("rows", []):
                if len(row) != 5:
                    continue
                client, destination, port, protocol, packets = row
                key = (client, destination, port, protocol)
                flows[key] = {
                    "client": client, "destination": destination, "port": port,
                    "protocol": protocol, "firstSeen": previous.get("updated"),
                    "lastSeen": previous.get("updated"), "outboundBytes": 0,
                    "inboundBytes": 0, "outboundPackets": packets,
                    "inboundPackets": 0, "legacyCounts": True,
                }
    except (OSError, ValueError):
        history = []
    sites = deque(reversed(history[:500]), maxlen=500)
    device_state = {"devices": None}
    recent_ports = OrderedDict()
    alerts = OrderedDict()
    OUTPUT.parent.mkdir(exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP) as capture:
        while True:
            try:
                capture.bind((str(interface.ip), 0))
                break
            except OSError as error:
                if getattr(error, "winerror", None) != 10049:
                    raise
                time.sleep(5)  # Hotspot may be enabled after dashboard startup.
        capture.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        capture.settimeout(1)
        threading.Thread(target=poll_devices, args=(interface, device_state), daemon=True).start()
        last = 0
        while True:
            if time.monotonic() - last >= 1:
                snapshot = {"updated": datetime.now(timezone.utc).isoformat(),
                            "interface": str(interface), "devices": device_state["devices"],
                            "sites": list(reversed(sites)),
                            "alerts": [ip for ip, until in alerts.items() if until > time.monotonic()],
                            "flows": list(flows.values())}
                temp = OUTPUT.with_suffix(".tmp")
                temp.write_text(json.dumps(snapshot), encoding="utf-8")
                try:
                    os.replace(temp, OUTPUT)
                except PermissionError:
                    pass  # Dashboard may briefly hold the previous snapshot open on Windows.
                last = time.monotonic()
            try:
                packet = capture.recv(65535)
                key = observe(packet, interface, flows)
                if key:
                    client, dest, port, protocol = key
                    source, name = observed_site(packet, port, protocol)
                    if name:
                        sites.append([client, name, source, dest, datetime.now(timezone.utc).isoformat()])
                    detect_ports(key, recent_ports, alerts, time.monotonic())
            except socket.timeout:
                continue


if __name__ == "__main__":
    main()
