"""PacketScope: local, header-focused Wireshark capture analysis."""

from __future__ import annotations

import datetime as dt
import asyncio
import hashlib
import uuid
import ipaddress
import io
import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "model" / "traffic_classifier.joblib"
MODEL_INFO_PATH = ROOT / "model" / "model_metrics.json"
MAX_CAPTURE_BYTES = 25 * 1024 * 1024
MAX_CAPTURE_PACKETS = 200_000
MAX_LIVE_CAPTURE_PACKETS = 25_000
MAX_LIVE_CAPTURE_SECONDS = 15
MODEL_THRESHOLD = 0.5

# UNSW-NB15 service vocabulary, keyed by commonly assigned TCP/UDP ports.
SERVICE_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3", 123: "ntp",
    143: "imap", 443: "ssl", 587: "smtp", 993: "ssl", 995: "ssl",
    161: "snmp", 194: "irc", 389: "ldap", 445: "smb", 465: "ssl",
    3306: "mysql", 5432: "postgresql", 8080: "http",
}

app = FastAPI(
    title="PacketScope Network Traffic Lab",
    description="Local packet capture analysis with protocol explanations and a benchmark-trained flow classifier.",
    version="3.1.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8080", "http://localhost:8080"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@lru_cache(maxsize=1)
def _load_model():
    if not MODEL_PATH.exists():
        return None
    import joblib

    return joblib.load(MODEL_PATH)


def _model_metadata() -> dict[str, Any]:
    if not MODEL_INFO_PATH.exists():
        return {"available": False, "name": "Flow classifier", "message": "Train the model using train_model.py."}
    try:
        data = json.loads(MODEL_INFO_PATH.read_text(encoding="utf-8"))
        data["available"] = MODEL_PATH.exists()
        return data
    except (OSError, json.JSONDecodeError):
        return {"available": MODEL_PATH.exists(), "name": "Flow classifier"}


@app.get("/", tags=["Project"])
async def root():
    return {
        "name": "PacketScope Network Traffic Lab",
        "description": "Wireshark PCAP analysis and benchmark-trained network-flow classification",
        "status": "OPERATIONAL",
        "version": "3.1.0",
        "model_available": MODEL_PATH.exists(),
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


@app.get("/api/v1/model/status", tags=["Machine learning"])
async def model_status():
    metadata = _model_metadata()
    metadata["available"] = metadata.get("available", False) and _load_model() is not None
    return metadata


class TelemetryInput(BaseModel):
    node_id: str = Field(min_length=1, max_length=120)
    metric_value: float = Field(ge=0, le=5000)
    attributes: dict[str, Any] = Field(default_factory=dict)


class LiveCaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=512)
    duration_seconds: int = Field(default=10, ge=3, le=MAX_LIVE_CAPTURE_SECONDS)


AUDIT_LOGS: list[dict[str, Any]] = []


@app.get("/api/v1/telemetry/stats", tags=["Telemetry"])
async def telemetry_stats():
    return {"domain": "Local Wireshark capture analysis", "active_streams": 0, "avg_latency_ms": 0, "system_health": "OPERATIONAL"}


@app.post("/api/v1/telemetry/ingest", status_code=201, tags=["Demo telemetry"])
async def ingest_telemetry(payload: TelemetryInput):
    # Kept for the restored dashboard's standalone demo control; capture ML is separate.
    risk = round(min(payload.metric_value / 150.0, 0.99), 3)
    threshold = payload.attributes.get("sensitivity_threshold", 0.75)
    try:
        threshold = min(max(float(threshold), 0.1), 0.99)
    except (TypeError, ValueError):
        threshold = 0.75
    is_anomaly = risk >= threshold
    event_id = f"EVT-{uuid.uuid4().hex[:10].upper()}"
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
    action = "Review traffic indicators and validate in Wireshark" if is_anomaly else "Continue monitoring and compare with baseline"
    digest = hashlib.sha256(f"{event_id}:{payload.node_id}:{payload.metric_value}:{risk}:{timestamp}".encode()).hexdigest()[:16]
    record = {"event_id": event_id, "ps_id": "PacketScope", "node_id": payload.node_id, "metric_value": payload.metric_value, "risk_score": risk, "is_anomaly": is_anomaly, "confidence": round(min(0.99, 0.55 + abs(risk - 0.5) * 0.7), 3), "scoring_mode": "single_metric_demo", "recommended_action": action, "sha256_hash": digest, "timestamp": timestamp}
    AUDIT_LOGS.append(record)
    del AUDIT_LOGS[:-100]
    return record


@app.get("/api/v1/audit/logs", tags=["Audit"])
async def audit_logs():
    return {"total_records": len(AUDIT_LOGS), "records": AUDIT_LOGS[-20:]}


def _analyze_pcap(data: bytes) -> dict[str, Any]:
    """Extract protocol, bidirectional-flow and timeline metadata from a capture."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.utils import PcapReader
    except ImportError as exc:
        raise RuntimeError("Install project dependencies with: pip install -r requirements.txt") from exc

    protocols: dict[str, int] = {}
    applications: dict[str, int] = {}
    directed_flows: dict[tuple, dict[str, Any]] = {}
    bidirectional: dict[tuple, dict[str, Any]] = {}
    scan_ports: dict[tuple, set[int]] = {}
    syn_bursts: dict[tuple, int] = {}
    windows_raw: list[tuple[float, int, bool]] = []
    hosts: set[str] = set()
    packet_count = total_bytes = 0
    first_ts = last_ts = None

    reader = PcapReader(io.BytesIO(data))
    try:
        for packet in reader:
            packet_count += 1
            if packet_count > MAX_CAPTURE_PACKETS:
                raise ValueError(f"Capture exceeds the {MAX_CAPTURE_PACKETS:,}-packet analysis limit")
            packet_bytes = int(getattr(packet, "wirelen", len(packet)))
            total_bytes += packet_bytes
            ip_layer = packet.getlayer(IP)
            if ip_layer is None:
                ip_layer = packet.getlayer(IPv6)
            if ip_layer is None:
                protocols["Other"] = protocols.get("Other", 0) + 1
                continue

            timestamp = float(packet.time)
            first_ts = timestamp if first_ts is None else min(first_ts, timestamp)
            last_ts = timestamp if last_ts is None else max(last_ts, timestamp)
            source, destination = str(ip_layer.src), str(ip_layer.dst)
            hosts.update((source, destination))
            ttl = int(getattr(ip_layer, "ttl", getattr(ip_layer, "hlim", 0)) or 0)

            transport = None
            if packet.haslayer(TCP):
                proto, transport = "TCP", packet.getlayer(TCP)
                flags = int(transport.flags)
                sport, dport = int(transport.sport), int(transport.dport)
                is_syn = bool(flags & 0x02 and not flags & 0x10)
                if is_syn:
                    scan_ports.setdefault((source, destination), set()).add(dport)
                    syn_bursts[(source, destination, dport, int(timestamp // 10))] = syn_bursts.get((source, destination, dport, int(timestamp // 10)), 0) + 1
            elif packet.haslayer(UDP):
                proto, transport = "UDP", packet.getlayer(UDP)
                flags, is_syn = 0, False
                sport, dport = int(transport.sport), int(transport.dport)
            elif packet.haslayer(ICMP):
                proto, flags, is_syn, sport, dport = "ICMP", 0, False, None, None
            else:
                proto, flags, is_syn, sport, dport = ("IPv6" if packet.haslayer(IPv6) else "Other IP"), 0, False, None, None

            protocols[proto] = protocols.get(proto, 0) + 1
            service = SERVICE_PORTS.get(dport) or SERVICE_PORTS.get(sport)
            if service:
                applications[service] = applications.get(service, 0) + 1

            dkey = (source, destination, sport, dport, proto)
            directed = directed_flows.setdefault(dkey, {
                "source": source, "destination": destination, "source_port": sport,
                "destination_port": dport, "protocol": proto, "packets": 0,
                "bytes": 0, "syn_packets": 0, "first_seen": timestamp, "last_seen": timestamp,
            })
            directed["packets"] += 1
            directed["bytes"] += packet_bytes
            directed["syn_packets"] += int(is_syn)
            directed["first_seen"] = min(directed["first_seen"], timestamp)
            directed["last_seen"] = max(directed["last_seen"], timestamp)

            # Use the first observed packet direction as the source direction, as flow exporters do.
            left, right = (source, sport), (destination, dport)
            pair = (min(left, right), max(left, right), proto)
            flow = bidirectional.get(pair)
            if flow is None:
                flow = bidirectional[pair] = {
                    "source": source, "destination": destination, "source_port": sport,
                    "destination_port": dport, "protocol": proto, "service": service or "-",
                    "spkts": 0, "dpkts": 0, "sbytes": 0, "dbytes": 0,
                    "src_ttls": [], "dst_ttls": [], "syn": 0, "synack": 0,
                    "ack": 0, "fin": 0, "rst": 0, "first_seen": timestamp, "last_seen": timestamp,
                }
            forward = source == flow["source"] and sport == flow["source_port"]
            direction = "s" if forward else "d"
            flow[f"{direction}pkts"] += 1
            flow[f"{direction}bytes"] += packet_bytes
            flow[f"{'src' if forward else 'dst'}_ttls"].append(ttl)
            flow["first_seen"] = min(flow["first_seen"], timestamp)
            flow["last_seen"] = max(flow["last_seen"], timestamp)
            if proto == "TCP":
                flow["syn"] += int(bool(flags & 0x02 and not flags & 0x10))
                flow["synack"] += int(bool(flags & 0x02 and flags & 0x10))
                flow["ack"] += int(bool(flags & 0x10))
                flow["fin"] += int(bool(flags & 0x01))
                flow["rst"] += int(bool(flags & 0x04))
            windows_raw.append((timestamp, packet_bytes, is_syn))
    finally:
        reader.close()

    if not packet_count:
        raise ValueError("No packets were found in this capture")

    duration = max(0.0, (last_ts or 0) - (first_ts or 0))
    bucket_width = max(10.0, duration / 120.0)
    windows: dict[int, dict[str, int]] = {}
    for timestamp, packet_bytes, is_syn in windows_raw:
        bucket = int(max(0.0, timestamp - (first_ts or timestamp)) // bucket_width)
        item = windows.setdefault(bucket, {"packets": 0, "bytes": 0, "syn_packets": 0})
        item["packets"] += 1
        item["bytes"] += packet_bytes
        item["syn_packets"] += int(is_syn)
    timeline = []
    for bucket, item in sorted(windows.items()):
        rate = item["packets"] / bucket_width
        timeline.append({
            "window": bucket + 1, "start_offset_seconds": round(bucket * bucket_width, 2),
            **item, "packets_per_second": round(rate, 2),
            "risk_score": round(max(min(rate / 100, 1) * .65, min(item["syn_packets"] / 100, 1) * .8), 3),
        })

    # Keep the 10-second timeline above for stable heuristic thresholds. Build a
    # separate, denser chart timeline (up to about 50 bins) for short captures.
    chart_bucket_width = max(0.25, duration / 50.0)
    chart_bucket_count = max(1, math.ceil(duration / chart_bucket_width))
    chart_windows = {index: {"packets": 0, "bytes": 0, "syn_packets": 0} for index in range(chart_bucket_count)}
    for timestamp, packet_bytes, is_syn in windows_raw:
        offset = max(0.0, timestamp - (first_ts or timestamp))
        bucket = min(chart_bucket_count - 1, int(offset // chart_bucket_width))
        item = chart_windows[bucket]
        item["packets"] += 1
        item["bytes"] += packet_bytes
        item["syn_packets"] += int(is_syn)
    chart_timeline = []
    for bucket, item in chart_windows.items():
        rate = item["packets"] / chart_bucket_width
        chart_timeline.append({
            "window": bucket + 1, "start_offset_seconds": round(bucket * chart_bucket_width, 3),
            **item, "packets_per_second": round(rate, 2),
            "risk_score": round(max(min(rate / 100, 1) * .65, min(item["syn_packets"] / 100, 1) * .8), 3),
        })

    model_flows: list[dict[str, Any]] = []
    for flow in bidirectional.values():
        flow_duration = max(0.000001, flow["last_seen"] - flow["first_seen"])
        packets = flow["spkts"] + flow["dpkts"]
        flow["dur"] = flow_duration
        flow["proto"] = flow["protocol"].lower()
        flow["state"] = "FIN" if flow["fin"] else "RST" if flow["rst"] else "CON" if flow["synack"] or flow["dpkts"] else "REQ" if flow["syn"] else "INT"
        flow["rate"] = packets / flow_duration
        source_ttls, destination_ttls = flow["src_ttls"], flow["dst_ttls"]
        flow["sttl"] = sum(source_ttls) / max(1, len(source_ttls))
        flow["dttl"] = sum(destination_ttls) / max(1, len(destination_ttls))
        flow["sload"] = flow["sbytes"] / flow_duration
        flow["dload"] = flow["dbytes"] / flow_duration
        model_flows.append(flow)

    # Predict only when a locally trained classifier is available.
    ml_result: dict[str, Any] = {"available": False, "message": "Train the flow classifier to enable ML scores."}
    model = _load_model()
    if model is not None and model_flows:
        import pandas as pd

        feature_names = _model_metadata().get("feature_names", [])
        if feature_names:
            eligible_flows = []
            for flow in model_flows:
                try:
                    source_ip = ipaddress.ip_address(flow["source"])
                    destination_ip = ipaddress.ip_address(flow["destination"])
                    local_only = source_ip.is_loopback or destination_ip.is_loopback or source_ip == destination_ip
                except ValueError:
                    local_only = flow["source"] == flow["destination"]
                if not local_only:
                    eligible_flows.append(flow)

            threshold = float(_model_metadata().get("threshold", MODEL_THRESHOLD))
            if not eligible_flows:
                ml_result = {
                    "available": True, "model_name": _model_metadata().get("model_name", "PacketScope Flow Classifier"),
                    "threshold": threshold, "flow_count": len(model_flows), "scored_flows": 0,
                    "excluded_flows": len(model_flows), "flagged_flows": 0,
                    "classification": "No eligible inter-host flows to score",
                    "top_predictions": [],
                }
            else:
                frame = pd.DataFrame([{name: flow.get(name, "-") for name in feature_names} for flow in eligible_flows], columns=feature_names)
                probabilities = model.predict_proba(frame)[:, list(model.classes_).index(1)]
                for flow, probability in zip(eligible_flows, probabilities):
                    flow["attack_probability"] = float(probability)
                flagged = [flow for flow in eligible_flows if flow["attack_probability"] >= threshold]
                ordered = sorted(eligible_flows, key=lambda item: item["attack_probability"], reverse=True)
                ml_result = {
                    "available": True, "model_name": _model_metadata().get("model_name", "PacketScope Flow Classifier"),
                    "threshold": threshold, "flow_count": len(model_flows), "scored_flows": len(eligible_flows),
                    "excluded_flows": len(model_flows) - len(eligible_flows),
                    "flagged_flows": len(flagged), "mean_attack_probability": round(sum(f["attack_probability"] for f in eligible_flows) / len(eligible_flows), 4),
                    "max_attack_probability": round(ordered[0]["attack_probability"], 4),
                    "classification": "Review flagged flows" if flagged else "No flow exceeded the review threshold",
                    "top_predictions": [{"source": f["source"], "destination": f["destination"], "source_port": f["source_port"], "destination_port": f["destination_port"], "protocol": f["protocol"], "attack_probability": round(f["attack_probability"], 4)} for f in ordered[:5]],
                }

    max_port_spread = max((len(ports) for ports in scan_ports.values()), default=0)
    largest_syn_burst = max(syn_bursts.values(), default=0)
    max_rate = max((item["packets_per_second"] for item in timeline), default=0)
    findings = []
    if max_port_spread >= 10:
        src, dst = max(scan_ports, key=lambda pair: len(scan_ports[pair]))
        findings.append({"severity": "high" if max_port_spread >= 25 else "medium", "title": "Broad TCP destination-port sweep", "source": src, "destination": dst, "evidence": f"{max_port_spread} destination ports received TCP SYN packets."})
    if largest_syn_burst >= 20:
        findings.append({"severity": "high" if largest_syn_burst >= 100 else "medium", "title": "Repeated TCP SYN requests", "source": "Capture-wide", "destination": "Multiple ports", "evidence": f"{largest_syn_burst} SYN packets without ACK occurred in one 10-second interval."})
    if max_rate >= 100:
        findings.append({"severity": "high" if max_rate >= 500 else "medium", "title": "High packet-rate window", "source": "Multiple hosts", "destination": "Capture-wide", "evidence": f"The busiest window averaged {max_rate:.1f} packets per second."})

    heuristic_score = max(min(max(0, max_port_spread - 5) / 35, 1) * .8, min(largest_syn_burst / 100, 1) * .8, min(max_rate / 500, 1) * .65)
    top_flows = []
    for flow in sorted(model_flows, key=lambda item: (item["spkts"] + item["dpkts"], item["sbytes"] + item["dbytes"]), reverse=True)[:20]:
        top_flows.append({
            "source": flow["source"], "destination": flow["destination"],
            "source_port": flow["source_port"], "destination_port": flow["destination_port"],
            "protocol": flow["protocol"], "packets": flow["spkts"] + flow["dpkts"],
            "bytes": flow["sbytes"] + flow["dbytes"], "syn_packets": flow["syn"],
            "attack_probability": round(flow["attack_probability"], 4) if "attack_probability" in flow else None,
        })
    for flow in model_flows:
        for key in ("first_seen", "last_seen", "syn", "synack", "ack", "fin", "rst", "src_ttls", "dst_ttls"):
            flow.pop(key, None)

    return {
        "capture": {"packet_count": packet_count, "flow_count": len(bidirectional), "host_count": len(hosts), "byte_count": total_bytes, "duration_seconds": round(duration, 3), "start_time": dt.datetime.fromtimestamp(first_ts, dt.timezone.utc).isoformat() if first_ts is not None else None, "end_time": dt.datetime.fromtimestamp(last_ts, dt.timezone.utc).isoformat() if last_ts is not None else None, "timeline_window_seconds": round(bucket_width, 2), "chart_timeline_window_seconds": round(chart_bucket_width, 3)},
        "heuristic_risk_score": round(heuristic_score, 3),
        "heuristic_label": "Review signals present" if findings else "No strong heuristic signal",
        "ml_analysis": ml_result,
        "protocols": [{"name": name, "packets": count} for name, count in sorted(protocols.items(), key=lambda item: item[1], reverse=True)],
        "application_protocols": [{"name": name, "packets": count} for name, count in sorted(applications.items(), key=lambda item: item[1], reverse=True)],
        "timeline": timeline, "chart_timeline": chart_timeline, "findings": findings, "top_flows": top_flows,
        "analysis_note": "ML scores are flow-level outputs from a classifier trained on UNSW-NB15. Loopback and same-address flows are excluded from scoring because they are outside the benchmark's intended traffic domain. Remaining scores are not calibrated real-world attack probabilities. Heuristic findings are packet-header triage leads; neither result confirms an attack.",
    }


def _record_capture_audit(analysis: dict[str, Any], source: str) -> None:
    capture = analysis["capture"]
    ml = analysis.get("ml_analysis", {})
    risk = float(analysis.get("heuristic_risk_score", 0))
    flagged = int(ml.get("flagged_flows", 0))
    is_anomaly = risk >= 0.25 or flagged > 0
    event_id = f"PCAP-{uuid.uuid4().hex[:10].upper()}"
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
    event_content = f"{event_id}:{capture['packet_count']}:{risk}:{flagged}:{timestamp}"
    record = {
        "event_id": event_id, "ps_id": "PacketScope", "node_id": source,
        "metric_value": capture["packet_count"], "risk_score": risk, "is_anomaly": is_anomaly,
        "confidence": None, "scoring_mode": "pcap_heuristics_and_flow_model",
        "recommended_action": (
            "Review live packet-header findings in PacketScope; save a separate authorized Wireshark capture for packet-level validation"
            if source == "LOCAL_LIVE_CAPTURE" and is_anomaly else
            "Compare the live summary with an authorized baseline"
            if source == "LOCAL_LIVE_CAPTURE" else
            "Review the capture findings and flagged flows in Wireshark"
            if is_anomaly else "No configured indicator crossed the review threshold; compare with baseline"
        ),
        "sha256_hash": hashlib.sha256(event_content.encode()).hexdigest()[:16], "timestamp": timestamp,
        "capture_duration_seconds": capture["duration_seconds"], "flow_count": capture["flow_count"],
        "ml_flagged_flows": flagged, "ml_scored_flows": int(ml.get("scored_flows", 0)),
        "ml_mean_probability": ml.get("mean_attack_probability"),
    }
    AUDIT_LOGS.append(record)
    del AUDIT_LOGS[:-100]
    analysis["audit_event"] = {"event_id": event_id, "sha256_hash": record["sha256_hash"], "timestamp": timestamp}


def _live_interface_list() -> list[dict[str, str]]:
    try:
        from scapy.all import get_if_list
    except ImportError as exc:
        raise RuntimeError("Install the project requirements before using live capture.") from exc
    available = list(get_if_list())
    try:
        from scapy.arch.windows import get_windows_if_list
        windows_rows = get_windows_if_list()
        interfaces = []
        for capture_name in available:
            # Scapy uses an Npcap GUID as the capture name; Windows reports
            # the friendly adapter name and description separately.
            row = next((item for item in windows_rows
                        if item.get("guid")
                        and str(item["guid"]).strip("{}").casefold() in capture_name.casefold()), None)
            if row:
                label = row.get("name") or capture_name
                description = row.get("description")
                if description and description != label:
                    label = f"{label} — {description}"
            elif "npf_loopback" in capture_name.casefold():
                label = "Npcap Loopback (this computer only)"
            else:
                label = capture_name
            interfaces.append({"name": capture_name, "label": label})
    except (ImportError, OSError):
        interfaces = [{"name": name, "label": name} for name in sorted(available)]
    if not interfaces:
        interfaces = [{"name": name, "label": name} for name in available]
    interfaces.sort(key=lambda item: item["label"].casefold())
    return interfaces


def _capture_live_headers(interface: str, duration_seconds: int) -> bytes:
    from scapy.all import get_if_list, sniff
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapWriter

    if interface not in set(get_if_list()):
        raise ValueError("The selected network interface is no longer available. Refresh the interface list and try again.")
    captured_headers = []

    def keep_headers(packet):
        header_packet = packet.copy()
        header_packet.wirelen = len(packet)
        if header_packet.haslayer(TCP):
            header_packet[TCP].remove_payload()
        elif header_packet.haslayer(UDP):
            header_packet[UDP].remove_payload()
        elif header_packet.haslayer(ICMP):
            header_packet[ICMP].remove_payload()
        elif header_packet.haslayer(IP):
            header_packet[IP].remove_payload()
        elif header_packet.haslayer(IPv6):
            header_packet[IPv6].remove_payload()
        captured_headers.append(header_packet)

    try:
        sniff(iface=interface, timeout=duration_seconds, count=MAX_LIVE_CAPTURE_PACKETS,
              store=False, promisc=False, prn=keep_headers)
    except Exception as exc:
        raise RuntimeError("Live capture could not access this adapter. On Windows, check that Npcap is installed and that the API has capture permission.") from exc
    if not captured_headers:
        raise ValueError("No packets were seen on that adapter during the capture. Try another interface or a longer duration.")

    output = io.BytesIO()
    writer = PcapWriter(output, snaplen=256, sync=True)
    try:
        writer.write(captured_headers)
        writer.flush()
        data = output.getvalue()
    finally:
        writer.close()
    if len(data) > MAX_CAPTURE_BYTES:
        raise ValueError("Live capture exceeded the in-memory analysis size limit. Use a shorter capture duration.")
    return data


@app.get("/api/v1/captures/interfaces", tags=["Live capture"])
async def capture_interfaces():
    try:
        interfaces = _live_interface_list()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not interfaces:
        raise HTTPException(status_code=503, detail="No capture-capable network interfaces were found. Check Npcap on Windows.")
    return {"interfaces": interfaces, "promiscuous": False}


@app.post("/api/v1/captures/live", tags=["Live capture"])
async def live_capture(request: LiveCaptureRequest):
    try:
        interfaces = _live_interface_list()
        interface = next((item for item in interfaces if item["name"] == request.interface), None)
        if interface is None:
            raise HTTPException(status_code=400, detail="Choose an interface from the local interface list.")
        data = await asyncio.to_thread(_capture_live_headers, request.interface, request.duration_seconds)
        analysis = _analyze_pcap(data)
        analysis["capture_source"] = {"mode": "local_adapter", "interface": interface["label"], "duration_seconds": request.duration_seconds, "promiscuous": False, "payload_saved": False}
        _record_capture_audit(analysis, "LOCAL_LIVE_CAPTURE")
        return analysis
    except HTTPException:
        raise
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/captures/analyze", tags=["Wireshark captures"])
async def analyze_capture(file: UploadFile = File(...)):
    filename = (file.filename or "capture").lower()
    if not filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Upload a Wireshark .pcap or .pcapng file.")
    data = await file.read(MAX_CAPTURE_BYTES + 1)
    await file.close()
    if len(data) > MAX_CAPTURE_BYTES:
        raise HTTPException(status_code=413, detail="Capture exceeds the 25 MB upload limit.")
    try:
        analysis = _analyze_pcap(data)
        _record_capture_audit(analysis, "WIRESHARK_CAPTURE")
        return analysis
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=413 if "packet analysis limit" in str(exc) else 400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Could not parse this file as a supported Wireshark capture. Export it as pcap or pcapng and retry.") from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
