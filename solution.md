# PacketScope: Project Architecture and Academic Brief

## Problem and scope

PacketScope is a local-first network traffic analysis application for an Introduction to Computer Networks course. It accepts saved Wireshark `.pcap` and `.pcapng` captures and helps students inspect protocol distribution, conversations, flow timing, common service ports, and broad traffic patterns. A supervised binary classifier gives a separate flow-level score for review.

The project does not claim to forecast future network states or identify a confirmed attack. It is a practical combination of protocol analysis, reproducible machine learning, and explainable packet-header triage.

## Architecture

```mermaid
flowchart LR
    A[Authorized Wireshark capture] --> B[Local browser dashboard]
    B -->|PCAP upload on localhost| C[FastAPI service]
    C --> D[Scapy header and flow extraction]
    D --> E[Protocol, host, timeline and conversation summaries]
    D --> F[UNSW-NB15 trained Histogram Gradient Boosting classifier]
    D --> G[Explainable port-sweep, SYN-burst and rate checks]
    E --> H[PacketScope results]
    F --> H
    G --> H
```

The browser sends the selected file to the local FastAPI endpoint. The backend reads the capture in memory, extracts header metadata and bidirectional flow features, then discards the upload bytes after the request. It does not store the capture or inspect application payloads. A selected capture is limited to 25 MB and 200,000 packets. Each analysis also adds a compact audit record containing summary counts, a heuristic score, review guidance, and an integrity hash; these records remain in memory and clear when the API restarts. Both the capture analysis and audit ledger can be downloaded as JSON.

## Machine-learning method

- **Task:** binary flow classification (`benign` or `attack`).
- **Algorithm:** Histogram Gradient Boosting classifier with class balancing, median imputation for numeric fields, and one-hot encoding for protocol, service and state categories.
- **Features:** duration, forward/reverse packet and byte counts, packet rate, source/destination TTL, directional byte rates, protocol, likely service and approximate connection state.
- **Training/evaluation:** `train_model.py` fits on the designated UNSW-NB15 training partition and fixes the decision threshold at 0.50 before evaluation. It reports accuracy, attack precision, attack recall, attack F1, false-positive rate, and confusion counts on the separate test partition. The model file and metrics are saved under `model/`.
- **Capture inference:** Scapy aggregates packet headers into approximate bidirectional flows. Model scores are shown separately from heuristic findings; the highest individual flow score and flows over the review threshold are visible.

The training and test CSVs are checksum-verified copies from a pinned third-party mirror of UNSW-NB15. The official UNSW page describes the dataset and its academic research-use terms. Dataset files are excluded from the distributable project; the source, checksums, and citation are in `data/benchmark/README.md`.

## Evaluation interpretation

The held-out score measures performance on the UNSW-NB15 test partition. It does not establish performance on campus traffic, on other capture tools, or on new attack types. Flow features computed from a PCAP approximate benchmark exporter fields; they may differ from the original benchmark preprocessing. Model scores are not calibrated probabilities of a real attack. Recalibration and a locally labeled validation capture set are needed before making local accuracy claims.

With the included model and fixed 0.50 threshold, the published test partition evaluation is: accuracy **91.13%**, attack precision **90.60%**, attack recall **93.59%**, attack F1 **92.07%**, and false-positive rate **11.89%**. The confusion counts are 32,600 true benign, 4,400 false attack alerts, 2,906 missed attacks, and 42,426 detected attacks. These benchmark results are shown so the trade-off is visible; the false-positive rate is a material limitation.

Loopback and same-address self-traffic are still shown in the protocol and conversation summaries, but are excluded from model scoring because host-local traffic is not represented by the benchmark's intended network-flow domain.

## Packet-header heuristics

The independent heuristics report:

1. A broad TCP SYN destination-port sweep from one source to one destination.
2. Repeated SYN packets in a ten-second interval.
3. A high packet-rate window.

Each displayed pattern includes its evidence. The thresholds are adjustable in `app.py`. A missing finding means only that the current thresholds were not crossed.

## Computer Networks course alignment

The supplied 22AIE204 course plan calls out Internet protocol layers, application services, TCP/UDP, IP addressing, NAT, ICMP, routing principles, Wireshark capture and analysis, and network commands. PacketScope supports demonstrations and viva discussion of the directly observable concepts:

| Course concept | Evidence to point out in PacketScope |
| --- | --- |
| Layering and Internet protocols | Protocol distribution grouped from observed packet headers. |
| TCP and UDP | Transport protocol counts, flow direction, port endpoints, packet and byte totals, and TCP SYN evidence. |
| IP and addressing | Source/destination host counts and conversations. Explain private, loopback, or public addressing from the selected capture. |
| ICMP | ICMP packet counts and host pairs, tied to reachability diagnostics where applicable. |
| Application layer and service ports | DNS/HTTP/TLS and other common-port hints; explain why port numbers alone are not proof of application content. |
| Wireshark lab | Capture authorized lab/device traffic, save/export a capture, upload it, and interpret the result. |

The plan separately includes Cisco Packet Tracer routing configuration and IoT labs. Those hands-on outcomes are not implemented by this Wireshark-focused application; present a Packet Tracer or IoT artifact separately if your instructor expects the project to cover them.

## Suggested demonstration

1. Start the local API and dashboard using the commands in `README.md`.
2. In Wireshark, capture a short, authorized session from your own device or lab. Generate ordinary DNS and web traffic, stop capture, and save as PCAPNG.
3. Select the file in PacketScope and choose **Run Assessment** or **AI Prediction**. Explain the packet, flow, host, protocol, timeline, and conversation views. These actions require a selected capture; otherwise, the dashboard directs you to select one.
4. Compare model flow scores with the independent heuristics. Explain one example of why an alert is a lead to review rather than proof.
5. Show the reported held-out metrics and explain the cross-dataset limitation.

## Safety and limitations

- Only analyze captures you are authorized to inspect. College network capture requires the network owner's approval.
- The app is an academic analysis aid, not a production IDS, firewall, or automatic response system.
- Encrypted application payloads are not inspected. Common port labels can be misleading.
- A benign-looking capture, a low score, or no heuristic finding is not a guarantee of safety.
- PacketScope is focused on PCAP analysis; it does not configure routers, simulate routing, collect live campus traffic, or implement IoT.

## Dataset citation

N. Moustafa and J. Slay, “UNSW-NB15: A comprehensive data set for network intrusion detection systems,” *Military Communications and Information Systems Conference (MilCIS)*, 2015, doi:10.1109/MilCIS.2015.7348942.
