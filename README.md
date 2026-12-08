# PacketScope — Network Traffic Lab

**Wireshark-based network traffic analysis with explainable indicators and a benchmark-trained flow classifier.**

PacketScope is a local-first academic project for the **22AIE204 Introduction to Computer Networks** course. It turns an authorized Wireshark capture into protocol summaries, host conversations, packet timelines, heuristic findings, and flow-level machine-learning review scores. You can analyze saved `.pcap`/`.pcapng` files, use the provided synthetic examples, or capture a short sample from your own computer through the local API.

> **Academic prototype:** model outputs are review leads, not confirmed attacks or calibrated real-world probabilities. The model was evaluated on UNSW-NB15, not on campus traffic.

## What it does 

- Reads packet headers from Wireshark `.pcap` and `.pcapng` files and summarizes protocols, hosts, bidirectional conversations, packet counts, bytes, and timing.
- Shows an adaptive packet-count timeline and a line graph of flow-model scores when eligible inter-host flows are present.
- Applies transparent header heuristics for patterns such as TCP port sweeps, repeated SYNs, and high packet rates.
- Scores eligible flows with a bundled Histogram Gradient Boosting classifier and explains exclusions such as loopback/self traffic.
- Offers short, explicit, non-promiscuous local capture through the FastAPI service, when Npcap and capture permissions are available on Windows.
- Records a small in-memory audit history and lets you download the latest analysis and audit data as JSON.
- Includes synthetic `.pcapng` scenarios and a separate Cisco Packet Tracer LAN topology for demonstrations.

## Quick start on Windows

1. Download this repository or the project ZIP and extract it.
2. Open the `project` folder.
3. Double-click **`run_packetscope.bat`**.
4. Keep the two PacketScope command windows open. The dashboard opens at [http://127.0.0.1:8080](http://127.0.0.1:8080).

The launcher creates a Python virtual environment if needed, installs missing requirements, and starts the API and dashboard. Install **Python 3.10 or newer** first and make sure `python` is available in Command Prompt or PowerShell. The first launch needs an internet connection to install dependencies.

### Run manually

From the `project` folder, start the API in one PowerShell window:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

In a second PowerShell window, from the same folder, start the website:

```powershell
python -m http.server 8080 --bind 127.0.0.1
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The interactive API documentation is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Suggested project demonstration

1. Open **Captures** and select `demo/captures/00-comprehensive-multihost-demo.pcapng` using the guided demo selector, or upload it from that folder.
2. Review protocol and host summaries, the packet timeline, heuristic findings, and the top conversations.
3. Open **AI Prediction** to discuss eligible flows, scores, threshold, and model limits.
4. Open **Audit** and **Downloads** to review or export the recorded analysis.
5. For a no-flow-scoring example, load `demo/captures/08-loopback-only-unscored.pcapng`; the packet and protocol summaries still work.
6. Open `demo/CN_Demo_LAN.pkt` separately in Cisco Packet Tracer to discuss the topology. PacketScope does not import `.pkt` files.

The demo captures are generated examples using documentation-only IP addresses. They do not contain recordings of a real person, campus network, or attack. To manually load the three routine examples, use **Captures → Analyze capture** and browse to `demo/captures/11`–`13`; they are kept out of the Guided demo dropdown. See [`demo/README.md`](demo/README.md) for the complete scenario list.

## How the system is organized

```mermaid
flowchart LR
    A[Wireshark PCAP / PCAPNG] --> B[Local FastAPI service]
    C[Optional short local adapter capture] --> B
    B --> D[Packet header and flow features]
    D --> E[Transparent heuristics]
    D --> F[UNSW-NB15 trained flow classifier]
    E --> G[PacketScope dashboard and audit]
    F --> G
```

The dashboard for the browser is supplied locally. The original PCAP is not saved by the FastAPI service; instead, it parses uploaded capture bytes in memory. PacketScope does not decrypt communications or examine application payloads. Additionally, audit records are stored in memory and become clear upon API restarts.

### Local live capture notes

Choose **Capture from this device**, select an adapter, choose 5–15 seconds, and press **Start capture**. On Windows this needs Npcap and suitable capture permission. Capture is non-promiscuous, capped at 25,000 packets, and only packet headers are kept for analysis. It sees traffic delivered to the selected adapter; it cannot show all traffic on a switched college network. Use it only on your own device or a network you are authorized to monitor. Saved Wireshark captures and synthetic demos do not require live capture permissions.

## Machine-learning model and evaluation

The bundled **PacketScope Flow Classifier v1.0.0** is a binary benign/attack Histogram Gradient Boosting classifier. It uses packet-derived flow features approximating fields in the UNSW-NB15 dataset, including duration, directional packet/byte counts, rates, TTL values, protocol, service, and state.

| Held-out UNSW-NB15 metric | Result |
| --- | ---: |
| Training flows | 175,341 |
| Separate test flows | 82,332 |
| Accuracy | 91.1% |
| Attack precision | 90.6% |
| Attack recall | 93.6% |
| Attack F1 | 92.1% |
| False-positive rate | 11.9% |

These are benchmark results, **not** validation on campus traffic. The false-positive rate is material, and a displayed score is not a calibrated probability that a flow is malicious. Packet-capture-derived features are an approximate cross-dataset match to benchmark flow records. Treat alerts as leads to inspect in Wireshark.

### Retrain the model (optional)

The trained model and its metrics are included, so normal use does not require training data. To retrain, obtain the official UNSW-NB15 training and testing partitions and follow the source, license notes, pinned mirrors, and SHA-256 details in [`data/benchmark/README.md`](data/benchmark/README.md). Place the CSV files there with these names:

```text
data/benchmark/UNSW_NB15_training-set.csv
data/benchmark/UNSW_NB15_testing-set.csv
```

Then run from the `project` folder:

```powershell
python train_model.py
```

Training uses the training partition and reports evaluation on the separate test partition. The benchmark CSVs are excluded from Git by `.gitignore`; they are large and are not needed to run the application.

## Main API routes

| Route | Purpose |
| --- | --- |
| `GET /` | API and model health summary |
| `GET /api/v1/model/status` | Model details and held-out metrics |
| `POST /api/v1/captures/analyze` | Analyze an uploaded `.pcap` or `.pcapng` file (up to 25 MB) |
| `GET /api/v1/captures/interfaces` | List local capture-capable adapters |
| `POST /api/v1/captures/live` | Run a bounded local adapter capture |
| `GET /api/v1/audit/logs` | Read recent in-memory audit records |
| `GET /docs` | Interactive FastAPI documentation |

## Repository layout

```text
project/
├── app.py                         # FastAPI capture analysis and API
├── index.html                     # PacketScope dashboard
├── run_packetscope.bat            # Windows one-click launcher
├── requirements.txt               # Python dependencies
├── model/                          # Trained classifier and evaluation metadata
├── sample_captures/                # Comprehensive synthetic example
├── demo/                           # Ten synthetic captures and Packet Tracer file
├── data/benchmark/README.md        # Dataset provenance and retraining instructions
├── train_model.py                 # Reproducible model training/evaluation script
└── test_app.py                    # API and capture-analysis tests
```

Python environments, caches, and benchmark CSVs are excluded from Git. The generated model, demo captures, and example Packet Tracer topology are included.

## Computer-networks course alignment

| Course topic | PacketScope connection |
| --- | --- |
| Protocol layers and network architecture | Identifies observed network and transport protocols from packet headers. |
| TCP and UDP | Shows flow direction, packet/byte counts, TCP SYN observations, and UDP conversations. |
| IP addressing and ICMP | Summarizes observed IP hosts and conversations and counts ICMP packets. |
| Application services and ports | Shows likely services from common port numbers; ports are hints, not proof of application content. |
| Wireshark labs | Accepts saved Wireshark captures and suggests display filters for reviewing findings. |
| Traffic timing and analysis | Displays packet timelines, rates, conversations, and port diversity. |
| Cisco Packet Tracer | The included `.pkt` file provides a separate topology exercise; it is not analyzed by PacketScope. |

## Project team

| Member | Registration number | GitHub |
| --- | --- | --- |
| Dhanush Naidu R| `BL.SC.U4AIE25241` | [rongalidhanush](https://github.com/rongalidhanush) |
| Phanindra Varma V| `BL.SC.U4AIE25254` | [vadlamuriphanivarma-debug](https://github.com/vadlamuriphanivarma-debug) |
| Jashmitha Narvala N| `BL.SC.U4AIE25229` | [jashureddy22-rgb](https://github.com/jashureddy22-rgb) |
| Keerthan Reddy C| `BL.SC.U4AIE25208` | [Keerthan-Reddy-C](https://github.com/Keerthan-Reddy-C) |

## Scope and responsible use

- Only analyze network captures you have permission to access, and avoid capturing others’ network traffic without their consent.
- PacketScope is an academic triage prototype, not a production security product. It does not block traffic, prove attacks, predict future attack stages, inspect payloads, or decrypt encrypted sessions.
- The model classifies observed eligible flows; it is not trained on this project's demo captures or on campus traffic.
- Loopback and same-address flows are summarized but excluded from model scoring.
- Service names are inferred from common ports and may not match the actual application.
- Cisco Packet Tracer simulation is separate from PCAP analysis.

## Dataset citation

The UNSW-NB15 dataset was created by the UNSW Canberra Cyber Range Lab. Please follow the [official dataset page and terms](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Cite the dataset paper in academic materials:

> N. Moustafa and J. Slay, “UNSW-NB15: A comprehensive data set for network intrusion detection systems,” *Military Communications and Information Systems Conference (MilCIS)*, 2015. [doi:10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942).
