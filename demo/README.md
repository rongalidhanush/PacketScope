# PacketScope demo pack

This folder contains offline synthetic Wireshark captures and a Cisco Packet Tracer topology file. The captures use generated packets and documentation-only IP addresses; they are not recordings of a real person, campus network, or attack. Nothing in the captures is transmitted over a network.

## Try the captures in PacketScope

Start the API and dashboard using the commands in the project README. To choose a file manually, open **Captures**, choose **Analyze capture**, browse to `demo/captures/`, select a `.pcapng`, and analyze it. The routine examples below are not added to the Guided demo dropdown. Use **AI Prediction** to show the review summary. The capture analyzer reads packet headers and flow metadata; model scores are benchmark review signals, not confirmed attacks.

| File | What it demonstrates |
| --- | --- |
| `00-comprehensive-multihost-demo.pcapng` | Full example: TCP, UDP, ICMP, multiple hosts, scorable flows, model-score chart, service ports, port-sweep and packet-rate findings. |
| `01-web-and-dns-baseline.pcapng` | Bidirectional TCP web sessions plus DNS; protocol/service summaries and a useful example for discussing model false positives on ordinary-looking traffic. |
| `02-udp-dns-ntp-dhcp.pcapng` | UDP conversations on DNS, NTP, and DHCP ports; compare UDP service summaries with model review scores. |
| `03-icmp-ping-roundtrips.pcapng` | ICMP echo request/reply traffic between hosts. |
| `04-tcp-port-sweep-review.pcapng` | Synthetic SYNs to 18 destination ports; triggers the port-sweep header heuristic. |
| `05-high-rate-udp-review.pcapng` | Synthetic UDP packet-rate burst; triggers the high-rate header heuristic. |
| `06-repeated-syn-burst-review.pcapng` | Repeated SYN requests in one short window; triggers the repeated-SYN heuristic. |
| `07-mixed-protocol-multihost.pcapng` | TCP, UDP, and ICMP across three hosts, with several eligible flows and service ports. |
| `08-loopback-only-unscored.pcapng` | Loopback/self traffic; summaries work, while model scoring is excluded and reports no eligible flows. |
| `09-short-one-way-requests.pcapng` | Short TCP SYN and UDP requests with few responses, useful for inspecting flow states and partial conversations. |
| `10-multiple-host-pairs.pcapng` | Routine TCP/UDP/ICMP traffic across several host pairs for flow tables and score comparisons. |
| `11-routine-icmp-one-pair.pcapng` | Low-rate ICMP echo checks between one pair of hosts; no heuristic finding and a low model score with the bundled classifier. |
| `12-routine-icmp-three-pairs.pcapng` | Routine ICMP checks across three host pairs; several low-score flows make a calm score graph. |
| `13-routine-icmp-five-pairs.pcapng` | Spaced ICMP checks across five host pairs; multiple scored flows stay below the review threshold. |

The three `11`–`13` files are synthetic routine-traffic examples. With the currently bundled classifier, they produce no configured heuristic findings and all model scores remain below the 50% review threshold. They are designed to demonstrate a calm result; they are not recordings of real networks or proof that a network is safe. Results may change if the model is retrained.

Scores depend on the bundled model. Some routine-looking examples may receive model review scores; this is useful for discussing false positives and why the model is not a verdict. The scan, packet-rate, and SYN examples are intentionally synthetic test patterns. Review any model score as a lead, not as a verdict.

## Cisco Packet Tracer

Open `CN_Demo_LAN.pkt` in Cisco Packet Tracer to view the included LAN topology and discuss devices, links, addressing, and packet movement. This `.pkt` file is a separate network-simulation exercise; PacketScope analyzes the `.pcapng` files above and does not import `.pkt` files. Use Packet Tracer's Simulation mode for its own topology walkthrough.

## Regenerate the synthetic captures

From the project folder, install the listed requirements if needed, then run:

```powershell
python demo\generate_captures.py
```

The generator writes the thirteen numbered examples into `demo\captures\`.
