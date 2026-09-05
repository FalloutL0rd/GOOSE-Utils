# goose_utils

A suite of Python utilities for crafting, sniffing, and fuzzing IEC 61850 GOOSE frames. These tools are designed for testing, simulation, and security research in GOOSE-based automation environments.

## Features

- **goose_honk**: Flexible GOOSE publisher with full TLV control, VLAN tagging, custom payloads, and adjustable frame rate.
- **goose_sniff**: Live/offline GOOSE traffic sniffer using PyShark/TShark, VLAN‐aware BPF filters, pcap dumping, periodic stats, and unique‐event logging.
- **goose_trip**: Trip‐sequence generator applying GOOSE "trip" logic (idle->burst->hold->reset) or continuous trip‐frame streaming.
- **goose_swarm**: High‐rate GOOSE flood/DoS tool ("The Swarm") supporting Python‐loop or `tcpreplay` topspeed mode with optional trip‐bit toggling.

## Prerequisites

- **Python 3.7+**
- **scapy**
- **pyshark** & **tshark** (for `goose_sniff`)
- **colorama** (optional, for colored output in `goose_sniff`)
- **tcpreplay** (for `goose_swarm --fast` mode)
- **Root** / administrator privileges to send/receive raw Ethernet frames

## Usage

### goose_honk

Flexible GOOSE frame publisher.

```bash
usage: goose_honk.py -i IFACE [options]

# Examples
# 1) Send one tagged GOOSE frame on eth0 (defaults):
sudo python3 goose_honk.py -i eth0

# 2) Stream 20 fps untagged, payload from file:
sudo python3 goose_honk.py -i eth1 -u -r 20 --data-file payload.bin

# 3) Custom MAC/AppID/VLAN/goID:
sudo python3 goose_honk.py \
  -i eth0 \
  --dst-mac 01:0c:cd:01:00:02 \
  --appid 0x0002 \
  --vlan-id 10 \
  --vlan-prio 6 \
  --go-id TEST_GOID
```

Key options:

- `-i, --iface` (required): interface to send on
- `--dst-mac`, `--src-mac`: destination/source MAC addresses
- `--appid`, `--ttl`, `--conf-rev`: GOOSE AppID, timeAllowedToLive, config revision
- `-u, --untagged`: send untagged EtherType 0x88B8
- `--vlan-id`, `--vlan-prio`: VLAN ID and priority (if tagging)
- `-r, --rate`: frames per second (0 = single frame)
- `--data-hex`, `--data-file`: dataset payload as hex string or file

---

### goose_sniff

Live/offline GOOSE traffic sniffer.

```bash
usage: goose_sniff.py [options]

# Examples
# Live capture on eth0, stats every 30 s, dump to session.pcap:
sudo python3 goose_sniff.py -i eth0 -s 30 -w session.pcap

# Offline replay from pcap:
python3 goose_sniff.py -r session.pcap -v
```

Features:

- List interfaces (`-l`)
- Live sniff (`-i IFACE`) or offline replay (`-r PCAP`)
- Dump raw pcap (`-w PCAP`)
- VLAN‐aware BPF (nested 802.1Q) up to depth N (`-m N`)
- Periodic stats (`-s N`), unique‐event log (`-o log|csv|json`)
- Verbosity levels (`-v`, `-vv`, `-vvv`)

---

### goose_trip

GOOSE trip‐logic sequence tool.

```bash
usage: goose_trip.py -i IFACE [options]

# Examples
# One‐shot idle->trip->hold->reset (tagged):
sudo python3 goose_trip.py -i eth0 -t

# Custom timings:
sudo python3 goose_trip.py \
  -i eth0 -t \
  --idle 3 \
  --burst 2 \
  --hold 10
```

Sequence phases:

1. **Idle** - stNum 1, trip bits 0, 10 fps
2. **Burst** - stNum 2, trip bits 1, 10 fps
3. **Hold** - stNum 2, trip bits 1, 1 fps
4. **Reset** - stNum 3, trip bits 0, single frame
   - Optional (Can hold assert)

Options:

- `-t, --trip`: run full trip sequence
- `-r, --rate`: continuous streaming (overrides sequence)
- `-u, --untagged`: no VLAN tag

---

### goose_swarm

GOOSE flood/DoS generator (“The Swarm”).

```bash
usage: goose_swarm.py -i IFACE [options]

# Examples
# Single frame:
sudo python3 goose_swarm.py -i eth0

# 100 fps for 30 s via Python loop:
sudo python3 goose_swarm.py -i eth0 -r 100 -d 30

# Infinite topspeed flood (tcpreplay):
sudo python3 goose_swarm.py -i eth0 --fast

# Flood with trip bits and seq increment:
sudo python3 goose_swarm.py \
  -i eth0 --fast -t --start-sq 100 --inc-sq
```

Modes:

- **Python loop** at configurable FPS (`-r`) and duration (`-d`)
- **Fast** topspeed mode via `tcpreplay --topspeed --loop=0` (`--fast`)
- Optional trip‐bit patching (`-t`), stNum/sqNum start & increment flags

---

## Contributing

Contributions, issues, and feature requests are welcome!  
Feel free to fork the repo and submit a pull request.

## License

Distributed under the MIT License.
