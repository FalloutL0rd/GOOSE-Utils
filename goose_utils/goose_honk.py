#!/usr/bin/env python3
"""
goose_honk.py

A simple Python tool to craft and transmit IEC 61850 GOOSE frames that exactly match a
IEC-61850 GOOSE subscription. Useful for testing, fuzzing, or simulating GOOSE-based
automation. Based off of the Sisco GOOSE implementation.

Created By Ashton Ruesch

CLI ARGUMENTS
================
-i  --iface                 Network interface to send on (required)
--dst-mac MAC               Destination MAC (default 01:0c:cd:01:00:04)
--src-mac MAC               Source MAC (default == NIC MAC)
--appid INT                 GOOSE AppID (default 0x0004)
--ttl INT                   timeAllowedToLive in ms (default 1000)
--conf-rev INT              confRev (default 1)
-u  --untagged              Send untagged (EtherType 0x88B8) instead of VLAN
--vlan-id INT               VLAN ID if tagging (default 1)
--vlan-prio INT             VLAN priority / PCP if tagging (default 4)
-r  --rate FLOAT            Frames per second (0 means single frame, default)
--gocb-ref STR              gocbRef string (default GENERIC/LLN0$GO$CFG)
--dat-set STR               datSet string (default GENERIC/LLN0$DSET)
--go-id STR                 goID string (default GOOSE_HONK)
--simulation BOOL           Simulation flag (0 or 1, default 0)
--ndscom BOOL               ndsCom flag (0 or 1, default 0)
--num-dataset-entries N     numDatSetEntries value (0-255, default 9)
--data-hex HEX              Dataset payload as hex string
--data-file PATH            Dataset payload from file (raw binary or ascii-hex)

Example usage
================
# 1) One tagged GOOSE frame on eth0 (classic defaults)
sudo python3 goose_honk.py -i eth0

# 2) Stream 20 fps, untagged, custom payload from a file
sudo python3 goose_honk.py -i eth1 -u -r 20 --data-file payload.bin

# 3) Different destination MAC / AppID / VLAN and custom goID
sudo python3 goose_honk.py -i eth0 --dst-mac 01:0c:cd:01:00:02 --appid 0x0002 --vlan-id 10 --vlan-prio 6 --go-id TEST_GOID
"""

import argparse
import struct
import sys
import time
from pathlib import Path
from scapy.all import Ether, Dot1Q, Raw, sendp, get_if_hwaddr

# ------------------------------------------------------------------
# USER_DEFAULTS
# ------------------------------------------------------------------
# Uncomment any line and set the value to make it the program default.
# Command-line flags still override these.

USER_DEFAULTS = {
    # "dst_mac": "aa:bb:cc:dd:ee:ff",
    # "src_mac": "aa:bb:cc:dd:ee:ff",
    # "appid": 0x0001,
    # "ttl": 1000,
    # "conf_rev": 1,
    # "untagged": False,
    # "vlan_id": 1,
    # "vlan_prio": 4,
    # "rate": 0.0,
    # "gocb_ref": "GENERIC/LLN0$GO$CFG",
    # "dat_set": "GENERIC/LLN0$DSET",
    # "go_id": "GOOSE_HONK",
    # "simulation": 0,
    # "ndscom": 0,
    # "num_dataset_entries": 9,
    # "data_hex": None,
    # "data_file": None,
}

# ------------------------------------------------------------------

GOOSE_ART = r"""
                                                                                                   
                                           %%%%%%%%%%%%%%%#                                         
                                        #%%%%%%%%%%%%%%%%%%%%#                                      
                       #### #         ##********%%%%%#****##%%%#                                    
                    *++*****###****+=+*********#%%%%#*+=+*+*#%%%%##                                 
                    *++****+++++*****++**##***%%%%%%%%#****#*########                               
                        ++++++++*+==+***####*%%%%%%%%%%%%%%%%%########                              
                            *+***++===-=+*#**#%%%%%%%%%%%%%%%%%%#######                             
        Honking                  +++*+===--+***##%%%%%%%%%%%%%%%%%######                            
      On The Wire                    ++===----=*####%%%%%%%%%%%%%%%%####                            
                                      #+=+-----+#######%%%%%%%%%%%%%%%####                          
                                       *++=----=*##########%%%%%%%%%%%%###                          
                                       *++==---=*###########%######%%%%###                          
                                      **+++==--**#%%####################%##                         
                                     **##**+=+***#%%########################                        
                                 #*********#**+++######***###*#**###########                        
                            *##***########*+====+*************#********#####                        
                        #########**++===+++=+*##*****###**************######                        
                      **###****++++++      ####***********++*********#######                        
                       +++++                        ##*****+++++****########                        
                                                      #**+++++++******######                        
                                                       ##*++++++***##########                       
                                                        ##*+*++****#########%                       
                                                          #**+++***##########                       
                                                          ##**++**#**#########                      
                                                           ##*******##########                      
                                                            #***+**+**########                      
                                                            #****=*****#######%                     
                                                            ##*+*++****########                     
                                                            ##***++**##########                     
                                                            ##*****+*#***#######                    
                                                            ##*******##*########                    
                                                            ##****##############                    
                                                             #****#*###########                     
                                                                                                    
"""

# -------------------- Helper functions --------------------
def tlv(tag: int, val: bytes) -> bytes:
    """Return BER-encoded TLV."""
    ln = len(val)
    if ln < 0x80:
        return bytes([tag, ln]) + val
    if ln < 0x100:
        return bytes([tag, 0x81, ln]) + val
    return bytes([tag, 0x82]) + struct.pack("!H", ln) + val


def tod() -> bytes:
    """Return IEC-61850 time-of-day (8 bytes)."""
    now = time.time()
    secs = int(now)
    frac = int((now - secs) * (1 << 24))
    return struct.pack("!L", secs) + frac.to_bytes(3, "big") + b"\x00"


def load_payload(hex_string: str | None, file_path: str | None) -> bytes:
    """Return payload bytes from --data-hex or --data-file."""
    if file_path:
        data = Path(file_path).read_bytes()
        try:                       # allow raw binary OR ascii-hex file
            return bytes.fromhex(data.decode())
        except ValueError:
            return data
    if not hex_string:
        print("ERROR: supply --data-hex or --data-file.", file=sys.stderr)
        sys.exit(1)
    return bytes.fromhex(hex_string)


def build_frame(st: int, sq: int, cfg: argparse.Namespace, payload: bytes) -> Ether:
    """Construct an Ethernet frame containing a GOOSE PDU."""
    body = b"".join(
        [
            tlv(0x80, cfg.gocb_ref.encode()),
            tlv(0x81, struct.pack("!H", cfg.ttl)),
            tlv(0x82, cfg.dat_set.encode()),
            tlv(0x83, cfg.go_id.encode()),
            tlv(0x84, tod()),
            tlv(0x85, struct.pack("!B", st & 0xFF)),
            tlv(0x86, struct.pack("!H", sq & 0xFFFF)),
            tlv(0x87, b"\x01" if cfg.simulation else b"\x00"),
            tlv(0x88, struct.pack("!B", cfg.conf_rev)),
            tlv(0x89, b"\x01" if cfg.ndscom else b"\x00"),
            tlv(0x8A, struct.pack("!B", cfg.num_dataset_entries & 0xFF)),
            tlv(0xAB, payload),
        ]
    )

    pdu = tlv(0x61, body)
    goose_hdr = struct.pack("!HHHH", cfg.appid, len(pdu) + 8, 0, 0)
    goose_payload = goose_hdr + pdu

    if cfg.untagged:
        eth = Ether(dst=cfg.dst_mac, src=cfg.src_mac, type=0x88B8)
    else:
        eth = (
            Ether(dst=cfg.dst_mac, src=cfg.src_mac, type=0x8100)
            / Dot1Q(prio=cfg.vlan_prio, vlan=cfg.vlan_id, type=0x88B8)
        )
    return eth / Raw(load=goose_payload)


# --------------------------- main ---------------------------
def main() -> None:
    p = argparse.ArgumentParser(
        description="Flexible GOOSE publisher (Sisco-style honk on the wire)"
    )
    p.add_argument("-i", "--iface", required=True, help="Interface to send on")
    p.add_argument("--dst-mac", default="01:0c:cd:01:00:01", help="Destination MAC")
    p.add_argument("--src-mac", help="Source MAC (default == NIC MAC)")
    p.add_argument("--appid", type=lambda x: int(x, 0), default=0x0004, help="AppID")
    p.add_argument("--ttl", type=int, default=1000, help="timeAllowedToLive (ms)")
    p.add_argument("--conf-rev", type=int, default=1, help="confRev")
    p.add_argument("-u", "--untagged", action="store_true", help="Send untagged")
    p.add_argument("--vlan-id", type=int, default=1, help="VLAN ID")
    p.add_argument("--vlan-prio", type=int, default=4, help="VLAN priority / PCP")
    p.add_argument("-r", "--rate", type=float, default=0.0, help="Frames per second (0 means single frame)")
    p.add_argument("--gocb-ref", default="GENERIC/LLN0$GO$CFG", help="gocbRef string")
    p.add_argument("--dat-set", default="GENERIC/LLN0$DSET", help="datSet string")
    p.add_argument("--go-id", default="GOOSE_HONK", help="goID string")
    p.add_argument("--simulation", type=int, choices=[0, 1], default=0, help="Simulation flag (0 or 1)")
    p.add_argument("--ndscom", type=int, choices=[0, 1], default=0, help="ndsCom flag (0 or 1)")
    p.add_argument("--num-dataset-entries", type=int, default=9, help="numDatSetEntries value (0-255)")
    p.add_argument("--data-hex", help="Dataset payload as hex string")
    p.add_argument("--data-file", help="Dataset payload from file")

    cfg = p.parse_args()

    # Apply user hard-coded defaults if any
    for key, val in USER_DEFAULTS.items():
        if val is not None and getattr(cfg, key, None) == p.get_default(key):
            setattr(cfg, key, val)

    cfg.src_mac = cfg.src_mac or get_if_hwaddr(cfg.iface)
    payload = load_payload(cfg.data_hex, cfg.data_file)

    print(GOOSE_ART)
    if cfg.rate <= 0.0:
        print(f"Sending one GOOSE frame on {cfg.iface} ...")
        frm = build_frame(1, 1, cfg, payload)
        sendp(frm, iface=cfg.iface, verbose=True)
        print("Done.")
        return

    interval = 1.0 / cfg.rate
    print(f"Streaming {cfg.rate:.2f} fps on {cfg.iface} (Ctrl-C to stop) ...")
    st_num = 1
    sq_num = 1
    try:
        while True:
            frm = build_frame(st_num, sq_num, cfg, payload)
            sendp(frm, iface=cfg.iface, verbose=False)
            sq_num = (sq_num + 1) & 0xFFFF
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")

if __name__ == "__main__":
    main()