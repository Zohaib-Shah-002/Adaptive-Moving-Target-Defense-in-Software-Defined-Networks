"""Explicit instrumentation stimulus, not the campaign attacker or a detector input.

Run only inside the owned h5 namespace. Emits one ARP request per supplied public
pool address. The targeted current VIP is last, avoiding post-cutover probing of
random new VIPs by the rest of this artificial burst.
"""
import argparse
import ipaddress
import json
import socket
import struct
import time


def frames(targets, source_ip, source_mac):
    mac = bytes.fromhex(source_mac.replace(':',''))
    if len(mac) != 6:
        raise ValueError('Invalid source MAC')
    source = socket.inet_aton(source_ip)
    for target in targets:
        address = ipaddress.IPv4Address(target)
        if not ipaddress.IPv4Address('10.0.0.100') <= address <= ipaddress.IPv4Address('10.0.0.199'):
            raise ValueError('Instrumentation target outside the public VIP pool')
        eth = b'\xff'*6 + mac + struct.pack('!H',0x0806)
        arp = struct.pack('!HHBBH',1,0x0800,6,4,1)+mac+source+b'\x00'*6+address.packed
        yield (eth+arp).ljust(60,b'\x00')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface',required=True)
    parser.add_argument('--targets',required=True)
    args=parser.parse_args()
    targets=args.targets.split(',')
    payload=list(frames(targets,'10.0.0.5','00:00:00:00:00:05'))
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0806)) as sock:
        sock.bind((args.interface,0))
        for packet in payload:
            sock.send(packet)
            time.sleep(.03)
    print(json.dumps({'purpose':'scripted ARP instrumentation, not a security comparison',
                      'targets':targets,'requests_sent':len(payload)}))


if __name__=='__main__':main()
