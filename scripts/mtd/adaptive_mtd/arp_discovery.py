#!/usr/bin/env python3
"""Raw ARP inventory worker. Public target list only; no controller access."""
import argparse
import ipaddress
import json
import select
import socket
import struct
import time


def request_frame(mac, source, target):
    return (b'\xff'*6 + mac + struct.pack('!H', 0x0806) +
            struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1,
                        mac, socket.inet_aton(source), b'\0'*6,
                        socket.inet_aton(target)))


def decode_reply(frame, local_mac, local_ip):
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    values = struct.unpack('!HHBBH6s4s6s4s', frame[14:42])
    hw, proto, hlen, plen, op, sender_mac, sender_ip, target_mac, target_ip = values
    if ((hw, proto, hlen, plen, op) != (1, 0x0800, 6, 4, 2)
            or target_mac != local_mac or target_ip != socket.inet_aton(local_ip)
            or frame[:6] != local_mac):
        return None
    return socket.inet_ntoa(sender_ip), ':'.join('%02x' % b for b in sender_mac)


def inventory(interface, source, targets, gap=.005, timeout=.3):
    if not targets or len(set(targets)) != len(targets):
        raise ValueError('Targets must be a nonempty unique list')
    for target in targets:
        if ipaddress.IPv4Address(target) not in ipaddress.IPv4Network('10.0.0.0/24'):
            raise ValueError('Only isolated testbed addresses are supported')
    if gap < 0 or not .05 <= timeout <= 2:
        raise ValueError('Invalid pacing/timeout')
    rows, outstanding = [], {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
        sock.bind((interface, 0))
        mac = sock.getsockname()[4]
        if len(mac) != 6:
            raise RuntimeError('Ethernet interface required')
        sock.setblocking(False)
        start = time.monotonic()
        position = 0
        while position < len(targets) or outstanding:
            now = time.monotonic()
            while position < len(targets) and now >= start + position*gap:
                target = targets[position]
                sent = time.monotonic()
                sock.send(request_frame(mac, source, target))
                row = dict(target_ip=target, sent_monotonic=sent,
                           deadline_monotonic=sent+timeout,
                           first_reply_monotonic=None, reply_macs=[],
                           scheduled_offset_seconds=position*gap,
                           launch_delay_seconds=sent-(start+position*gap))
                rows.append(row)
                outstanding[target] = row
                position += 1
                now = time.monotonic()
            # Timestamp receipt before expiring requests. Late replies are not successes.
            readable, _, _ = select.select([sock], [], [], .005)
            if readable:
                while True:
                    try:
                        frame = sock.recv(65535)
                    except BlockingIOError:
                        break
                    received = time.monotonic()
                    reply = decode_reply(frame, mac, source)
                    if reply is None:
                        continue
                    target, sender = reply
                    row = outstanding.get(target)
                    if row is not None and received <= row['deadline_monotonic']:
                        if row['first_reply_monotonic'] is None:
                            row['first_reply_monotonic'] = received
                        if sender not in row['reply_macs']:
                            row['reply_macs'].append(sender)
            now = time.monotonic()
            for target, row in list(outstanding.items()):
                if now >= row['deadline_monotonic']:
                    del outstanding[target]
        return dict(protocol='raw-arp-inventory-v1', interface=interface,
                    source_ip=source, source_mac=':'.join('%02x'%v for v in mac),
                    started_monotonic=start, ended_monotonic=time.monotonic(),
                    reply_timeout_seconds=timeout, gap_seconds=gap, rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--source-ip', required=True)
    parser.add_argument('--targets', required=True)
    parser.add_argument('--gap', type=float, default=.005)
    args = parser.parse_args()
    print(json.dumps(inventory(args.interface, args.source_ip,
                               args.targets.split(','), args.gap)))


if __name__ == '__main__':
    main()
