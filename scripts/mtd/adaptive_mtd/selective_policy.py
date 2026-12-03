"""Per-host scan response. Pure policy, without Ryu, files or attacker labels."""
from collections import deque
import ipaddress
from scan_policy import ScanPolicy, finite

class SelectivePolicy:

    def __init__(self, mapping, mode='selective', interval=60, window=2, threshold=12, cooldown=5, budget=3, budget_window=30, telemetry=True, edges=()):
        if mode not in ('selective', 'adaptive_all', 'observe', 'periodic', 'static'):
            raise ValueError('Unknown policy mode')
        self.mode = mode
        self.mapping = self.valid_mapping(mapping)
        self.interval = finite(interval, 'interval', 1, 3600)
        self.cooldown = finite(cooldown, 'cooldown', 0.1, self.interval)
        amount = finite(budget, 'budget', 1, 1000)
        if not amount.is_integer():
            raise ValueError('budget must be an integer number of host changes')
        self.budget = int(amount)
        self.budget_window = finite(budget_window, 'budget_window', 0.1, 3600)
        self.telemetry = telemetry
        self.detector = ScanPolicy('adaptive' if mode in ('selective', 'adaptive_all', 'observe') else mode, interval=self.interval, window=window, threshold=threshold, cooldown=self.cooldown, telemetry=telemetry, edges=edges)
        self.window, self.threshold = (self.detector.window, self.detector.threshold)
        self.evidence = {}
        self.last_mutation = {}
        self.charges = deque()
        self.scan_host_changes = 0
        self.fallback_host_changes = 0
        self.budget_deferred_hosts = set()
        self.cooldown_deferred_hosts = set()

    @staticmethod
    def valid_mapping(mapping):
        result = dict(mapping)
        if set(result) != {'h3', 'h4', 'h8'} or len(set(result.values())) != 3:
            raise ValueError('Mapping must contain three unique protected-host VIPs')
        for value in result.values():
            address = ipaddress.IPv4Address(value)
            if not int(ipaddress.IPv4Address('10.0.0.100')) <= int(address) <= int(ipaddress.IPv4Address('10.0.0.199')):
                raise ValueError('VIP outside the configured pool')
        return result

    def start(self, now):
        self.detector.start(now)
        self.last_mutation = dict.fromkeys(self.mapping, now)
        self.evidence.clear()
        self.charges.clear()

    def observe(self, edge, destination, now, kind='tcp_syn'):
        alert = self.detector.observe(edge, destination, now, kind=kind)
        updates = []
        values = self.detector.observations.get(edge, {})
        if not self.telemetry or len(values) < self.threshold:
            return (alert, updates)
        for host, vip in self.mapping.items():
            seen = values.get(vip)
            if seen is None or now - seen > self.window:
                continue
            previous = self.evidence.get(host)
            record = {'host': host, 'vip': vip, 'edge': edge, 'last_hit_monotonic': seen, 'classified_monotonic': now, 'unique_destinations': len(values)}
            if previous is None or previous['vip'] != vip:
                updates.append(record.copy())
            if previous is None or seen >= previous['last_hit_monotonic']:
                self.evidence[host] = record
        return (alert, updates)

    def fresh_evidence(self, now):
        for host, record in list(self.evidence.items()):
            if record['vip'] != self.mapping[host] or now - record['last_hit_monotonic'] > self.window:
                del self.evidence[host]
        return self.evidence

    def remaining_budget(self, now):
        while self.charges and now - self.charges[0] >= self.budget_window:
            self.charges.popleft()
        return max(0, self.budget - len(self.charges))

    def due(self, now):
        self.detector.clock(now)
        if not self.last_mutation or self.mode == 'static':
            return None
        evidence = self.fresh_evidence(now)
        overdue = tuple(sorted((host for host, when in self.last_mutation.items() if now - when >= self.interval)))
        if overdue:
            return {'reason': 'maximum_interval' if self.mode in ('selective', 'adaptive_all') else 'periodic', 'hosts': overdue, 'evidence': {}}
        if self.mode not in ('selective', 'adaptive_all'):
            return None
        if self.mode == 'adaptive_all':
            pending = self.detector.pending
            if not pending or now - pending['time_monotonic'] > self.window:
                return None
            hosts = tuple(sorted(self.mapping))
            if any((now - self.last_mutation[host] < self.cooldown for host in hosts)):
                return None
            return {'reason': 'scan_all', 'hosts': hosts, 'evidence': dict(evidence)}
        eligible = []
        for host in evidence:
            if now - self.last_mutation[host] >= self.cooldown:
                eligible.append(host)
            else:
                self.cooldown_deferred_hosts.add(host)
        eligible.sort(key=lambda host: (-evidence[host]['last_hit_monotonic'], host))
        remaining = self.remaining_budget(now)
        self.budget_deferred_hosts.update(eligible[remaining:])
        selected = tuple(eligible[:remaining])
        if not selected:
            return None
        return {'reason': 'scan_selective', 'hosts': selected, 'evidence': {host: dict(evidence[host]) for host in selected}}

    def committed(self, decision, new_mapping, now):
        self.detector.clock(now)
        mapping = self.valid_mapping(new_mapping)
        selected = set(decision['hosts'])
        changed = {host for host in mapping if mapping[host] != self.mapping[host]}
        if not selected or changed != selected:
            raise ValueError('Committed mapping must change exactly the selected hosts')
        if decision['reason'] == 'scan_selective':
            if len(selected) > self.remaining_budget(now):
                raise ValueError('Scan response exceeds remaining host-change budget')
            self.charges.extend([now] * len(selected))
            self.scan_host_changes += len(selected)
        elif decision['reason'] == 'scan_all':
            self.scan_host_changes += len(selected)
        elif decision['reason'] in ('maximum_interval', 'periodic'):
            self.fallback_host_changes += len(selected)
        else:
            raise ValueError('Unknown decision reason')
        old_vips = {self.mapping[host] for host in selected}
        for values in self.detector.observations.values():
            for vip in old_vips:
                values.pop(vip, None)
        for host in selected:
            self.last_mutation[host] = now
            self.evidence.pop(host, None)
        self.mapping = mapping
        self.detector.pending = None

    def summary(self):
        result = self.detector.summary()
        result.update({'mode': self.mode, 'interval': self.interval, 'budget': self.budget, 'budget_window': self.budget_window, 'scan_host_changes': self.scan_host_changes, 'fallback_host_changes': self.fallback_host_changes, 'budget_deferred_hosts': sorted(self.budget_deferred_hosts), 'cooldown_deferred_hosts': sorted(self.cooldown_deferred_hosts), 'last_mutation_monotonic': self.last_mutation, 'current_target_evidence': self.evidence, 'rolling_scan_charges_monotonic': list(self.charges)})
        return result
