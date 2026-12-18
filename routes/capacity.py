from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

from extensions import db
from models import AccessHistory, AutoDiscovery, IPAddress, NetworkEvent


class Capacity:
    def __init__(self, subnet, addresses, seen, limits=(20, 10, 5)):
        net = ip_network(subnet.cidr, strict=False)
        self.net = net
        start, end = net.network_address, net.broadcast_address
        blocked = set()
        # Pool creation reserves both endpoints even for IPv4 /31 and /32.
        if net.version == 4 and (net.prefixlen < 31 or subnet.address_mode == "pool"):
            blocked.update((start, end))
        self.total = net.num_addresses - len(blocked)
        if subnet.gateway:
            try:
                gateway = ip_address(subnet.gateway)
            except ValueError:
                gateway = None
            if gateway is not None and gateway in net:
                blocked.add(gateway)

        left, right = bisect_left(addresses, start), bisect_right(addresses, end)
        self.last_seen = None
        for addr in addresses[left:right]:
            blocked.add(addr)
            if addr in seen and (self.last_seen is None or seen[addr] > self.last_seen):
                self.last_seen = seen[addr]

        self.blocked = blocked
        self.free = net.num_addresses - len(blocked)
        self.percent = self.free * 100 / self.total if self.total else 0
        self.level = "normal"
        for threshold, level in zip(limits, ("warning", "low", "critical")):
            if self.total and self.percent < threshold:
                self.level = level

    def runs(self, minimum):
        cursor = int(self.net.network_address)
        addr = type(self.net.network_address)
        for stop in sorted(map(int, self.blocked)) + [int(self.net.broadcast_address) + 1]:
            if stop - cursor >= minimum:
                yield addr(cursor), addr(cursor + minimum - 1), addr(stop - 1), stop - cursor
            cursor = stop + 1

    def page(self, page, size=30, descending=False):
        # Skip whole gaps so even the last page of an IPv6 subnet is bounded.
        pages = max(1, (self.free + size - 1) // size)
        page = min(max(1, page), pages)
        skip = (page - 1) * size
        limit = min(size, self.free - skip)
        if descending:
            skip = self.free - skip - limit
        ips = []
        cursor = int(self.net.network_address)
        address_type = type(self.net.network_address)
        stops = sorted(map(int, self.blocked))
        stops.append(int(self.net.broadcast_address) + 1)
        for stop in stops:
            gap = stop - cursor
            if skip < gap:
                first = cursor + skip
                ips.extend(address_type(i) for i in range(first, min(stop, first + limit - len(ips))))
                if len(ips) == limit:
                    break
            skip = max(0, skip - gap)
            cursor = stop + 1
        if descending:
            ips.reverse()
        return dict(ips=ips, pagination=dict(page=page, pages=pages, total=self.free, per_page=size))


def subnet_capacities(subnets):
    from capacity_alerts import thresholds
    from models import Subnet, DynamicLease, DhcpBinding, current_leases
    from collections import defaultdict
    limits = thresholds()
    groups = defaultdict(list)
    for subnet in subnets:
        groups[subnet.device_id].append(subnet)
    if not groups:
        return {}
    cutoff = datetime.utcnow() - timedelta(days=30)
    observations = db.select(AutoDiscovery.device_id, AutoDiscovery.ip, AutoDiscovery.last_seen).filter(
        AutoDiscovery.last_seen >= cutoff
    ).union_all(db.select(AccessHistory.device_id, AccessHistory.ip, AccessHistory.discovered_at).filter(
        AccessHistory.discovered_at >= cutoff
    )).subquery()
    recent = db.session.query(observations.c.device_id, observations.c.ip,
        db.func.max(observations.c.last_seen)).group_by(observations.c.device_id, observations.c.ip)
    unavailable = db.session.query(Subnet.device_id, IPAddress.ip).select_from(IPAddress).join(Subnet).filter(
        IPAddress.status != "free").union_all(
        db.session.query(NetworkEvent.device_id, NetworkEvent.ip).filter_by(active=True),
        db.session.query(DhcpBinding.device_id, DhcpBinding.ip).filter_by(active=True),
        current_leases().with_entities(DynamicLease.device_id, DynamicLease.ip))
    seen, blocked = defaultdict(dict), defaultdict(set)
    for did, raw, stamp in recent:
        try:
            addr = ip_address(raw)
        except ValueError:
            continue
        for key in {did, None} & groups.keys():
            seen[key][addr] = max(stamp, seen[key].get(addr, stamp))
    for did, raw in unavailable:
        try:
            addr = ip_address(raw)
        except ValueError:
            continue
        for key in {did, None} & groups.keys():
            blocked[key].add(addr)
    result = {}
    for key, items in groups.items():
        occupied = blocked[key].union(seen[key])
        index = {v: sorted(a for a in occupied if a.version == v) for v in (4, 6)}
        for s in items:
            result[s.id] = Capacity(s, index[ip_network(s.cidr, strict=False).version], seen[key], limits)
    return result
