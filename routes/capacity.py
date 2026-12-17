from models import DhcpBinding
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

from extensions import db
from models import AccessHistory, AutoDiscovery, IPAddress, NetworkEvent


class Capacity:
    def __init__(self, subnet, addresses, seen):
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
        self.level = "low" if self.percent <= 10 else "warning" if self.percent <= 25 else "normal"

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
    cutoff = datetime.utcnow() - timedelta(days=30)
    # History also covers discoveries removed from the review list.
    observations = db.select(AutoDiscovery.ip, AutoDiscovery.last_seen).filter(
        AutoDiscovery.last_seen >= cutoff
    ).union_all(db.select(AccessHistory.ip, AccessHistory.discovered_at).filter(
        AccessHistory.discovered_at >= cutoff
    )).subquery()
    recent = db.session.query(observations.c.ip, db.func.max(observations.c.last_seen)).group_by(
        observations.c.ip
    )
    seen = {}
    for raw, stamp in recent:
        try:
            addr = ip_address(raw)
        except ValueError:
            continue
        seen[addr] = max(stamp, seen.get(addr, stamp))

    # IPs are globally unique in the ledger, including overlapping subnets.
    occupied = set(seen)
    unavailable = db.session.query(IPAddress.ip).filter(IPAddress.status != "free").union_all(
        db.session.query(NetworkEvent.ip).filter_by(active=True), db.session.query(DhcpBinding.ip).filter_by(active=True))
    for (raw,) in unavailable:
        try:
            occupied.add(ip_address(raw))
        except ValueError:
            continue
    index = {v: sorted(addr for addr in occupied if addr.version == v) for v in (4, 6)}
    return {s.id: Capacity(s, index[ip_network(s.cidr, strict=False).version], seen) for s in subnets}
