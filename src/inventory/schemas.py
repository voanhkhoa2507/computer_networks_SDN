"""
schemas.py
==========
Định nghĩa cấu trúc dữ liệu chuẩn cho Kiến trúc Dashboard Multi-Site mở rộng động.
Hỗ trợ không giới hạn số lượng Site, Switch, Port và WAN Links.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import json
from datetime import datetime


class PortStatus:
    UP = "UP"
    DOWN = "DOWN"
    DISABLED = "DISABLED"
    UNKNOWN = "UNKNOWN"


class PortType:
    ACCESS = "ACCESS"
    TRUNK = "TRUNK"
    UPLINK = "UPLINK"


class SiteStatus:
    ONLINE = "online"
    ALERTING = "alerting"
    OFFLINE = "offline"


@dataclass
class PortInfo:
    port_no: int
    name: str = ""
    port_type: str = PortType.ACCESS
    status: str = PortStatus.DOWN
    is_uplink: bool = False
    vlan: Optional[int] = None
    allowed_vlans: List[int] = field(default_factory=list)
    connected_desc: str = ""
    rx_bytes: int = 0
    tx_bytes: int = 0
    speed: str = "Auto negotiate"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SwitchInventory:
    dpid: int
    name: str
    site_id: str = "hq"
    status: str = "online"
    management_ip: Optional[str] = None
    total_ports: int = 8
    ports: List[PortInfo] = field(default_factory=list)
    trunk_ports: List[int] = field(default_factory=list)
    skip_ports: List[int] = field(default_factory=list)
    flow_rules_count: int = 0
    last_seen: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WANLinkInfo:
    wan_id: str
    name: str
    color: str                   # e.g., "mpls", "public-internet", "lte"
    transport_type: str          # e.g., "MPLS", "Internet", "5G"
    interface: str = "eth1"
    underlay_ip: str = ""
    gateway: str = ""
    tunnel_name: str = ""
    overlay_ip: str = ""
    status: str = "active"       # "active", "ready", "alerting", "down"
    role: str = "active"         # "active", "standby"
    latency_ms: float = 0.0
    loss_pct: float = 0.0
    jitter_ms: float = 0.0
    throughput_kbps: float = 0.0
    utilization_pct: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RouterInfo:
    edge_id: str
    name: str
    mgmt_ip: str
    status: str = "online"
    transports: List[Dict[str, Any]] = field(default_factory=list)
    tunnels: List[Dict[str, Any]] = field(default_factory=list)
    wan_links: List[WANLinkInfo] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SiteInventory:
    site_id: str
    name: str
    status: str = SiteStatus.ONLINE
    location: str = ""
    routers: List[RouterInfo] = field(default_factory=list)
    switches: List[SwitchInventory] = field(default_factory=list)
    wan_links: List[WANLinkInfo] = field(default_factory=list)
    subnets: List[Dict[str, Any]] = field(default_factory=list)
    total_switches: int = 0
    total_routers: int = 0
    total_wans: int = 0
    active_alerts_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkOverviewSummary:
    total_sites: int = 0
    total_switches: int = 0
    total_routers: int = 0
    total_wan_links: int = 0
    sites_online: int = 0
    sites_alerting: int = 0
    sites_offline: int = 0
    sdwan_health_pct: float = 100.0
    sites: List[SiteInventory] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)
