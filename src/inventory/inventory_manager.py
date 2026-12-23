"""
inventory_manager.py
====================
Quản lý tập trung Inventory mạng cho kiến trúc Multi-Site Dashboard.
Hỗ trợ mở rộng động không giới hạn số lượng Site, Switch, Port và WAN Links.
Dữ liệu được tổng hợp động trực tiếp từ các tệp cấu hình và trạng thái hệ thống.
"""

import os
import yaml
from typing import Dict, List, Any, Optional
from datetime import datetime

from .schemas import (
    PortInfo,
    PortStatus,
    PortType,
    SwitchInventory,
    WANLinkInfo,
    RouterInfo,
    SiteInventory,
    SiteStatus,
    NetworkOverviewSummary
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIGS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "configs"))


class InventoryManager:
    def __init__(self, configs_dir: Optional[str] = None):
        self.configs_dir = configs_dir or DEFAULT_CONFIGS_DIR
        self.sdwan_config_path = os.path.join(self.configs_dir, "sdwan_sites.yaml")
        self.vlan_config_path = os.path.join(self.configs_dir, "vlan_config.yaml")
        self.vlan_meta_path = os.path.join(self.configs_dir, "vlan_meta.yaml")

    def _load_yaml(self, path: str) -> Dict[str, Any]:
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            print(f"[InventoryManager] Warning: failed to load {path}: {e}")
            return {}

    def build_inventory_from_dict(
        self,
        sdwan_cfg: Dict[str, Any],
        vlan_cfg: Dict[str, Any],
        telemetry_metrics: Optional[Dict[str, Any]] = None,
        controller_live_data: Optional[Dict[str, Any]] = None
    ) -> NetworkOverviewSummary:
        """
        Xây dựng NetworkOverviewSummary từ cấu trúc dict tùy ý.
        Được sử dụng cho cả production runtime và các bộ test fixture mở rộng đa site.
        """
        telemetry_metrics = telemetry_metrics or {}
        controller_live_data = controller_live_data or {}
        active_dpids = controller_live_data.get("active_dpids", [])
        port_stats = controller_live_data.get("port_stats", {})

        raw_sites = sdwan_cfg.get("sites", {})
        raw_switches = vlan_cfg.get("switches", [])

        # 1. Khởi tạo danh sách Site
        sites_map: Dict[str, SiteInventory] = {}
        for site_key, site_data in raw_sites.items():
            if not isinstance(site_data, dict):
                continue
            name = site_data.get("name", str(site_key).upper())
            loc = site_data.get("location", "")
            status = site_data.get("status", SiteStatus.ONLINE)
            sites_map[site_key] = SiteInventory(
                site_id=site_key,
                name=name,
                status=status,
                location=loc,
                routers=[],
                switches=[],
                wan_links=[],
                subnets=site_data.get("lan_subnets", [])
            )

        # Nếu không có site nào trong sdwan_cfg, tạo fallback "hq"
        if not sites_map:
            sites_map["hq"] = SiteInventory(
                site_id="hq",
                name="Headquarters (HQ)",
                status=SiteStatus.ONLINE
            )

        # 2. Xử lý Routers và WAN Links từ sdwan_cfg
        total_wans_all_sites = 0
        total_routers_all_sites = 0

        for site_key, site_data in raw_sites.items():
            if not isinstance(site_data, dict):
                continue
            site_inv = sites_map.get(site_key)
            if not site_inv:
                continue

            edges = site_data.get("edges", [])
            total_routers_all_sites += len(edges)

            site_wan_links: List[WANLinkInfo] = []

            for idx, edge in enumerate(edges):
                edge_id = edge.get("edge_id", f"{site_key}-edge-{idx+1}")
                mgmt_ip = edge.get("mgmt_ip", "")
                r_status = edge.get("status", "online")

                transports = edge.get("transports", [])
                tunnels = edge.get("tunnels", [])

                router_wans: List[WANLinkInfo] = []

                for t_idx, t in enumerate(transports):
                    color = t.get("color", "mpls")
                    gateway = t.get("gateway", "")
                    wan_ip = t.get("wan_ip", "")
                    interface = t.get("interface", f"eth{t_idx+1}")

                    # Tìm tunnel tương ứng với color
                    tun_info = next((tun for tun in tunnels if tun.get("color") == color), {})
                    tunnel_name = tun_info.get("name", "")
                    overlay_ip = tun_info.get("overlay_ip", "")

                    # Tên hiển thị WAN: WAN 1, WAN 2 hoặc theo color
                    wan_name = f"WAN {len(site_wan_links) + 1} ({color.upper()})"
                    transport_type = "MPLS" if "mpls" in color.lower() else ("Internet" if "internet" in color.lower() else "Cellular/5G")

                    # Lấy thông số telemetry thực tế từ dữ liệu giám sát
                    metric_key = f"{site_key}_{color}"
                    metric = telemetry_metrics.get(metric_key, {})
                    lat = metric.get("latency_ms", 0.0)
                    loss = metric.get("loss_pct", 0.0)
                    jit = metric.get("jitter_ms", 0.0)
                    tput = metric.get("throughput_kbps", 0.0)
                    util = metric.get("utilization_pct", 0.0)
                    w_status = metric.get("status", "disconnected" if not metric else "active")
                    role = t.get("role", "active")

                    wan_link = WANLinkInfo(
                        wan_id=f"{site_key}-{color}-{t_idx+1}",
                        name=wan_name,
                        color=color,
                        transport_type=transport_type,
                        interface=interface,
                        underlay_ip=wan_ip,
                        gateway=gateway,
                        tunnel_name=tunnel_name,
                        overlay_ip=overlay_ip,
                        status=w_status,
                        role=role,
                        latency_ms=lat,
                        loss_pct=loss,
                        jitter_ms=jit,
                        throughput_kbps=tput,
                        utilization_pct=util
                    )
                    router_wans.append(wan_link)
                    site_wan_links.append(wan_link)

                site_inv.routers.append(RouterInfo(
                    edge_id=edge_id,
                    name=edge_id.upper(),
                    mgmt_ip=mgmt_ip,
                    status=r_status,
                    transports=transports,
                    tunnels=tunnels,
                    wan_links=router_wans
                ))

            site_inv.wan_links = site_wan_links
            site_inv.total_wans = len(site_wan_links)
            site_inv.total_routers = len(site_inv.routers)
            total_wans_all_sites += len(site_wan_links)

        # 3. Phân bổ Switches động vào các Site
        total_switches_all_sites = len(raw_switches)

        for sw in raw_switches:
            dpid = int(sw.get("dpid", 0))
            sw_name = sw.get("name", f"Switch-{dpid}")
            assigned_site = sw.get("site")

            if not assigned_site:
                # Decoupling heuristic khi chưa có tag site rõ ràng:
                # Nếu tên chứa "branch" hoặc dpid == 6 -> branch, còn lại hq
                if "branch" in sw_name.lower() or dpid == 6:
                    assigned_site = "branch" if "branch" in sites_map else list(sites_map.keys())[-1]
                else:
                    assigned_site = "hq" if "hq" in sites_map else list(sites_map.keys())[0]

            if assigned_site not in sites_map:
                sites_map[assigned_site] = SiteInventory(
                    site_id=assigned_site,
                    name=f"Site {assigned_site.upper()}",
                    status=SiteStatus.ONLINE
                )

            site_inv = sites_map[assigned_site]

            # Xử lý Ports cho switch
            trunk_ports = [int(p) for p in sw.get("trunk_ports", [])]
            skip_ports = [int(p) for p in sw.get("skip_ports", [])]
            trunk_port_vlans = sw.get("trunk_port_vlans", {})

            # Lấy danh sách access ports
            access_ports_list = sw.get("access_ports", [])
            access_port_map: Dict[int, int] = {}
            for ap in access_ports_list:
                p_no = int(ap.get("port", 0))
                vid = int(ap.get("vlan", 1))
                if p_no > 0:
                    access_port_map[p_no] = vid

            # Xác định tổng số port (8, 16, 24, 48 hoặc theo max port đã cấu hình)
            configured_ports = trunk_ports + skip_ports + list(access_port_map.keys())
            max_p = max(configured_ports) if configured_ports else 8
            if "total_ports" in sw:
                total_ports = int(sw["total_ports"])
            elif max_p <= 8:
                total_ports = 8
            elif max_p <= 16:
                total_ports = 16
            elif max_p <= 24:
                total_ports = 24
            elif max_p <= 48:
                total_ports = 48
            else:
                total_ports = ((max_p + 7) // 8) * 8

            ports_info: List[PortInfo] = []
            for p in range(1, total_ports + 1):
                p_stat = port_stats.get(f"{dpid}_{p}", {})
                rx = p_stat.get("rx_bytes", 0)
                tx = p_stat.get("tx_bytes", 0)

                if p in trunk_ports:
                    allowed = [int(v) for v in trunk_port_vlans.get(str(p), trunk_port_vlans.get(p, []))]
                    ports_info.append(PortInfo(
                        port_no=p,
                        name=f"Port {p}",
                        port_type=PortType.TRUNK,
                        status=PortStatus.UP,
                        is_uplink=True,
                        vlan=1,
                        allowed_vlans=allowed,
                        connected_desc="Uplink / Trunk",
                        rx_bytes=rx,
                        tx_bytes=tx
                    ))
                elif p in access_port_map:
                    vid = access_port_map[p]
                    ports_info.append(PortInfo(
                        port_no=p,
                        name=f"Port {p}",
                        port_type=PortType.ACCESS,
                        status=PortStatus.UP,
                        is_uplink=False,
                        vlan=vid,
                        allowed_vlans=[vid],
                        connected_desc=f"Client (VLAN {vid})",
                        rx_bytes=rx,
                        tx_bytes=tx
                    ))
                elif p in skip_ports:
                    ports_info.append(PortInfo(
                        port_no=p,
                        name=f"Port {p}",
                        port_type=PortType.ACCESS,
                        status=PortStatus.DISABLED,
                        is_uplink=False,
                        vlan=None,
                        connected_desc="Disabled / Reserved",
                        rx_bytes=0,
                        tx_bytes=0
                    ))
                else:
                    ports_info.append(PortInfo(
                        port_no=p,
                        name=f"Port {p}",
                        port_type=PortType.ACCESS,
                        status=PortStatus.DOWN,
                        is_uplink=False,
                        vlan=1,
                        allowed_vlans=[1],
                        connected_desc="Disconnected",
                        rx_bytes=0,
                        tx_bytes=0
                    ))

            sw_status = "online"
            if active_dpids and dpid not in active_dpids:
                sw_status = "offline"

            site_inv.switches.append(SwitchInventory(
                dpid=dpid,
                name=sw_name,
                site_id=assigned_site,
                status=sw_status,
                management_ip=sw.get("management_ip", f"172.16.1.{dpid+10}"),
                total_ports=total_ports,
                ports=ports_info,
                trunk_ports=trunk_ports,
                skip_ports=skip_ports,
                flow_rules_count=sw.get("flow_rules_count", 12)
            ))

        for site_inv in sites_map.values():
            site_inv.total_switches = len(site_inv.switches)

        # 4. Tính toán chỉ số tổng thể toàn mạng (Global Network Overview)
        sites_list = list(sites_map.values())
        total_sites = len(sites_list)
        sites_online = sum(1 for s in sites_list if s.status == SiteStatus.ONLINE)
        sites_alerting = sum(1 for s in sites_list if s.status == SiteStatus.ALERTING)
        sites_offline = sum(1 for s in sites_list if s.status == SiteStatus.OFFLINE)

        # Tính toán SD-WAN Health dựa trên tỷ lệ WAN links active
        active_wans = sum(1 for s in sites_list for w in s.wan_links if w.status == "active")
        health_pct = round((active_wans / total_wans_all_sites * 100.0), 1) if total_wans_all_sites > 0 else 100.0

        return NetworkOverviewSummary(
            total_sites=total_sites,
            total_switches=total_switches_all_sites,
            total_routers=total_routers_all_sites,
            total_wan_links=total_wans_all_sites,
            sites_online=sites_online,
            sites_alerting=sites_alerting,
            sites_offline=sites_offline,
            sdwan_health_pct=health_pct,
            sites=sites_list
        )

    def get_live_inventory(
        self,
        telemetry_metrics: Optional[Dict[str, Any]] = None,
        controller_live_data: Optional[Dict[str, Any]] = None
    ) -> NetworkOverviewSummary:
        """
        Nạp cấu hình thực tế từ disk và tổng hợp live inventory từ sdwan_status.json thật.
        """
        sdwan_cfg = self._load_yaml(self.sdwan_config_path)
        vlan_cfg = self._load_yaml(self.vlan_config_path)

        if telemetry_metrics is None:
            telemetry_metrics = {}
            status_path = os.path.abspath(os.path.join(self.configs_dir, "..", "data", "sdwan_status.json"))
            if os.path.exists(status_path):
                try:
                    import json
                    with open(status_path, "r", encoding="utf-8") as f:
                        s_data = json.load(f)
                    last_upd = s_data.get("last_update")
                    is_stale = False
                    if last_upd:
                        try:
                            l_dt = datetime.strptime(last_upd, "%Y-%m-%d %H:%M:%S")
                            if (datetime.now() - l_dt).total_seconds() > 30.0:
                                is_stale = True
                        except Exception:
                            is_stale = True

                    tunnels = s_data.get("tunnels", {})
                    any_up = any(
                        t.get("status") == "UP" and float(t.get("latency_ms", 9999.0) or 9999.0) < 9000.0
                        for t in tunnels.values()
                    ) if tunnels else False

                    for t_name, t_info in tunnels.items():
                        col = t_info.get("color", "")
                        lat_val = float(t_info.get("latency_ms", 9999.0) or 9999.0)
                        is_tun_up = (t_info.get("status") == "UP" and lat_val < 9000.0)
                        for skey in list(sdwan_cfg.get("sites", {}).keys()) or ["hq", "branch"]:
                            telemetry_metrics[f"{skey}_{col}"] = {
                                "latency_ms": round(lat_val, 3) if not is_stale else 0.0,
                                "loss_pct": round(float(t_info.get("loss_pct", 0.0) or 0.0), 2) if not is_stale else 0.0,
                                "jitter_ms": round(float(t_info.get("jitter_ms", 0.0) or 0.0), 2) if not is_stale else 0.0,
                                "throughput_kbps": round(float(t_info.get("throughput_kbps", 0.0) or 0.0), 1) if not is_stale else 0.0,
                                "utilization_pct": round(float(t_info.get("utilization_pct", 0.0) or 0.0), 1) if not is_stale else 0.0,
                                "status": ("active" if is_tun_up else "down") if not is_stale else "stale"
                            }

                    if tunnels and not is_stale and not any_up:
                        for skey, sdata in sdwan_cfg.get("sites", {}).items():
                            if skey != "hq" and "status" not in sdata:
                                sdata["status"] = SiteStatus.ALERTING
                except Exception as e:
                    print(f"[InventoryManager] Warning reading sdwan_status: {e}")

        return self.build_inventory_from_dict(
            sdwan_cfg=sdwan_cfg,
            vlan_cfg=vlan_cfg,
            telemetry_metrics=telemetry_metrics,
            controller_live_data=controller_live_data
        )

    def get_site(self, site_id: str, live_summary: Optional[NetworkOverviewSummary] = None) -> Optional[SiteInventory]:
        summary = live_summary or self.get_live_inventory()
        for site in summary.sites:
            if site.site_id == site_id:
                return site
        return None

    def get_switch(self, dpid: int, live_summary: Optional[NetworkOverviewSummary] = None) -> Optional[SwitchInventory]:
        summary = live_summary or self.get_live_inventory()
        for site in summary.sites:
            for sw in site.switches:
                if sw.dpid == dpid:
                    return sw
        return None
