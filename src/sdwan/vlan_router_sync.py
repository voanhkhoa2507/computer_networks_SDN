"""
VLAN Router Synchronizer & Automation
====================================
Tu dong tao Sub-interface (eth3.<vid>) va bom static route qua SD-WAN tunnel
tren cac Edge Routers (HQ-Edge-1, HQ-Edge-2, BR-Edge) khi VLAN duoc tao/trien khai.
Ho tro mo rong da chi nhanh (Multi-Site: HQ, Branch 1, Branch 2...).
"""

import os
import time
import yaml
import logging
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib

from sdwan.route_distributor import RouteDistributor

log = logging.getLogger("VlanRouterSync")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIGS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "configs"))
SDWAN_SITES_PATH = os.path.join(CONFIGS_DIR, "sdwan_sites.yaml")
VLAN_CONFIG_PATH = os.path.join(CONFIGS_DIR, "vlan_config.yaml")
VLAN_META_PATH = os.path.join(CONFIGS_DIR, "vlan_meta.yaml")

ROUTER_HQ_1 = "172.16.1.144"
ROUTER_HQ_2 = "172.16.1.146"
ROUTER_BR   = "172.16.1.145"

TUN_MPLS_HQ_IP = "10.100.1.1" # Nexthop ma BR tro ve HQ
TUN_INET_HQ_IP = "10.100.2.1"
TUN_MPLS_BR_IP = "10.100.1.2" # Nexthop ma HQ tro ve BR
TUN_INET_BR_IP = "10.100.2.2"

TELNET_TIMEOUT = 3

def _exec_telnet_cmds(ip, cmds, timeout=TELNET_TIMEOUT):
    """Thuc thi mot hoac nhieu lenh shell qua Telnet."""
    try:
        tn = telnetlib.Telnet(ip, 23, timeout=timeout)
        tn.write(b"\r\n")
        time.sleep(0.2)
        tn.read_very_eager()
        for cmd in cmds:
            tn.write(cmd.encode('ascii') + b"\r\n")
            time.sleep(0.25)
        out = tn.read_very_eager().decode('utf-8', errors='ignore')
        tn.close()
        return True, out
    except Exception as e:
        log.warning(f"Loi Telnet {ip}: {e}")
        return False, str(e)

def get_router_ip_for_site(site_id):
    """Xac dinh Management IP cua Gateway Edge Router theo Site."""
    if site_id == "hq":
        return ROUTER_HQ_1
    if site_id == "branch":
        return ROUTER_BR
    if os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "r", encoding="utf-8") as f:
                d = yaml.safe_load(f) or {}
                s = d.get("sites", {}).get(site_id, {})
                edges = s.get("edges", [])
                if edges and "mgmt_ip" in edges[0]:
                    return edges[0]["mgmt_ip"]
        except Exception:
            pass
    return ROUTER_BR

def determine_vlan_site_and_gw(vid, subnet=None, gateway=None, site=None):
    """
    Xac dinh site, subnet va gateway tuong ung.
    Quy uoc IP chuan:
      - HQ: Subnet 10.0.<vid>.0/24, Gateway: 10.0.<vid>.254
      - Branch: Subnet 10.1.<vid>.0/24, Gateway: 10.1.<vid>.254
      - Branch X: Subnet 10.X.<vid>.0/24, Gateway: 10.X.<vid>.254
    """
    if not site:
        if subnet and "10.1." in subnet:
            site = "branch"
        elif subnet and "10.0." in subnet:
            site = "hq"
        else:
            site = "hq"

    if not subnet:
        if site == "branch":
            subnet = f"10.1.{vid}.0/24"
        elif site.startswith("branch") and site != "branch":
            num = site.replace("branch", "").replace("_", "")
            subnet = f"10.{num}.{vid}.0/24" if num.isdigit() else f"10.2.{vid}.0/24"
        else:
            subnet = f"10.0.{vid}.0/24"

    if not gateway:
        base = subnet.split("/")[0]
        gateway = ".".join(base.split(".")[:3]) + ".254"

    return site, subnet, gateway

def provision_single_vlan_on_router(vid, name=None, subnet=None, gateway=None, site=None, priority="normal"):
    """
    1. Tao sub-interface eth3.<vid> tren router cua site (HQ-Edge-1 hoac BR-Edge/Edge site).
    2. Gan IP Gateway cho sub-interface va bat UP.
    3. Bom Static Route den subnet nay vao router cua site doi dien qua tunnel SD-WAN.
    4. Neu o HQ: Quang ba subnet vao OSPF Area 0 tren HQ-Edge-1 de HQ-Edge-2 nhan qua eth2.
    5. Ghi subnet vao configs/sdwan_sites.yaml neu chua ton tai.
    """
    site, subnet, gateway = determine_vlan_site_and_gw(vid, subnet, gateway, site)
    name = name or f"VLAN {vid}"

    log.info(f"[VlanRouterSync] Khoi tao VLAN {vid} ({name}) cho [{site}]: Subnet={subnet}, GW={gateway}")

    # 1. Tao Sub-interface tren Gateway Router
    subif_cmds = [
        "ip route del default dev eth0 2>/dev/null",
        "ip link set eth3 up 2>/dev/null",
        f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null",
        f"ip addr add {gateway}/24 dev eth3.{vid} 2>/dev/null",
        f"ip link set eth3.{vid} up"
    ]

    target_router = get_router_ip_for_site(site)
    ok, out = _exec_telnet_cmds(target_router, subif_cmds)
    if ok:
        log.info(f"  [+] Da tao sub-interface eth3.{vid} ({gateway}/24) tren Router {target_router}")
    else:
        log.warning(f"  [-] Khong the tao sub-interface tren {target_router}: {out}")

    # 2. Bom Static Route qua Overlay SD-WAN va quang ba OSPF
    distributor = RouteDistributor(timeout=3)
    if site != "hq":
        # Subnet cua Chi nhanh -> Bom vao HQ-Edge-1 (qua tun-mpls) va HQ-Edge-2 (qua tun-inet)
        distributor.push_route(ROUTER_HQ_1, subnet, TUN_MPLS_BR_IP)
        distributor.push_route(ROUTER_HQ_2, subnet, TUN_INET_BR_IP)
    else:
        # Subnet cua HQ -> Bom vao BR-Edge (qua tun-mpls)
        distributor.push_route(ROUTER_BR, subnet, TUN_MPLS_HQ_IP)
        # Quang ba vao OSPF Area 0 tren HQ-Edge-1 de HQ-Edge-2 hoc duoc qua eth2
        ospf_cmds = [
            "vtysh",
            "configure terminal",
            "router ospf",
            "network 10.0.0.0/16 area 0",
            f"network {subnet} area 0",
            "end",
            "write",
            "exit"
        ]
        _exec_telnet_cmds(ROUTER_HQ_1, ospf_cmds)
        log.info(f"  [+] Da quang ba {subnet} vao OSPF tren HQ-Edge-1 (HQ-Edge-2 dong bo qua eth2)")

    # 3. Cap nhat vao configs/sdwan_sites.yaml
    if os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "r", encoding="utf-8") as f:
                sdwan_data = yaml.safe_load(f) or {}

            sites = sdwan_data.setdefault("sites", {})
            target_site = sites.setdefault(site, {})
            subnets = target_site.setdefault("lan_subnets", [])

            existing = False
            for s in subnets:
                if s.get("vlan") == vid or s.get("prefix") == subnet:
                    existing = True
                    break

            if not existing:
                subnets.append({
                    "prefix": subnet,
                    "vlan": vid,
                    "name": name,
                    "priority": priority
                })
                with open(SDWAN_SITES_PATH, "w", encoding="utf-8") as f:
                    yaml.dump(sdwan_data, f, allow_unicode=True, default_flow_style=False)
                log.info(f"  [+] Da luu Subnet {subnet} ({name}) vao configs/sdwan_sites.yaml")
        except Exception as e:
            log.warning(f"  [-] Loi cap nhat sdwan_sites.yaml: {e}")

    return True

def deprovision_single_vlan_on_router(vid, subnet=None, site=None):
    """
    Xoa sub-interface eth3.<vid> va rut route khoi router doi dien khi VLAN bi xoa/huy.
    """
    site, subnet, _ = determine_vlan_site_and_gw(vid, subnet, None, site)
    log.info(f"[VlanRouterSync] Huy VLAN {vid} tren [{site}]: Subnet={subnet}")

    # 1. Xoa sub-interface
    del_cmds = [f"ip link del eth3.{vid} 2>/dev/null"]
    target_router = get_router_ip_for_site(site)
    _exec_telnet_cmds(target_router, del_cmds)

    # 2. Rut route va go bo khoi OSPF
    distributor = RouteDistributor(timeout=3)
    if site != "hq":
        distributor.remove_route(ROUTER_HQ_1, subnet, TUN_MPLS_BR_IP)
        distributor.remove_route(ROUTER_HQ_2, subnet, TUN_INET_BR_IP)
    else:
        distributor.remove_route(ROUTER_BR, subnet, TUN_MPLS_HQ_IP)
        del_ospf_cmds = [
            "vtysh",
            "configure terminal",
            "router ospf",
            f"no network {subnet} area 0",
            "end",
            "write",
            "exit"
        ]
        _exec_telnet_cmds(ROUTER_HQ_1, del_ospf_cmds)

    # 3. Xoa khoi sdwan_sites.yaml
    if os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "r", encoding="utf-8") as f:
                sdwan_data = yaml.safe_load(f) or {}
            sites = sdwan_data.get("sites", {})
            if site in sites:
                subnets = sites[site].get("lan_subnets", [])
                sites[site]["lan_subnets"] = [s for s in subnets if s.get("vlan") != vid and s.get("prefix") != subnet]
                with open(SDWAN_SITES_PATH, "w", encoding="utf-8") as f:
                    yaml.dump(sdwan_data, f, allow_unicode=True, default_flow_style=False)
        except Exception as e:
            log.warning(f"Loi cap nhat sdwan_sites.yaml khi xoa: {e}")

    return True

def sync_all_vlans_to_routers(active_vlans=None):
    """
    Dong bo TOAN BO VLANs dang hoat dong xuong cac Edge Routers:
    1. Tao day du cac sub-interfaces tren HQ-Edge-1 va BR-Edge (va cac site khac).
    2. Bom day du routes hai chieu giua HQ va cac Chi nhanh.
    3. Quang ba toan bo subnet HQ vao OSPF Area 0 tren HQ-Edge-1.
    """
    log.info("[VlanRouterSync] Bat dau dong bo toan bo sub-interfaces va routes tren Edge Routers...")

    sdwan_data = {}
    if os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "r", encoding="utf-8") as f:
                sdwan_data = yaml.safe_load(f) or {}
        except Exception:
            pass

    sites = sdwan_data.setdefault("sites", {})
    hq_subnets = sites.setdefault("hq", {}).setdefault("lan_subnets", [])
    branch_subnets = sites.setdefault("branch", {}).setdefault("lan_subnets", [])

    # Load vlan_meta & vlan_config de dam bao tat ca VLANs active deu co mat
    if active_vlans is None and os.path.exists(VLAN_CONFIG_PATH):
        try:
            with open(VLAN_CONFIG_PATH, "r", encoding="utf-8") as f:
                vc = yaml.safe_load(f) or {}
                active_vlans = vc.get("vlans", [])
        except Exception:
            active_vlans = []

    vlan_meta = {}
    if os.path.exists(VLAN_META_PATH):
        try:
            with open(VLAN_META_PATH, "r", encoding="utf-8") as f:
                vlan_meta = yaml.safe_load(f) or {}
        except Exception:
            pass

    registered_vlans = {s.get("vlan") for s in hq_subnets} | {s.get("vlan") for s in branch_subnets}
    need_save = False
    if active_vlans:
        for vid in active_vlans:
            if vid not in registered_vlans:
                meta_item = vlan_meta.get(vid) or vlan_meta.get(str(vid)) or {}
                site = meta_item.get("site")
                sub = meta_item.get("subnet")
                gw = meta_item.get("gateway")
                name = meta_item.get("name", f"VLAN {vid}")
                prio = meta_item.get("priority", "normal")
                site, sub, gw = determine_vlan_site_and_gw(vid, sub, gw, site)
                entry = {"prefix": sub, "vlan": vid, "name": name, "priority": prio}
                if site == "branch":
                    branch_subnets.append(entry)
                else:
                    hq_subnets.append(entry)
                need_save = True

    if need_save and os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "w", encoding="utf-8") as f:
                yaml.dump(sdwan_data, f, allow_unicode=True, default_flow_style=False)
        except Exception as e:
            log.warning(f"Error saving updated sdwan_sites.yaml: {e}")

    # 1. Dong bo HQ-Edge-1 Sub-interfaces
    hq1_cmds = ["ip route del default dev eth0 2>/dev/null", "ip link set eth3 up 2>/dev/null"]
    for sub in hq_subnets:
        vid = sub.get("vlan")
        if vid:
            gw = f"10.0.{vid}.254/24"
            hq1_cmds.append(f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null")
            hq1_cmds.append(f"ip addr add {gw} dev eth3.{vid} 2>/dev/null")
            hq1_cmds.append(f"ip link set eth3.{vid} up")
    _exec_telnet_cmds(ROUTER_HQ_1, hq1_cmds)

    # 2. Dong bo BR-Edge Sub-interfaces
    br_cmds = ["ip route del default dev eth0 2>/dev/null", "ip link set eth3 up 2>/dev/null"]
    for sub in branch_subnets:
        vid = sub.get("vlan")
        if vid:
            gw = f"10.1.{vid}.254/24"
            br_cmds.append(f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null")
            br_cmds.append(f"ip addr add {gw} dev eth3.{vid} 2>/dev/null")
            br_cmds.append(f"ip link set eth3.{vid} up")
    _exec_telnet_cmds(ROUTER_BR, br_cmds)

    # Xoa kernel default route tren ca HQ-Edge-2 neu co
    _exec_telnet_cmds(ROUTER_HQ_2, ["ip route del default dev eth0 2>/dev/null"])

    # 3. Dong bo Routes hai chieu (batch update toc do cao)
    distributor = RouteDistributor(timeout=3)

    # Route HQ sang BR-Edge
    br_ops = [('add', s['prefix'], TUN_MPLS_HQ_IP) for s in hq_subnets]
    distributor.batch_update_routes(ROUTER_BR, br_ops)

    # Route Branch sang HQ-Edge-1 va HQ-Edge-2
    hq1_ops = [('add', s['prefix'], TUN_MPLS_BR_IP) for s in branch_subnets]
    distributor.batch_update_routes(ROUTER_HQ_1, hq1_ops)

    hq2_ops = [('add', s['prefix'], TUN_INET_BR_IP) for s in branch_subnets]
    distributor.batch_update_routes(ROUTER_HQ_2, hq2_ops)

    # 4. Quang ba toan bo subnet HQ vao OSPF Area 0 tren HQ-Edge-1 de HQ-Edge-2 nhan duoc qua eth2
    hq_ospf_cmds = [
        "vtysh",
        "configure terminal",
        "router ospf",
        "network 10.0.0.0/16 area 0",
    ]
    for s in hq_subnets:
        pfx = s.get("prefix")
        if pfx:
            hq_ospf_cmds.append(f"network {pfx} area 0")
    hq_ospf_cmds.extend(["end", "write", "exit"])
    _exec_telnet_cmds(ROUTER_HQ_1, hq_ospf_cmds)

    log.info("[VlanRouterSync] Hoan tat dong bo toan bo Edge Routers va OSPF Area 0!")
    return True
