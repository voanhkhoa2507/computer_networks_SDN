"""
Topology Discovery & Multi-Site SD-WAN Aggregation Engine
=========================================================
Cung cap du lieu topology hai WAN (ISP-MPLS & ISP-Internet), phan biet
Physical Underlay Links va Logical Overlay Tunnels, dong thoi ho tro
Multi-Site SD-WAN dong theo configs/sdwan_sites.yaml va telemetry thoi gian thuc.
"""

import os
import json
import yaml
import requests
from requests.auth import HTTPBasicAuth

# GNS3 Connection Info
GNS3_URL = "http://192.168.121.1:3080"
GNS3_AUTH = HTTPBasicAuth('admin', 'CfBIzxIDXr7fMeXXFEbyRUxmD0xGc1LKYHtUfyFx4VuCMgTJGehw2sP6j2L6LMHK')
GNS3_PROJECT_ID = '994c7a0f-1254-4c92-90ca-ee463f920e7a'

def discover_gns3_nodes(timeout=0.8):
    """Truy van trang thai thuc te cua cac node trong project GNS3 (started / stopped)."""
    node_map = {}
    try:
        url = f"{GNS3_URL}/v2/projects/{GNS3_PROJECT_ID}/nodes"
        resp = requests.get(url, auth=GNS3_AUTH, timeout=timeout)
        if resp.status_code == 200:
            for n in resp.json():
                node_map[n.get('name')] = {
                    "status": n.get('status'),  # 'started', 'stopped'
                    "node_id": n.get('node_id'),
                    "node_type": n.get('node_type')
                }
    except Exception:
        # Graceful fallback: GNS3 server off / timeout
        pass
    return node_map

def get_topology_diagram_data(vlan_cfg, sw_stat_map, online_dpids, sdwan_cfg_path, sdwan_status_path):
    """
    Tong hop Topology toan dien:
    - 2 WAN clouds rieng biet: ISP-MPLS va ISP-Internet
    - HQ Routers rieng biet: HQ-Edge-1 va HQ-Edge-2 kem Interlink
    - Branch Routers dong tu sdwan_sites.yaml
    - Physical Underlay Links
    - Logical Overlay Tunnels kem BFD telemetry
    - OpenFlow switches (Dist & Access) va Host VLANs
    """
    gns3_nodes = discover_gns3_nodes(timeout=0.6)

    # Load SD-WAN Sites
    sdwan_cfg = {}
    if os.path.exists(sdwan_cfg_path):
        try:
            with open(sdwan_cfg_path, "r", encoding="utf-8") as f:
                sdwan_cfg = yaml.safe_load(f) or {}
        except Exception:
            pass
    sites = sdwan_cfg.get("sites", {})

    # Load live telemetry
    sdwan_status = {}
    if os.path.exists(sdwan_status_path):
        try:
            with open(sdwan_status_path, "r", encoding="utf-8") as f:
                sdwan_status = json.load(f) or {}
        except Exception:
            pass
    tunnels_live = sdwan_status.get("tunnels", {})
    subnets_live = sdwan_status.get("subnets", [])

    nodes = []
    edges = []

    CANVAS_W = 1380
    hq_right_boundary = int(CANVAS_W * 0.72)
    branch_cx = int(CANVAS_W * 0.88)

    # 1. WAN Clouds (layer -1)
    mpls_gns3 = gns3_nodes.get("ISP-MPLS", {})
    inet_gns3 = gns3_nodes.get("ISP-Internet", {})
    nodes.append({
        "id": "isp-mpls",
        "label": "ISP-MPLS",
        "type": "cloud",
        "layer": -1,
        "wan_type": "MPLS",
        "ip": "172.30.1.1 / 172.30.2.1",
        "online": mpls_gns3.get("status", "started") == "started" if gns3_nodes else True,
        "_x": 380, "_y": 25
    })
    nodes.append({
        "id": "isp-internet",
        "label": "ISP-Internet",
        "type": "cloud",
        "layer": -1,
        "wan_type": "Internet",
        "ip": "192.168.1.1 / 192.168.2.1",
        "online": inet_gns3.get("status", "started") == "started" if gns3_nodes else True,
        "_x": 720, "_y": 25
    })

    # 2. Edge Routers (layer 0)
    hq1_gns3 = gns3_nodes.get("HQ-Edge-1", {})
    hq2_gns3 = gns3_nodes.get("HQ-Edge-2", {})
    nodes.append({
        "id": "hq-edge-1",
        "label": "HQ-Edge-1",
        "type": "router",
        "layer": 0,
        "site": "hq",
        "mgmt_ip": "172.16.1.144",
        "wan_ip": "172.30.1.2 (MPLS)",
        "online": hq1_gns3.get("status", "started") == "started" if gns3_nodes else True,
        "_x": 220, "_y": 130
    })
    nodes.append({
        "id": "hq-edge-2",
        "label": "HQ-Edge-2",
        "type": "router",
        "layer": 0,
        "site": "hq",
        "mgmt_ip": "172.16.1.146",
        "wan_ip": "192.168.1.2 (Internet)",
        "online": hq2_gns3.get("status", "started") == "started" if gns3_nodes else True,
        "_x": 560, "_y": 130
    })

    # Branch Routers (dynamic from sites)
    branch_sites = [sid for sid in sites if sid != "hq"]
    if not branch_sites:
        branch_sites = ["branch"]

    branch_nodes_map = {}
    for idx, b_id in enumerate(branch_sites):
        b_info = sites.get(b_id, {})
        b_edges = b_info.get("edges", [])
        edge_id = b_edges[0].get("edge_id", f"{b_id}-edge") if b_edges else f"{b_id}-edge"
        mgmt_ip = b_edges[0].get("mgmt_ip", "172.16.1.145") if b_edges else "172.16.1.145"
        
        # Check GNS3 status
        g_name = "BR-Edge" if b_id == "branch" else edge_id
        b_gns3 = gns3_nodes.get(g_name, {})
        is_online = b_gns3.get("status", "started") == "started" if gns3_nodes else True

        bx = branch_cx + idx * 160
        node_id = f"edge-{b_id}"
        branch_nodes_map[b_id] = node_id
        nodes.append({
            "id": node_id,
            "label": edge_id.upper() if len(edge_id) <= 8 else edge_id,
            "type": "router",
            "layer": 0,
            "site": b_id,
            "site_name": b_info.get("name", b_id),
            "mgmt_ip": mgmt_ip,
            "online": is_online,
            "_x": bx, "_y": 130
        })

    # 3. Physical Underlay Links
    # HQ-Edge-1 <-> ISP-MPLS
    edges.append({
        "from": "hq-edge-1", "to": "isp-mpls", "label": "eth1 • 172.30.1.2",
        "type": "underlay", "style": "solid", "status": "up"
    })
    # HQ-Edge-2 <-> ISP-Internet
    edges.append({
        "from": "hq-edge-2", "to": "isp-internet", "label": "eth1 • 192.168.1.2",
        "type": "underlay", "style": "solid", "status": "up"
    })
    # Interlink HQ-Edge-1 <-> HQ-Edge-2
    edges.append({
        "from": "hq-edge-1", "to": "hq-edge-2", "label": "eth2 • 10.255.1.0/30",
        "type": "underlay", "style": "dashed", "status": "up"
    })

    # Branch links to WANs
    for b_id in branch_sites:
        b_node_id = branch_nodes_map[b_id]
        edges.append({
            "from": "isp-mpls", "to": b_node_id, "label": "eth1 • 172.30.2.2",
            "type": "underlay", "style": "solid", "status": "up"
        })
        edges.append({
            "from": "isp-internet", "to": b_node_id, "label": "eth2 • 192.168.2.2",
            "type": "underlay", "style": "solid", "status": "up"
        })

    # 4. Logical Overlay Tunnels (with Live Telemetry)
    # Tunnel MPLS
    mpls_tun = tunnels_live.get("tun-mpls", {})
    mpls_up = mpls_tun.get("status") == "UP" and mpls_tun.get("latency_ms", 9999) < 9000
    edges.append({
        "from": "hq-edge-1",
        "to": branch_nodes_map.get("branch", "edge-branch"),
        "tunnel_id": "tun-mpls",
        "label": f"tun-mpls ({mpls_tun.get('latency_ms', 0):.1f}ms • {mpls_tun.get('loss_pct', 0):.0f}% loss)",
        "type": "tunnel",
        "transport": "MPLS",
        "overlay_subnet": "10.100.1.0/30",
        "status": "UP" if mpls_up else "DOWN",
        "latency_ms": mpls_tun.get("latency_ms", 9999.0),
        "loss_pct": mpls_tun.get("loss_pct", 100.0),
        "role": "PRIMARY",
        "style": "dashed"
    })

    # Tunnel Internet
    inet_tun = tunnels_live.get("tun-inet", {})
    inet_up = inet_tun.get("status") == "UP" and inet_tun.get("latency_ms", 9999) < 9000
    edges.append({
        "from": "hq-edge-2",
        "to": branch_nodes_map.get("branch", "edge-branch"),
        "tunnel_id": "tun-inet",
        "label": f"tun-inet ({inet_tun.get('latency_ms', 0):.1f}ms • {inet_tun.get('loss_pct', 0):.0f}% loss)",
        "type": "tunnel",
        "transport": "Internet",
        "overlay_subnet": "10.100.2.0/30",
        "status": "UP" if inet_up else "DOWN",
        "latency_ms": inet_tun.get("latency_ms", 9999.0),
        "loss_pct": inet_tun.get("loss_pct", 100.0),
        "role": "HOT STANDBY" if mpls_up else "ACTIVE FAILOVER",
        "style": "dashed"
    })

    # 5. OpenFlow Switches & Hosts
    switches = vlan_cfg.get("switches", [])
    vlans = vlan_cfg.get("vlans", [])

    dist_switches = [s for s in switches if not s.get("access_ports")]
    hq_access = [s for s in switches if s.get("access_ports") and len(s.get("trunk_ports", [])) >= 2]
    branch_access = [s for s in switches if s.get("access_ports") and len(s.get("trunk_ports", [])) <= 1]

    def evenly_spaced(count, y, x_start=80, x_end=None):
        x_end = x_end or (CANVAS_W - 80)
        if count == 0: return []
        if count == 1: return [((x_start + x_end) // 2, y)]
        step = (x_end - x_start) / (count - 1)
        return [(int(x_start + i * step), y) for i in range(count)]

    # Distribution Switches (layer 1)
    dist_positions = evenly_spaced(len(dist_switches), 270, x_start=220, x_end=560)
    dist_node_ids = []
    for i, sw in enumerate(dist_switches):
        dpid = sw["dpid"]
        node_id = f"sw-{dpid}"
        x, _ = dist_positions[i] if i < len(dist_positions) else (380, 270)
        st = sw_stat_map.get(dpid, {})
        nodes.append({
            "id": node_id, "label": sw["name"], "type": "switch",
            "dpid": dpid, "online": dpid in online_dpids, "layer": 1,
            "flow_count": st.get("flow_count", 0),
            "rules_synced": st.get("rules_synced", False),
            "port_count": st.get("port_count", 0),
            "_x": x, "_y": 270
        })
        dist_node_ids.append(node_id)
        # Nối lên HQ-Edge-1 và HQ-Edge-2
        if i == 0:
            edges.append({"from": "hq-edge-1", "to": node_id, "label": "eth3 ↔ eth1", "type": "underlay", "style": "solid"})
        else:
            edges.append({"from": "hq-edge-2", "to": node_id, "label": "eth3 ↔ eth1", "type": "underlay", "style": "solid"})

    # Cross-link giữa Distribution switches
    for i in range(len(dist_node_ids)):
        for j in range(i+1, len(dist_node_ids)):
            edges.append({"from": dist_node_ids[i], "to": dist_node_ids[j],
                           "label": "cross-link • eth3", "style": "dashed", "type": "underlay"})

    # HQ Access Switches (layer 2)
    hq_positions = evenly_spaced(len(hq_access), 420, x_start=60, x_end=hq_right_boundary - 60)
    for i, sw in enumerate(hq_access):
        dpid = sw["dpid"]
        node_id = f"sw-{dpid}"
        x, _ = hq_positions[i] if i < len(hq_positions) else (300, 420)
        st = sw_stat_map.get(dpid, {})
        nodes.append({
            "id": node_id, "label": sw["name"], "type": "switch",
            "dpid": dpid, "online": dpid in online_dpids, "layer": 2,
            "flow_count": st.get("flow_count", 0),
            "rules_synced": st.get("rules_synced", False),
            "port_count": st.get("port_count", 0),
            "_x": x, "_y": 420
        })
        # Nối lên các Dist
        for dist_id in dist_node_ids:
            edges.append({"from": dist_id, "to": node_id, "label": "trunk", "type": "underlay", "style": "solid"})

        # Access Ports -> Hosts (layer 3)
        aps = sw.get("access_ports", [])
        spread = max(60, 50 * len(aps))
        ap_xs = evenly_spaced(len(aps), 570, x_start=x - spread // 2, x_end=x + spread // 2)
        for j, ap in enumerate(aps):
            vlan = ap.get("vlan")
            host_id = f"host-{dpid}-{ap['port']}"
            configured = vlan in vlans
            hx = ap_xs[j][0] if j < len(ap_xs) else x
            nodes.append({
                "id": host_id, "label": ap.get("desc", f"PC-VLAN{vlan}"), "type": "host",
                "layer": 3, "vlan": vlan, "configured": configured, "_x": hx, "_y": 570
            })
            edges.append({
                "from": node_id, "to": host_id,
                "label": f"VLAN {vlan}" if configured else "",
                "type": "underlay", "style": "solid"
            })

    # Branch Access Switches (layer 2)
    for i, sw in enumerate(branch_access):
        dpid = sw["dpid"]
        node_id = f"sw-{dpid}"
        x = branch_cx + i * 160
        st = sw_stat_map.get(dpid, {})
        nodes.append({
            "id": node_id, "label": sw["name"], "type": "switch",
            "dpid": dpid, "online": dpid in online_dpids, "layer": 2,
            "flow_count": st.get("flow_count", 0),
            "rules_synced": st.get("rules_synced", False),
            "port_count": st.get("port_count", 0),
            "_x": x, "_y": 420
        })
        # Nối lên Branch Edge router tương ứng
        b_edge_node = branch_nodes_map.get("branch", "edge-branch")
        edges.append({"from": b_edge_node, "to": node_id, "label": "eth3 ↔ eth1", "type": "underlay", "style": "solid"})

        # Access Ports -> Hosts
        aps = sw.get("access_ports", [])
        spread = max(80, 60 * len(aps))
        ap_xs = evenly_spaced(len(aps), 570, x_start=x - spread // 2, x_end=x + spread // 2)
        for j, ap in enumerate(aps):
            vlan = ap.get("vlan")
            host_id = f"host-{dpid}-{ap['port']}"
            configured = vlan in vlans
            hx = ap_xs[j][0] if j < len(ap_xs) else x
            nodes.append({
                "id": host_id, "label": ap.get("desc", f"PC-VLAN{vlan}"), "type": "host",
                "layer": 3, "vlan": vlan, "configured": configured, "_x": hx, "_y": 570
            })
            edges.append({
                "from": node_id, "to": host_id,
                "label": f"VLAN {vlan}" if configured else "",
                "type": "underlay", "style": "solid"
            })

    return {
        "status": "ok",
        "nodes": nodes,
        "edges": edges,
        "online_dpids": list(online_dpids),
        "configured_vlans": vlans,
        "gns3_connected": bool(gns3_nodes),
        "tunnels": tunnels_live
    }


def get_enhanced_sdwan_status(sdwan_status_path, sites_yaml_path):
    """
    Tong hop trang thai Multi-Site SD-WAN day du:
    - Danh sach tat ca cac site (HQ, Branch, Branch2, ...)
    - Trang thai hoat dong tung tunnel kem BFD RTT/Loss
    - Bieu dien phan cap: Health tong the, Transports, Subnets
    """
    status_data = {}
    if os.path.exists(sdwan_status_path):
        try:
            with open(sdwan_status_path, "r", encoding="utf-8") as f:
                status_data = json.load(f) or {}
        except Exception:
            pass

    tunnels_live = status_data.get("tunnels", {})
    subnets_live = status_data.get("subnets", [])
    events_live = status_data.get("events", [])

    sites_cfg = {}
    if os.path.exists(sites_yaml_path):
        try:
            with open(sites_yaml_path, "r", encoding="utf-8") as f:
                sites_cfg = yaml.safe_load(f).get("sites", {}) or {}
        except Exception:
            pass

    sites_out = {}
    all_subnets_aggregated = []

    for site_id, site_info in sites_cfg.items():
        is_hq = (site_id == "hq")
        edges_out = []
        site_tunnels = []
        up_tunnels = 0
        total_tunnels = 0

        for edge in site_info.get("edges", []):
            edge_id = edge.get("edge_id")
            mgmt_ip = edge.get("mgmt_ip")
            tunnels = edge.get("tunnels", [])

            for tun in tunnels:
                tun_name = tun.get("name")
                live_t = tunnels_live.get(tun_name, {})
                live_status = live_t.get("status")
                latency = live_t.get("latency_ms")
                loss = live_t.get("loss_pct")

                if live_status is not None:
                    total_tunnels += 1
                    is_up = (live_status == "UP" and (latency is None or latency < 9000))
                    if is_up: up_tunnels += 1
                    status_str = "UP" if is_up else "DOWN"
                else:
                    status_str = "CONFIGURED"

                site_tunnels.append({
                    "name": tun_name,
                    "color": tun.get("color"),
                    "overlay_ip": tun.get("overlay_ip"),
                    "local_wan_ip": tun.get("local_wan_ip"),
                    "remote_wan_ip": tun.get("remote_wan_ip"),
                    "status": status_str,
                    "latency_ms": latency if status_str != "CONFIGURED" else None,
                    "loss_pct": loss if status_str != "CONFIGURED" else None
                })

            edges_out.append({
                "edge_id": edge_id,
                "mgmt_ip": mgmt_ip,
                "transports": edge.get("transports", []),
                "tunnels": tunnels
            })

        # Aggregated subnets
        lan_subs = site_info.get("lan_subnets", [])
        for sub in lan_subs:
            all_subnets_aggregated.append({
                "site": site_id,
                "site_name": site_info.get("name", site_id),
                "vlan": sub.get("vlan"),
                "name": sub.get("name"),
                "prefix": sub.get("prefix"),
                "priority": sub.get("priority", "normal")
            })

        if is_hq:
            site_health = "HEALTHY"
        elif total_tunnels == 0:
            site_health = "CONFIGURED"
        elif up_tunnels == total_tunnels:
            site_health = "HEALTHY"
        elif up_tunnels > 0:
            site_health = "DEGRADED"
        else:
            site_health = "DOWN"

        sites_out[site_id] = {
            "site_id": site_id,
            "name": site_info.get("name", site_id),
            "role": "hq" if is_hq else "branch",
            "health": site_health,
            "edges": edges_out,
            "tunnels": site_tunnels,
            "lan_subnets": lan_subs,
            "total_tunnels": total_tunnels,
            "up_tunnels": up_tunnels
        }

    return {
        "last_update": status_data.get("last_update"),
        "tunnels": tunnels_live,
        "subnets": subnets_live if subnets_live else all_subnets_aggregated,
        "events": events_live,
        "sites": sites_out
    }
