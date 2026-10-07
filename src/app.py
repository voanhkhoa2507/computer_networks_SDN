"""
app.py — SDN Dashboard v2.1
Tích hợp: Topology Diagram chuẩn, VLAN CRUD, Port Assignment, Telemetry, Log/Rollback
"""
import os, time, csv, json, threading, functools, subprocess, shutil
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
import yaml
import requests as http_requests

app = Flask(__name__)
app.secret_key = "sdn-automation-dashboard-tdtu-2026"

BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH   = os.path.join(BASE_DIR, "..", "configs", "vlan_config.yaml")
POLICY_PATH   = os.path.join(BASE_DIR, "..", "configs", "security_policies.yaml")
VLAN_META_PATH= os.path.join(BASE_DIR, "..", "configs", "vlan_meta.yaml")
DATA_DIR      = os.path.join(BASE_DIR, "..", "data")
LOGS_DIR      = os.path.join(DATA_DIR, "logs")
SNAPSHOTS_DIR = os.path.join(DATA_DIR, "snapshots")
TELEMETRY_CSV = os.path.join(DATA_DIR, "telemetry_dataset.csv")
CHANGE_LOG    = os.path.join(LOGS_DIR, "change_log.json")

for d in [DATA_DIR, LOGS_DIR, SNAPSHOTS_DIR]:
    os.makedirs(d, exist_ok=True)

USERS = {"admin": "admin"}

# VLAN mặc định (hardcoded) — có thể bị override bởi vlan_meta.yaml
VLAN_INFO = {
    10:  {"name":"Phòng IT",      "subnet":"10.0.10.0/24",  "gateway":"10.0.10.254",  "icon":"fa-laptop-code","color":"#3b82f6"},
    20:  {"name":"Phòng HR",      "subnet":"10.0.20.0/24",  "gateway":"10.0.20.254",  "icon":"fa-users",      "color":"#22c55e"},
    30:  {"name":"Server Farm",   "subnet":"10.0.30.0/24",  "gateway":"10.0.30.254",  "icon":"fa-server",     "color":"#ef4444"},
    40:  {"name":"Ban Giám đốc",  "subnet":"10.0.40.0/24",  "gateway":"10.0.40.254",  "icon":"fa-crown",      "color":"#f59e0b"},
    50:  {"name":"Kế toán",       "subnet":"10.0.50.0/24",  "gateway":"10.0.50.254",  "icon":"fa-calculator", "color":"#a855f7"},
    60:  {"name":"Kinh doanh",    "subnet":"10.0.60.0/24",  "gateway":"10.0.60.254",  "icon":"fa-chart-line", "color":"#14b8a6"},
    70:  {"name":"Camera CCTV",   "subnet":"10.0.70.0/24",  "gateway":"10.0.70.254",  "icon":"fa-video",      "color":"#f97316"},
    80:  {"name":"VoIP",          "subnet":"10.0.80.0/24",  "gateway":"10.0.80.254",  "icon":"fa-phone",      "color":"#06b6d4"},
    90:  {"name":"Wi-Fi Nội bộ",  "subnet":"10.0.90.0/24",  "gateway":"10.0.90.254",  "icon":"fa-wifi",       "color":"#6366f1"},
    100: {"name":"Wi-Fi Khách",   "subnet":"10.0.100.0/24", "gateway":"10.0.100.254", "icon":"fa-globe",      "color":"#64748b"},
}

DEFAULT_POLICIES = {
    "privileged_vlans": [10, 40], "isolated_vlan": 100,
    "shared_resource_vlan": 30,   "iot_restricted_vlans": [70, 80],
    "department_vlans": [20, 50, 60]
}

# ===========================================================
# HELPERS — Config & VLAN Meta
# ===========================================================
def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def save_config(config):
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False)

def get_ryu_url():
    config = load_config()
    return f"http://{config['controller']['ip']}:{config['controller']['api_port']}"

def load_vlan_meta():
    if os.path.exists(VLAN_META_PATH):
        try:
            with open(VLAN_META_PATH, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except:
            pass
    return {}

def save_vlan_meta(meta):
    with open(VLAN_META_PATH, "w", encoding="utf-8") as f:
        yaml.dump(meta, f, allow_unicode=True, default_flow_style=False)

def get_all_vlan_info():
    """VLAN_INFO mặc định + override từ vlan_meta.yaml."""
    meta   = load_vlan_meta()
    result = {k: dict(v) for k, v in VLAN_INFO.items()}
    for vid_str, info in meta.items():
        vid = int(vid_str)
        result[vid] = info if vid not in result else {**result[vid], **info}
    return result

def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

# ===========================================================
# HELPERS — Policy
# ===========================================================
def load_policies():
    if os.path.exists(POLICY_PATH):
        try:
            with open(POLICY_PATH, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if data and "matrix" in data and "vlans" in data:
                    return data
        except:
            pass
    return _generate_default_policy_matrix()

def save_policies(policies):
    with open(POLICY_PATH, "w", encoding="utf-8") as f:
        yaml.dump(policies, f, allow_unicode=True, default_flow_style=False)

def _generate_default_policy_matrix():
    config = load_config()
    vlans  = config.get("vlans", list(VLAN_INFO.keys()))
    p      = DEFAULT_POLICIES
    matrix = {}
    for src in vlans:
        matrix[src] = {}
        for dst in vlans:
            if src == dst:                                          matrix[src][dst] = "allow"
            elif src in p["privileged_vlans"]:                     matrix[src][dst] = "allow"
            elif src == p["isolated_vlan"] or dst == p["isolated_vlan"]: matrix[src][dst] = "deny"
            elif dst == p["shared_resource_vlan"]:                 matrix[src][dst] = "allow"
            elif src in p["iot_restricted_vlans"]:                 matrix[src][dst] = "deny" if dst != p["shared_resource_vlan"] else "allow"
            elif src in p["department_vlans"] and dst in p["department_vlans"]: matrix[src][dst] = "deny"
            else:                                                  matrix[src][dst] = "deny"
    return {"matrix": matrix, "vlans": vlans}

def _add_vlan_to_policy(vid):
    """Thêm VLAN mới vào policy matrix (mặc định deny với tất cả)."""
    policies = load_policies()
    matrix   = policies.get("matrix", {})
    vlans    = policies.get("vlans", [])
    if vid not in vlans:
        vlans = sorted(set(vlans + [vid]))
        for s in vlans:
            matrix.setdefault(s, {})
            for d in vlans:
                if s == d:
                    matrix[s][d] = "allow"
                else:
                    matrix[s].setdefault(d, "deny")
        policies["vlans"]  = vlans
        policies["matrix"] = matrix
        save_policies(policies)

# ===========================================================
# HELPERS — Change Log
# ===========================================================
def _load_change_log():
    if os.path.exists(CHANGE_LOG):
        try:
            with open(CHANGE_LOG, "r", encoding="utf-8") as f:
                return json.load(f)
        except:
            pass
    return []

def _save_change_log(logs):
    with open(CHANGE_LOG, "w", encoding="utf-8") as f:
        json.dump(logs, f, ensure_ascii=False, indent=2)

def record_change(action, description, config_snapshot=None):
    logs     = _load_change_log()
    entry_id = len(logs) + 1
    snapshot_file = None
    if config_snapshot:
        snapshot_file = os.path.join(SNAPSHOTS_DIR, f"snapshot_{entry_id:04d}.yaml")
        with open(snapshot_file, "w", encoding="utf-8") as f:
            yaml.dump(config_snapshot, f, allow_unicode=True, default_flow_style=False)
    for e in logs:
        e["is_current"] = False
    logs.append({
        "id": entry_id, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": session.get("user", "system"), "action": action,
        "description": description, "snapshot_file": snapshot_file, "is_current": True
    })
    _save_change_log(logs)
    return entry_id

# ===========================================================
# ROUTES — Auth
# ===========================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form.get("username"), request.form.get("password")
        if u in USERS and USERS[u] == p:
            session["user"] = u
            return redirect(url_for("dashboard"))
        flash("Sai tài khoản hoặc mật khẩu!", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", config=load_config(), vlan_info=VLAN_INFO)

# ===========================================================
# API — TOPOLOGY SWITCHES
# ===========================================================
last_chart_stats = {}

@app.route("/api/switches")
@login_required
def api_switches():
    try:
        ryu_url    = get_ryu_url()
        dpids      = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
        config     = load_config()
        switch_map = {s["dpid"]: s for s in config.get("switches", [])}
        switches   = []
        for dpid in dpids:
            try:
                ports = http_requests.get(f"{ryu_url}/stats/port/{dpid}", timeout=3).json().get(str(dpid), [])
                active_ports = [p for p in ports if p.get("port_no") not in ["LOCAL", 4294967294]]
                flows = http_requests.get(f"{ryu_url}/stats/flow/{dpid}", timeout=3).json().get(str(dpid), [])
            except:
                active_ports, flows = [], []
            sw_cfg = switch_map.get(dpid, {})
            switches.append({
                "dpid": dpid, "name": sw_cfg.get("name", f"Switch-{dpid}"),
                "port_count": len(active_ports), "flow_count": len(flows),
                "total_rx": sum(p.get("rx_bytes", 0) for p in active_ports),
                "total_tx": sum(p.get("tx_bytes", 0) for p in active_ports),
            })
        return jsonify({"status": "ok", "switches": switches})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/chart/<int:dpid>")
@login_required
def api_chart(dpid):
    try:
        ryu_url    = get_ryu_url()
        ports      = http_requests.get(f"{ryu_url}/stats/port/{dpid}", timeout=2).json().get(str(dpid), [])
        current_rx = sum(p.get("rx_bytes", 0) for p in ports if p.get("port_no") not in ["LOCAL", 4294967294])
        current_tx = sum(p.get("tx_bytes", 0) for p in ports if p.get("port_no") not in ["LOCAL", 4294967294])
        now = time.time()
        rx_kbps = tx_kbps = 0
        if dpid in last_chart_stats:
            last_t, last_rx, last_tx = last_chart_stats[dpid]
            dt = now - last_t
            if dt > 0:
                rx_kbps = ((current_rx - last_rx) * 8) / (1000 * dt)
                tx_kbps = ((current_tx - last_tx) * 8) / (1000 * dt)
        last_chart_stats[dpid] = (now, current_rx, current_tx)
        return jsonify({"status": "ok", "time": datetime.now().strftime("%H:%M:%S"),
                        "rx_kbps": round(rx_kbps, 2), "tx_kbps": round(tx_kbps, 2)})
    except:
        return jsonify({"status": "error"})

@app.route("/api/flows/<int:dpid>")
@login_required
def api_flows(dpid):
    try:
        ryu_url = get_ryu_url()
        flows   = http_requests.get(f"{ryu_url}/stats/flow/{dpid}", timeout=5).json().get(str(dpid), [])
        return jsonify({"status": "ok", "flows": flows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — NETWORK DIAGRAM
# Logic kết nối (dựa 100% trên vlan_config.yaml):
#   - Dist switch (access_ports rỗng): nối lên cả 2 Core Router
#   - HQ Access (trunk_ports >= 2): nối lên TẤT CẢ Dist switches
#   - Branch Access (trunk_ports == 1): nối lên Edge-Router
#   - Router nodes: static placeholder, luôn hiện
# ===========================================================
@app.route("/api/topology-diagram")
@login_required
def api_topology_diagram():
    try:
        config   = load_config()
        switches = config.get("switches", [])
        vlans    = config.get("vlans", [])

        try:
            ryu_url      = get_ryu_url()
            online_dpids = set(http_requests.get(f"{ryu_url}/stats/switches", timeout=3).json())
        except:
            online_dpids = set()

        nodes, edges = [], []

        # Phân loại switch theo số trunk_ports
        dist_switches  = [s for s in switches if not s.get("access_ports")]
        hq_access      = [s for s in switches if s.get("access_ports") and len(s.get("trunk_ports", [])) >= 2]
        branch_access  = [s for s in switches if s.get("access_ports") and len(s.get("trunk_ports", [])) == 1]

        CANVAS_W = 1380
        hq_right_boundary = int(CANVAS_W * 0.74)
        branch_cx = int(CANVAS_W * 0.88)

        def evenly_spaced(count, y, x_start=80, x_end=None):
            x_end = x_end or (CANVAS_W - 80)
            if count == 0: return []
            if count == 1: return [((x_start + x_end) // 2, y)]
            step = (x_end - x_start) / (count - 1)
            return [(int(x_start + i * step), y) for i in range(count)]

        all_vlan_info = get_all_vlan_info()

        # ── Internet/NAT ──
        nat_x = hq_right_boundary // 2
        nodes.append({"id": "internet", "label": "Internet/NAT", "type": "cloud", "_x": nat_x - 28, "_y": 20})

        # ── Core Routers (static) ──
        r1_x, r2_x = 200, hq_right_boundary - 200
        nodes += [
            {"id": "core-r1",    "label": "Core-R1",    "type": "router", "_x": r1_x,    "_y": 120},
            {"id": "core-r2",    "label": "Core-R2",    "type": "router", "_x": r2_x,    "_y": 120},
            {"id": "edge-router","label": "Edge-Router", "type": "router", "_x": branch_cx,"_y": 120},
        ]
        edges += [
            {"from": "internet",   "to": "core-r1",    "label": ""},
            {"from": "internet",   "to": "core-r2",    "label": ""},
            {"from": "internet",   "to": "edge-router", "label": "WAN", "style": "dashed"},
            {"from": "core-r1",    "to": "core-r2",    "label": "192.168.1.0/30", "style": "dashed"},
        ]

        # ── Distribution Switches ──
        dist_positions = evenly_spaced(len(dist_switches), 270, x_start=r1_x, x_end=r2_x)
        dist_node_ids  = []
        for i, sw in enumerate(dist_switches):
            dpid    = sw["dpid"]
            node_id = f"sw-{dpid}"
            x, _    = dist_positions[i] if i < len(dist_positions) else (400, 270)
            nodes.append({"id": node_id, "label": sw["name"], "type": "switch",
                          "dpid": dpid, "online": dpid in online_dpids, "layer": 1, "_x": x, "_y": 270})
            dist_node_ids.append(node_id)
            # Nối lên cả 2 Core Router
            edges.append({"from": "core-r1", "to": node_id, "label": f"g{i+1}/0"})
            edges.append({"from": "core-r2", "to": node_id, "label": f"g{2-i}/0", "style": "dashed"})

        # Cross-link giữa Dist
        for i in range(len(dist_node_ids)):
            for j in range(i+1, len(dist_node_ids)):
                edges.append({"from": dist_node_ids[i], "to": dist_node_ids[j],
                               "label": "cross-link", "style": "dashed"})

        # ── HQ Access → kết nối lên TẤT CẢ Dist ──
        hq_positions = evenly_spaced(len(hq_access), 420, x_start=60, x_end=hq_right_boundary - 60)
        for i, sw in enumerate(hq_access):
            dpid    = sw["dpid"]
            node_id = f"sw-{dpid}"
            x, _    = hq_positions[i] if i < len(hq_positions) else (300, 420)
            nodes.append({"id": node_id, "label": sw["name"], "type": "switch",
                          "dpid": dpid, "online": dpid in online_dpids, "layer": 2, "_x": x, "_y": 420})
            # Nối lên TẤT CẢ Dist
            for dist_id in dist_node_ids:
                edges.append({"from": dist_id, "to": node_id, "label": "trunk"})

            # Hosts
            aps    = sw.get("access_ports", [])
            spread = max(60, 50 * len(aps))
            ap_xs  = evenly_spaced(len(aps), 570, x_start=x - spread // 2, x_end=x + spread // 2)
            for j, ap in enumerate(aps):
                vlan      = ap.get("vlan")
                host_id   = f"host-{dpid}-{ap['port']}"
                color     = all_vlan_info.get(vlan, {}).get("color", "#94a3b8")
                configured= vlan in vlans
                hx        = ap_xs[j][0] if j < len(ap_xs) else x
                nodes.append({"id": host_id, "label": ap.get("desc", f"PC-VLAN{vlan}"), "type": "host",
                              "vlan": vlan, "color": color, "configured": configured, "_x": hx, "_y": 570})
                edges.append({"from": node_id, "to": host_id,
                              "label": f"VLAN {vlan}" if configured else "",
                              "vlan_color": color if configured else "#475569"})

        # ── Branch Access → kết nối lên Edge-Router ──
        br_xs = evenly_spaced(len(branch_access), 420, x_start=branch_cx - 30, x_end=branch_cx + 30)
        for i, sw in enumerate(branch_access):
            dpid    = sw["dpid"]
            node_id = f"sw-{dpid}"
            x       = branch_cx
            nodes.append({"id": node_id, "label": sw["name"], "type": "switch",
                          "dpid": dpid, "online": dpid in online_dpids, "layer": 2, "_x": x, "_y": 420})
            edges.append({"from": "edge-router", "to": node_id, "label": "g2/0"})

            aps    = sw.get("access_ports", [])
            spread = max(80, 60 * len(aps))
            ap_xs  = evenly_spaced(len(aps), 570, x_start=x - spread // 2, x_end=x + spread // 2)
            for j, ap in enumerate(aps):
                vlan      = ap.get("vlan")
                host_id   = f"host-{dpid}-{ap['port']}"
                color     = all_vlan_info.get(vlan, {}).get("color", "#94a3b8")
                configured= vlan in vlans
                hx        = ap_xs[j][0] if j < len(ap_xs) else x
                nodes.append({"id": host_id, "label": ap.get("desc", f"PC-VLAN{vlan}"), "type": "host",
                              "vlan": vlan, "color": color, "configured": configured, "_x": hx, "_y": 570})
                edges.append({"from": node_id, "to": host_id,
                              "label": f"VLAN {vlan}" if configured else "",
                              "vlan_color": color if configured else "#475569"})

        return jsonify({"status": "ok", "nodes": nodes, "edges": edges,
                        "online_dpids": list(online_dpids), "configured_vlans": vlans})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — VLAN CRUD
# ===========================================================
@app.route("/api/vlans")
@login_required
def api_get_vlans():
    config   = load_config()
    deployed = set(config.get("vlans", []))
    all_info = get_all_vlan_info()
    result   = [dict({"id": vid, "deployed": vid in deployed}, **info) for vid, info in sorted(all_info.items())]
    return jsonify({"status": "ok", "vlans": result, "deployed_count": len(deployed)})

@app.route("/api/vlans/add", methods=["POST"])
@login_required
def api_vlan_add():
    data = request.get_json()
    try:
        vid   = int(data["id"])
        name  = data.get("name", f"VLAN {vid}")
        subnet= data.get("subnet", f"10.0.{vid//10}.0/24")
        gw    = data.get("gateway", f"10.0.{vid//10}.254")
        color = data.get("color", "#64748b")
        deploy= bool(data.get("deploy", False))

        if vid not in VLAN_INFO:
            meta = load_vlan_meta()
            meta[vid] = {"name": name, "subnet": subnet, "gateway": gw,
                         "color": color, "icon": "fa-network-wired"}
            save_vlan_meta(meta)

        if deploy:
            config = load_config()
            config["vlans"] = sorted(set(config.get("vlans", []) + [vid]))
            save_config(config)
            _add_vlan_to_policy(vid)

        record_change("Thêm VLAN", f"Thêm VLAN {vid} — {name}" + (" + Triển khai" if deploy else ""))
        return jsonify({"status": "ok", "message": f"Đã thêm VLAN {vid} — {name}."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>/deploy", methods=["POST"])
@login_required
def api_vlan_deploy_single(vid):
    try:
        config = load_config()
        config["vlans"] = sorted(set(config.get("vlans", []) + [vid]))
        save_config(config)
        _add_vlan_to_policy(vid)

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        r = subprocess.run(["python", os.path.join(BASE_DIR, "auto_vlan.py")],
                           capture_output=True, text=True, env=env)
        record_change("Triển khai VLAN", f"Triển khai VLAN {vid}", config_snapshot=load_config())
        ok = r.returncode == 0
        return jsonify({"status": "ok" if ok else "error",
                        "message": f"VLAN {vid} triển khai thành công!" if ok else r.stderr})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>/undeploy", methods=["POST"])
@login_required
def api_vlan_undeploy(vid):
    try:
        config = load_config()
        config["vlans"] = [v for v in config.get("vlans", []) if v != vid]
        save_config(config)
        record_change("Hủy VLAN", f"Hủy triển khai VLAN {vid}")
        return jsonify({"status": "ok", "message": f"Đã hủy triển khai VLAN {vid}."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>", methods=["DELETE"])
@login_required
def api_vlan_delete(vid):
    try:
        config = load_config()
        config["vlans"] = [v for v in config.get("vlans", []) if v != vid]
        for sw in config.get("switches", []):
            sw["access_ports"] = [ap for ap in sw.get("access_ports", []) if ap.get("vlan") != vid]
        save_config(config)

        if vid not in VLAN_INFO:
            meta = load_vlan_meta()
            meta.pop(vid, None)
            save_vlan_meta(meta)

        policies = load_policies()
        matrix   = policies.get("matrix", {})
        matrix.pop(vid, None)
        for s in matrix: matrix[s].pop(vid, None)
        policies["vlans"]  = [v for v in policies.get("vlans", []) if v != vid]
        policies["matrix"] = matrix
        save_policies(policies)

        record_change("Xóa VLAN", f"Xóa hoàn toàn VLAN {vid}")
        return jsonify({"status": "ok", "message": f"Đã xóa VLAN {vid}."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — PORT ASSIGNMENT (Gán VLAN vào cổng)
# ===========================================================
@app.route("/api/port-assignments")
@login_required
def api_get_port_assignments():
    config = load_config()
    ryu_url = get_ryu_url()

    switches = []
    for sw in config.get("switches", []):
        dpid = sw["dpid"]
        trunk_ports = sw.get("trunk_ports", [])
        configured_access = sw.get("access_ports", [])
        
        # 1. Map cấu hình hiện tại: port -> info
        port_map = {ap["port"]: dict(ap) for ap in configured_access}
        
        # 2. Quét Ryu để tìm các port đang cắm dây (active)
        try:
            dpid_str = str(dpid)
            pd_resp = http_requests.get(f"{ryu_url}/stats/portdesc/{dpid}", timeout=3)
            if pd_resp.status_code == 200:
                pdata = pd_resp.json().get(dpid_str, [])
                for p in pdata:
                    pno = p["port_no"]
                    name = p.get("name", f"port {pno}")
                    # Bỏ qua cổng LOCAL (thường là tên br0 hoặc mã 4294967294) và cổng trunk
                    if str(pno).upper() != "LOCAL" and pno != 4294967294 and pno not in trunk_ports:
                        if pno not in port_map:
                            port_map[pno] = {"port": pno, "vlan": None, "desc": f"Auto-detected ({name})"}
        except:
            pass
        
        switches.append({
            "dpid": dpid, 
            "name": sw["name"],
            "ports": list(port_map.values())
        })

    return jsonify({
        "status": "ok",
        "switches": switches,
        "all_vlans": {str(k): v for k, v in sorted(get_all_vlan_info().items())}
    })

@app.route("/api/port-assignments/save", methods=["POST"])
@login_required
def api_save_port_assignments():
    try:
        assignments = request.get_json().get("assignments", [])
        asn_map     = {}
        for a in assignments:
            asn_map.setdefault(a["dpid"], {})[a["port"]] = a

        config = load_config()
        for sw in config.get("switches", []):
            dpid = sw["dpid"]
            if dpid in asn_map:
                new_ports = []
                for p_obj in asn_map[dpid].values():
                    new_ports.append({
                        "port": p_obj["port"],
                        "vlan": p_obj["vlan"],
                        "desc": p_obj.get("desc", "")
                    })
                sw["access_ports"] = sorted(new_ports, key=lambda x: x["port"])
            else:
                sw["access_ports"] = []
                
        save_config(config)
        _push_all_to_ryu()
        record_change("Cập nhật gán cổng",
                      f"Cập nhật {len(assignments)} gán cổng-VLAN và triển khai lại",
                      config_snapshot=config)
        return jsonify({"status": "ok", "message": "Đã lưu và triển khai gán cổng thành công!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

def _push_all_to_ryu():
    # 1. Reset & push VLAN L2 flows
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    subprocess.run(["python", os.path.join(BASE_DIR, "auto_vlan.py")],
                   capture_output=True, text=True, env=env)
    # 2. Push ACL flows
    policies   = load_policies()
    matrix     = policies.get("matrix", {})
    ryu_url    = get_ryu_url()
    rule_count = 0
    try:
        dpids    = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
        all_info = get_all_vlan_info()
        
        from concurrent.futures import ThreadPoolExecutor
        
        def push_rule(dpid, src_sub, dst_sub):
            try:
                http_requests.post(f"{ryu_url}/stats/flowentry/add", json={
                    "dpid": dpid, "table_id": 0, "priority": 500,
                    "match": {"eth_type": 2048,
                              "ipv4_src": src_sub,
                              "ipv4_dst": dst_sub},
                    "actions": []
                }, timeout=5)
            except: pass

        tasks = []
        with ThreadPoolExecutor(max_workers=20) as executor:
            for dpid in dpids:
                for src_str, dst_dict in matrix.items():
                    for dst_str, action in dst_dict.items():
                        if action == "deny" and src_str != dst_str:
                            sv, dv = int(src_str), int(dst_str)
                            if sv in all_info and dv in all_info:
                                tasks.append(executor.submit(push_rule, dpid, all_info[sv]["subnet"], all_info[dv]["subnet"]))
                                rule_count += 1
                                
        # Wait for all tasks
        for t in tasks: t.result()
    except:
        pass
    return rule_count

# ===========================================================
# API — VLAN DEPLOY (Full - chạy auto_vlan.py)
# ===========================================================
@app.route("/api/push-vlan", methods=["POST"])
@login_required
def api_push_vlan():
    try:
        _push_all_to_ryu()
        config = load_config()
        record_change("Triển khai VLAN tất cả",
                      f"Đẩy VLAN {config.get('vlans',[])} xuống {len(config.get('switches',[]))} Switch",
                      config_snapshot=config)
        return jsonify({"status": "ok", "message": "Triển khai VLAN thành công!", "results": []})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — SECURITY POLICIES
# ===========================================================
@app.route("/api/policies")
@login_required
def api_get_policies():
    policies = load_policies()
    return jsonify({"status": "ok", "policies": policies,
                    "vlan_info": {str(k): v for k, v in get_all_vlan_info().items()}})

@app.route("/api/policies/toggle", methods=["POST"])
@login_required
def api_toggle_policy():
    data = request.get_json()
    src, dst = int(data.get("src_vlan")), int(data.get("dst_vlan"))
    policies = load_policies()
    matrix   = policies.get("matrix", {})
    old      = (matrix.get(src) or {}).get(dst, "deny")
    new      = "deny" if old == "allow" else "allow"
    matrix.setdefault(src, {})[dst] = new
    policies["matrix"] = matrix
    save_policies(policies)
    record_change("Thay đổi ACL", f"VLAN {src}→{dst}: {old.upper()}→{new.upper()}", config_snapshot=policies)
    return jsonify({"status": "ok", "message": f"VLAN {src}→{dst}: {new.upper()}"})

@app.route("/api/push-policies", methods=["POST"])
@login_required
def api_push_policies():
    try:
        rule_count = _push_all_to_ryu()
        policies   = load_policies()
        record_change("Triển khai ACL", f"Đẩy {rule_count} luật ACL xuống Controller",
                      config_snapshot=policies)
        return jsonify({"status": "ok", "message": f"Đã áp dụng {rule_count} luật ACL."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — CHANGE LOG & ROLLBACK
# ===========================================================
@app.route("/api/logs")
@login_required
def api_get_logs():
    return jsonify({"status": "ok", "logs": list(reversed(_load_change_log()))})

@app.route("/api/logs/rollback/<int:entry_id>", methods=["POST"])
@login_required
def api_rollback(entry_id):
    try:
        entry = next((e for e in _load_change_log() if e["id"] == entry_id), None)
        if not entry:
            return jsonify({"status": "error", "message": "Không tìm thấy bản ghi."})
        sf = entry.get("snapshot_file")
        if not sf or not os.path.exists(sf):
            return jsonify({"status": "error", "message": "Không có snapshot để rollback."})
        with open(sf, "r", encoding="utf-8") as f:
            snapshot = yaml.safe_load(f)
        if snapshot and "matrix" in snapshot:
            save_policies(snapshot); target = "Chính sách ACL"
        else:
            shutil.copy(sf, CONFIG_PATH); target = "Cấu hình VLAN"
        record_change("Rollback", f"Khôi phục {target} về phiên bản #{entry_id} ({entry['timestamp']})")
        return jsonify({"status": "ok", "message": f"Đã rollback về phiên bản #{entry_id}."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# BACKGROUND THREAD — TELEMETRY AI DATASET
# ===========================================================
def telemetry_worker():
    header = ["Timestamp","DPID","Switch_Name","Port","RX_Bytes","TX_Bytes",
              "RX_Kbps","TX_Kbps","RX_Packets","TX_Packets","RX_Errors","TX_Errors",
              "Flow_Count","VLAN_Active"]
    if not os.path.exists(TELEMETRY_CSV):
        with open(TELEMETRY_CSV, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(header)
    last_stats = {}
    print(f"  [Telemetry] Worker started → {TELEMETRY_CSV}")
    while True:
        try:
            config     = load_config()
            ryu_url    = f"http://{config['controller']['ip']}:{config['controller']['api_port']}"
            switch_map = {s["dpid"]: s["name"] for s in config.get("switches", [])}
            active_vlans = len(config.get("vlans", []))
            port_data  = http_requests.get(f"{ryu_url}/stats/port", timeout=3).json()
            flow_data  = {}
            for dpid_str in port_data:
                try:
                    flows = http_requests.get(f"{ryu_url}/stats/flow/{dpid_str}", timeout=2).json()
                    flow_data[dpid_str] = len(flows.get(dpid_str, []))
                except:
                    flow_data[dpid_str] = 0
            now    = time.time()
            dt_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open(TELEMETRY_CSV, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                for dpid_str, ports in port_data.items():
                    dpid    = int(dpid_str)
                    sw_name = switch_map.get(dpid, f"Switch-{dpid}")
                    fc      = flow_data.get(dpid_str, 0)
                    for port in ports:
                        pno = port["port_no"]
                        if pno in ["LOCAL", 4294967294]: continue
                        rx, tx = port.get("rx_bytes",0), port.get("tx_bytes",0)
                        key = (dpid, pno)
                        rx_kbps = tx_kbps = 0
                        if key in last_stats:
                            lt, lrx, ltx = last_stats[key]
                            dt = now - lt
                            if dt > 0:
                                rx_kbps = round(((rx - lrx) * 8) / (1000 * dt), 3)
                                tx_kbps = round(((tx - ltx) * 8) / (1000 * dt), 3)
                        last_stats[key] = (now, rx, tx)
                        writer.writerow([dt_str, dpid, sw_name, pno, rx, tx, rx_kbps, tx_kbps,
                                         port.get("rx_packets",0), port.get("tx_packets",0),
                                         port.get("rx_errors",0),  port.get("tx_errors",0),
                                         fc, active_vlans])
        except:
            pass
        time.sleep(5)

@app.route("/api/telemetry/status")
@login_required
def api_telemetry_status():
    try:
        size = os.path.getsize(TELEMETRY_CSV) if os.path.exists(TELEMETRY_CSV) else 0
        rows = 0
        if os.path.exists(TELEMETRY_CSV):
            with open(TELEMETRY_CSV, "r", encoding="utf-8") as f:
                rows = max(sum(1 for _ in f) - 1, 0)
        return jsonify({"status":"ok", "file":TELEMETRY_CSV, "rows":rows,
                        "size_kb":round(size/1024,1),
                        "last_updated": datetime.fromtimestamp(os.path.getmtime(TELEMETRY_CSV)).strftime("%H:%M:%S")
                                       if os.path.exists(TELEMETRY_CSV) else "N/A"})
    except Exception as e:
        return jsonify({"status":"error","message":str(e)})

# ===========================================================
# MAIN
# ===========================================================
if __name__ == "__main__":
    threading.Thread(target=telemetry_worker, daemon=True).start()
    print("\n" + "=" * 55)
    print("  [*] SDN Dashboard v2.1")
    print("  [*] http://localhost:5000")
    print("=" * 55 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False)
