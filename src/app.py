"""
app.py — SDN Dashboard v2.1
Tích hợp: Topology Diagram chuẩn, VLAN CRUD, Port Assignment, Telemetry, Log/Rollback
"""
import os, time, csv, json, threading, functools, subprocess, shutil, copy
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
import yaml
import requests as http_requests
import auto_vlan
from sdwan.vlan_router_sync import (
    provision_single_vlan_on_router,
    deprovision_single_vlan_on_router,
    sync_all_vlans_to_routers
)

app = Flask(__name__)
app.secret_key = "sdn-automation-dashboard-tdtu-2026"

# Blueprint: AI Decision Engine, Intent Pipeline & Multi-Site Inventory
from routes_phase3 import phase3_bp
app.register_blueprint(phase3_bp)

BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH   = os.path.join(BASE_DIR, "..", "configs", "vlan_config.yaml")
POLICY_PATH   = os.path.join(BASE_DIR, "..", "configs", "security_policies.yaml")
VLAN_META_PATH= os.path.join(BASE_DIR, "..", "configs", "vlan_meta.yaml")
DATA_DIR      = os.path.join(BASE_DIR, "..", "data")
LOGS_DIR      = os.path.join(DATA_DIR, "logs")
SNAPSHOTS_DIR = os.path.join(DATA_DIR, "snapshots")
TELEMETRY_CSV = os.path.join(DATA_DIR, "telemetry_dataset.csv")
TELEMETRY_STATE_PATH = os.path.join(DATA_DIR, "telemetry_state.json")
CHANGE_LOG    = os.path.join(LOGS_DIR, "change_log.json")

# Trang thai ghi nhan du lieu Telemetry vao file CSV (Mac dinh: False de tranh ghi tran o nho khi idle)
TELEMETRY_RECORDING = False
TELEMETRY_SESSION = "Session-Idle"

def load_telemetry_state():
    global TELEMETRY_RECORDING, TELEMETRY_SESSION
    if os.path.exists(TELEMETRY_STATE_PATH):
        try:
            with open(TELEMETRY_STATE_PATH, "r", encoding="utf-8") as f:
                st = json.load(f)
                TELEMETRY_RECORDING = bool(st.get("recording", False))
                TELEMETRY_SESSION = str(st.get("session", "Session-Idle"))
        except Exception:
            pass

def save_telemetry_state():
    try:
        with open(TELEMETRY_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump({"recording": TELEMETRY_RECORDING, "session": TELEMETRY_SESSION}, f, indent=2)
    except Exception:
        pass

load_telemetry_state()

for d in [DATA_DIR, LOGS_DIR, SNAPSHOTS_DIR]:
    os.makedirs(d, exist_ok=True)

USERS = {"admin": "admin"}

# VLAN mặc định — có thể ghi đè bởi vlan_meta.yaml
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

SDWAN_SITES_PATH = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")

def load_all_sites_vlans():
    """Tải danh sách VLAN từ sdwan_sites.yaml, vlan_config.yaml và vlan_meta.yaml theo từng Site."""
    sdwan_data = {}
    if os.path.exists(SDWAN_SITES_PATH):
        try:
            with open(SDWAN_SITES_PATH, "r", encoding="utf-8") as f:
                sdwan_data = yaml.safe_load(f) or {}
        except Exception:
            pass

    config = load_config()
    deployed_vlans = set(config.get("vlans", []))
    meta = load_vlan_meta()
    sites = sdwan_data.get("sites", {})

    all_items = []
    sites_list = []

    for s_id, s_info in sites.items():
        if not isinstance(s_info, dict):
            continue
        s_name = s_info.get("name", str(s_id).upper())
        edges = s_info.get("edges", [])
        mgmt_ip = ""
        edge_name = "EDGE"
        if edges:
            mgmt_ip = edges[0].get("mgmt_ip", "")
            edge_name = edges[0].get("edge_id", "").upper()
        else:
            edge_name = "HQ-EDGE-1" if s_id == "hq" else "BR-EDGE"
            mgmt_ip = "172.16.1.144" if s_id == "hq" else "172.16.1.145"

        router_desc = f"{edge_name} ({mgmt_ip})" if mgmt_ip else edge_name
        sites_list.append({"id": s_id, "name": s_name, "router": router_desc})

        for sub in s_info.get("lan_subnets", []):
            vid = sub.get("vlan")
            pfx = sub.get("prefix")
            gw = ""
            if pfx:
                base = pfx.split("/")[0]
                gw = ".".join(base.split(".")[:3]) + ".254"

            m_key = f"{s_id}_{vid}"
            m_info = meta.get(m_key) or meta.get(vid) or meta.get(str(vid)) or {}
            color = m_info.get("color", "#06b6d4" if vid == 80 else ("#3b82f6" if vid == 10 else "#64748b"))
            icon = m_info.get("icon", "fa-phone" if vid == 80 else ("fa-laptop-code" if vid == 10 else "fa-network-wired"))

            is_deployed = vid in deployed_vlans
            all_items.append({
                "unique_id": f"{s_id}_{vid}",
                "id": vid,
                "vlan": vid,
                "site": s_id,
                "site_name": s_name,
                "name": sub.get("name", f"VLAN {vid}"),
                "subnet": pfx,
                "gateway": gw,
                "priority": sub.get("priority", "normal"),
                "color": color,
                "icon": icon,
                "router_gw": router_desc,
                "deployed": is_deployed
            })

    site_order = {"hq": 0, "branch": 1}
    all_items.sort(key=lambda x: (site_order.get(x["site"], 99), x["vlan"]))
    return sites_list, all_items

def get_all_vlan_info():
    """VLAN_INFO mặc định + override từ vlan_meta.yaml."""
    meta   = load_vlan_meta()
    result = {k: dict(v) for k, v in VLAN_INFO.items()}
    for vid_str, info in meta.items():
        try:
            vid = int(vid_str)
            result[vid] = info if vid not in result else {**result[vid], **info}
        except:
            pass
    return result

def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

# ===========================================================
# HELPERS — Policy (Multi-Site: HQ, Branch 1, Branch 2...)
# ===========================================================
def load_policies():
    """Load full policies data, ensuring sites dictionary exists."""
    if os.path.exists(POLICY_PATH):
        try:
            with open(POLICY_PATH, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if data and ("matrix" in data or "sites" in data):
                    if "sites" not in data:
                        data["sites"] = {
                            "hq": {
                                "vlans": data.get("vlans", []),
                                "matrix": data.get("matrix", {}),
                                "deployed_matrix": data.get("deployed_matrix", {})
                            }
                        }
                    return data
        except Exception as e:
            print(f"[load_policies] Error reading: {e}")
    return _generate_default_policy_matrix()

def save_policies(policies):
    with open(POLICY_PATH, "w", encoding="utf-8", newline="\n") as f:
        yaml.dump(policies, f, allow_unicode=True, default_flow_style=False)

def get_site_policies(site="hq"):
    """Lấy cấu hình ACL matrix riêng của từng Site (HQ hoặc Branch)."""
    data = load_policies()
    sites = data.setdefault("sites", {})
    if site not in sites:
        sites_list, all_vlans = load_all_sites_vlans()
        site_vlans = [v["vlan"] for v in all_vlans if v.get("site") == site]
        if not site_vlans:
            site_vlans = [10, 20, 30, 80] if site == "branch" else [10, 20, 30]
        site_vlans = sorted(set(site_vlans))
        mat = {}
        for s in site_vlans:
            mat[s] = {}
            for d in site_vlans:
                if s == d:
                    mat[s][d] = "allow"
                elif s == 10 or d == 30:
                    mat[s][d] = "allow"
                elif (s == 20 and d == 80) or (s == 80 and d == 20):
                    mat[s][d] = "deny"
                else:
                    mat[s][d] = "allow"
        sites[site] = {
            "vlans": site_vlans,
            "matrix": mat,
            "deployed_matrix": {}
        }
        save_policies(data)
    return sites[site]

def save_site_policies(site, site_policy):
    """Lưu policy matrix cho 1 site và đồng bộ root nếu là HQ."""
    data = load_policies()
    data.setdefault("sites", {})[site] = site_policy
    if site == "hq":
        data["matrix"] = site_policy.get("matrix", {})
        data["vlans"] = site_policy.get("vlans", [])
        data["deployed_matrix"] = site_policy.get("deployed_matrix", {})
    save_policies(data)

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
    return {
        "matrix": matrix,
        "vlans": vlans,
        "sites": {
            "hq": {"vlans": vlans, "matrix": matrix, "deployed_matrix": {}},
            "branch": {
                "vlans": [10, 20, 30, 80],
                "matrix": {
                    10: {10: "allow", 20: "allow", 30: "allow", 80: "allow"},
                    20: {10: "allow", 20: "allow", 30: "allow", 80: "deny"},
                    30: {10: "allow", 20: "allow", 30: "allow", 80: "allow"},
                    80: {10: "allow", 20: "deny", 30: "allow", 80: "allow"}
                },
                "deployed_matrix": {}
            }
        }
    }

def _add_vlan_to_policy(vid, site="hq"):
    """Thêm VLAN mới vào policy matrix của site tương ứng."""
    site_p = get_site_policies(site)
    vlans  = site_p.get("vlans", [])
    matrix = site_p.get("matrix", {})
    if vid not in vlans:
        vlans = sorted(set(vlans + [vid]))
        for s in vlans:
            matrix.setdefault(s, {})
            for d in vlans:
                if s == d:
                    matrix[s][d] = "allow"
                else:
                    matrix[s].setdefault(d, "deny")
        site_p["vlans"]  = vlans
        site_p["matrix"] = matrix
        save_site_policies(site, site_p)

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
switches_cache = {"time": 0, "data": []}

def _query_ryu_flow_count(ryu_url, dpid, timeout=3.5):
    """Lấy tổng số flow rule của switch qua /stats/aggregateflow/{dpid} để tránh timeout 1s của /stats/flow.
    Trả về (flow_count, valid): valid=False khi Ryu timeout trả mảng rỗng [] hoặc lỗi mạng.
    """
    try:
        resp = http_requests.get(f"{ryu_url}/stats/aggregateflow/{dpid}", timeout=timeout)
        if resp.status_code != 200:
            return 0, False
        payload = resp.json()
        agg_list = payload.get(str(dpid))
        if isinstance(agg_list, list) and len(agg_list) > 0 and isinstance(agg_list[0], dict):
            return int(agg_list[0].get("flow_count", 0)), True
    except Exception:
        pass
    return 0, False

def get_live_switches_data(timeout_cache=3.5):
    """Lấy dữ liệu Switch từ Ryu Controller song song (ThreadPoolExecutor) và cache trong vài giây."""
    global switches_cache
    now = time.time()
    if (now - switches_cache["time"] < timeout_cache) and switches_cache["data"]:
        return switches_cache["data"], True

    ryu_url    = get_ryu_url()
    dpids      = http_requests.get(f"{ryu_url}/stats/switches", timeout=4).json()
    config     = load_config()
    switch_map = {s["dpid"]: s for s in config.get("switches", [])}
    prev_map   = {s["dpid"]: s for s in switches_cache.get("data", [])}

    from concurrent.futures import ThreadPoolExecutor

    def fetch_single(dpid):
        sw_cfg = switch_map.get(dpid, {})
        sw_name = sw_cfg.get("name", f"Switch-{dpid}")
        # Xác định site của switch
        site = sw_cfg.get("site")
        if not site:
            if "branch" in sw_name.lower() or dpid == 6 or "a4" in sw_name.lower():
                site = "branch"
            else:
                site = "hq"

        site_name = "Chi nhánh (Branch)" if site == "branch" else ("Trụ sở chính (HQ)" if site == "hq" else site.upper())
        prev_sw = prev_map.get(dpid)

        active_ports = []
        ports_valid = False
        try:
            ports_payload = http_requests.get(f"{ryu_url}/stats/port/{dpid}", timeout=3.0).json()
            ports = ports_payload.get(str(dpid), [])
            if isinstance(ports, list) and len(ports) > 0:
                active_ports = [p for p in ports if p.get("port_no") not in ["LOCAL", 4294967294]]
                ports_valid = True
        except Exception:
            pass

        flow_count, fc_valid = _query_ryu_flow_count(ryu_url, dpid, timeout=3.5)
        if not fc_valid and prev_sw:
            flow_count = prev_sw.get("flow_count", 0)

        port_count = len(active_ports) if ports_valid else (prev_sw.get("port_count", 0) if prev_sw else 0)
        total_rx   = sum(p.get("rx_bytes", 0) for p in active_ports) if ports_valid else (prev_sw.get("total_rx", 0) if prev_sw else 0)
        total_tx   = sum(p.get("tx_bytes", 0) for p in active_ports) if ports_valid else (prev_sw.get("total_tx", 0) if prev_sw else 0)

        return {
            "dpid": dpid,
            "name": sw_name,
            "site": site,
            "site_name": site_name,
            "port_count": port_count,
            "flow_count": flow_count,
            "total_rx": total_rx,
            "total_tx": total_tx,
            "rules_synced": flow_count >= 3,
        }

    with ThreadPoolExecutor(max_workers=10) as executor:
        switches = list(executor.map(fetch_single, dpids))

    # Sắp xếp switches theo HQ trước, Branch sau, theo DPID
    site_order = {"hq": 0, "branch": 1}
    switches.sort(key=lambda s: (site_order.get(s.get("site", "hq"), 99), s["dpid"]))

    switches_cache = {"time": now, "data": switches}
    return switches, False

@app.route("/api/switches")
@login_required
def api_switches():
    try:
        req_site = request.args.get("site", "all").strip().lower()
        switches, cached = get_live_switches_data()

        sites_list, all_vlans = load_all_sites_vlans()
        site_vlan_counts = {"all": len(all_vlans)}
        for s in sites_list:
            s_id = s["id"]
            site_vlan_counts[s_id] = sum(1 for v in all_vlans if v.get("site") == s_id)

        sites_dropdown = [
            {"id": "all", "name": "Tất cả khu vực (All Sites)", "vlan_count": len(all_vlans)}
        ]
        for s in sites_list:
            s_id = s["id"]
            sites_dropdown.append({
                "id": s_id,
                "name": s["name"],
                "vlan_count": site_vlan_counts.get(s_id, 0)
            })

        filtered_switches = switches
        if req_site and req_site != "all":
            filtered_switches = [s for s in switches if s.get("site") == req_site]

        return jsonify({
            "status": "ok",
            "current_site": req_site,
            "switches": filtered_switches,
            "all_switches": switches,
            "sites": sites_dropdown,
            "site_vlan_counts": site_vlan_counts,
            "cached": cached
        })
    except Exception as e:
        if switches_cache["data"]:
            return jsonify({
                "status": "ok",
                "switches": switches_cache["data"],
                "all_switches": switches_cache["data"],
                "stale": True
            })
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/system/health-status")
@login_required
def api_health_status():
    try:
        switches, _ = get_live_switches_data(timeout_cache=3.0)
        total = len(switches)
        synced_count = sum(1 for s in switches if s.get("rules_synced"))
        return jsonify({
            "status": "ok",
            "total_switches": total,
            "synced_switches": synced_count,
            "all_synced": (synced_count == total and total > 0),
            "switches": switches
        })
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
        config = load_config()
        sw_stats_list, _ = get_live_switches_data(timeout_cache=3.0)
        sw_stat_map = {s["dpid"]: s for s in sw_stats_list}
        online_dpids = set(sw_stat_map.keys())

        from sdwan.topology_discovery import get_topology_diagram_data
        sdwan_cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        sdwan_status_path = os.path.join(DATA_DIR, "sdwan_status.json")

        data = get_topology_diagram_data(config, sw_stat_map, online_dpids, sdwan_cfg_path, sdwan_status_path)
        return jsonify(data)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — VLAN CRUD (Multi-Site: HQ, Branch 1, Branch 2...)
# ===========================================================
@app.route("/api/vlans")
@login_required
def api_get_vlans():
    site_filter = request.args.get("site", "all").strip().lower()
    sites_list, all_vlans = load_all_sites_vlans()

    if site_filter and site_filter != "all":
        filtered = [v for v in all_vlans if v["site"] == site_filter]
    else:
        filtered = all_vlans

    deployed_count = sum(1 for v in filtered if v["deployed"])
    return jsonify({
        "status": "ok",
        "sites": sites_list,
        "vlans": filtered,
        "deployed_count": deployed_count,
        "total_count": len(filtered)
    })

@app.route("/api/vlans/add", methods=["POST"])
@login_required
def api_vlan_add():
    data = request.get_json() or {}
    try:
        vid   = int(data["id"])
        if not (1 <= vid <= 4094):
            return jsonify({"status": "error", "message": f"VLAN ID {vid} không hợp lệ (phải từ 1 đến 4094)"}), 400
        config = load_config()
        if vid in config.get("vlans", []):
            return jsonify({"status": "error", "message": f"VLAN ID {vid} đã tồn tại trong hệ thống"}), 400
        name  = data.get("name", f"VLAN {vid}").strip()
        site  = data.get("site", "hq").strip().lower()
        if site not in ["hq", "branch"] and not site.startswith("branch"):
            return jsonify({"status": "error", "message": f"Site '{site}' không hợp lệ"}), 400
        priority = data.get("priority", "normal").strip().lower()
        if priority not in ["critical", "high", "normal", "low"]:
            return jsonify({"status": "error", "message": f"Độ ưu tiên '{priority}' không hợp lệ"}), 400
        default_sub = f"10.1.{vid}.0/24" if site == "branch" else f"10.0.{vid}.0/24"
        default_gw  = f"10.1.{vid}.254" if site == "branch" else f"10.0.{vid}.254"
        subnet= (data.get("subnet") or default_sub).strip()
        if "/" not in subnet or len(subnet.split(".")) != 4:
            return jsonify({"status": "error", "message": f"Subnet '{subnet}' không đúng định dạng CIDR"}), 400
        ip_parts = subnet.split("/")[0].split(".")
        if any(not p.isdigit() or int(p) < 0 or int(p) > 255 for p in ip_parts):
            return jsonify({"status": "error", "message": f"Subnet '{subnet}' chứa octet IP không hợp lệ"}), 400
        gw    = (data.get("gateway") or default_gw).strip()
        gw_parts = gw.split(".")
        if len(gw_parts) != 4 or any(not p.isdigit() or int(p) < 0 or int(p) > 255 for p in gw_parts):
            return jsonify({"status": "error", "message": f"Gateway '{gw}' không đúng định dạng IP"}), 400
        color = data.get("color", "#64748b")
        deploy= bool(data.get("deploy", False))

        meta = load_vlan_meta()
        m_key = f"{site}_{vid}"
        meta[m_key] = {
            "name": name,
            "subnet": subnet,
            "gateway": gw,
            "site": site,
            "priority": priority,
            "color": color,
            "icon": "fa-network-wired"
        }
        meta[vid] = meta[m_key]
        save_vlan_meta(meta)

        if deploy:
            config = load_config()
            config["vlans"] = sorted(set(config.get("vlans", []) + [vid]))
            save_config(config)
            _add_vlan_to_policy(vid)
            try:
                _push_all_to_ryu()
            except Exception as pe:
                print(f"[api_vlan_add] Push to Ryu: {pe}")

            try:
                provision_single_vlan_on_router(vid, name=name, subnet=subnet, gateway=gw, site=site, priority=priority)
                global _sdwan_controller
                if _sdwan_controller is not None:
                    _sdwan_controller._load_config()
                    _sdwan_controller.distribute_routes()
                    _sdwan_controller.evaluate_and_steer()
            except Exception as re:
                print(f"[api_vlan_add] Router sync error: {re}")

        record_change("Thêm VLAN", f"Thêm VLAN {vid} — {name} [{site.upper()}]" + (" + Triển khai" if deploy else ""))
        msg = f"Đã thêm VLAN {vid} — {name} ({site.upper()})."
        if deploy:
            msg += " Đã cấu hình OVS và tạo Sub-interface/Route trên Edge Router!"
        return jsonify({"status": "ok", "message": msg})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>/deploy", methods=["POST"])
@app.route("/api/vlans/<string:site>/<int:vid>/deploy", methods=["POST"])
@login_required
def api_vlan_deploy_single(vid, site=None):
    try:
        req_site = site or request.args.get("site")
        if not req_site and request.is_json:
            req_site = (request.get_json() or {}).get("site")

        sites_list, all_vlans = load_all_sites_vlans()
        vinfo = None
        for v in all_vlans:
            if v["vlan"] == vid:
                if req_site:
                    if v["site"] == req_site:
                        vinfo = v
                        break
                else:
                    vinfo = v
                    break

        vname = vinfo.get("name", f"VLAN {vid}") if vinfo else f"VLAN {vid}"
        vsubnet = vinfo.get("subnet") if vinfo else None
        vgw = vinfo.get("gateway") if vinfo else None
        vsite = vinfo.get("site", req_site or "hq") if vinfo else (req_site or "hq")
        vprio = vinfo.get("priority", "normal") if vinfo else "normal"

        config = load_config()
        config["vlans"] = sorted(set(config.get("vlans", []) + [vid]))
        save_config(config)
        _add_vlan_to_policy(vid)

        total = _push_all_to_ryu()

        try:
            provision_single_vlan_on_router(vid, name=vname, subnet=vsubnet, gateway=vgw, site=vsite, priority=vprio)
            global _sdwan_controller
            if _sdwan_controller is not None:
                _sdwan_controller._load_config()
                _sdwan_controller.distribute_routes()
                _sdwan_controller.evaluate_and_steer()
        except Exception as re:
            print(f"[api_vlan_deploy_single] Router sync error: {re}")

        record_change("Triển khai VLAN", f"Triển khai VLAN {vid} [{vsite.upper()}]", config_snapshot=load_config())
        return jsonify({"status": "ok", "message": f"VLAN {vid} ({vsite.upper()}) triển khai thành công xuống OVS ({total} rules) và Edge Routers!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>/undeploy", methods=["POST"])
@app.route("/api/vlans/<string:site>/<int:vid>/undeploy", methods=["POST"])
@login_required
def api_vlan_undeploy(vid, site=None):
    try:
        req_site = site or request.args.get("site")
        if not req_site and request.is_json:
            req_site = (request.get_json() or {}).get("site")

        sites_list, all_vlans = load_all_sites_vlans()
        vinfo = next((v for v in all_vlans if v["vlan"] == vid and (not req_site or v["site"] == req_site)), {})
        vsubnet = vinfo.get("subnet")
        vsite = vinfo.get("site", req_site or "hq")

        config = load_config()
        other_using = any(v["vlan"] == vid and v["site"] != vsite for v in all_vlans)
        if not other_using:
            config["vlans"] = [v for v in config.get("vlans", []) if v != vid]
            save_config(config)

        try:
            deprovision_single_vlan_on_router(vid, subnet=vsubnet, site=vsite)
            global _sdwan_controller
            if _sdwan_controller is not None:
                _sdwan_controller._load_config()
                _sdwan_controller.distribute_routes()
        except Exception as re:
            print(f"[api_vlan_undeploy] Router deprovision error: {re}")

        record_change("Hủy VLAN", f"Hủy triển khai VLAN {vid} [{vsite.upper()}]")
        return jsonify({"status": "ok", "message": f"Đã hủy triển khai VLAN {vid} ({vsite.upper()}) trên OVS và Edge Routers."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/vlans/<int:vid>", methods=["DELETE"])
@app.route("/api/vlans/<string:site>/<int:vid>", methods=["DELETE"])
@login_required
def api_vlan_delete(vid, site=None):
    try:
        req_site = site or request.args.get("site")
        if not req_site and request.is_json:
            req_site = (request.get_json() or {}).get("site")

        sites_list, all_vlans = load_all_sites_vlans()
        vinfo = next((v for v in all_vlans if v["vlan"] == vid and (not req_site or v["site"] == req_site)), {})
        vsubnet = vinfo.get("subnet")
        vsite = vinfo.get("site", req_site or "hq")

        config = load_config()
        other_using = any(v["vlan"] == vid and v["site"] != vsite for v in all_vlans)
        if not other_using:
            config["vlans"] = [v for v in config.get("vlans", []) if v != vid]
            for sw in config.get("switches", []):
                sw["access_ports"] = [ap for ap in sw.get("access_ports", []) if ap.get("vlan") != vid]
            save_config(config)

        m_key = f"{vsite}_{vid}"
        meta = load_vlan_meta()
        meta.pop(m_key, None)
        meta.pop(vid, None)
        save_vlan_meta(meta)

        try:
            deprovision_single_vlan_on_router(vid, subnet=vsubnet, site=vsite)
            global _sdwan_controller
            if _sdwan_controller is not None:
                _sdwan_controller._load_config()
                _sdwan_controller.distribute_routes()
        except Exception as re:
            print(f"[api_vlan_delete] Router deprovision error: {re}")

        record_change("Xóa VLAN", f"Xóa hoàn toàn VLAN {vid} [{vsite.upper()}]")
        return jsonify({"status": "ok", "message": f"Đã xóa VLAN {vid} ({vsite.upper()}) và thu hồi Sub-interface/Route trên Edge Routers."})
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

# ===========================================================
# API — TRUNK PORT CONFIGURATION (Cấu hình cổng Trunk)
# ===========================================================
@app.route("/api/trunk-ports")
@login_required
def api_get_trunk_ports():
    """Trả về danh sách trunk port và VLAN được phép của từng switch"""
    config  = load_config()
    ryu_url = get_ryu_url()
    all_vlans = {str(k): v for k, v in sorted(get_all_vlan_info().items())}

    switches = []
    for sw in config.get("switches", []):
        dpid             = sw["dpid"]
        trunk_ports_list = sw.get("trunk_ports", [])
        trunk_vlans_map  = sw.get("trunk_port_vlans", {})

        # Lấy tên cổng từ Ryu
        port_names = {}
        try:
            pd_resp = http_requests.get(f"{ryu_url}/stats/portdesc/{dpid}", timeout=3)
            if pd_resp.status_code == 200:
                for p in pd_resp.json().get(str(dpid), []):
                    port_names[p["port_no"]] = p.get("name", f"port{p['port_no']}")
        except:
            pass

        trunk_info = []
        for pno in trunk_ports_list:
            # Hỗ trợ cả key int và string trong YAML
            allowed = trunk_vlans_map.get(str(pno), trunk_vlans_map.get(pno, []))
            trunk_info.append({
                "port":          pno,
                "name":          port_names.get(pno, f"port{pno}"),
                "allowed_vlans": allowed
            })

        switches.append({"dpid": dpid, "name": sw["name"], "trunk_ports": trunk_info})

    return jsonify({"status": "ok", "switches": switches, "all_vlans": all_vlans})


@app.route("/api/trunk-ports/save", methods=["POST"])
@login_required
def api_save_trunk_ports():
    """
    Lưu VLAN được phép đi qua từng trunk port.
    Body: { "trunk_configs": [{dpid, port, allowed_vlans:[10,20,30]}, ...] }
    """
    try:
        trunk_configs = request.get_json().get("trunk_configs", [])
        dpid_map = {}
        for tc in trunk_configs:
            dpid_map.setdefault(tc["dpid"], {})[tc["port"]] = tc["allowed_vlans"]

        config = load_config()
        for sw in config.get("switches", []):
            dpid = sw["dpid"]
            if dpid in dpid_map:
                sw["trunk_port_vlans"] = {str(p): vlans for p, vlans in dpid_map[dpid].items()}

        save_config(config)
        _push_all_to_ryu()
        record_change("Cập nhật Trunk Port",
                      f"Cập nhật allowed VLANs cho {len(trunk_configs)} trunk port(s)")
        return jsonify({"status": "ok", "message": "Đã lưu cấu hình trunk port và triển khai thành công!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

_RYU_PUSH_LOCK = threading.RLock()
try:
    from automation_service import register_runtime_hooks as _register_runtime_hooks
    _register_runtime_hooks(ryu_lock=_RYU_PUSH_LOCK)
except Exception:
    pass

def push_policy_delta(current_matrix, deployed_matrix=None, force_full=False, site="hq"):
    """
    Chỉ đẩy các flow rule ACL có sự thay đổi (Delta) xuống Ryu Controller:
    - Chuyển sang deny: Gửi flowentry/add (priority 500, DROP)
    - Chuyển sang allow: Gửi flowentry/delete_strict & delete (xóa rule DROP)
    - force_full=True: Nạp lại toàn bộ danh sách deny xuống Controller
    - site: 'hq' (DPID 1-5, subnet 10.0.x.x) hoặc 'branch' (DPID 6 OVS-A4, subnet 10.1.x.x)
    """
    ryu_url  = get_ryu_url()
    sites_list, all_vlans = load_all_sites_vlans()
    site_vlans = [v for v in all_vlans if v.get("site") == site]
    site_vlan_map = {v["vlan"]: v for v in site_vlans}

    def get_subnet(vid):
        if vid in site_vlan_map and site_vlan_map[vid].get("subnet"):
            return site_vlan_map[vid]["subnet"]
        if site == "branch":
            return f"10.1.{vid}.0/24"
        return f"10.0.{vid}.0/24"

    def get_vlan_name(vid):
        if vid in site_vlan_map and site_vlan_map[vid].get("name"):
            return site_vlan_map[vid]["name"]
        return f"VLAN {vid}"

    try:
        online_dpids = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
    except Exception as e:
        raise Exception(f"Không thể kết nối đến Ryu Controller ({ryu_url}): {e}")

    # Lọc danh sách DPID mục tiêu theo từng site
    config = load_config()
    all_switches = config.get("switches", [])
    if site == "branch":
        target_dpids = [sw["dpid"] for sw in all_switches if "branch" in sw.get("name", "").lower() or sw.get("dpid") == 6]
    else:
        target_dpids = [sw["dpid"] for sw in all_switches if "branch" not in sw.get("name", "").lower() and sw.get("dpid") != 6]

    active_target_dpids = [d for d in target_dpids if d in online_dpids]
    if not active_target_dpids:
        active_target_dpids = [d for d in target_dpids]

    diff_added   = []  # (src, dst) cần thêm DROP rule
    diff_removed = []  # (src, dst) cần xóa DROP rule

    if force_full or not deployed_matrix:
        for src_str, dst_dict in current_matrix.items():
            for dst_str, action in dst_dict.items():
                if str(src_str) != str(dst_str) and action == "deny":
                    diff_added.append((int(src_str), int(dst_str)))
    else:
        all_srcs = set(str(s) for s in current_matrix.keys()).union(set(str(s) for s in deployed_matrix.keys()))
        for src in all_srcs:
            curr_dsts = {str(d): act for d, act in (current_matrix.get(src) or current_matrix.get(int(src)) or {}).items()}
            dep_dsts  = {str(d): act for d, act in (deployed_matrix.get(src) or deployed_matrix.get(int(src)) or {}).items()}
            all_dsts  = set(curr_dsts.keys()).union(set(dep_dsts.keys()))
            for dst in all_dsts:
                if str(src) == str(dst):
                    continue
                c_act = curr_dsts.get(dst, "allow")
                d_act = dep_dsts.get(dst, "allow")
                if c_act != d_act:
                    if c_act == "deny":
                        diff_added.append((int(src), int(dst)))
                    else:
                        diff_removed.append((int(src), int(dst)))

    if not diff_added and not diff_removed:
        return 0, []

    from concurrent.futures import ThreadPoolExecutor

    def send_add_rule(dpid, src_sub, dst_sub):
        for _ in range(3):
            try:
                res = http_requests.post(f"{ryu_url}/stats/flowentry/add", json={
                    "dpid": dpid, "table_id": 0, "priority": 500,
                    "match": {"eth_type": 2048, "ipv4_src": src_sub, "ipv4_dst": dst_sub},
                    "actions": []
                }, timeout=5)
                if res.status_code == 200:
                    return True
            except:
                time.sleep(0.05)
        return False

    def send_delete_rule(dpid, src_sub, dst_sub):
        for _ in range(3):
            try:
                flow_del = {
                    "dpid": dpid, "table_id": 0, "priority": 500,
                    "match": {"eth_type": 2048, "ipv4_src": src_sub, "ipv4_dst": dst_sub}
                }
                http_requests.post(f"{ryu_url}/stats/flowentry/delete_strict", json=flow_del, timeout=4)
                http_requests.post(f"{ryu_url}/stats/flowentry/delete", json=flow_del, timeout=4)
                return True
            except:
                time.sleep(0.05)
        return False

    tasks = []
    actions_desc = []
    with ThreadPoolExecutor(max_workers=8) as executor:
        for dpid in active_target_dpids:
            for s, d in diff_added:
                tasks.append(executor.submit(send_add_rule, dpid, get_subnet(s), get_subnet(d)))
            for s, d in diff_removed:
                tasks.append(executor.submit(send_delete_rule, dpid, get_subnet(s), get_subnet(d)))

    site_tag = site.upper()
    for s, d in diff_added:
        s_name = get_vlan_name(s)
        d_name = get_vlan_name(d)
        actions_desc.append(f"Chặn {s_name} ({s}) -> {d_name} ({d}) [{site_tag}]")
    for s, d in diff_removed:
        s_name = get_vlan_name(s)
        d_name = get_vlan_name(d)
        actions_desc.append(f"Mở chặn {s_name} ({s}) -> {d_name} ({d}) [{site_tag}]")

    for t in tasks:
        try:
            t.result()
        except:
            pass

    return len(diff_added) + len(diff_removed), actions_desc


def _push_all_to_ryu():
    with _RYU_PUSH_LOCK:
        # 1. Reset & push VLAN L2 flows
        vlan_rules = auto_vlan.main()
        if not vlan_rules or vlan_rules == 0:
            raise Exception("Không thể triển khai VLAN rules xuống Switch (kiểm tra Ryu Controller và trạng thái OVS Switches)!")

        # 2. Push ACL flows (Full sync cả HQ và Branch)
        total_acl = 0
        for s_id in ["hq", "branch"]:
            try:
                site_pol = get_site_policies(s_id)
                c, _ = push_policy_delta(site_pol.get("matrix", {}), deployed_matrix=None, force_full=True, site=s_id)
                site_pol["deployed_matrix"] = copy.deepcopy(site_pol.get("matrix", {}))
                save_site_policies(s_id, site_pol)
                total_acl += c
            except Exception as e:
                print(f"[_push_all_to_ryu] Error pushing ACL for site {s_id}: {e}")

        return vlan_rules + total_acl

# ===========================================================
# API — VLAN DEPLOY (Full - chạy auto_vlan.py)
# ===========================================================
@app.route("/api/push-vlan", methods=["POST"])
@login_required
def api_push_vlan():
    try:
        total = _push_all_to_ryu()
        config = load_config()

        # Tự động đồng bộ toàn bộ Sub-interfaces và Static Routes trên tất cả Edge Routers
        try:
            sync_all_vlans_to_routers(config.get("vlans", []))
            global _sdwan_controller
            if _sdwan_controller is not None:
                _sdwan_controller._load_config()
                _sdwan_controller.distribute_routes()
                _sdwan_controller.evaluate_and_steer()
        except Exception as re:
            print(f"[api_push_vlan] Router sync error: {re}")

        record_change("Triển khai VLAN tất cả",
                      f"Đẩy VLAN {config.get('vlans',[])} xuống {len(config.get('switches',[]))} Switch và Edge Routers",
                      config_snapshot=config)
        return jsonify({"status": "ok", "message": f"Triển khai thành công xuống {len(config.get('switches',[]))} Switches và các Edge Routers! (Tổng: {total} rules)", "results": []})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ===========================================================
# API — SECURITY POLICIES (Multi-Site ACL: HQ, Branch 1, Branch 2...)
# ===========================================================
@app.route("/api/policies")
@login_required
def api_get_policies():
    req_site = request.args.get("site", "hq").strip().lower()
    sites_list, all_vlans = load_all_sites_vlans()
    sites_dropdown = [{"id": s["id"], "name": s["name"]} for s in sites_list]

    site_policy = get_site_policies(req_site)
    site_vlans = [v for v in all_vlans if v.get("site") == req_site]
    vlan_info = {}
    for v in site_vlans:
        vid = v["vlan"]
        vlan_info[str(vid)] = {
            "name": v.get("name", f"VLAN {vid}"),
            "subnet": v.get("subnet"),
            "color": v.get("color"),
            "icon": v.get("icon"),
            "priority": v.get("priority", "normal")
        }

    return jsonify({
        "status": "ok",
        "current_site": req_site,
        "sites": sites_dropdown,
        "policies": site_policy,
        "vlan_info": vlan_info
    })

@app.route("/api/policies/toggle", methods=["POST"])
@login_required
def api_toggle_policy():
    data = request.get_json() or {}
    src = int(data.get("src_vlan"))
    dst = int(data.get("dst_vlan"))
    site = data.get("site", "hq").strip().lower()

    site_policy = get_site_policies(site)
    matrix = site_policy.get("matrix", {})
    old = (matrix.get(src) or {}).get(dst, "deny")
    new = "deny" if old == "allow" else "allow"
    matrix.setdefault(src, {})[dst] = new
    site_policy["matrix"] = matrix
    save_site_policies(site, site_policy)

    record_change("Thay đổi ACL", f"VLAN {src}→{dst} [{site.upper()}]: {old.upper()}→{new.upper()}", config_snapshot=site_policy)
    return jsonify({"status": "ok", "message": f"VLAN {src}→{dst} ({site.upper()}): {new.upper()}"})

@app.route("/api/push-policies", methods=["POST"])
@app.route("/api/policies/push", methods=["POST"])
@login_required
def api_push_policies():
    try:
        data = request.get_json(silent=True) or {}
        force_full = bool(data.get("force_full", False))
        site = data.get("site", "hq").strip().lower()

        site_policy     = get_site_policies(site)
        current_matrix  = site_policy.get("matrix", {})
        deployed_matrix = site_policy.get("deployed_matrix")

        with _RYU_PUSH_LOCK:
            changes_count, actions_desc = push_policy_delta(current_matrix, deployed_matrix, force_full=force_full, site=site)

            site_policy["deployed_matrix"] = copy.deepcopy(current_matrix)
            save_site_policies(site, site_policy)

        if changes_count == 0:
            return jsonify({
                "status": "ok",
                "message": f"Chính sách [{site.upper()}] không có thay đổi nào mới cần triển khai.",
                "changes_count": 0
            })

        desc_short = ", ".join(actions_desc[:2])
        if len(actions_desc) > 2:
            desc_short += f" và {len(actions_desc)-2} thay đổi khác"

        record_change("Triển khai ACL (Delta)", f"Đẩy {changes_count} thay đổi [{site.upper()}]: {desc_short}",
                      config_snapshot=site_policy)
        return jsonify({
            "status": "ok",
            "message": f"Đã áp dụng tức thì {changes_count} thay đổi cho {site.upper()}: {desc_short}!",
            "changes_count": changes_count,
            "actions": actions_desc
        })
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
    
    # Kiem tra va khoi tao file dataset voi day du 14 dac trung
    needs_header = True
    if os.path.exists(TELEMETRY_CSV):
        try:
            with open(TELEMETRY_CSV, "r", encoding="utf-8") as f:
                first_line = f.readline().strip()
                if first_line == ",".join(header):
                    needs_header = False
        except Exception:
            needs_header = True
            
    if needs_header:
        with open(TELEMETRY_CSV, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(header)
            
    last_stats = {}
    last_flow_counts = {}
    print(f"  [Telemetry] Worker started -> {TELEMETRY_CSV}")
    while True:
        try:
            config = load_config()
            ryu_url = f"http://{config['controller']['ip']}:{config['controller']['api_port']}"
            switch_map = {s["dpid"]: s["name"] for s in config.get("switches", [])}
            active_vlans = len(config.get("vlans", []))
            
            # Thu thap so lieu port va flow tu tung switch cua Ryu REST API
            port_data = {}
            flow_data = {}
            for s in config.get("switches", []):
                dpid = s["dpid"]
                dpid_str = str(dpid)
                try:
                    res = http_requests.get(f"{ryu_url}/stats/port/{dpid}", timeout=3).json()
                    port_data[dpid_str] = res.get(dpid_str, [])
                except Exception:
                    pass
                fc, fc_valid = _query_ryu_flow_count(ryu_url, dpid, timeout=3.0)
                if fc_valid:
                    flow_data[dpid_str] = fc
                    last_flow_counts[dpid] = fc
                else:
                    flow_data[dpid_str] = last_flow_counts.get(dpid, 0)

            now = time.time()
            dt_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            records_to_write = []

            for dpid_str, ports in port_data.items():
                dpid = int(dpid_str)
                sw_name = switch_map.get(dpid, f"Switch-{dpid}")
                fc = flow_data.get(dpid_str, 0)
                for port in ports:
                    pno = port.get("port_no")
                    if pno in ["LOCAL", 4294967294, "4294967294"]:
                        continue
                    rx = port.get("rx_bytes", 0)
                    tx = port.get("tx_bytes", 0)
                    key = (dpid, pno)
                    rx_kbps = tx_kbps = 0.0
                    if key in last_stats:
                        lt, lrx, ltx = last_stats[key]
                        dt = now - lt
                        if dt > 0:
                            rx_kbps = round(max(0.0, ((rx - lrx) * 8.0) / (1000.0 * dt)), 3)
                            tx_kbps = round(max(0.0, ((tx - ltx) * 8.0) / (1000.0 * dt)), 3)
                    last_stats[key] = (now, rx, tx)
                    records_to_write.append([
                        dt_str, dpid, sw_name, pno, rx, tx, rx_kbps, tx_kbps,
                        port.get("rx_packets", 0), port.get("tx_packets", 0),
                        port.get("rx_errors", 0),  port.get("tx_errors", 0),
                        fc, active_vlans
                    ])

            # Chi ghi vao file CSV khi che do ghi Dataset duoc bat (TELEMETRY_RECORDING == True)
            if records_to_write and TELEMETRY_RECORDING:
                with open(TELEMETRY_CSV, "a", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerows(records_to_write)
        except Exception as e:
            pass
        time.sleep(5)

@app.route("/api/telemetry/status")
@login_required
def api_telemetry_status():
    try:
        size = os.path.getsize(TELEMETRY_CSV) if os.path.exists(TELEMETRY_CSV) else 0
        rows = 0
        last_upd = "N/A"
        if os.path.exists(TELEMETRY_CSV):
            with open(TELEMETRY_CSV, "r", encoding="utf-8", errors="ignore") as f:
                rows = max(sum(1 for _ in f) - 1, 0)
            last_upd = datetime.fromtimestamp(os.path.getmtime(TELEMETRY_CSV)).strftime("%H:%M:%S")
        size_kb = round(size / 1024, 1)
        device_telemetry = {}
        tunnels_telemetry = {}
        if os.path.exists(SDWAN_STATUS_PATH):
            try:
                with open(SDWAN_STATUS_PATH, "r", encoding="utf-8") as sf:
                    sjson = json.load(sf) or {}
                device_telemetry = sjson.get("device_telemetry", {})
                tunnels_telemetry = sjson.get("tunnels", {})
            except Exception:
                pass
        return jsonify({
            "status": "ok",
            "file": TELEMETRY_CSV,
            "file_path": TELEMETRY_CSV,
            "rows": rows,
            "row_count": rows,
            "size_kb": size_kb,
            "file_size_kb": size_kb,
            "last_updated": last_upd,
            "last_update": last_upd,
            "recording": TELEMETRY_RECORDING,
            "session": TELEMETRY_SESSION,
            "device_telemetry": device_telemetry,
            "tunnels": tunnels_telemetry
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/telemetry/toggle-recording", methods=["POST"])
@login_required
def api_telemetry_toggle_recording():
    global TELEMETRY_RECORDING, TELEMETRY_SESSION
    try:
        data = request.get_json() or {}
        if "recording" in data:
            TELEMETRY_RECORDING = bool(data["recording"])
        else:
            TELEMETRY_RECORDING = not TELEMETRY_RECORDING
            
        if "session" in data and str(data["session"]).strip():
            TELEMETRY_SESSION = str(data["session"]).strip()
            
        save_telemetry_state()
        msg = f"Đã bật ghi nhận Telemetry Dataset [{TELEMETRY_SESSION}]" if TELEMETRY_RECORDING else "Đã tạm dừng ghi Telemetry (Giám sát Live vẫn tiếp tục)"
        return jsonify({
            "status": "ok",
            "recording": TELEMETRY_RECORDING,
            "session": TELEMETRY_SESSION,
            "message": msg
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# ─────────────────────────────────────────────
# SD-WAN CONTROLLER API
# ─────────────────────────────────────────────
SDWAN_STATUS_PATH = os.path.join(DATA_DIR, "sdwan_status.json")

@app.route("/api/sdwan/status")
@login_required
def api_sdwan_status():
    """Trả về trạng thái giám sát đường truyền SD-WAN và bảng phân bổ VLAN thời gian thực (Multi-Site)"""
    try:
        from sdwan.topology_discovery import get_enhanced_sdwan_status
        sdwan_cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        if os.path.exists(SDWAN_STATUS_PATH) or os.path.exists(sdwan_cfg_path):
            data = get_enhanced_sdwan_status(SDWAN_STATUS_PATH, sdwan_cfg_path)
            return jsonify({"status": "ok", "data": data})
        return jsonify({"status": "waiting", "message": "SD-WAN Controller chưa có dữ liệu giám sát. Vui lòng chạy controller.py!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

_sdwan_controller = None

def sdwan_worker():
    """Chạy ngầm SD-WAN Controller để tự động đo đạc SLA BFD và chuyển tuyến"""
    global _sdwan_controller
    time.sleep(3)
    import sys
    if BASE_DIR not in sys.path:
        sys.path.insert(0, BASE_DIR)
    from controller import SDWANController
    cfg = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
    while True:
        try:
            if os.path.exists(cfg):
                print("\n  [SD-WAN] Khoi tao bo dieu khien SD-WAN Controller chay ngam...")
                _sdwan_controller = SDWANController(cfg)
                try:
                    from automation_service import register_runtime_hooks as _register_runtime_hooks
                    _register_runtime_hooks(ryu_lock=_RYU_PUSH_LOCK, sdwan_controller=_sdwan_controller)
                except Exception:
                    pass
                _sdwan_controller.tunnel_mgr.setup_all_tunnels(_sdwan_controller.sites)
                _sdwan_controller.distribute_routes()
                print("  [SD-WAN] Bat dau giam sat BFD toc do cao va phan luong SLA tu dong...\n")
                _sdwan_controller.monitor_loop()
            else:
                logging.warning("[SD-WAN] Khong tim thay configs/sdwan_sites.yaml, thu lai sau 10s...")
        except Exception as e:
            print(f"  [SD-WAN] Worker gap loi: {e}")
            logging.exception("[SD-WAN] Worker gap loi, se thu khoi dong lai sau 10s")
        time.sleep(10)

@app.route("/api/sdwan/sync", methods=["POST"])
@login_required
def api_sdwan_sync():
    """Kích hoạt Controller đồng bộ lại Overlay Routes hai chiều"""
    global _sdwan_controller
    try:
        if _sdwan_controller is not None:
            _sdwan_controller.distribute_routes()
            _sdwan_controller.evaluate_and_steer()
        else:
            import sys
            if BASE_DIR not in sys.path:
                sys.path.insert(0, BASE_DIR)
            from controller import SDWANController
            cfg = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
            ctrl = SDWANController(cfg)
            ctrl.distribute_routes()
            ctrl.evaluate_and_steer()
        return jsonify({"status": "ok", "message": "Đã đồng bộ thành công các tuyến đường SD-WAN qua cả hai đầu!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/sdwan/restore-interfaces", methods=["POST"])
@login_required
def api_sdwan_restore_interfaces():
    """Tự động khôi phục toàn bộ sub-interface VLAN trên HQ-Edge-1 và BR-Edge"""
    global _sdwan_controller
    try:
        import sys
        if BASE_DIR not in sys.path:
            sys.path.insert(0, BASE_DIR)
        from controller import SDWANController
        cfg = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        ctrl = _sdwan_controller or SDWANController(cfg)
        ctrl.restore_all_interfaces()
        return jsonify({"status": "ok", "message": "Đã khôi phục thành công toàn bộ Sub-interfaces trên các Edge Router!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/sdwan/vlan/add", methods=["POST"])
@login_required
def api_sdwan_add_vlan():
    """Thêm VLAN / Subnet mới vào Site Registry và tự động cập nhật Overlay"""
    global _sdwan_controller
    try:
        data = request.get_json() or {}
        site = data.get("site", "branch")
        vlan = int(data.get("vlan"))
        name = data.get("name", f"VLAN {vlan}")
        prefix = data.get("prefix", f"10.1.{vlan}.0/24")
        prio = data.get("priority", "normal")

        cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg_data = yaml.safe_load(f)

        if site not in cfg_data.get("sites", {}):
            return jsonify({"status": "error", "message": f"Không tìm thấy Site: {site}"})

        # Kiểm tra trùng lặp
        subnets = cfg_data["sites"][site].setdefault("lan_subnets", [])
        for s in subnets:
            if s.get("prefix") == prefix or s.get("vlan") == vlan:
                return jsonify({"status": "error", "message": f"Subnet hoặc VLAN {vlan} đã tồn tại trong {site}!"})

        new_entry = {"prefix": prefix, "vlan": vlan, "name": name, "priority": prio}
        subnets.append(new_entry)

        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False)

        # Đồng bộ controller
        if _sdwan_controller is not None:
            _sdwan_controller._load_config()
            _sdwan_controller.distribute_routes()
            _sdwan_controller.evaluate_and_steer()

        return jsonify({"status": "ok", "message": f"Đã thêm thành công Subnet {prefix} ({name}) vào {site}!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/sdwan/subnet/sla", methods=["POST"])
@login_required
def api_sdwan_update_sla():
    """Cập nhật thông số SLA (Priority, Max Latency, Max Loss, Violation Limit) cho một Subnet"""
    global _sdwan_controller
    try:
        data = request.get_json() or {}
        prefix = data.get("prefix", "").strip()
        site_id = data.get("site", "").strip().lower()
        priority = data.get("priority", "").strip().lower()
        max_latency_ms = data.get("max_latency_ms")
        max_loss_pct = data.get("max_loss_pct")
        violation_limit = data.get("violation_limit")

        if not prefix:
            return jsonify({"status": "error", "message": "Thiếu thông tin prefix!"})

        cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg_data = yaml.safe_load(f) or {}

        sites = cfg_data.get("sites", {})
        found = False

        search_sites = [site_id] if site_id in sites else list(sites.keys())
        for s_id in search_sites:
            subnets = sites[s_id].get("lan_subnets", [])
            for sub in subnets:
                if sub.get("prefix") == prefix or (data.get("vlan") and sub.get("vlan") == data.get("vlan")):
                    if priority:
                        sub["priority"] = priority
                    if max_latency_ms is not None:
                        sub["max_latency_ms"] = float(max_latency_ms)
                    if max_loss_pct is not None:
                        sub["max_loss_pct"] = float(max_loss_pct)
                    if violation_limit is not None:
                        sub["violation_limit"] = int(violation_limit)
                    found = True
                    break
            if found:
                break

        if not found:
            return jsonify({"status": "error", "message": f"Không tìm thấy subnet {prefix} trong cấu hình!"})

        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False)

        if _sdwan_controller is not None:
            _sdwan_controller._load_config()
            _sdwan_controller.evaluate_and_steer()
            _sdwan_controller._dump_status_to_json()

        lat_str = f"{max_latency_ms}ms" if max_latency_ms is not None else "mặc định"
        loss_str = f"{max_loss_pct}%" if max_loss_pct is not None else "mặc định"
        record_change("Cập nhật SLA", f"Cập nhật SLA cho {prefix}: Trễ ≤ {lat_str}, Mất ≤ {loss_str}")

        return jsonify({
            "status": "ok",
            "message": f"Đã cập nhật yêu cầu SLA cho {prefix}: Trễ ≤ {lat_str}, Mất ≤ {loss_str}"
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/sdwan/site/add", methods=["POST"])
@login_required
def api_sdwan_add_site():
    """Thêm Chi nhánh mới (New Branch) vào configs/sdwan_sites.yaml"""
    global _sdwan_controller
    try:
        data = request.get_json() or {}
        site_id = data.get("site_id", "").strip().lower()
        site_name = data.get("name", "").strip()
        mgmt_ip = data.get("mgmt_ip", "").strip()
        wan_ip = data.get("wan_ip", "").strip()
        gateway = data.get("gateway", "").strip()
        overlay_ip = data.get("overlay_ip", "").strip()
        prefix = data.get("prefix", "").strip()
        vlan = int(data.get("vlan", 10))
        vlan_name = data.get("vlan_name", "IT").strip()

        if not site_id or not mgmt_ip or not wan_ip:
            return jsonify({"status": "error", "message": "Vui lòng nhập đầy đủ Site ID, Management IP và WAN IP!"})

        cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg_data = yaml.safe_load(f)

        if site_id in cfg_data.get("sites", {}):
            return jsonify({"status": "error", "message": f"Site ID '{site_id}' đã tồn tại!"})

        tun_name = f"tun-mpls-{site_id}"
        new_site = {
            "name": site_name or f"Chi nhánh {site_id.upper()}",
            "edges": [
                {
                    "edge_id": f"{site_id}-edge",
                    "mgmt_ip": mgmt_ip,
                    "transports": [
                        {
                            "color": "mpls",
                            "wan_ip": wan_ip,
                            "gateway": gateway or "172.30.1.1"
                        }
                    ],
                    "tunnels": [
                        {
                            "name": tun_name,
                            "local_wan_ip": wan_ip,
                            "remote_wan_ip": "172.30.1.2",
                            "overlay_ip": overlay_ip or "10.100.3.2/30",
                            "color": "mpls"
                        }
                    ]
                }
            ],
            "lan_subnets": [
                {
                    "prefix": prefix or f"10.2.{vlan}.0/24",
                    "vlan": vlan,
                    "name": vlan_name,
                    "priority": "normal"
                }
            ]
        }

        cfg_data["sites"][site_id] = new_site

        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False)

        if _sdwan_controller is not None:
            _sdwan_controller._load_config()
            _sdwan_controller.distribute_routes()

        return jsonify({"status": "ok", "message": f"Đã khởi tạo thành công Chi nhánh '{site_name}' ({site_id}) vào SD-WAN!"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route("/api/sdwan/yaml/get")
@login_required
def api_sdwan_yaml_get():
    """Lấy nội dung raw của file sdwan_sites.yaml để chỉnh sửa trên UI"""
    cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            return jsonify({"status": "ok", "content": f.read()})
    return jsonify({"status": "error", "message": "Không tìm thấy file cấu hình!"})

@app.route("/api/sdwan/yaml/save", methods=["POST"])
@login_required
def api_sdwan_yaml_save():
    """Lưu trực tiếp nội dung YAML chỉnh sửa từ Web Dashboard"""
    global _sdwan_controller
    import re as _re
    data = request.get_json() or {}
    raw_content = data.get("content", "")
    # Tự động chuẩn hóa ký tự Tab (\t) đầu dòng theo chuẩn tab-stop 8 cột để tránh lỗi PyYAML scanner
    normalized_lines = [
        _re.sub(r"^[ \t]+", lambda m: m.group(0).expandtabs(8), line)
        for line in raw_content.replace("\r\n", "\n").split("\n")
    ]
    content = "\n".join(normalized_lines)

    try:
        parsed = yaml.safe_load(content)
    except Exception as ye:
        return jsonify({"status": "error", "message": f"Lỗi cú pháp YAML: {ye}"})

    if not isinstance(parsed, dict) or not isinstance(parsed.get("sites"), dict) or not parsed.get("sites"):
        return jsonify({"status": "error", "message": "Nội dung YAML không hợp lệ (khóa gốc 'sites' phải là object chứa ít nhất 1 site)!"})

    for s_id, s_obj in parsed["sites"].items():
        if not isinstance(s_obj, dict):
            return jsonify({
                "status": "error",
                "message": (
                    f"Lỗi cấu trúc tại site '{s_id}': bị rỗng hoặc sai thụt lề! "
                    f"Các khóa con (name, edges, lan_subnets) phải thụt vào thêm 2 dấu cách so với '{s_id}:'."
                ),
            })
        if "edges" in s_obj and not isinstance(s_obj["edges"], list):
            return jsonify({"status": "error", "message": f"Site '{s_id}': trường 'edges' phải là danh sách (- edge_id: ...)."})
        if "lan_subnets" in s_obj and not isinstance(s_obj["lan_subnets"], list):
            return jsonify({"status": "error", "message": f"Site '{s_id}': trường 'lan_subnets' phải là danh sách (- name: ...)."})

    has_any_edges = any(isinstance(s_obj.get("edges"), list) and len(s_obj["edges"]) > 0 for s_obj in parsed["sites"].values())
    if not has_any_edges:
        return jsonify({
            "status": "error",
            "message": "Không cho phép lưu vì không còn site nào chứa 'edges'! Việc này sẽ làm mất toàn bộ cấu hình Router và Tunnel SD-WAN.",
        })

    try:
        cfg_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
        if os.path.exists(cfg_path):
            try:
                import shutil as _shutil
                _shutil.copy2(cfg_path, cfg_path + ".bak")
            except Exception:
                pass
        tmp_path = cfg_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_path, cfg_path)

        sync_warn = None
        if _sdwan_controller is not None:
            try:
                _sdwan_controller._load_config()
                try:
                    from sdwan.tunnel_manager import TunnelManager
                    TunnelManager().ensure_missing_tunnels(_sdwan_controller.sites)
                except Exception:
                    pass
                _sdwan_controller.distribute_routes()
                _sdwan_controller.evaluate_and_steer()
            except Exception as se:
                sync_warn = str(se)

        if sync_warn:
            return jsonify({"status": "ok", "message": f"Đã lưu YAML thành công (cảnh báo đồng bộ Router: {sync_warn})."})
        return jsonify({"status": "ok", "message": "Đã lưu và đồng bộ thành công cấu hình Site Registry!"})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Lỗi lưu cấu hình: {e}"})

AUTO_PROVISION_INTERVAL = 30

def _get_empty_online_switches(ryu_url, dpids, configured_dpids):
    empty_switches = []
    checked_count = 0
    for dpid in dpids:
        if dpid not in configured_dpids:
            continue
        fc, fc_valid = _query_ryu_flow_count(ryu_url, dpid, timeout=4.0)
        if not fc_valid:
            # Ryu tra [] khi timeout doi phan hoi qua Tailscale -> KHONG duoc ket luan nham la mat flow!
            continue
        checked_count += 1
        if fc <= 2:  # Switch thuc su co <= 2 rules theo OFPAggregateStatsReply
            empty_switches.append(dpid)
    return empty_switches, checked_count

def _check_and_reprovision_switches(is_startup=False):
    ryu_url = get_ryu_url()
    resp = http_requests.get(f"{ryu_url}/stats/switches", timeout=4)
    if resp.status_code != 200:
        return False
    dpids = resp.json()
    if not isinstance(dpids, list) or not dpids:
        if is_startup:
            print("  [Auto-Provision] Chua phat hien switch nao ket noi den Ryu Controller.")
        return False

    config = load_config()
    if not config.get("vlans"):
        return False
    configured_dpids = [s["dpid"] for s in config.get("switches", [])]

    if not _RYU_PUSH_LOCK.acquire(blocking=False):
        return False
    try:
        empty_switches, checked_count = _get_empty_online_switches(ryu_url, dpids, configured_dpids)

        if empty_switches and not is_startup:
            # Xác nhận lại sau 5s để tránh trùng thời điểm script ngoài đang clear/push flows
            time.sleep(5)
            empty_switches, _ = _get_empty_online_switches(ryu_url, empty_switches, configured_dpids)

        if empty_switches:
            tag = "Auto-Provision" if is_startup else "Auto-Heal"
            print(f"  [{tag}] Phat hien Switch DPID={empty_switches} bi mat Flow Rules! -> Tu dong nap lai...")
            count = _push_all_to_ryu()
            print(f"  [{tag}] -> Hoan tat! Da tu dong nap {count} rules cho he thong.")
            return True
        elif is_startup and checked_count > 0:
            print(f"  [Auto-Provision] Tat ca {checked_count} Switch da nap du Flow Rules hoat dong on dinh.")
        return False
    finally:
        _RYU_PUSH_LOCK.release()

def auto_provision_worker():
    """
    Tự động kiểm tra trạng thái SDN Switches khi khởi động và giám sát định kỳ mỗi 30 giây.
    Nếu phát hiện Switch đang online nhưng chưa có flow rules (hoặc vừa reboot trong GNS3),
    hệ thống sẽ tự động triển khai lại VLAN và ACL ngay lập tức mà người dùng không cần bấm nút thủ công.
    """
    time.sleep(2.5)  # Chờ Flask và kết nối mạng sẵn sàng
    print("\n" + "─" * 55)
    print(f"  [Auto-Provision] Khoi dong giam sat Flow Rules (chu ky {AUTO_PROVISION_INTERVAL}s)...")
    try:
        _check_and_reprovision_switches(is_startup=True)
    except Exception as e:
        print(f"  [Auto-Provision] Kiem tra tu dong hoan tat ({e}).")
    print("─" * 55 + "\n")

    while True:
        time.sleep(AUTO_PROVISION_INTERVAL)
        try:
            _check_and_reprovision_switches(is_startup=False)
        except Exception as e:
            print(f"  [Auto-Heal] Tam bo qua chu ky kiem tra ({e}).")

# ===========================================================
# MAIN
# ===========================================================
if __name__ == "__main__":
    import socket
    def can_bind_port(p):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('0.0.0.0', p))
                return True
        except OSError:
            return False

    target_port = 5005
    if not can_bind_port(target_port):
        print(f"  [!] Cong {target_port} dang bi chiem dung hoac bi chan boi he thong.")
        for alt_port in [5006, 5007, 8088]:
            if can_bind_port(alt_port):
                target_port = alt_port
                break
        print(f"  [+] Tu dong chuyen sang port: {target_port}")

    threading.Thread(target=telemetry_worker, daemon=True).start()
    threading.Thread(target=sdwan_worker, daemon=True).start()
    threading.Thread(target=auto_provision_worker, daemon=True).start()
    # Tu vao Dashboard hoac chay auto_vlan.py de day cau hinh theo yeu cau cua nguoi dung
    print("\n" + "=" * 55)
    print("  [*] SDN Dashboard v2.1")
    print(f"  [*] Truy cap: http://localhost:{target_port}")
    print("=" * 55 + "\n")
    app.run(host="0.0.0.0", port=target_port, debug=False)
