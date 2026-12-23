"""
config_drift_detector.py
========================
Module Runtime Config Drift & Telemetry Anomaly Detection (Hậu kiểm & Giám sát liên tục):
  - Kết hợp phân tích Telemetry (Ryu Port/Flow Stats, Errors, Router CPU) với trạng thái thực tế
    của Switch OVS và Edge Router để phát hiện lỗi cấu hình phát sinh trong quá trình vận hành.
  - Bổ trợ cho PolicyValidator 5 tầng (vốn kiểm tra tĩnh lúc nhập Intent).
  - Sinh đề xuất sửa lỗi cụ thể và thực thi khắc phục có kiểm soát qua Automation Service + Audit Log.
"""

import os
import re
import json
import uuid
import time
import warnings
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple

warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import requests

import sys
SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import automation_service as auto_svc
from intent.context_collector import ContextCollector
from decision.audit_logger import AuditLogger
from decision.execution_gateway import ExecutionGateway
from decision.schemas import ProposalState, ExecutionMode, ExecutionJob, VerificationResult

DECISION_DATA_DIR = auto_svc.DECISION_DATA_DIR
DRIFT_FILE = os.path.join(DECISION_DATA_DIR, "config_drift.json")


class ConfigDriftDetector:
    """Phát hiện lỗi cấu hình / sai lệch thực tế (Runtime Config Drift) & Bất thường Telemetry."""

    def __init__(
        self,
        configs_dir: str = auto_svc.DEFAULT_CONFIGS_DIR,
        data_dir: str = auto_svc.DEFAULT_DATA_DIR,
        collector: Optional[ContextCollector] = None,
        gateway: Optional[ExecutionGateway] = None,
        audit_logger: Optional[AuditLogger] = None,
        storage_path: Optional[str] = None,
    ):
        self.configs_dir = configs_dir
        self.data_dir = data_dir
        self.collector = collector or ContextCollector(configs_dir=configs_dir, data_dir=data_dir)
        self.audit_logger = audit_logger or AuditLogger()
        self.gateway = gateway
        self.storage_path = storage_path or DRIFT_FILE
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

    # ─────────────────────────────────────────────────────────
    # PERSISTENCE
    # ─────────────────────────────────────────────────────────
    def _read_state(self) -> Dict[str, Any]:
        try:
            if os.path.exists(self.storage_path):
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    return json.load(f) or {}
        except Exception:
            pass
        return {"last_scan": None, "findings": []}

    def _write_state(self, state: Dict[str, Any]):
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        with open(self.storage_path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)

    def get_findings(self, active_only: bool = True) -> Dict[str, Any]:
        st = self._read_state()
        findings = st.get("findings", [])
        if active_only:
            findings = [x for x in findings if x.get("status", "OPEN") == "OPEN"]
        return {"last_scan": st.get("last_scan"), "findings": findings}

    # ─────────────────────────────────────────────────────────
    # LIVE QUERY HELPERS (RYU + ROUTER)
    # ─────────────────────────────────────────────────────────
    def _fetch_ryu_state(self, vcfg: Dict[str, Any]) -> Tuple[Optional[List[int]], Dict[int, List[Dict]], Dict[int, List[Dict]]]:
        ctrl = vcfg.get("controller", {}) or {}
        ryu_url = f"http://{ctrl.get('ip', '100.70.40.15')}:{ctrl.get('api_port', 8080)}"
        flows_by_dpid: Dict[int, List[Dict]] = {}
        ports_by_dpid: Dict[int, List[Dict]] = {}
        try:
            r_sw = requests.get(f"{ryu_url}/stats/switches", timeout=2.0)
            if r_sw.status_code != 200:
                return None, flows_by_dpid, ports_by_dpid
            online_dpids = [int(x) for x in r_sw.json()]
        except Exception:
            return None, flows_by_dpid, ports_by_dpid

        for dpid in online_dpids:
            try:
                rf = requests.get(f"{ryu_url}/stats/flow/{dpid}", timeout=2.0)
                if rf.status_code == 200:
                    flows_by_dpid[dpid] = rf.json().get(str(dpid), [])
            except Exception:
                pass
            try:
                rp = requests.get(f"{ryu_url}/stats/port/{dpid}", timeout=2.0)
                if rp.status_code == 200:
                    ports_by_dpid[dpid] = rp.json().get(str(dpid), [])
            except Exception:
                pass
        return online_dpids, flows_by_dpid, ports_by_dpid

    def _fetch_router_runtime(self, mgmt_ip: str) -> Optional[Dict[str, str]]:
        """Đọc ip addr + show ip route chỉ trong 1 phiên Telnet nhẹ."""
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=3)
            tn.write(b"\r\n")
            time.sleep(0.15)
            tn.read_very_eager()
            cmd = (
                'echo "__AD""DR__"; ip -o addr show 2>/dev/null; '
                'echo "__ROU""TE__"; vtysh -c "show ip route" 2>/dev/null; ip route show 2>/dev/null; '
                'echo "__EN""D__"\r\n'
            )
            tn.write(cmd.encode("ascii"))
            raw = b""
            for _ in range(18):
                time.sleep(0.12)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"\n__END__" in raw:
                        break
            tn.close()
            out = raw.decode("utf-8", errors="ignore")
            addr_part = out.split("\n__ADDR__", 1)[1].split("\n__ROUTE__", 1)[0] if "\n__ADDR__" in out and "\n__ROUTE__" in out else ""
            route_part = out.split("\n__ROUTE__", 1)[1].split("\n__END__", 1)[0] if "\n__ROUTE__" in out else out
            return {"ip_addr": addr_part, "ip_route": route_part}
        except Exception:
            return None

    @staticmethod
    def _infer_switch_site(sw: Dict[str, Any], sd_sites: Dict[str, Any]) -> str:
        if sw.get("site"):
            return sw["site"]
        dpid = sw.get("dpid")
        for sid, sdata in (sd_sites or {}).items():
            if dpid in (sdata.get("switch_dpids") or []):
                return sid
        name = str(sw.get("name", "")).lower()
        if "branch" in name or "a4" in name or "br" in name:
            return "branch"
        return "hq"

    # ─────────────────────────────────────────────────────────
    # SCAN CHÍNH: PHÁT HIỆN LỖI CẤU HÌNH & TELEMETRY BẤT THƯỜNG
    # ─────────────────────────────────────────────────────────
    def scan_runtime_drift(self, include_router_live: bool = True) -> Dict[str, Any]:
        """Quét đồng bộ toàn hệ thống (YAML + Ryu OVS + Edge Router + Telemetry) và trả về danh sách lỗi."""
        prev_state = self._read_state()
        dismissed_keys = {
            f.get("dedup_key")
            for f in prev_state.get("findings", [])
            if f.get("status") == "DISMISSED"
        }

        vcfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_config.yaml"))
        vmeta = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_meta.yaml"))
        scfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
        rt_sdwan = self.collector.get_runtime_sdwan_status() or {}

        switches = vcfg.get("switches", []) or []
        active_vlans = set(vcfg.get("vlans", []) or [])
        sd_sites = scfg.get("sites", {}) or {}

        online_dpids, flows_by_dpid, ports_by_dpid = self._fetch_ryu_state(vcfg)
        findings: List[Dict[str, Any]] = []
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _add_finding(
            dedup_key: str,
            category: str,
            severity: str,
            site: str,
            device: str,
            title: str,
            description: str,
            recommended_action: str,
            auto_fixable: bool = False,
            fix_payload: Optional[Dict[str, Any]] = None,
        ):
            status = "DISMISSED" if dedup_key in dismissed_keys else "OPEN"
            findings.append({
                "finding_id": f"DRIFT-{uuid.uuid5(uuid.NAMESPACE_DNS, dedup_key).hex[:8].upper()}",
                "dedup_key": dedup_key,
                "category": category,
                "severity": severity,
                "site": site,
                "device": device,
                "title": title,
                "description": description,
                "recommended_action": recommended_action,
                "auto_fixable": auto_fixable,
                "fix_payload": fix_payload or {},
                "status": status,
                "detected_at": now_str,
            })

        # ── 1. CHECK OVS FLOW MISSING & PORT TELEMETRY ANOMALY ─────────
        if online_dpids is not None:
            for sw in switches:
                dpid = int(sw.get("dpid", 0))
                sw_name = sw.get("name", f"Switch-{dpid}")
                site_id = self._infer_switch_site(sw, sd_sites)
                has_cfg_work = bool(sw.get("access_ports") or sw.get("trunk_ports")) and bool(active_vlans)

                if dpid not in online_dpids:
                    if has_cfg_work:
                        _add_finding(
                            dedup_key=f"OVS_OFFLINE:{dpid}",
                            category="TELEMETRY_ANOMALY",
                            severity="HIGH",
                            site=site_id,
                            device=sw_name,
                            title=f"{sw_name} (DPID {dpid}) mất kết nối tới SDN Controller",
                            description="Switch không xuất hiện trong danh sách OpenFlow /stats/switches của Ryu.",
                            recommended_action="Kiểm tra kết nối OpenFlow / tiến trình OVS trên GNS3.",
                            auto_fixable=False,
                        )
                    continue

                flows = flows_by_dpid.get(dpid, [])
                active_vlan_flows = [f for f in flows if int(f.get("priority", 0)) >= 10 and f.get("actions")]
                # Nếu switch có cấu hình access/trunk VLAN nhưng bị mất rule VLAN/ACL
                if has_cfg_work and len(active_vlan_flows) < 1:
                    _add_finding(
                        dedup_key=f"OVS_FLOW_MISSING:{dpid}",
                        category="OVS_FLOW_MISSING",
                        severity="HIGH",
                        site=site_id,
                        device=sw_name,
                        title=f"Switch {sw_name} (DPID {dpid}) bị thiếu OpenFlow Flow Rules",
                        description=f"Switch đang Online nhưng không có rule chuyển tiếp VLAN/ACL (YAML yêu cầu {len(active_vlans)} VLAN).",
                        recommended_action=f"Đồng bộ lại toàn bộ Flow VLAN & ACL cho site '{site_id}' qua Ryu REST API.",
                        auto_fixable=True,
                        fix_payload={"action": "PUSH_RYU_FLOWS", "site": site_id, "dpid": dpid},
                    )

                # Kiểm tra Telemetry cổng vật lý: Errors cao hoặc TX nhiều mà RX=0 nghi sai VLAN tag
                skip_ports = {int(p) for p in (sw.get("skip_ports") or [])}
                for pt in ports_by_dpid.get(dpid, []):
                    pno = pt.get("port_no")
                    if str(pno) == "LOCAL" or not str(pno).isdigit() or int(pno) > 1000:
                        continue
                    pno_i = int(pno)
                    if pno_i in skip_ports:
                        continue
                    errs = int(pt.get("rx_errors", 0)) + int(pt.get("tx_errors", 0))
                    rx_p = int(pt.get("rx_packets", 0))
                    tx_p = int(pt.get("tx_packets", 0))
                    if errs > 10:
                        _add_finding(
                            dedup_key=f"PORT_ERR:{dpid}:{pno_i}",
                            category="TELEMETRY_ANOMALY",
                            severity="MEDIUM",
                            site=site_id,
                            device=f"{sw_name} Port {pno_i}",
                            title=f"Cảnh báo lỗi gói tin trên {sw_name} Port {pno_i}",
                            description=f"Telemetry ghi nhận {errs} lỗi (RX_Errors={pt.get('rx_errors',0)}, TX_Errors={pt.get('tx_errors',0)}).",
                            recommended_action="Kiểm tra link vật lý GNS3, duplex hoặc cấu hình MTU.",
                            auto_fixable=False,
                        )
                    elif tx_p >= 100 and rx_p == 0:
                        _add_finding(
                            dedup_key=f"PORT_BLACKHOLE:{dpid}:{pno_i}",
                            category="TELEMETRY_ANOMALY",
                            severity="MEDIUM",
                            site=site_id,
                            device=f"{sw_name} Port {pno_i}",
                            title=f"{sw_name} Port {pno_i} gửi gói nhưng không có phản hồi (RX=0)",
                            description=f"Cổng đã truyền {tx_p} gói nhưng RX_Packets=0 — dấu hiệu gắn nhầm VLAN hoặc lệch cấu hình đầu kia.",
                            recommended_action="Kiểm tra lại VLAN trên Access Port / Trunk đối ứng.",
                            auto_fixable=False,
                        )

        # ── 2. CHECK TRUNK_VLAN_MISMATCH (Access VLAN thiếu đường Trunk thực sự, tránh false positive RESOURCE_OPTIMIZED) ──
        # Thu thập VLAN cần có trên từng Access Switch theo site
        site_access_switches: Dict[str, List[Dict[str, Any]]] = {}
        site_dist_switches: Dict[str, List[Dict[str, Any]]] = {}
        for sw in switches:
            site_id = self._infer_switch_site(sw, sd_sites)
            if sw.get("access_ports"):
                site_access_switches.setdefault(site_id, []).append(sw)
            else:
                site_dist_switches.setdefault(site_id, []).append(sw)

        for site_id, acc_list in site_access_switches.items():
            # 2a. Kiểm tra Access Switch có trunk_port_vlans riêng nhưng thiếu VLAN của chính nó
            site_vlans_needed = set()
            for sw in acc_list:
                dpid = int(sw.get("dpid", 0))
                sw_name = sw.get("name", f"Switch-{dpid}")
                own_vlans = {
                    int(ap["vlan"]) for ap in (sw.get("access_ports") or [])
                    if ap.get("vlan") is not None and (not active_vlans or int(ap["vlan"]) in active_vlans)
                }
                site_vlans_needed |= own_vlans
                tp_map = sw.get("trunk_port_vlans") or {}
                skip_ports = {int(p) for p in (sw.get("skip_ports") or [])}
                if isinstance(tp_map, dict) and tp_map and own_vlans:
                    active_tps = [
                        (int(k), {int(x) for x in v})
                        for k, v in tp_map.items()
                        if str(k).isdigit() and int(k) not in skip_ports and isinstance(v, list)
                    ]
                    if active_tps:
                        covered = set().union(*(s for _, s in active_tps))
                        missing_sw = sorted(v for v in own_vlans if v not in covered)
                        if missing_sw:
                            fix_port = active_tps[0][0]
                            _add_finding(
                                dedup_key=f"TRUNK_MISMATCH_ACC:{dpid}:{fix_port}:{','.join(map(str, missing_sw))}",
                                category="TRUNK_VLAN_MISMATCH",
                                severity="HIGH",
                                site=site_id,
                                device=f"{sw_name} Trunk Port {fix_port}",
                                title=f"Thiếu VLAN {missing_sw} trên Trunk Uplink của {sw_name}",
                                description=f"Access Port trên {sw_name} dùng VLAN {missing_sw} nhưng chưa có cổng Trunk nào cho phép truyền qua.",
                                recommended_action=f"Bổ sung VLAN {missing_sw} vào Trunk Port {fix_port} của {sw_name} và đẩy lại OpenFlow.",
                                auto_fixable=True,
                                fix_payload={"action": "FIX_TRUNK_VLAN", "site": site_id, "dpid": dpid, "port": fix_port, "missing_vlans": missing_sw},
                            )

            # 2b. Kiểm tra Distribution Switches: mỗi VLAN cần có ít nhất 1 Dist Switch chở thông suốt (gateway port + downlink trunk)
            dist_list = site_dist_switches.get(site_id, [])
            if dist_list and site_vlans_needed:
                # Xác định xem với từng vid, có Dist Switch nào trong site đã mở đủ trên các cổng active chưa
                primary_dist = dist_list[0]
                uncovered_vlans = []
                inconsistent_per_dist: Dict[int, Dict[str, Any]] = {}

                for vid in sorted(site_vlans_needed):
                    has_healthy_dist = False
                    for dsw in dist_list:
                        tp_map = dsw.get("trunk_port_vlans") or {}
                        skip_ports = {int(p) for p in (dsw.get("skip_ports") or [])}
                        active_tp_items = [
                            (int(k), {int(x) for x in v})
                            for k, v in tp_map.items()
                            if str(k).isdigit() and int(k) not in skip_ports and isinstance(v, list)
                        ]
                        if not active_tp_items:
                            # Dist switch không giới hạn trunk_port_vlans -> cho phép mọi VLAN
                            has_healthy_dist = True
                            break
                        ports_with_vid = [p for p, s in active_tp_items if vid in s]
                        ports_missing = [p for p, s in active_tp_items if vid not in s]
                        if ports_with_vid and not ports_missing:
                            has_healthy_dist = True
                            break
                        if ports_with_vid and ports_missing:
                            # Chính Dist switch này đang cho phép 1 phần (vd uplink) nhưng thiếu cổng nối xuống
                            rec = inconsistent_per_dist.setdefault(int(dsw["dpid"]), {"sw": dsw, "ports": {}, "vlans": set()})
                            for mp in ports_missing:
                                rec["ports"].setdefault(mp, set()).add(vid)
                            rec["vlans"].add(vid)
                    if not has_healthy_dist:
                        uncovered_vlans.append(vid)

                # Nếu có Dist switch đang bị lủng nửa chừng cho các VLAN chưa khỏe -> báo đúng cổng thiếu
                reported_vlans = set()
                for d_dpid, rec in inconsistent_per_dist.items():
                    dsw = rec["sw"]
                    d_name = dsw.get("name", f"Switch-{d_dpid}")
                    for mp, vids in rec["ports"].items():
                        vlist = sorted(v for v in vids if v in uncovered_vlans)
                        if not vlist:
                            continue
                        reported_vlans.update(vlist)
                        _add_finding(
                            dedup_key=f"TRUNK_MISMATCH_DIST:{d_dpid}:{mp}:{','.join(map(str, vlist))}",
                            category="TRUNK_VLAN_MISMATCH",
                            severity="HIGH",
                            site=site_id,
                            device=f"{d_name} Trunk Port {mp}",
                            title=f"Thiếu VLAN {vlist} trên Trunk Port {mp} ({d_name})",
                            description=f"VLAN {vlist} chưa thông qua toàn bộ cổng Trunk cần thiết trên {d_name}, gây gián đoạn kết nối lên Router.",
                            recommended_action=f"Thêm VLAN {vlist} vào Trunk Port {mp} của {d_name} và đồng bộ OpenFlow.",
                            auto_fixable=True,
                            fix_payload={"action": "FIX_TRUNK_VLAN", "site": site_id, "dpid": d_dpid, "port": mp, "missing_vlans": vlist},
                        )

                # Nếu VLAN hoàn toàn không có mặt trên bất kỳ Dist switch nào
                totally_missing = [v for v in uncovered_vlans if v not in reported_vlans]
                if totally_missing:
                    p_dpid = int(primary_dist["dpid"])
                    p_name = primary_dist.get("name", f"Switch-{p_dpid}")
                    tp_map = primary_dist.get("trunk_port_vlans") or {}
                    skip_ports = {int(p) for p in (primary_dist.get("skip_ports") or [])}
                    first_tp = next((int(k) for k in tp_map if str(k).isdigit() and int(k) not in skip_ports), 1)
                    _add_finding(
                        dedup_key=f"TRUNK_MISMATCH_NONE:{p_dpid}:{','.join(map(str, totally_missing))}",
                        category="TRUNK_VLAN_MISMATCH",
                        severity="HIGH",
                        site=site_id,
                        device=f"{p_name}",
                        title=f"VLAN {totally_missing} chưa được mở trên Distribution Trunk ({p_name})",
                        description=f"Access Switch đang dùng VLAN {totally_missing} nhưng chưa có Distribution Switch nào cho phép VLAN này.",
                        recommended_action=f"Bổ sung VLAN {totally_missing} vào {p_name} (Port {first_tp}) và đẩy lại OpenFlow.",
                        auto_fixable=True,
                        fix_payload={"action": "FIX_TRUNK_VLAN", "site": site_id, "dpid": p_dpid, "port": first_tp, "missing_vlans": totally_missing},
                    )

        # ── 3. CHECK CPU ANOMALY TRONG TELEMETRY RUNTIME ─────────────────
        dev_tel = rt_sdwan.get("device_telemetry", {}) or {}
        tunnels_rt = rt_sdwan.get("tunnels", {}) or {}
        max_tp = max((float(t.get("throughput_kbps", 0.0) or 0.0) for t in tunnels_rt.values()), default=0.0)
        for did, dinfo in dev_tel.items():
            cpu_val = float(dinfo.get("cpu_pct", 0.0) or 0.0)
            if cpu_val > 85.0 and max_tp < 500.0:
                _add_finding(
                    dedup_key=f"CPU_ANOMALY:{did}",
                    category="TELEMETRY_ANOMALY",
                    severity="MEDIUM",
                    site="hq" if "hq" in did else "branch",
                    device=did,
                    title=f"CPU {did} tăng cao bất thường ({cpu_val:.1f}%)",
                    description=f"Lưu lượng WAN thấp ({max_tp:.1f} kbps) nhưng CPU đạt {cpu_val:.1f}% — nghi loop định tuyến hoặc tiến trình bất thường.",
                    recommended_action="Kiểm tra loop mạng, bảng định tuyến hoặc tiến trình chạy nền trên thiết bị.",
                    auto_fixable=False,
                )

        # ── 4. CHECK ROUTER SUB-INTERFACE & SD-WAN ROUTE DRIFT ─────────
        if include_router_live:
            active_overrides = auto_svc.read_sdwan_overrides()
            # Kiểm tra trạng thái đường Primary MPLS
            mpls_st = tunnels_rt.get("tun-mpls", {})
            mpls_healthy = (mpls_st.get("status", "UP") == "UP" and float(mpls_st.get("latency_ms", 0.0) or 0.0) < 40.0)
            runtime_sub_tuns = {
                (s.get("site"), s.get("prefix")): s.get("current_tunnel")
                for s in (rt_sdwan.get("subnets") or [])
                if s.get("prefix")
            }

            router_cache: Dict[str, Optional[Dict[str, str]]] = {}
            for site_id, sdata in sd_sites.items():
                edges = sdata.get("edges", []) or []
                if not edges:
                    continue
                gw_edge = edges[0]
                mgmt_ip = gw_edge.get("mgmt_ip")
                edge_id = gw_edge.get("edge_id", site_id)
                if not mgmt_ip:
                    continue
                if mgmt_ip not in router_cache:
                    router_cache[mgmt_ip] = self._fetch_router_runtime(mgmt_ip)
                rt_info = router_cache[mgmt_ip]
                if rt_info is None:
                    continue  # Router đang tắt/không nối lab -> không tạo lỗi giả

                ip_addr_out = rt_info["ip_addr"]
                ip_route_out = rt_info["ip_route"]

                # 4a. Kiểm tra sub-interface gateway eth3.<vid> cho từng VLAN của site
                site_subs = sdata.get("lan_subnets", []) or []
                # Cộng thêm các VLAN trong vlan_meta nếu thuộc site mà chưa có trên Router
                expected_subs: Dict[int, Dict[str, Any]] = {}
                for s in site_subs:
                    if s.get("vlan"):
                        expected_subs[int(s["vlan"])] = dict(s)
                for mk, mv in (vmeta or {}).items():
                    if not isinstance(mv, dict):
                        continue
                    msite = mv.get("site", "hq")
                    if msite != site_id:
                        continue
                    vid_part = str(mk).split("_")[-1] if "_" in str(mk) else str(mk)
                    if vid_part.isdigit():
                        vid_i = int(vid_part)
                        if (not active_vlans or vid_i in active_vlans) and vid_i not in expected_subs:
                            expected_subs[vid_i] = {
                                "vlan": vid_i,
                                "name": mv.get("name", f"VLAN {vid_i}"),
                                "prefix": mv.get("subnet"),
                                "gateway": mv.get("gateway"),
                                "priority": mv.get("priority", "normal"),
                            }

                for vid_i, s in expected_subs.items():
                    pfx = s.get("prefix", "")
                    gw_ip = s.get("gateway")
                    if not gw_ip and pfx and "/" in pfx:
                        octs = pfx.split("/")[0].split(".")
                        if len(octs) == 4:
                            gw_ip = f"{'.'.join(octs[:3])}.254"
                    has_if = f"eth3.{vid_i}" in ip_addr_out
                    has_gw = (not gw_ip) or (gw_ip in ip_addr_out)
                    if not (has_if and has_gw):
                        _add_finding(
                            dedup_key=f"ROUTER_SUBIF_MISSING:{edge_id}:{vid_i}",
                            category="ROUTER_SUBIF_MISSING",
                            severity="HIGH",
                            site=site_id,
                            device=f"{edge_id} ({mgmt_ip})",
                            title=f"Thiếu Gateway eth3.{vid_i} ({gw_ip}) trên {edge_id}",
                            description=f"YAML khai báo VLAN {vid_i} ({pfx}) tại site '{site_id}', nhưng trên Edge Router thực tế chưa có interface eth3.{vid_i} / IP {gw_ip}.",
                            recommended_action=f"Tạo lại sub-interface eth3.{vid_i} ({gw_ip}) và đồng bộ route SD-WAN.",
                            auto_fixable=True,
                            fix_payload={
                                "action": "PROVISION_ROUTER_SUBIF",
                                "site": site_id,
                                "vlan": vid_i,
                                "name": s.get("name", f"VLAN {vid_i}"),
                                "prefix": pfx,
                                "gateway": gw_ip,
                                "priority": s.get("priority", "normal"),
                            },
                        )

                # 4b. Kiểm tra SDWAN Route Drift (chỉ kiểm khi Primary MPLS đang khỏe & không có override/SLA failover)
                if site_id == "hq" and mpls_healthy and len(sd_sites) >= 2:
                    # Trên đầu Branch phải có route tới mọi subnet HQ qua Primary tunnel (nếu không đang ở Backup)
                    for br_id, br_data in sd_sites.items():
                        if br_id == "hq" or not br_data.get("edges"):
                            continue
                        br_edge = br_data["edges"][0]
                        br_ip = br_edge.get("mgmt_ip")
                        br_eid = br_edge.get("edge_id", br_id)
                        if not br_ip:
                            continue
                        if br_ip not in router_cache:
                            router_cache[br_ip] = self._fetch_router_runtime(br_ip)
                        br_rt = router_cache[br_ip]
                        if br_rt is None:
                            continue
                        br_route_out = br_rt["ip_route"]
                        for hs in site_subs:
                            hpfx = hs.get("prefix")
                            if not hpfx:
                                continue
                            ov = active_overrides.get(f"hq::{hpfx}")
                            if ov and ov.get("status") == "ACTIVE" and time.time() < float(ov.get("expires_at", 0)):
                                continue
                            if runtime_sub_tuns.get(("hq", hpfx), "tun-mpls") != "tun-mpls":
                                continue
                            try:
                                plan = auto_svc.resolve_multisite_sdwan_endpoints(scfg, "hq", hpfx, "mpls")
                                br_op = next((o for o in plan.get("route_operations", []) if o.get("mgmt_ip") == br_ip), None)
                            except Exception:
                                br_op = None
                            if br_op:
                                exp_nh = br_op["next_hop"]
                                net_pat = hpfx.replace(".", r"\.")
                                # Kiểm tra xem trong `show ip route` của Branch có dòng trỏ tới `hpfx` qua `exp_nh` không
                                matched_line = next((ln for ln in br_route_out.splitlines() if re.search(net_pat, ln)), "")
                                if not matched_line or exp_nh not in matched_line:
                                    _add_finding(
                                        dedup_key=f"ROUTE_DRIFT:{br_eid}:{hpfx}",
                                        category="SDWAN_ROUTE_DRIFT",
                                        severity="MEDIUM",
                                        site="hq",
                                        device=f"{br_eid} ({br_ip})",
                                        title=f"Lệch định tuyến SD-WAN cho {hpfx} trên {br_eid}",
                                        description=f"Đường chính MPLS đang ổn định và không có Override, nhưng {br_eid} hiện {'thiếu route' if not matched_line else 'trỏ route lệch (' + matched_line.strip() + ')'} thay vì {exp_nh}.",
                                        recommended_action=f"Đồng bộ lại static route {hpfx} -> {exp_nh} trên {br_eid}.",
                                        auto_fixable=True,
                                        fix_payload={"action": "SYNC_SDWAN_ROUTE", "site": "hq", "prefix": hpfx, "wan_color": "mpls"},
                                    )

        state = {"last_scan": now_str, "findings": findings}
        self._write_state(state)
        self.audit_logger.log(
            event_type="CONFIG_DRIFT_SCAN",
            description=f"Quét cấu hình thực tế hoàn tất: phát hiện {sum(1 for f in findings if f['status']=='OPEN')} vấn đề cần xử lý.",
            details={"open_count": sum(1 for f in findings if f["status"] == "OPEN"), "total": len(findings)},
        )
        return {"last_scan": now_str, "findings": [f for f in findings if f["status"] == "OPEN"]}

    # ─────────────────────────────────────────────────────────
    # KHẮC PHỤC CÓ KIỂM SOÁT QUA AUTOMATION + AUDIT + JOB LOG
    # ─────────────────────────────────────────────────────────
    def remediate_finding(self, finding_id: str, user: str = "admin") -> Dict[str, Any]:
        """Thực thi phương án khắc phục được đề xuất cho một lỗi cấu hình dưới khóa an toàn."""
        state = self._read_state()
        target = next((f for f in state.get("findings", []) if f.get("finding_id") == finding_id), None)
        if not target:
            raise ValueError(f"Không tìm thấy lỗi cấu hình '{finding_id}'.")
        if not target.get("auto_fixable"):
            raise ValueError(f"Cảnh báo '{finding_id}' là cảnh báo quan sát, cần quản trị viên kiểm tra vật lý.")

        payload = target.get("fix_payload", {}) or {}
        action = payload.get("action")
        job_id = f"JOB-FIX-{uuid.uuid4().hex[:6].upper()}"
        started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        lock = self.gateway.cross_lock if self.gateway else auto_svc.CrossProcessExecutionLock()
        errors: List[str] = []
        notes: List[str] = []

        with lock.acquire(timeout=15.0):
            if action == "PUSH_RYU_FLOWS":
                res = auto_svc.push_full_vlan_and_acl_to_ryu(site=payload.get("site", "hq"), configs_dir=self.configs_dir)
                errors.extend(res.get("errors", []))
                notes.append(f"Đã nạp lại {res.get('vlan_rules', 0)} VLAN rules và {res.get('acl_rules', 0)} ACL rules lên Ryu.")

            elif action == "FIX_TRUNK_VLAN":
                v_path = os.path.join(self.configs_dir, "vlan_config.yaml")
                vcfg = auto_svc.load_yaml_safe(v_path)
                dpid_t = int(payload.get("dpid", 0))
                port_t = str(payload.get("port"))
                missing = [int(v) for v in payload.get("missing_vlans", [])]
                updated = False
                for sw in vcfg.get("switches", []):
                    if int(sw.get("dpid", 0)) == dpid_t:
                        tp_map = sw.setdefault("trunk_port_vlans", {})
                        cur_list = [int(x) for x in (tp_map.get(port_t) or [])]
                        for m in missing:
                            if m not in cur_list:
                                cur_list.append(m)
                        tp_map[port_t] = sorted(cur_list)
                        updated = True
                        break
                if updated:
                    auto_svc.save_yaml_safe(v_path, vcfg)
                    res = auto_svc.push_full_vlan_and_acl_to_ryu(site=payload.get("site", "hq"), configs_dir=self.configs_dir)
                    errors.extend(res.get("errors", []))
                    notes.append(f"Đã thêm VLAN {missing} vào Trunk Port {port_t} (DPID {dpid_t}) và đồng bộ OpenFlow.")
                else:
                    errors.append(f"Không tìm thấy Switch DPID {dpid_t} trong vlan_config.yaml.")

            elif action == "PROVISION_ROUTER_SUBIF":
                ok, msg = auto_svc.provision_vlan_router_and_sdwan(
                    vid=int(payload["vlan"]),
                    name=payload.get("name", f"VLAN {payload['vlan']}"),
                    subnet=payload.get("prefix", ""),
                    gateway=payload.get("gateway", ""),
                    site=payload.get("site", "hq"),
                    priority=payload.get("priority", "normal"),
                    configs_dir=self.configs_dir,
                )
                if ok:
                    notes.append(msg)
                else:
                    errors.append(msg)

            elif action == "SYNC_SDWAN_ROUTE":
                scfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
                plan = auto_svc.resolve_multisite_sdwan_endpoints(
                    scfg, payload.get("site", "hq"), payload["prefix"], payload.get("wan_color", "mpls")
                )
                ok_rt, errs_rt = auto_svc.apply_dynamic_route_operations(plan.get("route_operations", []))
                if ok_rt:
                    ctrl = auto_svc.get_registered_sdwan_controller()
                    if ctrl is not None:
                        try:
                            ctrl.reload_from_disk(redistribute=False)
                        except Exception:
                            pass
                    notes.append(f"Đã đồng bộ lại FRR route cho {payload['prefix']} qua {payload.get('wan_color', 'mpls')}.")
                else:
                    errors.extend(errs_rt)
            else:
                errors.append(f"Chưa hỗ trợ hành động khắc phục '{action}'.")

        success = len(errors) == 0
        final_state = ProposalState.SUCCEEDED if success else ProposalState.FAILED

        if success:
            target["status"] = "RESOLVED"
            target["resolved_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            target["resolution_notes"] = " ".join(notes)
            self._write_state(state)

        # Lưu ExecutionJob để hiển thị thống nhất ở bảng Kết quả Thực thi & Verification
        if self.gateway is not None:
            ver = VerificationResult(
                job_id=job_id,
                control_plane_ok=success,
                data_plane_ok=success,
                checks=[{
                    "name": f"Config Drift Remediation ({target['category']})",
                    "status": "PASS" if success else "FAIL",
                    "device_id": target["device"],
                    "evidence": " ".join(notes) if success else "; ".join(errors),
                }],
                all_passed=success,
                errors=errors,
            )
            job = ExecutionJob(
                job_id=job_id,
                candidate_id=finding_id,
                state=final_state,
                mode=ExecutionMode.LIVE_EXECUTION,
                requested_by=user,
                approved_by=user,
                started_at=started_at,
                completed_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                verification=ver,
                rollback_available=False,
                error_message="; ".join(errors),
            )
            self.gateway._save_job(job)

        self.audit_logger.log(
            event_type="CONFIG_DRIFT_REMEDIATED" if success else "CONFIG_DRIFT_REMEDIATION_FAILED",
            description=f"[{finding_id}] {target['title']} -> {final_state}: {' '.join(notes) if success else '; '.join(errors)}",
            user=user,
            job_id=job_id,
        )
        return {"success": success, "finding": target, "job_id": job_id, "message": " ".join(notes) if success else "; ".join(errors)}

    def dismiss_finding(self, finding_id: str, user: str = "admin") -> Dict[str, Any]:
        state = self._read_state()
        target = next((f for f in state.get("findings", []) if f.get("finding_id") == finding_id), None)
        if not target:
            raise ValueError(f"Không tìm thấy cảnh báo '{finding_id}'.")
        target["status"] = "DISMISSED"
        self._write_state(state)
        self.audit_logger.log(
            event_type="CONFIG_DRIFT_DISMISSED",
            description=f"Quản trị viên bỏ qua cảnh báo cấu hình [{finding_id}]: {target['title']}",
            user=user,
        )
        return target
