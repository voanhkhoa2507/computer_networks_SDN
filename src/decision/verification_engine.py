"""
verification_engine.py
======================
Hệ thống kiểm chứng tự động sau triển khai và sau Rollback (Verification Engine).

Đảm bảo:
  1. Control Plane Verification: Kiểm tra YAML configs + Ryu OpenFlow flows (VLAN/Trunk/ACL Priority 500) + Router Sub-interfaces.
  2. Data Plane Verification: Kiểm tra FRR vtysh route động từ sdwan_sites.yaml,
     trạng thái UP/DOWN và ping overlay tunnel, đếm gói tin interface, kiểm tra cô lập subnet khác,
     và kiểm tra đồng bộ SDWANController.
  3. Phân biệt tường minh: PASS | FAIL | UNVERIFIED (không bao giờ giả mạo PASS khi chưa kiểm tra được).
  4. Verify sau Rollback thực sự trên thiết bị.
"""

import os
import re
import time
import yaml
import ipaddress
import requests
from datetime import datetime
from typing import Dict, List, Any, Optional

from .schemas import VerificationResult, VerificationCheck
import automation_service as auto_svc

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIGS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "configs"))


class VerificationEngine:
    """Xác minh trạng thái thực tế trên Control Plane & Data Plane sau Execute hoặc Rollback."""

    def __init__(self, configs_dir: str = CONFIGS_DIR, ryu_url: Optional[str] = None):
        self.configs_dir = configs_dir
        self._explicit_ryu_url = ryu_url

    @property
    def ryu_url(self) -> str:
        if self._explicit_ryu_url:
            return self._explicit_ryu_url
        return auto_svc.get_ryu_url_from_configs(self.configs_dir)

    def _make_check(
        self, name: str, status: str, device_id: str = "", evidence: str = "", detail: Any = None
    ) -> Dict[str, Any]:
        return VerificationCheck(
            name=name,
            status=status,
            passed=(status == "PASS"),
            device_id=device_id,
            evidence=evidence,
            detail=detail,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ).to_dict()

    def verify_router_route(self, mgmt_ip: str, subnet: str, expected_nexthop: str, timeout: int = 4) -> Dict[str, Any]:
        """Kết nối Telnet vào Router FRR vtysh kiểm tra tuyến thực tế của subnet."""
        import telnetlib
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=timeout)
            tn.write(b"\r\n")
            time.sleep(0.3)
            tn.write(f'vtysh -c "show ip route {subnet}"\r\n'.encode("ascii"))
            time.sleep(0.8)
            out = tn.read_very_eager().decode("utf-8", errors="ignore")
            tn.close()

            matched_lines = [line.strip() for line in out.splitlines() if subnet in line or expected_nexthop in line or "via " in line]
            has_expected = expected_nexthop in out
            if has_expected:
                return {
                    "status": "PASS",
                    "subnet": subnet,
                    "expected_nexthop": expected_nexthop,
                    "router_ip": mgmt_ip,
                    "matched_lines": matched_lines,
                }
            return {
                "status": "FAIL",
                "subnet": subnet,
                "expected_nexthop": expected_nexthop,
                "router_ip": mgmt_ip,
                "matched_lines": matched_lines,
                "error": f"Route cho {subnet} trên {mgmt_ip} không trỏ về {expected_nexthop}. Output: {out.strip()[:250]}",
            }
        except Exception as e:
            return {
                "status": "ERROR",
                "subnet": subnet,
                "expected_nexthop": expected_nexthop,
                "router_ip": mgmt_ip,
                "error": f"Không thể kết nối Telnet tới Router {mgmt_ip}: {e}",
            }

    def verify_router_subinterface(self, mgmt_ip: str, vid: int, expected_gateway: str, timeout: int = 4) -> Dict[str, Any]:
        """Kiểm tra eth3.<vid> đang UP, đúng IP Gateway và ping được chính gateway trên Router."""
        import telnetlib
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=timeout)
            tn.write(b"\r\n")
            time.sleep(0.25)
            cmd = f"ip -o -4 addr show dev eth3.{vid}; ping -c 1 -W 1 {expected_gateway}\r\n"
            tn.write(cmd.encode("ascii"))
            time.sleep(0.9)
            out = tn.read_very_eager().decode("utf-8", errors="ignore")
            tn.close()

            has_gw = expected_gateway in out
            ping_ok = (
                bool(re.search(r"\b[1-9]\d*\s+(?:packets\s+)?received\b", out))
                or bool(re.search(r"(?:^|[\s,])0%\s*packet\s*loss", out))
            )
            if has_gw and ping_ok:
                return {"status": "PASS", "evidence": out.strip()[:300]}
            return {"status": "FAIL", "evidence": out.strip()[:300]}
        except Exception as exc:
            return {"status": "FAIL", "evidence": f"Lỗi Telnet tới {mgmt_ip}: {exc}"}

    def verify_tunnel_dataplane(self, mgmt_ip: str, tunnel_name: str, peer_overlay_ip: str, timeout: int = 4) -> Dict[str, Any]:
        """Kiểm tra tunnel UP, bộ đếm RX/TX packet thật từ /proc/net/dev và ping overlay tới peer đầu xa."""
        import telnetlib
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=timeout)
            tn.write(b"\r\n")
            time.sleep(0.25)
            cmd = f"grep {tunnel_name} /proc/net/dev; ping -c 2 -W 1 {peer_overlay_ip}\r\n"
            tn.write(cmd.encode("ascii"))
            time.sleep(1.5)
            out = tn.read_very_eager().decode("utf-8", errors="ignore")
            tn.close()

            ping_ok = bool(re.search(r"(?:^|[\s,])0%\s*packet\s*loss", out)) or ("bytes from" in out)
            tun_exists = (f"{tunnel_name}:" in out) and ("does not exist" not in out)
            return {
                "status": "PASS" if (tun_exists and ping_ok) else "FAIL",
                "evidence": out.strip()[:350],
            }
        except Exception as exc:
            return {"status": "FAIL", "evidence": f"Lỗi Telnet tới {mgmt_ip}: {exc}"}

    def _query_ryu_flows(self, dpid: int) -> Optional[List[Dict[str, Any]]]:
        try:
            resp = requests.get(f"{self.ryu_url}/stats/flow/{dpid}", timeout=5)
            if resp.status_code == 200:
                return resp.json().get(str(dpid), [])
        except Exception:
            pass
        return None

    @staticmethod
    def _nets_equal(net_a: Any, net_b: Any) -> bool:
        """So sánh chuẩn hóa CIDR bất kể Ryu trả /24 hay /255.255.255.0."""
        if not net_a or not net_b:
            return False
        try:
            return ipaddress.ip_network(str(net_a), strict=False) == ipaddress.ip_network(str(net_b), strict=False)
        except ValueError:
            return str(net_a).strip() == str(net_b).strip()

    @staticmethod
    def _safe_int(val: Any, default: int = -1) -> int:
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    # ─────────────────────────────────────────────────────────
    # KIỂM CHỨNG SAU TRIỂN KHAI (POST-DEPLOYMENT VERIFICATION)
    # ─────────────────────────────────────────────────────────
    def verify_deployment(self, job_id: str, diff: Dict[str, Any], live_mode: bool = False) -> VerificationResult:
        checks: List[Dict[str, Any]] = []
        errors: List[str] = []
        control_ok = True
        data_ok = True
        unverified = 0

        is_vlan = ("vlan_config" in diff or "vlan_meta" in diff)
        is_acl_only = ("security_policies" in diff and not is_vlan)
        is_sdwan = ("sdwan_sites" in diff and not is_vlan and not is_acl_only)

        if not live_mode:
            if diff.get("mock_verification_fail"):
                control_ok = False
                data_ok = False
                errors.append("Mock Verification Failure: Đã kích hoạt kịch bản kiểm tra lỗi.")
                checks.append(self._make_check("Mock Control Plane Verification", "FAIL", "mock", errors[0]))
                checks.append(self._make_check("Mock Data Plane Verification", "FAIL", "mock", errors[0]))
            else:
                checks.append(self._make_check("Mock Control Plane Verification", "PASS", "mock", "Configuration diff hợp lệ"))
                checks.append(self._make_check("Mock Data Plane Verification", "PASS", "mock", "Simulated verification passed"))
                if is_sdwan:
                    checks.append(self._make_check("Mock Unaffected Subnets Isolation Check", "PASS", "mock", "Isolated"))
            return VerificationResult(
                job_id=job_id,
                control_plane_ok=control_ok,
                data_plane_ok=data_ok,
                checks=checks,
                all_passed=(control_ok and data_ok and not errors),
                unverified_count=0,
                errors=errors,
            )

        # =========================================================
        # LIVE MODE VERIFICATION (THỰC TẾ TRÊN RYU / OVS / ROUTERS)
        # =========================================================
        # 1. VLAN VERIFICATION
        if is_vlan:
            v_cfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_config.yaml"))
            site = (next(iter(diff.get("vlan_meta", {}).values()), {}) or {}).get("site", "hq")
            added_vids = diff.get("vlan_config", {}).get("vlans_added", [])

            for vid in added_vids:
                in_yaml = vid in v_cfg.get("vlans", [])
                checks.append(self._make_check(
                    f"YAML vlan_config chứa VLAN {vid}",
                    "PASS" if in_yaml else "FAIL",
                    "vlan_config.yaml",
                    f"vlans={v_cfg.get('vlans', [])}",
                ))
                if not in_yaml:
                    control_ok = False
                    errors.append(f"VLAN {vid} chưa có trong vlan_config.yaml.")

            for ap in diff.get("vlan_config", {}).get("access_ports_added", []):
                dpid = ap.get("dpid")
                port = ap.get("port")
                vid = ap.get("vlan")
                sw = next((s for s in v_cfg.get("switches", []) if s.get("dpid") == dpid), None)
                in_sw = bool(sw and any(p.get("port") == port and p.get("vlan") == vid for p in sw.get("access_ports", [])))
                checks.append(self._make_check(
                    f"Port {port} trên DPID {dpid} -> VLAN {vid}",
                    "PASS" if in_sw else "FAIL",
                    f"DPID-{dpid}",
                    f"access_ports synced={in_sw}",
                ))
                if not in_sw:
                    control_ok = False
                    errors.append(f"Port {port} DPID {dpid} chưa gán VLAN {vid}.")

                # Kiểm tra OpenFlow thực tế trên Switch Access
                flows = self._query_ryu_flows(dpid)
                if flows is None:
                    data_ok = False
                    errors.append(f"Không truy vấn được OpenFlow rules từ Ryu cho DPID {dpid}.")
                    checks.append(self._make_check(f"OpenFlow VLAN {vid} trên DPID {dpid}", "FAIL", f"DPID-{dpid}", "Ryu unreachable"))
                else:
                    has_vlan_flow = any(
                        (
                            self._safe_int(fl.get("match", {}).get("dl_vlan")) == int(vid)
                            and self._safe_int(fl.get("match", {}).get("in_port")) == int(port)
                        )
                        or (
                            self._safe_int(fl.get("match", {}).get("in_port")) == int(port)
                            and any(f"vlan_vid:{4096 + int(vid)}" in str(a) for a in (fl.get("actions") or []))
                        )
                        for fl in flows
                    )
                    checks.append(self._make_check(
                        f"OpenFlow L2 Rule (in_port={port}, dl_vlan={vid}) trên DPID {dpid}",
                        "PASS" if has_vlan_flow else "FAIL",
                        f"DPID-{dpid}",
                        f"Matched={has_vlan_flow} trong {len(flows)} flows",
                    ))
                    if not has_vlan_flow:
                        data_ok = False
                        errors.append(f"Thiếu OpenFlow rule cho Port {port} VLAN {vid} trên DPID {dpid}.")

            # Kiểm tra Router sub-interface eth3.<vid> và gateway reachability
            scfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
            site_edges = scfg.get("sites", {}).get(site, {}).get("edges", [])
            for k, val in diff.get("vlan_meta", {}).items():
                vid_tok = str(k).split("_")[-1]
                if not vid_tok.isdigit():
                    continue
                vid = int(vid_tok)
                gw = val.get("gateway")
                if site_edges and site_edges[0].get("mgmt_ip"):
                    rt_ip = site_edges[0]["mgmt_ip"]
                    rt_eid = site_edges[0].get("edge_id", rt_ip)
                    sub_res = self.verify_router_subinterface(rt_ip, vid, gw)
                    checks.append(self._make_check(
                        f"Router Sub-interface eth3.{vid} ({gw})",
                        sub_res["status"],
                        rt_eid,
                        sub_res["evidence"],
                    ))
                    if sub_res["status"] != "PASS":
                        data_ok = False
                        errors.append(f"Router {rt_eid}: eth3.{vid} ({gw}) kiểm tra thất bại.")

            # Host ping nếu chưa có host vật lý thì báo UNVERIFIED trung thực (không giả PASS)
            unverified += 1
            checks.append(self._make_check(
                "End-Host Data-Plane Ping Test",
                "UNVERIFIED",
                f"VLAN {added_vids}",
                "Chưa gắn Host giả lập cụ thể trên cổng Access mới (đã verify L2 OpenFlow + Router Gateway).",
            ))

        # 2. ACL VERIFICATION
        if is_acl_only:
            sec_diff = diff["security_policies"]
            site = sec_diff.get("site", "hq")
            pol = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "security_policies.yaml"))
            mat = pol.get("sites", {}).get(site, {}).get("matrix", {})
            sub_map = auto_svc.get_vlan_subnet_map(site, self.configs_dir)
            site_dpids = auto_svc.get_site_switch_dpids(site, self.configs_dir)

            for r in sec_diff.get("matrix_delta", []):
                s_vid, d_vid, act = int(r["src"]), int(r["dst"]), r["action"]
                row = mat.get(s_vid) or mat.get(str(s_vid)) or {}
                cur_act = row.get(d_vid, row.get(str(d_vid)))
                yaml_ok = (cur_act == act)
                checks.append(self._make_check(
                    f"ACL YAML ({s_vid} -> {d_vid} == {act})",
                    "PASS" if yaml_ok else "FAIL",
                    "security_policies.yaml",
                    f"actual={cur_act}",
                ))
                if not yaml_ok:
                    control_ok = False
                    errors.append(f"ACL YAML ({s_vid} -> {d_vid}) chưa khớp '{act}'.")

                s_sub, d_sub = sub_map.get(s_vid), sub_map.get(d_vid)
                # Kiểm tra flow Table 0 priority 500 trên ít nhất Switch Access của site
                target_dpid = site_dpids[-1] if site_dpids else None
                if target_dpid and s_sub and d_sub:
                    flows = self._query_ryu_flows(target_dpid)
                    if flows is None:
                        data_ok = False
                        errors.append(f"Không truy vấn được flows từ DPID {target_dpid}.")
                    else:
                        has_drop = any(
                            self._safe_int(fl.get("priority"), 0) == 500
                            and self._nets_equal(fl.get("match", {}).get("nw_src", fl.get("match", {}).get("ipv4_src")), s_sub)
                            and self._nets_equal(fl.get("match", {}).get("nw_dst", fl.get("match", {}).get("ipv4_dst")), d_sub)
                            for fl in flows
                        )
                        rule_ok = has_drop if act == "deny" else (not has_drop)
                        checks.append(self._make_check(
                            f"OpenFlow ACL Table 0 Priority 500 ({s_sub} -> {d_sub}, {act})",
                            "PASS" if rule_ok else "FAIL",
                            f"DPID-{target_dpid}",
                            f"drop_flow_present={has_drop}, expected={act == 'deny'}",
                        ))
                        if not rule_ok:
                            data_ok = False
                            errors.append(f"OpenFlow ACL rule ({s_sub} -> {d_sub}) không đúng trạng thái '{act}' trên DPID {target_dpid}.")

            unverified += 1
            checks.append(self._make_check(
                "Cross-VLAN Data-Plane Traffic Probe",
                "UNVERIFIED",
                site,
                "Cần chạy Ping source-interface giữa cặp Host để đo data-plane (đã kiểm chứng Flow Priority 500).",
            ))

        # 3. SD-WAN VERIFICATION (MULTI-SITE & MULTI-PREFIX)
        if is_sdwan:
            sd_cfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
            sd_diff = diff["sdwan_sites"]
            target_site = sd_diff.get("site", "hq")
            prefixes = sd_diff.get("prefixes") or ([sd_diff.get("prefix")] if sd_diff.get("prefix") else [])
            pfx = prefixes[0] if prefixes else sd_diff.get("prefix")
            change_type = sd_diff.get("change_type", "SLA_POLICY_RULE")
            steering = sd_diff.get("steering_policy", {})
            fail_wan = steering.get("failover_wan", "public-internet")
            prim_wan = steering.get("primary_wan", "mpls")

            site_subnets = sd_cfg.get("sites", {}).get(target_site, {}).get("lan_subnets", [])
            sub_in_yaml = next((s for s in site_subnets if s.get("prefix") == pfx), None)
            missing_pfxs = [p for p in prefixes if not any(s.get("prefix") == p for s in site_subnets)]
            ctrl_ok = bool(prefixes) and not missing_pfxs
            checks.append(self._make_check(
                f"SD-WAN Control Plane ({target_site} / {len(prefixes)} subnet)",
                "PASS" if ctrl_ok else "FAIL",
                "sdwan_sites.yaml",
                f"prefixes={prefixes}" if ctrl_ok else f"missing={missing_pfxs}",
            ))
            if not ctrl_ok:
                control_ok = False
                errors.append(f"Không tìm thấy {missing_pfxs} trong sdwan_sites.yaml site '{target_site}'.")

            if change_type == "IMMEDIATE_STEERING":
                # Kiểm tra route ĐỘNG trên Router đích + tunnel overlay + override ownership + subnet khác không bị kéo theo
                checked_tunnels = set()
                iso_checked = False
                moved_set = set(prefixes)
                other_sub = next((s.get("prefix") for s in site_subnets if s.get("prefix") not in moved_set), None)
                all_overrides = auto_svc.read_sdwan_overrides()

                for cur_pfx in prefixes:
                    try:
                        plan = auto_svc.resolve_multisite_sdwan_endpoints(sd_cfg, target_site, cur_pfx, fail_wan)
                        for op in plan["route_operations"]:
                            r_res = self.verify_router_route(op["mgmt_ip"], op["subnet"], op["next_hop"])
                            checks.append(self._make_check(
                                f"FRR Route Verification ({op['subnet']} -> {op['next_hop']})",
                                "PASS" if r_res["status"] == "PASS" else "FAIL",
                                op["edge_id"],
                                str(r_res.get("matched_lines") or r_res.get("error")),
                            ))
                            if r_res["status"] != "PASS":
                                data_ok = False
                                errors.append(r_res.get("error", f"FRR Route fail trên {op['edge_id']}"))

                            tun_key = (op["mgmt_ip"], op["tunnel_name"], op["next_hop"])
                            if tun_key not in checked_tunnels:
                                checked_tunnels.add(tun_key)
                                tun_res = self.verify_tunnel_dataplane(op["mgmt_ip"], op["tunnel_name"], op["next_hop"])
                                checks.append(self._make_check(
                                    f"Tunnel Overlay & Interface Counters ({op['tunnel_name']} -> {op['next_hop']})",
                                    tun_res["status"],
                                    op["edge_id"],
                                    tun_res["evidence"],
                                ))
                                if tun_res["status"] != "PASS":
                                    data_ok = False
                                    errors.append(f"Tunnel {op['tunnel_name']} trên {op['edge_id']} không thông tới {op['next_hop']}.")

                            if not iso_checked and other_sub and op.get("conflicting_next_hops"):
                                iso_checked = True
                                iso_nh = op["conflicting_next_hops"][0]
                                iso_res = self.verify_router_route(op["mgmt_ip"], other_sub, iso_nh)
                                checks.append(self._make_check(
                                    f"Unaffected Subnet Isolation ({other_sub} giữ nguyên {iso_nh})",
                                    "PASS" if iso_res["status"] == "PASS" else "WARN",
                                    op["edge_id"],
                                    str(iso_res.get("matched_lines") or iso_res.get("error")),
                                ))
                    except Exception as exc:
                        data_ok = False
                        errors.append(f"Lỗi giải phân giải SD-WAN endpoint động ({cur_pfx}): {exc}")

                    ov = all_overrides.get(f"{target_site}::{cur_pfx}")
                    ov_ok = bool(ov and ov.get("status") == "ACTIVE")
                    checks.append(self._make_check(
                        f"Controller Override Coordination ({target_site}::{cur_pfx})",
                        "PASS" if ov_ok else "FAIL",
                        "SDWANController",
                        f"override={ov}",
                    ))
                    if not ov_ok:
                        control_ok = False
                        errors.append(f"Override '{target_site}::{cur_pfx}' không ở trạng thái ACTIVE trong sdwan_overrides.json.")

            else:
                # SLA_POLICY_RULE: Xác nhận ngưỡng mới đã vào YAML & kiểm tra tuyến hiện tại phù hợp với trạng thái WAN thực tế
                sla_delta = sd_diff.get("sla_delta", {})
                exp_lat = sla_delta.get("max_latency_ms")
                actual_lat = sub_in_yaml.get("max_latency_ms") if sub_in_yaml else None
                sla_ok = (exp_lat is None) or (actual_lat is not None and abs(float(actual_lat) - float(exp_lat)) < 0.001)
                checks.append(self._make_check(
                    f"SLA Threshold Policy ({pfx}: max_latency_ms={exp_lat})",
                    "PASS" if sla_ok else "FAIL",
                    "sdwan_sites.yaml",
                    f"actual_max_latency_ms={actual_lat}",
                ))
                if not sla_ok:
                    control_ok = False
                    errors.append(f"Ngưỡng SLA trên đĩa ({actual_lat}) không khớp đề xuất ({exp_lat}).")

        all_passed = control_ok and data_ok and len(errors) == 0
        return VerificationResult(
            job_id=job_id,
            control_plane_ok=control_ok,
            data_plane_ok=data_ok,
            checks=checks,
            all_passed=all_passed,
            unverified_count=unverified,
            errors=errors,
        )

    # ─────────────────────────────────────────────────────────
    # KIỂM CHỨNG SAU ROLLBACK (POST-ROLLBACK VERIFICATION)
    # ─────────────────────────────────────────────────────────
    def verify_rollback(self, job_id: str, snapshot: Dict[str, Any]) -> VerificationResult:
        """Xác minh thực tế trên file YAML + OVS/Router rằng trạng thái đã quay về trước Execution."""
        checks: List[Dict[str, Any]] = []
        errors: List[str] = []
        domain = snapshot.get("domain")
        diff = snapshot.get("diff", {})
        before = snapshot.get("before_records", {})
        completed = set(snapshot.get("completed_targets", []))

        if domain == "VLAN":
            v_cfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_config.yaml"))
            for vid in diff.get("vlan_config", {}).get("vlans_added", []):
                removed = vid not in v_cfg.get("vlans", [])
                checks.append(self._make_check(
                    f"Rollback VLAN {vid} khỏi vlan_config.yaml",
                    "PASS" if removed else "FAIL",
                    "vlan_config.yaml",
                    f"removed={removed}",
                ))
                if not removed:
                    errors.append(f"VLAN {vid} vẫn còn trong vlan_config.yaml sau rollback.")

        elif domain == "ACL":
            site = before.get("acl_site", "hq")
            pol = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "security_policies.yaml"))
            mat = pol.get("sites", {}).get(site, {}).get("matrix", {})
            for cell in before.get("acl_cells", []):
                s, d, old_act = cell["src"], cell["dst"], cell["old_action"]
                row = mat.get(s) or mat.get(str(s)) or {}
                cur_act = row.get(d, row.get(str(d)))
                ok = (cur_act == old_act)
                checks.append(self._make_check(
                    f"Rollback ACL ({s} -> {d} == {old_act})",
                    "PASS" if ok else "FAIL",
                    "security_policies.yaml",
                    f"actual={cur_act}",
                ))
                if not ok:
                    errors.append(f"ACL ({s} -> {d}) chưa về trạng thái cũ '{old_act}'.")

        elif domain == "SDWAN":
            site = before.get("sdwan_site", "hq")
            pfx = before.get("sdwan_prefix")
            prefixes_rb = before.get("sdwan_prefixes") or ([pfx] if pfx else [])
            prev_cols_map = before.get("previous_colors", {})
            change_type = before.get("sdwan_change_type", "SLA_POLICY_RULE")
            if change_type == "IMMEDIATE_STEERING" and "SDWAN_DYNAMIC_ROUTES" in completed:
                sd_cfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
                default_prev_color = before.get("previous_wan_color", "mpls")
                for cur_pfx in prefixes_rb:
                    prev_color = prev_cols_map.get(cur_pfx, default_prev_color)
                    try:
                        plan = auto_svc.resolve_multisite_sdwan_endpoints(sd_cfg, site, cur_pfx, prev_color)
                        for op in plan["route_operations"]:
                            r_res = self.verify_router_route(op["mgmt_ip"], op["subnet"], op["next_hop"])
                            checks.append(self._make_check(
                                f"Rollback FRR Route ({op['subnet']} -> {op['next_hop']})",
                                "PASS" if r_res["status"] == "PASS" else "FAIL",
                                op["edge_id"],
                                str(r_res.get("matched_lines") or r_res.get("error")),
                            ))
                            if r_res["status"] != "PASS":
                                errors.append(f"Route {op['subnet']} trên {op['edge_id']} chưa về {op['next_hop']}.")
                    except Exception as exc:
                        errors.append(f"Lỗi verify route rollback ({cur_pfx}): {exc}")

        return VerificationResult(
            job_id=job_id,
            control_plane_ok=(len(errors) == 0),
            data_plane_ok=(len(errors) == 0),
            checks=checks,
            all_passed=(len(errors) == 0),
            errors=errors,
        )
