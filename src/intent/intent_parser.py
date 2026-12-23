"""
intent_parser.py
================
Module 1: Bộ phân tích ngôn ngữ tự nhiên tiếng Việt và trích xuất Intent.
Chuyển đổi yêu cầu tự nhiên thành đối tượng StructuredIntent chuẩn hóa.

Chức năng chính:
  1. Tổng quát hóa nhận diện tên phòng ban tùy ý (tiếng Việt có dấu, không dấu, viết tắt,
     nhiều từ, chưa từng tồn tại trong hệ thống), giữ nguyên tên gốc người dùng cung cấp.
  2. Phát hiện mơ hồ/trùng lặp thực thể và xung đột VLAN ID (CONFLICT).
  3. Trích xuất đầy đủ tham số tường minh: VLAN ID, VLAN Name, Department, Subnet, Gateway,
     Site, Switch DPID/Name, Access Port, Trunk Port, Security Requirements, WAN Preference.
  4. Phân loại đầy đủ 7 nhóm nghiệp vụ hỗ trợ thực tế (Create VLAN, Update VLAN, Assign Access Port,
     Configure Trunk, Update ACL, SLA Policy Rule, Immediate SD-WAN Steering) và từ chối
     UNSUPPORTED cho tính năng ngoài phạm vi (OSPF, BGP, VXLAN, Jitter, L4 Port/Protocol ACL...).
"""

import re
import hashlib
import ipaddress
import unicodedata
from typing import Dict, List, Any, Optional, Tuple

from .schemas import (
    StructuredIntent,
    IntentDomain,
    IntentOperation,
    IntentStatus,
)
from .context_collector import ContextCollector


# ─────────────────────────────────────────────────────────────
# 1. TỪ ĐIỂN VIẾT TẮT / CHUẨN HÓA ĐỐI CHIẾU & TỪ KHÓA NGOÀI PHẠM VI
# ─────────────────────────────────────────────────────────────
DEPARTMENTS_MAP = {
    "it": "Phòng IT",
    "cong nghe thong tin": "Phòng IT",
    "cntt": "Phòng IT",
    "hr": "Phòng HR",
    "nhan su": "Phòng HR",
    "ns": "Phòng HR",
    "ban giam doc": "Ban Giám Đốc",
    "bgd": "Ban Giám Đốc",
    "giam doc": "Ban Giám Đốc",
    "lanh dao": "Ban Giám Đốc",
    "ke toan": "Kế Toán",
    "ketoan": "Kế Toán",
    "kt": "Kế Toán",
    "tai chinh": "Kế Toán",
    "kinh doanh": "Kinh Doanh",
    "kd": "Kinh Doanh",
    "sales": "Kinh Doanh",
    "server": "Server Farm",
    "server farm": "Server Farm",
    "may chu": "Server Farm",
    "camera": "Camera CCTV",
    "cctv": "Camera CCTV",
    "voip": "VoIP",
    "dien thoai": "VoIP",
    "thoai": "VoIP",
    "marketing": "Phòng Marketing",
    "mkt": "Phòng Marketing",
    "truyen thong": "Phòng Marketing",
    "guest": "Guest WiFi",
    "guest wifi": "Guest WiFi",
    "khach": "Guest WiFi",
    "wifi noi bo": "WiFi Nội Bộ",
}

UNSUPPORTED_KEYWORDS = [
    ("ospf", "Định tuyến động OSPF (Hệ thống hiện tại quản lý qua Static Route và Controller SD-WAN)."),
    ("bgp", "Định tuyến động BGP (Hệ thống hiện tại chưa hỗ trợ giao thức BGP giữa các Edge Router)."),
    ("eigrp", "Giao thức định tuyến Cisco EIGRP (Không hỗ trợ trên Linux OVS/FRR)."),
    ("rip", "Giao thức định tuyến RIP cũ (Không được triển khai trong đồ án)."),
    ("ipsec", "IPsec IKEv2 tự động (Hệ thống hiện tại sử dụng đường hầm GRE Overlay Tunnel chuẩn)."),
    ("dhcp server", "Cấu hình dịch vụ DHCP Server động (Hệ thống hiện tại gán IP tĩnh hoặc dùng Relay)."),
    ("ecmp", "Multipath ECMP tải động theo gói tin (Hệ thống sử dụng Application-Aware Routing theo Subnet)."),
    ("vxlan", "Giao thức đóng gói VXLAN (Hệ thống sử dụng OpenFlow 802.1Q VLAN và GRE Tunnel)."),
    ("ipv6 routing", "Định tuyến IPv6 toàn diện (Hệ thống mạng hiện tại tập trung quản trị IPv4)."),
]

L4_PROTOCOLS_AND_PORTS = [
    ("tcp", "lọc theo giao thức TCP"),
    ("udp", "lọc theo giao thức UDP"),
    ("icmp", "lọc riêng lẻ theo giao thức ICMP"),
    ("http", "lọc theo dịch vụ HTTP"),
    ("https", "lọc theo dịch vụ HTTPS"),
    ("ssh", "lọc theo dịch vụ SSH"),
    ("ftp", "lọc theo dịch vụ FTP"),
    ("rdp", "lọc theo dịch vụ RDP"),
    ("dns", "lọc theo dịch vụ DNS"),
    ("telnet", "lọc theo dịch vụ Telnet"),
    ("smtp", "lọc theo dịch vụ SMTP"),
]

_GENERIC_DEPT_STOPWORDS = {
    "moi", "rieng", "noi bo", "du phong", "tam", "mang", "mang moi", "vlan",
    "internet", "mpls", "policy", "chinh sach", "sla", "he thong",
    "cong ty", "doanh nghiep", "to chuc", "van phong", "he thong mang",
}

_BOUNDARY_WORDS = (
    r"(?:"
    r"\bvới\b|\bvoi\b|\bsử\s*dụng\b|\bsu\s*dung\b|\bdùng\b|\bdung\b|"
    r"\bcó\s+vlan\b|\bco\s+vlan\b|\bvlan\s+\d+|\bvlan\s+id\b|"
    r"\bsubnet\b|\bdải\s*mạng\b|\bdai\s*mang\b|\bgateway\b|\bgw\b|"
    r"\btại\b|\btai\b|\bở\b|\bo\b|\btrên\b|\btren\b|\bswitch\b|\bovs\b|"
    r"\baccess\s*port\b|\btrunk\b|\bport\b|\bcổng\b|\bcong\b|"
    r"\bkhông\s+(?:cho|được|vào|ra|internet|truy\s*cập|kết\s*nối)\b|\bkhong\s+(?:cho|duoc|vao|ra|internet|truy\s*cap|ket\s*noi)\b|"
    r"\bchặn\b|\bchan\b|\bcấm\b|\bcam\b|\bngăn\b|\bngan\b|"
    r"\bcô\s*lập\b|\bco\s*lap\b|\bcách\s*ly\b|\bcach\s*ly\b|\btách\s*biệt\b|\btach\s*biet\b|"
    r"\bcho\s*phép\b|\bcho\s*phep\b|\bnhưng\b|\bnhung\b|\bvẫn\b|\bvan\b|"
    r"\bưu\s*tiên\b|\buu\s*tien\b|\bmức\b|\bmuc\b|\bđộ\s*ưu\s*tiên\b|\bdo\s*uu\s*tien\b|"
    r"\btruy\s*cập\b|\btruy\s*cap\b|\bkết\s*nối\b|\bket\s*noi\b|"
    r"\bđồng\s*thời\b|\bdong\s*thoi\b|[,\.;\?\!\n]"
    r")"
)


def normalize_text(text: str) -> str:
    """Loại bỏ dấu tiếng Việt, chuyển chữ thường để phân tích từ khóa đồng nhất."""
    if not text:
        return ""
    text_clean = unicodedata.normalize("NFKD", text)
    no_accents = "".join([c for c in text_clean if not unicodedata.combining(c)])
    no_accents = no_accents.replace("đ", "d").replace("Đ", "D")
    return no_accents.lower().strip()


def generate_intent_id(raw_text: str) -> str:
    """Tạo Intent ID nhất quán (Deterministic) dựa trên SHA-256 của chuỗi gốc."""
    h = hashlib.sha256(raw_text.strip().encode("utf-8")).hexdigest()[:8].upper()
    return f"INT-{h}"


def _format_department_display(prefix_raw: str, core_raw: str) -> str:
    """Giữ nguyên tên gốc người dùng nhập, chỉ chuẩn hóa chữ cái đầu tiền tố."""
    prefix_clean = (prefix_raw or "").strip()
    core_clean = re.sub(r"\s+", " ", (core_raw or "").strip(" \t\r\n.,;:!?\"'"))
    if not core_clean:
        return ""

    core_norm = normalize_text(core_clean)
    # Chỉ ánh xạ sang tên chuẩn nếu là từ viết tắt / tên phòng ban chuẩn đã có
    if core_norm in DEPARTMENTS_MAP:
        return DEPARTMENTS_MAP[core_norm]
    full_norm = normalize_text(f"{prefix_clean} {core_clean}".strip())
    if full_norm in DEPARTMENTS_MAP:
        return DEPARTMENTS_MAP[full_norm]

    if prefix_clean:
        p_norm = normalize_text(prefix_clean)
        prefix_titles = {
            "phong": "Phòng",
            "bo phan": "Bộ phận",
            "ban": "Ban",
            "nhom": "Nhóm",
            "don vi": "Đơn vị",
            "trung tam": "Trung tâm",
            "khu vuc": "Khu vực",
        }
        p_disp = prefix_titles.get(p_norm, prefix_clean.capitalize())
        # Bảo toàn nguyên gốc chữ hoa/thường cho tên người dùng đặt (VD: Test, Bảo vệ, Nghiên cứu và Phát triển)
        return f"{p_disp} {core_clean}"

    return core_clean


class IntentParser:
    """
    Bộ phân tích ý định ngôn ngữ tự nhiên tiếng Việt cho VLAN, ACL và SD-WAN.
    """

    def __init__(self, context_collector: Optional[ContextCollector] = None):
        self.dept_map = DEPARTMENTS_MAP
        self.unsupported = UNSUPPORTED_KEYWORDS
        self.collector = context_collector or ContextCollector()

    def parse(self, user_request: str) -> StructuredIntent:
        """Tiếp nhận câu lệnh tự nhiên, trả về StructuredIntent đầy đủ thuộc tính."""
        raw_text = (user_request or "").strip()
        norm_text = normalize_text(raw_text)
        intent_id = generate_intent_id(raw_text)

        intent = StructuredIntent(
            intent_id=intent_id,
            original_request=raw_text,
        )

        # BƯỚC 1: KIỂM TRA TÍNH NĂNG NGOÀI PHẠM VI (UNSUPPORTED)
        for kw, desc in self.unsupported:
            if re.search(r"\b" + re.escape(kw) + r"\b", norm_text):
                intent.domain = IntentDomain.UNKNOWN
                intent.status = IntentStatus.UNSUPPORTED
                intent.unsupported_requirements.append(desc)

        if self._has_l4_acl_requirement(norm_text):
            intent.domain = IntentDomain.ACL if not intent.unsupported_requirements else IntentDomain.UNKNOWN
            intent.status = IntentStatus.UNSUPPORTED
            intent.unsupported_requirements.append(
                "ACL theo giao thức/cổng Layer 4 (TCP/UDP Port, HTTP/SSH...) chưa được backend OpenFlow hỗ trợ "
                "(hệ thống chỉ hỗ trợ rule chặn/cho phép tầng L3 IPv4 Subnet-to-Subnet)."
            )

        if re.search(r"\b(?:rate\s*limit|gioi\s*han\s*bang\s*thong|shaping|policing|qos\s*queue)\b", norm_text):
            intent.domain = IntentDomain.SDWAN
            intent.status = IntentStatus.UNSUPPORTED
            intent.unsupported_requirements.append(
                "Giới hạn băng thông / QoS Queue động theo port chưa được controller hỗ trợ."
            )

        if re.search(r"\b(?:nat(?:\s*overload)?|pat)\b", norm_text):
            intent.domain = IntentDomain.UNKNOWN
            intent.status = IntentStatus.UNSUPPORTED
            intent.unsupported_requirements.append(
                "Cấu hình dịch địa chỉ NAT/PAT không nằm trong phạm vi tự động hóa VLAN/ACL/SD-WAN."
            )

        if intent.unsupported_requirements:
            intent.confidence_score = 0.0
            return intent

        # BƯỚC 2: NHẬN DIỆN DOMAIN (ACL / SD-WAN / VLAN)
        is_acl = self._is_standalone_acl_intent(norm_text)
        is_sdwan = self._is_sdwan_intent(norm_text)
        is_vlan = self._is_vlan_intent(norm_text)

        if is_acl and not is_sdwan:
            return self._parse_acl(intent, raw_text, norm_text)
        elif is_sdwan and not is_vlan:
            return self._parse_sdwan(intent, raw_text, norm_text)
        elif is_vlan and not is_sdwan:
            return self._parse_vlan(intent, raw_text, norm_text)
        elif is_sdwan and is_vlan:
            # Ưu tiên SD-WAN nếu trọng tâm là điều phối WAN/SLA; ngược lại ưu tiên VLAN nếu tạo/sửa VLAN/Port
            has_create_vlan = bool(re.search(r"\b(?:tao|them|cap\s*phat|khoi\s*tao|gan\s+port|trunk)\b", norm_text))
            has_sdwan_action = bool(re.search(
                r"\b(?:chinh\s*sach\s*sd|sd-?wan|duong\s*truyen|mat\s*goi|latency|do\s*tre|mpls|chuyen\s*luu\s*luong|dieu\s*chuyen|chuyen\s*tuyen|failover|sla)\b",
                norm_text,
            ))
            if has_sdwan_action and not has_create_vlan:
                return self._parse_sdwan(intent, raw_text, norm_text)
            return self._parse_vlan(intent, raw_text, norm_text)
        else:
            return self._handle_ambiguous(intent, norm_text)

    # ─────────────────────────────────────────────────────────
    # KIỂM TRA L4 ACL NGOÀI PHẠM VI
    # ─────────────────────────────────────────────────────────
    def _has_l4_acl_requirement(self, norm_text: str) -> bool:
        has_acl_verb = bool(re.search(r"\b(?:chan|cam|cho\s*phep|co\s*lap|cach\s*ly|loc|acl|firewall)\b", norm_text))
        if not has_acl_verb:
            return False
        for proto, _ in L4_PROTOCOLS_AND_PORTS:
            if re.search(r"\b" + re.escape(proto) + r"\b", norm_text):
                return True
        if re.search(r"\b(?:port|cong)\s*(?:tcp|udp)?\s*(?:80|443|22|21|23|25|53|110|143|3306|3389|5432|8080|8443)\b", norm_text):
            return True
        if re.search(r"\b(?:tcp|udp)[/\s]*\d+\b", norm_text):
            return True
        return False

    # ─────────────────────────────────────────────────────────
    # TRÍCH XUẤT THAM SỐ CHUNG (SITE, VLAN ID, SUBNET, GW, PORT, SWITCH)
    # ─────────────────────────────────────────────────────────
    def _extract_site(self, raw_text: str, norm_text: str) -> Tuple[str, bool, Optional[str]]:
        """
        Trả về (site_id, site_explicitly_specified, invalid_site_msg).
        Kiểm tra site tồn tại thật trong sdwan_sites.yaml.
        """
        existing_sites = self.collector.get_existing_sites()

        # Tìm cụm chỉ định site: "tại Branch 2", "ở chi nhánh 2", "tại site branch_dn", "trên branch"
        m_site = re.search(
            r"(?:tại|tai|ở|o|trên|tren|cho\s+site|site)\s+"
            r"(tru\s+so(?:\s+chinh)?|hq|chi\s+nhanh(?:\s+[a-z0-9_-]+)?|branch(?:[\s_-]*[a-z0-9]+)?)",
            norm_text,
        )
        if not m_site:
            # Kiểm tra nhắc thẳng tên site không cần giới từ
            m_direct = re.search(r"\b(chi\s+nhanh\s+\d+|branch[\s_-]+\d+|branch_[a-z0-9]+)\b", norm_text)
            if not m_direct:
                if "chi nhanh" in norm_text or re.search(r"\bbranch\b", norm_text):
                    return "branch", True, None
                if "tru so" in norm_text or re.search(r"\bhq\b", norm_text):
                    return "hq", True, None
                return "hq", False, None
            raw_site_phrase = m_direct.group(1).strip()
        else:
            raw_site_phrase = m_site.group(1).strip()

        # Cắt bỏ từ khóa nhiễu nếu regex bắt dư (VD: "chi nhanh co ..." -> "chi nhanh")
        tokens = raw_site_phrase.split()
        if raw_site_phrase.startswith("tru so") or raw_site_phrase == "hq":
            return "hq", True, None
        if raw_site_phrase.startswith("chi nhanh"):
            if len(tokens) >= 3 and re.match(r"^[a-z0-9_-]+$", tokens[2]) and tokens[2] not in ("de", "voi", "va", "co", "su"):
                cand_site = f"branch_{tokens[2]}"
            else:
                cand_site = "branch"
        elif raw_site_phrase.startswith("branch"):
            suffix = raw_site_phrase[len("branch"):].strip(" _-")
            if suffix and suffix not in ("de", "voi", "va", "co", "su", "bang", "la"):
                cand_site = f"branch_{suffix}"
            else:
                cand_site = "branch"
        else:
            cand_site = raw_site_phrase.replace(" ", "_")

        # Đối chiếu với existing_sites trong sdwan_sites.yaml
        if cand_site in existing_sites:
            return cand_site, True, None

        # Thử đối chiếu theo trường name của site trong sdwan_sites.yaml
        for sid, sdata in existing_sites.items():
            s_name_norm = normalize_text(str(sdata.get("name", "")))
            if cand_site == normalize_text(sid) or raw_site_phrase in s_name_norm:
                return sid, True, None

        avail = ", ".join(existing_sites.keys()) if existing_sites else "hq, branch"
        return cand_site, True, (
            f"Site '{cand_site}' chưa được khai báo trong cấu hình hệ thống (sdwan_sites.yaml). "
            f"Các site hiện có: {avail}."
        )

    def _extract_vlan_id(self, norm_text: str) -> Optional[int]:
        """Trích xuất VLAN ID đơn lẻ (khi không phải cặp ACL giữa 2 VLAN)."""
        m = re.search(r"\bvlan(?:\s+id)?\s*(?:#|:|=)?\s*(\d+)\b", norm_text)
        if m:
            return int(m.group(1))
        return None

    def _extract_subnet_and_gateway(self, raw_text: str, norm_text: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Trích xuất (subnet_cidr, gateway_ip, validation_error)."""
        subnet_str = None
        gw_str = None
        err = None

        m_sub = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", raw_text)
        if m_sub:
            candidate_cidr = m_sub.group(1)
            try:
                net = ipaddress.ip_network(candidate_cidr, strict=False)
                subnet_str = str(net)
            except ValueError as exc:
                err = f"Subnet '{candidate_cidr}' không đúng định dạng CIDR hợp lệ: {exc}"

        m_gw = re.search(r"(?:gateway|gw|cong\s+mac\s+dinh)\s*(?::|=)?\s*(\d{1,3}(?:\.\d{1,3}){3})\b", norm_text)
        if m_gw:
            candidate_gw = m_gw.group(1)
            try:
                gw_ip = ipaddress.ip_address(candidate_gw)
                gw_str = str(gw_ip)
                if subnet_str and not err:
                    net = ipaddress.ip_network(subnet_str, strict=False)
                    if gw_ip not in net or gw_ip == net.network_address or gw_ip == net.broadcast_address:
                        err = f"Gateway '{gw_str}' không thuộc dải địa chỉ host hợp lệ của Subnet '{subnet_str}'."
            except ValueError as exc:
                err = f"Gateway '{candidate_gw}' không phải địa chỉ IPv4 hợp lệ: {exc}"

        return subnet_str, gw_str, err

    def _extract_switch_and_ports(self, raw_text: str, norm_text: str, site: str) -> Dict[str, Any]:
        """Trích xuất switch DPID/tên switch, access_port và trunk_port nếu người dùng chỉ định."""
        info: Dict[str, Any] = {}
        switches = self.collector.get_switches_for_site(site)

        # Match tên switch dạng OVS-A1, OVS-Dist-1, OVS-A4
        m_sw_name = re.search(r"\b(ovs-[a-z0-9_-]+)\b", norm_text)
        if m_sw_name:
            sw_token = m_sw_name.group(1)
            matched = next((s for s in switches if sw_token in normalize_text(s.get("name", ""))), None)
            if matched:
                info["switch_dpid"] = matched.get("dpid")
                info["switch_name"] = matched.get("name")
            else:
                info["requested_switch"] = m_sw_name.group(1).upper()
        else:
            m_dpid = re.search(r"\b(?:switch|dpid)\s*(?:#|:|=)?\s*(\d+)\b", norm_text)
            if m_dpid:
                dpid_val = int(m_dpid.group(1))
                matched = next((s for s in switches if s.get("dpid") == dpid_val), None)
                if matched:
                    info["switch_dpid"] = dpid_val
                    info["switch_name"] = matched.get("name")
                else:
                    info["requested_switch_dpid"] = dpid_val

        m_trunk = re.search(r"\b(?:trunk(?:\s+port)?|cong\s+trunk)\s*(?:#|:|=)?\s*(\d+)\b", norm_text)
        if m_trunk:
            info["trunk_port"] = int(m_trunk.group(1))

        m_acc = re.search(r"\b(?:access\s+port|cong\s+access|port|cong)\s*(?:#|:|=)?\s*(\d+)\b", norm_text)
        if m_acc and "trunk_port" not in info:
            info["access_port"] = int(m_acc.group(1))

        return info

    # ─────────────────────────────────────────────────────────
    # A. PHÂN TÍCH DOMAIN VLAN (TẠO, CẬP NHẬT, ACCESS PORT, TRUNK)
    # ─────────────────────────────────────────────────────────
    def _is_vlan_intent(self, text: str) -> bool:
        vlan_keywords = [
            "vlan", "mang", "subnet", "phong ban", "phong ", "bo phan",
            "port", "cong ", "access", "trunk", "tao mang",
        ]
        return any(k in text for k in vlan_keywords)

    def _parse_vlan(self, intent: StructuredIntent, raw_text: str, norm_text: str) -> StructuredIntent:
        intent.domain = IntentDomain.VLAN

        # Xác định site & kiểm tra tồn tại site thật
        site_id, site_explicit, site_err = self._extract_site(raw_text, norm_text)
        intent.target_site = site_id
        if site_err:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.explicit_parameters["requested_site"] = site_id
            intent.missing_information.append(site_err)
            intent.confidence_score = 0.4
            return intent
        if site_explicit:
            intent.assumptions.append(f"Chỉ định triển khai tại site '{site_id}'.")
        else:
            intent.assumptions.append("Mặc định áp dụng cho Trụ sở (HQ) vì người dùng chưa chỉ định site cụ thể.")

        # Phân loại thao tác con (sub_type)
        has_create_verb = bool(re.search(r"\b(?:tao|them|cap\s*phat|thiet\s*lap|khoi\s*tao|new|create)\b", norm_text))
        has_update_verb = bool(re.search(r"\b(?:sua|doi|cap\s*nhat|dieu\s*chinh|modify|update|gan|noi|mo|them\s+vlan)\b", norm_text))
        has_delete_verb = bool(re.search(r"\b(?:xoa|huy|go\s*bo|delete|remove)\b", norm_text))
        has_trunk_kw = bool(re.search(r"\b(?:trunk|cong\s+trunk)\b", norm_text))
        has_port_kw = bool(re.search(r"\b(?:access\s*port|cong\s+access|\bport\s+\d+|\bcong\s+\d+)\b", norm_text))

        sub_type = "CREATE_VLAN"
        if has_trunk_kw and not has_create_verb:
            sub_type = "CONFIGURE_TRUNK"
            intent.operation = IntentOperation.MODIFY
        elif has_trunk_kw and re.search(r"\b(?:them\s+vlan|cho\s+phep\s+vlan|cau\s+hinh\s+trunk)\b", norm_text):
            sub_type = "CONFIGURE_TRUNK"
            intent.operation = IntentOperation.MODIFY
        elif has_port_kw and re.search(r"\b(?:gan|chuyen|noi|cap\s*nhat)\b", norm_text) and not re.search(r"\b(?:tao\s+vlan|tao\s+mang|tao\s+phong)\b", norm_text):
            sub_type = "ASSIGN_ACCESS_PORT"
            intent.operation = IntentOperation.MODIFY
        elif has_delete_verb and not has_create_verb:
            sub_type = "DELETE_VLAN"
            intent.operation = IntentOperation.DELETE
        elif has_update_verb and not has_create_verb:
            sub_type = "UPDATE_VLAN"
            intent.operation = IntentOperation.MODIFY
        else:
            sub_type = "CREATE_VLAN"
            intent.operation = IntentOperation.CREATE

        intent.explicit_parameters["sub_type"] = sub_type
        intent.explicit_parameters["operation"] = intent.operation

        # Trích xuất thông số tường minh: VLAN ID, Subnet, Gateway, Switch/Port
        explicit_vid = self._extract_vlan_id(norm_text)
        if explicit_vid is not None:
            intent.explicit_parameters["vlan_id"] = explicit_vid
            if not (1 <= explicit_vid <= 4094):
                intent.status = IntentStatus.INVALID
                intent.missing_information.append(f"VLAN ID {explicit_vid} không hợp lệ (IEEE 802.1Q yêu cầu từ 1 đến 4094).")
                intent.confidence_score = 0.0
                return intent

        subnet_str, gw_str, net_err = self._extract_subnet_and_gateway(raw_text, norm_text)
        if subnet_str:
            intent.explicit_parameters["subnet"] = subnet_str
        if gw_str:
            intent.explicit_parameters["gateway"] = gw_str
        if net_err:
            intent.status = IntentStatus.INVALID
            intent.missing_information.append(net_err)
            intent.confidence_score = 0.0
            return intent

        sw_port_info = self._extract_switch_and_ports(raw_text, norm_text, site_id)
        for k, v in sw_port_info.items():
            intent.explicit_parameters[k] = v

        # Kiểm tra switch người dùng chỉ định có tồn tại không
        if "requested_switch" in sw_port_info or "requested_switch_dpid" in sw_port_info:
            req_sw = sw_port_info.get("requested_switch") or f"DPID {sw_port_info.get('requested_switch_dpid')}"
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(f"Không tìm thấy Switch '{req_sw}' tại site '{site_id}'.")
            intent.confidence_score = 0.4
            return intent

        # Xử lý nhánh thao tác ASSIGN_ACCESS_PORT / CONFIGURE_TRUNK / UPDATE_VLAN
        if sub_type in ("ASSIGN_ACCESS_PORT", "CONFIGURE_TRUNK", "UPDATE_VLAN"):
            return self._finalize_vlan_modify(intent, raw_text, norm_text, site_id, explicit_vid, sub_type)

        # Kiểm tra xung đột VLAN ID nếu là CREATE_VLAN
        used_site_vids = self.collector.get_used_vlan_ids_for_site(site_id)
        if explicit_vid is not None and explicit_vid in used_site_vids:
            existing = self.collector.get_vlan_detail(explicit_vid, site_id)
            ex_desc = f" (hiện là '{existing.get('name')}', subnet {existing.get('subnet')})" if existing else ""
            intent.status = IntentStatus.CONFLICT
            intent.missing_information.append(
                f"Xung đột tài nguyên: VLAN ID {explicit_vid} đã tồn tại tại site '{site_id}'{ex_desc}. "
                f"Vui lòng xác nhận nếu muốn CẬP NHẬT VLAN {explicit_vid} hiện có hoặc chọn VLAN ID khác."
            )
            intent.confidence_score = 0.85
            return intent

        # Trích xuất đối tượng cô lập trước để không lẫn vào tên phòng ban
        isolate_from, iso_spans = self._extract_isolation_targets(raw_text, norm_text, site_id)
        dept_name, dept_raw = self._extract_department_general(raw_text, norm_text, iso_spans)

        if not dept_name:
            intent.status = IntentStatus.NEEDS_INFORMATION
            if explicit_vid is not None:
                intent.missing_information.append(
                    f"Đã nhận diện VLAN ID {explicit_vid}"
                    + (f" và Subnet {subnet_str}" if subnet_str else "")
                    + ". Vui lòng bổ sung tên phòng ban hoặc mục đích sử dụng cho VLAN này (ví dụ: phòng Test, phòng Bảo vệ)."
                )
            else:
                intent.missing_information.append("Tên phòng ban hoặc mục đích sử dụng của mạng mới (ví dụ: Marketing, Bảo vệ, Test).")
                intent.missing_information.append("Yêu cầu kết nối an ninh (ví dụ: có được vào Internet không, cần cô lập phòng ban nào).")
            intent.confidence_score = 0.6 if explicit_vid else 0.3
            return intent

        intent.explicit_parameters["department"] = dept_name
        if dept_raw:
            intent.explicit_parameters["department_raw"] = dept_raw

        # Kiểm tra tài nguyên thực tế trên site để xem có đủ khả năng đề xuất subnet/port không
        site_switches = self.collector.get_switches_for_site(site_id)
        access_switches = [
            sw for sw in site_switches
            if not ("dist" in (sw.get("name") or "").lower() and not sw.get("access_ports"))
        ]
        has_any_free_port = any(self.collector.get_free_access_ports(sw.get("dpid")) for sw in access_switches)
        if not has_any_free_port and "access_port" not in intent.explicit_parameters:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(
                f"Các Switch Access tại site '{site_id}' hiện không còn cổng Access trống khả dụng. "
                f"Vui lòng chỉ định rõ Switch và Port vật lý cần sử dụng."
            )
            intent.confidence_score = 0.5
            return intent

        # Ghi nhận rõ tham số do hệ thống suy diễn/đề xuất từ context thực tế
        derived = {}
        if explicit_vid is None:
            derived["suggested_vlan_id"] = self.collector.get_next_available_vlan_id(130)
            intent.assumptions.append("Hệ thống tự đề xuất VLAN ID trống tiếp theo từ cấu hình hiện tại.")
        if not subnet_str:
            ref_vid = explicit_vid if explicit_vid is not None else derived.get("suggested_vlan_id", 130)
            sug_sub, sug_gw = self.collector.get_next_available_subnet(site_id, start_vid=ref_vid)
            derived["suggested_subnet"] = sug_sub
            if not gw_str:
                derived["suggested_gateway"] = sug_gw
            intent.assumptions.append(f"Hệ thống tự đề xuất Subnet trống '{sug_sub}' và Gateway '{sug_gw}' theo quy hoạch {site_id.upper()}.")
        elif not gw_str:
            net = ipaddress.ip_network(subnet_str, strict=False)
            hosts = list(net.hosts())
            if hosts:
                derived["suggested_gateway"] = str(hosts[-1])
                intent.assumptions.append(f"Hệ thống tự gán Gateway mặc định '{hosts[-1]}' thuộc Subnet '{subnet_str}'.")

        if derived:
            intent.system_derived_parameters = derived

        # Kiểm tra yêu cầu truy cập Internet
        has_internet_kw = any(w in norm_text for w in ["internet", "ra ngoai", "ra mang ngoai"])
        has_no_internet_kw = any(w in norm_text for w in ["khong cho truy cap internet", "chan internet", "khong internet", "khong ra ngoai", "cam internet"])

        if has_internet_kw and not has_no_internet_kw:
            intent.explicit_parameters["allow_internet"] = True
            intent.hard_constraints.append(f"Mạng {dept_name} phải có Default Route và Gateway để truy cập Internet.")
        elif has_no_internet_kw:
            intent.explicit_parameters["allow_internet"] = False
            intent.hard_constraints.append(f"Mạng {dept_name} bị chặn hoàn toàn truy cập Internet.")
        else:
            intent.explicit_parameters["allow_internet"] = True
            intent.assumptions.append("Mặc định cho phép truy cập Internet thông qua Default Gateway của Edge Router.")

        # Ràng buộc cô lập nếu có
        final_iso = [t for t in isolate_from if normalize_text(t) != normalize_text(dept_name)]
        intent.explicit_parameters["isolate_from"] = final_iso
        for target in final_iso:
            intent.hard_constraints.append(f"Bắt buộc thiết lập ACL chặn 2 chiều giữa {dept_name} và {target}.")

        # Ghi nhận các phòng ban được phép truy cập rõ ràng (allow_to)
        if re.search(r"\bchi\s+(?:chan|cam)\b", norm_text):
            intent.explicit_parameters["strict_scope"] = True

        # Độ ưu tiên
        prio = self._extract_priority(norm_text)
        intent.explicit_parameters["priority"] = prio
        intent.assumptions.append(f"Mức độ ưu tiên lưu lượng được gán là '{prio}'.")

        intent.status = IntentStatus.VALID
        intent.confidence_score = 0.95
        return intent

    def _finalize_vlan_modify(
        self,
        intent: StructuredIntent,
        raw_text: str,
        norm_text: str,
        site_id: str,
        explicit_vid: Optional[int],
        sub_type: str,
    ) -> StructuredIntent:
        """Xử lý cập nhật VLAN / gán Access Port / cấu hình Trunk trên tài nguyên thật."""
        target_vid = explicit_vid
        dept_name = None

        if target_vid is None:
            dept_name, _ = self._extract_department_general(raw_text, norm_text, [])
            if dept_name:
                matches = self.collector.find_vlans_by_name_or_dept(dept_name, site=site_id)
                if len(matches) == 1:
                    target_vid = matches[0]["vlan_id"]
                    dept_name = matches[0]["name"]
                elif len(matches) > 1:
                    opts = ", ".join(f"VLAN {m['vlan_id']} ({m['name']})" for m in matches)
                    intent.status = IntentStatus.NEEDS_INFORMATION
                    intent.missing_information.append(
                        f"Tên phòng ban '{dept_name}' trùng với nhiều VLAN đang tồn tại ({opts}). Vui lòng chỉ rõ VLAN ID."
                    )
                    return intent

        if target_vid is None:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append("Vui lòng chỉ rõ VLAN ID cần cấu hình hoặc tên phòng ban đã tồn tại.")
            return intent

        detail = self.collector.get_vlan_detail(target_vid, site_id)
        if not detail:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(f"VLAN {target_vid} chưa tồn tại tại site '{site_id}'.")
            return intent

        intent.explicit_parameters["vlan_id"] = target_vid
        intent.explicit_parameters["department"] = dept_name or detail.get("name", f"VLAN {target_vid}")

        if sub_type == "ASSIGN_ACCESS_PORT":
            if "access_port" not in intent.explicit_parameters or "switch_dpid" not in intent.explicit_parameters:
                intent.status = IntentStatus.NEEDS_INFORMATION
                if "switch_dpid" not in intent.explicit_parameters:
                    intent.missing_information.append("Vui lòng chỉ rõ tên Switch hoặc DPID cần gán Access Port (ví dụ: OVS-A1, OVS-A2).")
                if "access_port" not in intent.explicit_parameters:
                    intent.missing_information.append("Vui lòng chỉ rõ số Port Access cần gán (ví dụ: Port 5).")
                return intent

        if sub_type == "CONFIGURE_TRUNK":
            if "trunk_port" not in intent.explicit_parameters and "switch_dpid" not in intent.explicit_parameters:
                intent.status = IntentStatus.NEEDS_INFORMATION
                intent.missing_information.append("Vui lòng chỉ rõ Switch hoặc cổng Trunk cần cấu hình (ví dụ: Switch OVS-Dist-1 trunk port 3).")
                return intent

        intent.status = IntentStatus.VALID
        intent.confidence_score = 0.94
        return intent

    # ─────────────────────────────────────────────────────────
    # B. PHÂN TÍCH DOMAIN ACL (ĐỘC LẬP: 1 CHIỀU / 2 CHIỀU / ALLOW / DENY)
    # ─────────────────────────────────────────────────────────
    def _is_standalone_acl_intent(self, text: str) -> bool:
        has_create_or_port = bool(re.search(
            r"\b(?:tao\s+(?:them\s+)?(?:mot\s+)?(?:vlan|mang|phong)|them\s+vlan|cap\s*phat|gan\s+port|cau\s+hinh\s+trunk|cong\s+trunk|trunk\s+port|\btrunk\b|access\s+port)\b",
            text,
        ))
        if has_create_or_port:
            return False
        acl_verbs = [
            "chan", "cam", "co lap", "cach ly", "tach biet", "ngan chan",
            "cho phep", "mo ket noi", "bo chan", "go chan", "acl", "chinh sach bao mat",
        ]
        return any(re.search(r"\b" + re.escape(v) + r"\b", text) for v in acl_verbs)

    def _parse_acl(self, intent: StructuredIntent, raw_text: str, norm_text: str) -> StructuredIntent:
        intent.domain = IntentDomain.ACL
        site_id, site_explicit, site_err = self._extract_site(raw_text, norm_text)
        intent.target_site = site_id
        if site_err:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(site_err)
            return intent

        # Phân biệt ALLOW vs DENY
        is_allow = bool(re.search(r"\b(?:cho\s+phep|mo\s+ket\s+noi|mo\s+truy\s+cap|bo\s+chan|go\s+chan|allow)\b", norm_text))
        is_deny = bool(re.search(r"\b(?:chan|cam|co\s+lap|cach\s+ly|ngan|deny)\b", norm_text))
        acl_action = "allow" if (is_allow and not re.search(r"^(?:chan|cam|co\s+lap|cach\s+ly)", norm_text)) else "deny"

        # Phân biệt 2 chiều vs 1 chiều
        is_bidirectional = bool(
            re.search(r"\b(?:hai\s+chieu|2\s+chieu|qua\s+lai|lan\s+nhau)\b", norm_text)
            or (re.search(r"\b(?:co\s+lap|cach\s+ly|tach\s+biet)\b", norm_text) and not re.search(r"\b(?:truy\s+cap|vao|toi|den)\b", norm_text))
            or re.search(r"\b(?:co\s+lap|cach\s+ly)\b.*\bgiua\b", norm_text)
        )
        direction = "bidirectional" if (is_bidirectional and acl_action == "deny") else "unidirectional"

        intent.operation = IntentOperation.ISOLATE if direction == "bidirectional" else IntentOperation.MODIFY
        intent.explicit_parameters["sub_type"] = "UPDATE_ACL"
        intent.explicit_parameters["acl_action"] = acl_action
        intent.explicit_parameters["direction"] = direction
        if re.search(r"\b(?:giu|bao\s+toan|van\s+giu|khong\s+anh\s+huong)\b", norm_text):
            intent.explicit_parameters["preserve_existing_policies"] = True

        # Tách thực thể Nguồn (src) và Đích (dst)
        src_entity, dst_entity = self._extract_acl_pair(raw_text, norm_text)
        if not src_entity or not dst_entity:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(
                "Chưa xác định đủ 2 đối tượng nguồn và đích cho luật ACL "
                "(ví dụ: 'Chặn Marketing truy cập Kế toán' hoặc 'Cô lập hai chiều giữa HR và Guest')."
            )
            intent.confidence_score = 0.4
            return intent

        # Phân giải từng thực thể ra VLAN ID thật trong context_collector
        src_res, src_err = self._resolve_vlan_entity(src_entity, site_id)
        dst_res, dst_err = self._resolve_vlan_entity(dst_entity, site_id)

        errors = []
        if src_err:
            errors.append(src_err)
        if dst_err:
            errors.append(dst_err)
        if errors:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.extend(errors)
            intent.confidence_score = 0.5
            return intent

        if src_res["vlan_id"] == dst_res["vlan_id"]:
            intent.status = IntentStatus.CONFLICT
            intent.missing_information.append(f"Nguồn và đích đều là VLAN {src_res['vlan_id']} ({src_res['name']}).")
            return intent

        intent.explicit_parameters["src_vlan"] = src_res["vlan_id"]
        intent.explicit_parameters["src_name"] = src_res["name"]
        intent.explicit_parameters["dst_vlan"] = dst_res["vlan_id"]
        intent.explicit_parameters["dst_name"] = dst_res["name"]

        if direction == "bidirectional":
            intent.hard_constraints.append(
                f"Thiết lập ACL {acl_action.upper()} hai chiều giữa VLAN {src_res['vlan_id']} ({src_res['name']}) "
                f"và VLAN {dst_res['vlan_id']} ({dst_res['name']})."
            )
        else:
            intent.hard_constraints.append(
                f"Thiết lập ACL {acl_action.upper()} một chiều từ VLAN {src_res['vlan_id']} ({src_res['name']}) "
                f"tới VLAN {dst_res['vlan_id']} ({dst_res['name']}), giữ nguyên các chính sách khác."
            )

        intent.status = IntentStatus.VALID
        intent.confidence_score = 0.95
        return intent

    def _extract_acl_pair(self, raw_text: str, norm_text: str) -> Tuple[Optional[str], Optional[str]]:
        """Tách tên/VLAN ID nguồn và đích trong câu lệnh ACL."""
        patterns = [
            # "Cô lập hai chiều giữa HR và Guest"
            r"(?:giua|giữa)\s+(.+?)\s+(?:va|và|voi|với)\s+(.+?)(?:\s+(?:tai|tại|o|ở|nhung|nhưng|va\s+van|mà|ma)|[,\.]|$)",
            # "Cô lập hai chiều Kế toán và Guest WiFi" / "Tách biệt hoàn toàn WiFi Nội Bộ với Guest WiFi"
            r"(?:co\s*lap|cô\s*lập|cach\s*ly|cách\s*ly|tach\s*biet|tách\s*biệt|chan|chặn|cam|cấm)(?:\s+(?:hai\s+chiều|hai\s+chieu|2\s+chiều|2\s+chieu|hoàn\s+toàn|hoan\s+toan|trực\s+tiếp|truc\s+tiep|giữa|giua))*\s+"
            r"(.+?)\s+(?:và|va|với|voi)\s+(.+?)(?:\s+(?:tại|tai|ở|o|nhưng|nhung|và\s+vẫn|va\s+van|mà|ma)|[,\.]|$)",
            # "Chặn Marketing truy cập Kế toán" / "Cấm VoIP kết nối sang Ban Giám Đốc"
            r"(?:chan|chặn|cam|cấm|ngan|ngăn|cho\s*phep|cho\s*phép|mo|mở|bo\s*chan|bỏ\s*chặn|go\s*chan|gỡ\s*chặn|co\s*lap|cô\s*lập|cach\s*ly|cách\s*ly)\s+"
            r"(?:ket\s*noi\s+tu|kết\s*nối\s+từ|luu\s+luong\s+tu|lưu\s+lượng\s+từ|tu|từ)?\s*"
            r"(.+?)\s+(?:ket\s*noi\s+(?:sang|toi|den|vao)|kết\s*nối\s+(?:sang|tới|đến|vào)|truy\s*cap\s+(?:vao|toi|den|sang)|truy\s*cập\s+(?:vào|tới|đến|sang)|truy\s*cap|truy\s*cập|ket\s*noi|kết\s*nối|vao|vào|toi|tới|den|đến|sang)\s+"
            r"(.+?)(?:\s+(?:nhung|nhưng|van\s+giu|vẫn\s+giữ|giu\s+nguyen|giữ\s+nguyên|tai|tại)|[,\.]|$)",
        ]
        for pat in patterns:
            m = re.search(pat, raw_text, flags=re.IGNORECASE)
            if m:
                left = re.sub(r"^(?:hai\s+chieu|2\s+chieu|hoan\s+toan|hoàn\s+toàn|hệ\s+thống)\s+", "", m.group(1).strip(), flags=re.IGNORECASE)
                right = m.group(2).strip()
                # Loại bỏ tiền tố thừa "truy cập vào" bên trái nếu regex ghép
                right = re.sub(r"^(?:vao|vào|toi|tới|den|đến|sang)\s+", "", right, flags=re.IGNORECASE)
                return left.strip(" .,;"), right.strip(" .,;")

        # Fallback: tìm 2 số VLAN trực tiếp trong câu
        vids = re.findall(r"\bvlan\s*(\d+)\b", norm_text)
        if len(vids) >= 2:
            return f"VLAN {vids[0]}", f"VLAN {vids[1]}"
        return None, None

    def _resolve_vlan_entity(self, entity_text: str, site: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Phân giải chuỗi mô tả VLAN/phòng ban thành thông tin VLAN thật, phát hiện mơ hồ."""
        e_norm = normalize_text(entity_text)

        # Trường hợp chỉ định rõ số VLAN
        m_vid = re.search(r"\bvlan(?:\s+id)?\s*(\d+)\b", e_norm)
        if m_vid:
            vid = int(m_vid.group(1))
            detail = self.collector.get_vlan_detail(vid, site)
            if detail:
                return detail, None
            return None, f"VLAN {vid} chưa tồn tại tại site '{site}'."

        # Trường hợp tên phòng ban / alias
        clean_e = re.sub(r"^(?:vlan|mang|phong|bo\s+phan|nhom|ung\s+dung)\s+", "", e_norm).strip()
        # Kiểm tra trực tiếp trong context_collector trước (để phát hiện trùng lặp như Test 110 & 120)
        matches = self.collector.find_vlans_by_name_or_dept(entity_text, site=site)
        if not matches and clean_e in self.dept_map:
            matches = self.collector.find_vlans_by_name_or_dept(self.dept_map[clean_e], site=site)
        if not matches and e_norm in self.dept_map:
            matches = self.collector.find_vlans_by_name_or_dept(self.dept_map[e_norm], site=site)

        if len(matches) == 1:
            return matches[0], None
        elif len(matches) > 1:
            opts = ", ".join(f"VLAN {m['vlan_id']} ({m['name']})" for m in matches)
            return None, (
                f"Tên '{entity_text}' trùng với nhiều VLAN hiện có tại site '{site}': {opts}. "
                f"Vui lòng chỉ rõ VLAN ID cần thao tác."
            )
        return None, f"Không tìm thấy VLAN hoặc phòng ban '{entity_text}' tại site '{site}'."

    # ─────────────────────────────────────────────────────────
    # C. PHÂN TÍCH DOMAIN SD-WAN (SLA POLICY VS IMMEDIATE STEERING)
    # ─────────────────────────────────────────────────────────
    def _is_sdwan_intent(self, text: str) -> bool:
        strong_keywords = [
            "sdwan", "sd-wan", "sla", "mpls", "public-internet", "duong truyen", "mat goi",
            "do tre", "latency", "loss", "chuyen duong", "failover", "uu tien duong",
            "chuyen luu luong", "dieu chuyen", "steer", "chuyen tuyen", "dieu huong",
        ]
        if any(k in text for k in strong_keywords):
            return True
        if re.search(r"\b(?:sang|qua|ve|den)\s+(?:duong(?:\s+truyen)?\s+|kenh\s+|link\s+)?(?:public[\s-]+internet|internet|inet|mpls|duong\s+du\s+phong)\b", text):
            return True
        return False

    def _parse_sdwan(self, intent: StructuredIntent, raw_text: str, norm_text: str) -> StructuredIntent:
        intent.domain = IntentDomain.SDWAN

        # 1. Xác định Site mục tiêu động
        site_id, site_explicit, site_err = self._extract_site(raw_text, norm_text)
        intent.target_site = site_id
        if site_err:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(site_err)
            return intent
        if site_explicit:
            intent.assumptions.append(f"Chỉ định áp dụng cho site '{site_id}'.")
        else:
            intent.assumptions.append("Mặc định áp dụng cho Trụ sở (HQ).")

        # 2. Tìm ứng dụng / phòng ban mục tiêu
        dept_name, _ = self._extract_department_general(raw_text, norm_text, [])
        if not dept_name:
            if re.search(r"\bit\b", norm_text):
                dept_name = "Phòng IT"
            elif "voip" in norm_text or "thoai" in norm_text:
                dept_name = "VoIP"
            elif "server" in norm_text:
                dept_name = "Server Farm"
            elif "ke toan" in norm_text or "tai chinh" in norm_text:
                dept_name = "Kế Toán"
            elif "hr" in norm_text or "nhan su" in norm_text:
                dept_name = "Phòng HR"
            else:
                # Kiểm tra thêm tên VLAN theo số nếu có (VD: "Chuyển VLAN 10 sang Internet")
                vid = self._extract_vlan_id(norm_text)
                if vid is not None:
                    vdetail = self.collector.get_vlan_detail(vid, site_id)
                    dept_name = vdetail.get("name", f"VLAN {vid}") if vdetail else f"VLAN {vid}"
                    intent.explicit_parameters["vlan_id"] = vid
                else:
                    dept_name = "Toàn bộ mạng"
                    intent.assumptions.append("Áp dụng tối ưu chính sách cho toàn bộ lưu lượng WAN.")

        intent.explicit_parameters["traffic_class"] = dept_name
        intent.explicit_parameters["target_application"] = dept_name

        # 3. Phân biệt: Chuyển tuyến tức thời (IMMEDIATE_STEERING) vs Thay đổi SLA Policy dài hạn (SLA_POLICY_RULE)
        has_condition = bool(re.search(
            r"(?:\bkhi\b|\bneu\b|\bvuot\b|\blon\s+hon\b|\bcao\s+hon\b|>|>=|\bsla\b|\btoi\s+uu\b|\bchinh\s+sach\b|\buu\s+tien\b|\btranh\b)",
            norm_text,
        ))
        has_immediate_kw = bool(re.search(r"\b(?:ngay|ngay\s+lap\s+tuc|tuc\s+thoi|tam\s+thoi|ep\s+chuyen)\b", norm_text))
        is_steering_phrase = bool(re.search(
            r"\b(?:chuyen\s+luu\s+luong|chuyen\s+duong|chuyen\s+tuyen|dieu\s+chuyen|dieu\s+huong|steer)\b",
            norm_text,
        ))

        if has_immediate_kw or (is_steering_phrase and not has_condition):
            change_type = "IMMEDIATE_STEERING"
            intent.operation = IntentOperation.MODIFY
            intent.explicit_parameters["action"] = "IMMEDIATE_STEERING"
        else:
            change_type = "SLA_POLICY_RULE"
            intent.operation = IntentOperation.OPTIMIZE
            intent.explicit_parameters["action"] = "TRAFFIC_STEERING" if is_steering_phrase else "OPTIMIZE"

        intent.explicit_parameters["change_type"] = change_type
        intent.explicit_parameters["sub_type"] = change_type

        # 4. Nhận diện WAN Nguồn & WAN Đích
        source_wan = "mpls"
        dest_wan = "public-internet"

        if re.search(r"(?:sang|qua|den|ve|toi)\s+(?:internet|public-internet|inet|duong\s+du\s+phong)", norm_text):
            dest_wan = "public-internet"
            source_wan = "mpls"
        elif re.search(r"(?:sang|qua|den|ve|toi)\s+mpls", norm_text):
            dest_wan = "mpls"
            source_wan = "public-internet"

        if re.search(r"(?:khi|tu|tren|neu)\s+mpls", norm_text):
            source_wan = "mpls"
        elif re.search(r"(?:khi|tu|tren|neu)\s+(?:internet|public-internet|inet)", norm_text):
            source_wan = "public-internet"

        if re.search(r"\b(?:uu\s+tien|duy\s+tri)\s+mpls\b", norm_text):
            preferred_wan = "mpls"
        elif re.search(r"\b(?:uu\s+tien|duy\s+tri)\s+(?:internet|public-internet|inet)\b", norm_text):
            preferred_wan = "public-internet"
        elif change_type == "IMMEDIATE_STEERING":
            preferred_wan = dest_wan
        else:
            preferred_wan = source_wan

        intent.explicit_parameters["source_wan"] = source_wan
        intent.explicit_parameters["destination_wan"] = dest_wan
        intent.explicit_parameters["preferred_wan"] = preferred_wan

        # 5. Kiểm tra Metric, Toán tử và Ngưỡng SLA
        if any(w in norm_text for w in ["jitter", "rung lac"]):
            intent.unsupported_requirements.append("Điều chỉnh SLA theo độ trễ biến thiên Jitter chưa được hỗ trợ bởi Controller hiện tại.")
            intent.status = IntentStatus.UNSUPPORTED
            intent.confidence_score = 0.5
            return intent

        metric = "packet_loss" if any(w in norm_text for w in ["loss", "mat goi", "rot goi", "drop"]) else "latency"
        unit = "%" if metric == "packet_loss" else "ms"
        operator = ">"
        threshold = None

        m_thresh = re.search(
            r"(?:tre|do\s+tre|latency|rtt|loss|mat\s+goi|rot\s+goi)?\s*(?:vuot\s+qua|vuot|lon\s+hon|cao\s+hon|>|>=)\s*(\d+(?:\.\d+)?)\s*(ms|%|s)?",
            norm_text,
        )
        if m_thresh:
            threshold = float(m_thresh.group(1))
            if m_thresh.group(2):
                unit = m_thresh.group(2)
            operator = ">"
        else:
            m_simple = re.search(r"(\d+(?:\.\d+)?)\s*(ms|%)", norm_text)
            if m_simple:
                threshold = float(m_simple.group(1))
                unit = m_simple.group(2)
                operator = ">"

        if threshold is not None:
            intent.explicit_parameters["threshold"] = threshold
            intent.explicit_parameters["threshold_unit"] = unit
            intent.explicit_parameters["operator"] = operator
            intent.explicit_parameters["metric"] = metric
            intent.assumptions.append(f"Ngưỡng SLA kích hoạt chuyển tuyến được trích xuất chính xác: {metric} {operator} {threshold}{unit}.")
        else:
            threshold = 60.0 if metric == "latency" else 1.5
            intent.explicit_parameters["threshold"] = threshold
            intent.explicit_parameters["threshold_unit"] = unit
            intent.explicit_parameters["operator"] = operator
            intent.explicit_parameters["metric"] = metric
            intent.assumptions.append(f"Áp dụng ngưỡng mặc định an toàn: {threshold}{unit}.")

        if change_type == "SLA_POLICY_RULE":
            intent.assumptions.append("Số chu kỳ vi phạm liên tiếp (violation_limit) mặc định là 2 chu kỳ (~6 giây) trước khi chuyển tuyến.")
            intent.assumptions.append("Đây là thay đổi chính sách SLA theo điều kiện; chỉ chuyển tuyến nếu đường WAN thực tế vượt ngưỡng.")
        else:
            intent.assumptions.append("Đây là yêu cầu chuyển tuyến tức thời có kiểm soát (kèm TTL và cơ chế phối hợp SDWANController).")

        target_goals = []
        if "on dinh" in norm_text or "stability" in norm_text:
            target_goals.append("STABILITY")
        if metric == "packet_loss" or any(w in norm_text for w in ["mat goi", "rot goi", "loss"]):
            target_goals.append("LOW_LOSS")
        if metric == "latency" or "LOW_LATENCY" not in target_goals and not target_goals:
            if metric == "latency":
                target_goals.append("LOW_LATENCY")
        intent.explicit_parameters["optimization_goals"] = target_goals

        intent.status = IntentStatus.VALID
        intent.confidence_score = 0.95
        return intent

    # ─────────────────────────────────────────────────────────
    # D. XỬ LÝ MƠ HỒ & TRÍCH XUẤT THỰC THỂ TỔNG QUÁT
    # ─────────────────────────────────────────────────────────
    def _handle_ambiguous(self, intent: StructuredIntent, norm_text: str) -> StructuredIntent:
        if len(norm_text.split()) < 3:
            intent.status = IntentStatus.NEEDS_INFORMATION
            intent.missing_information.append(
                "Câu lệnh quá ngắn. Xin vui lòng mô tả rõ thao tác cần thực hiện (ví dụ: 'Tạo VLAN...', 'Chặn VLAN...', 'Tối ưu SD-WAN...')."
            )
            intent.confidence_score = 0.1
            return intent

        intent.domain = IntentDomain.UNKNOWN
        intent.status = IntentStatus.NEEDS_INFORMATION
        intent.missing_information.append("Chưa xác định được miền mạng mục tiêu (VLAN, ACL hay SD-WAN).")
        intent.missing_information.append("Xin vui lòng chỉ rõ thao tác mong muốn (ví dụ: tạo VLAN, chặn kết nối, hoặc chỉnh chính sách SLA SD-WAN).")
        intent.confidence_score = 0.3
        return intent

    def _extract_isolation_targets(
        self, raw_text: str, norm_text: str, site: str = "hq"
    ) -> Tuple[List[str], List[Tuple[int, int]]]:
        """Trích xuất các phòng ban bị yêu cầu chặn/cô lập và tọa độ span tương ứng trên norm_text."""
        targets: List[str] = []
        spans: List[Tuple[int, int]] = []
        isolation_patterns = [
            r"(?:khong cho|khong cho phep|khong duoc|khong vao|ngan|chan|tach biet voi|cach ly voi)\s+"
            r"(?:truy cap|ket noi|vao|den)?\s*(?:vlan|phong|bo phan|mang)?\s*([a-z0-9\s&-]+?)(?:nhung|va|dong thoi|$|\.)",
            r"(?:chan|cach ly)\s+(?:vlan|phong|bo phan|mang)?\s*([a-z0-9\s&-]+?)(?:nhung|va|dong thoi|$|\.)",
        ]

        for pat in isolation_patterns:
            for m in re.finditer(pat, norm_text):
                chunk = m.group(1).strip()
                spans.append(m.span())
                matched_any = False
                for key, std_name in sorted(self.dept_map.items(), key=lambda x: len(x[0]), reverse=True):
                    if re.search(r"\b" + re.escape(key) + r"\b", chunk):
                        if std_name not in targets:
                            targets.append(std_name)
                        matched_any = True
                # Nếu không có trong từ điển viết tắt, thử đối chiếu với VLAN thực tế trong context_collector
                if not matched_any and chunk and chunk not in ("internet", "mang ngoai"):
                    matches = self.collector.find_vlans_by_name_or_dept(chunk, site=site)
                    for rec in matches:
                        if rec["name"] not in targets:
                            targets.append(rec["name"])

        return targets, spans

    def _extract_department_general(
        self,
        raw_text: str,
        norm_text: str,
        iso_spans: Optional[List[Tuple[int, int]]] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Trích xuất tên phòng ban tổng quát:
          1. Ưu tiên khớp cụm danh xưng rõ ràng trong raw_text (phòng X, bộ phận Y, ban Z, nhóm W)
             để hỗ trợ TÊN TÙY Ý có dấu / không dấu / nhiều từ / chưa tồn tại và bảo toàn chữ gốc.
          2. Kết hợp đối chiếu từ điển viết tắt (mkt, cntt, kt, hr, bgd...).
        """
        iso_spans = iso_spans or []

        def _in_iso_span(pos_start: int, pos_end: int) -> bool:
            return any(is_s <= pos_start and pos_end <= is_e for is_s, is_e in iso_spans)

        # Bước 1: Regex tổng quát trên raw_text cho cụm "(cho) phòng/bộ phận/ban/nhóm <Tên phòng ban>"
        dept_phrase_pat = (
            r"(?:cho|của|cua|thuộc|thuoc)?\s*"
            r"\b(phòng|phong|bộ\s*phận|bo\s*phan|ban|nhóm|nhom|đơn\s*vị|don\s*vi|trung\s*tâm|trung\s*tam|khu\s*vực|khu\s*vuc)\s+"
            r"(.+?)(?=\s+" + _BOUNDARY_WORDS + r"|\s*$|[,\.;\?\!\n])"
        )
        for m in re.finditer(dept_phrase_pat, raw_text, flags=re.IGNORECASE):
            # Ước lượng vị trí trên chuỗi bỏ dấu để tránh vùng cô lập
            pre_norm_len = len(normalize_text(raw_text[: m.start()]))
            seg_norm_len = len(normalize_text(m.group(0)))
            if _in_iso_span(pre_norm_len, pre_norm_len + seg_norm_len):
                continue

            prefix_raw = m.group(1).strip()
            core_raw = m.group(2).strip(" \t\r\n.,;:!?")
            core_norm = normalize_text(core_raw)
            if not core_norm or core_norm in _GENERIC_DEPT_STOPWORDS or core_norm.isdigit():
                continue

            # Nếu cụm kết thúc bằng cụm cô lập bị lọt, cắt sạch
            core_raw = re.split(
                r"\s+(?:không\s+(?:cho|được|vào|ra|internet|truy\s*cập|kết\s*nối)|khong\s+(?:cho|duoc|vao|ra|internet|truy\s*cap|ket\s*noi)|chặn|chan|với|voi|tại|tai|ở|o)\b",
                core_raw,
                flags=re.IGNORECASE,
            )[0].strip()
            if not core_raw or normalize_text(core_raw) in _GENERIC_DEPT_STOPWORDS:
                continue

            disp = _format_department_display(prefix_raw, core_raw)
            if disp:
                return disp, core_raw

        # Bước 2: Kiểm tra từ điển viết tắt / phòng ban chuẩn trên norm_text
        candidates = []
        for key in sorted(self.dept_map.keys(), key=lambda x: len(x), reverse=True):
            pattern = r"\b" + re.escape(key) + r"\b"
            for m in re.finditer(pattern, norm_text):
                start, end = m.span()
                if not _in_iso_span(start, end):
                    candidates.append((start, self.dept_map[key], key))

        if candidates:
            candidates.sort(key=lambda x: x[0])
            return candidates[0][1], candidates[0][2]

        # Bước 3: Fallback mẫu "cho <Tên đối tượng>" không có từ "phòng" (VD: "Tạo VLAN 140 cho QA-Team")
        m_cho = re.search(
            r"\b(?:cho|mạng|mang)\s+([A-Za-zÀ-ỹ0-9][A-Za-zÀ-ỹ0-9\s&_-]{1,40}?)(?=\s+" + _BOUNDARY_WORDS + r"|\s*$|[,\.;\?\!\n])",
            raw_text,
            flags=re.IGNORECASE,
        )
        if m_cho:
            core_raw = re.sub(r"^(?:cho|của|thuộc)\s+", "", m_cho.group(1).strip(), flags=re.IGNORECASE)
            core_norm = normalize_text(core_raw)
            if (
                core_norm
                and core_norm not in _GENERIC_DEPT_STOPWORDS
                and not re.match(r"^(?:vlan|branch|hq|chi\s+nhanh|port|switch|\d+)$", core_norm)
            ):
                return _format_department_display("", core_raw), core_raw

        return None, None

    def _extract_priority(self, norm_text: str) -> str:
        """Trích xuất mức độ ưu tiên."""
        if any(w in norm_text for w in ["khan cap", "critical", "voip", "cap bach"]):
            return "critical"
        elif any(w in norm_text for w in ["cao", "high", "quan trong", "lanh dao", "server"]):
            return "high"
        elif any(w in norm_text for w in ["thap", "low", "khach", "guest", "cctv"]):
            return "low"
        return "normal"
