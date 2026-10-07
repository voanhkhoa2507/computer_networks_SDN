"""
ryu_client.py - Module giao tiếp với Ryu Controller qua REST API

Module này cung cấp các hàm tiện ích để:
- Truy vấn danh sách Switch (OVS) đang kết nối
- Xem thông tin cổng (Port Stats)
- Xem bảng luồng (Flow Table)
- Thêm / Xóa Flow Rules

Tất cả giao tiếp qua HTTP REST API của Ryu (app: ofctl_rest, port 8080)
"""

import requests
import json
from config import RYU_API_URL


# ============================================================
# 1. TRUY VẤN THÔNG TIN SWITCH
# ============================================================

def get_all_switches():
    """Lấy danh sách DPID của tất cả switch đang kết nối với Ryu.
    
    DPID (Datapath ID) là mã định danh duy nhất của mỗi OVS switch,
    giống như số CMND của switch vậy.
    
    Returns:
        list: Danh sách các DPID (dạng số nguyên). Ví dụ: [1, 2]
    """
    resp = requests.get(f"{RYU_API_URL}/stats/switches")
    resp.raise_for_status()
    return resp.json()


def get_switch_desc(dpid):
    """Lấy thông tin mô tả chi tiết của một switch.
    
    Args:
        dpid: Datapath ID của switch (số nguyên)
    
    Returns:
        dict: Thông tin như tên phần mềm, phiên bản, nhà sản xuất...
    """
    resp = requests.get(f"{RYU_API_URL}/stats/desc/{dpid}")
    resp.raise_for_status()
    return resp.json()


# ============================================================
# 2. TRUY VẤN THÔNG TIN CỔNG (PORT)
# ============================================================

def get_port_stats(dpid):
    """Lấy thống kê lưu lượng trên tất cả các cổng của một switch.
    
    Thông tin bao gồm: số gói tin gửi/nhận (TX/RX), số byte,
    số lỗi, số gói tin bị drop...
    
    Args:
        dpid: Datapath ID của switch
    
    Returns:
        list: Danh sách các port với thống kê lưu lượng
    """
    resp = requests.get(f"{RYU_API_URL}/stats/port/{dpid}")
    resp.raise_for_status()
    return resp.json().get(str(dpid), [])


# ============================================================
# 3. TRUY VẤN BẢNG LUỒNG (FLOW TABLE)
# ============================================================

def get_flow_rules(dpid):
    """Lấy tất cả Flow Rules hiện có trên một switch.
    
    Flow Rule là "luật lệ" mà Controller đã cài đặt xuống switch.
    Mỗi rule gồm:
    - match: điều kiện khớp (VD: gói tin từ cổng 1, VLAN 10)
    - actions: hành động (VD: chuyển tiếp ra cổng 2, gắn tag VLAN)
    - priority: độ ưu tiên (số cao hơn được xét trước)
    
    Args:
        dpid: Datapath ID của switch
    
    Returns:
        list: Danh sách các flow rules
    """
    resp = requests.get(f"{RYU_API_URL}/stats/flow/{dpid}")
    resp.raise_for_status()
    return resp.json().get(str(dpid), [])


# ============================================================
# 4. THÊM / XÓA FLOW RULES
# ============================================================

def add_flow_rule(dpid, priority, match, actions, table_id=0):
    """Thêm một Flow Rule vào switch.
    
    Đây là hàm CỐT LÕI của toàn bộ hệ thống tự động hóa.
    Khi bạn gọi hàm này, Ryu sẽ gửi lệnh OpenFlow xuống switch
    để cài đặt rule mới vào Flow Table.
    
    Args:
        dpid: Datapath ID của switch đích
        priority: Độ ưu tiên (0-65535, cao hơn = ưu tiên hơn)
        match: Dict điều kiện khớp. Ví dụ:
               {"in_port": 1}  →  khớp gói tin từ cổng 1
               {"dl_vlan": 10} →  khớp gói tin có VLAN tag 10
               {"in_port": 1, "dl_dst": "ff:ff:ff:ff:ff:ff"} → cổng 1, broadcast
        actions: List hành động. Ví dụ:
               [{"type": "OUTPUT", "port": 2}]  →  đẩy ra cổng 2
               [{"type": "PUSH_VLAN", "ethertype": 33024},
                {"type": "SET_FIELD", "field": "vlan_vid", "value": 4106}]
                →  gắn tag VLAN 10 (4096 + 10 = 4106)
        table_id: Bảng luồng (mặc định = 0)
    
    Returns:
        int: HTTP status code (200 = thành công)
    """
    flow_entry = {
        "dpid": dpid,
        "table_id": table_id,
        "priority": priority,
        "match": match,
        "actions": actions,
    }
    resp = requests.post(
        f"{RYU_API_URL}/stats/flowentry/add",
        json=flow_entry
    )
    return resp.status_code


def delete_flow_rule(dpid, match=None, priority=None):
    """Xóa Flow Rule khớp với điều kiện trên switch.
    
    Args:
        dpid: Datapath ID
        match: Điều kiện khớp của rule cần xóa (None = xóa tất cả)
        priority: Độ ưu tiên của rule cần xóa
    
    Returns:
        int: HTTP status code
    """
    flow_entry = {"dpid": dpid}
    if match:
        flow_entry["match"] = match
    if priority is not None:
        flow_entry["priority"] = priority

    resp = requests.post(
        f"{RYU_API_URL}/stats/flowentry/delete",
        json=flow_entry
    )
    return resp.status_code


def clear_all_flows(dpid):
    """Xóa TOÀN BỘ Flow Rules trên switch (reset về trạng thái trống).
    
    Args:
        dpid: Datapath ID
    
    Returns:
        int: HTTP status code
    """
    resp = requests.delete(f"{RYU_API_URL}/stats/flowentry/clear/{dpid}")
    return resp.status_code
