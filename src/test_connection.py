"""
test_connection.py - Script kiểm tra kết nối từ Windows đến Ryu Controller

Script này sẽ:
1. Gọi API lấy danh sách Switch đang kết nối
2. Hiển thị thông tin chi tiết từng Switch (DPID, cổng, lưu lượng)
3. Hiển thị các Flow Rules đang có trên mỗi Switch

Chạy script: python test_connection.py
"""

import json
from ryu_client import (
    get_all_switches,
    get_switch_desc,
    get_port_stats,
    get_flow_rules,
)


def print_header(text):
    """In tiêu đề với đường kẻ cho dễ đọc"""
    print(f"\n{'=' * 60}")
    print(f"  {text}")
    print(f"{'=' * 60}")


def main():
    print_header("KIỂM TRA KẾT NỐI ĐẾN RYU CONTROLLER")

    # ── Bước 1: Lấy danh sách Switch ─────────────────────────
    try:
        switches = get_all_switches()
    except Exception as e:
        print(f"\n  ❌ THẤT BẠI! Không kết nối được đến Ryu!")
        print(f"     Lỗi: {e}")
        print(f"\n  Kiểm tra lại:")
        print(f"     1. Ryu đã chạy chưa? (ryu-manager ryu.app.ofctl_rest ...)")
        print(f"     2. Firewall Ubuntu đã mở port 8080 chưa?")
        print(f"     3. Tailscale đang hoạt động?")
        return

    print(f"\n  ✅ Kết nối thành công!")
    print(f"  📡 Tìm thấy {len(switches)} switch(es): {switches}")

    if not switches:
        print(f"\n  ⚠️  Không có switch nào kết nối.")
        print(f"     Kiểm tra OVS trong GNS3 đã bật và trỏ controller chưa.")
        return

    # ── Bước 2: Thông tin chi tiết từng Switch ────────────────
    for dpid in switches:
        print_header(f"SWITCH - DPID: {dpid}")

        # Mô tả
        desc = get_switch_desc(dpid)
        info = desc.get(str(dpid), {})
        print(f"\n  📋 Mô tả Switch:")
        print(f"     Phần mềm : {info.get('dp_desc', 'N/A')}")
        print(f"     Hãng SX  : {info.get('mfr_desc', 'N/A')}")
        print(f"     Phiên bản: {info.get('sw_desc', 'N/A')}")

        # Thống kê cổng
        ports = get_port_stats(dpid)
        print(f"\n  🔌 Thống kê các cổng:")
        print(f"     {'Port':<8} {'RX Packets':<15} {'TX Packets':<15} {'RX Bytes':<15} {'TX Bytes':<15}")
        print(f"     {'-'*68}")
        for port in ports:
            port_no = port.get("port_no", "?")
            # Bỏ qua cổng LOCAL (cổng nội bộ của OVS)
            if port_no == "LOCAL" or port_no == 4294967294:
                continue
            rx_pkts = port.get("rx_packets", 0)
            tx_pkts = port.get("tx_packets", 0)
            rx_bytes = port.get("rx_bytes", 0)
            tx_bytes = port.get("tx_bytes", 0)
            print(f"     {port_no:<8} {rx_pkts:<15} {tx_pkts:<15} {rx_bytes:<15} {tx_bytes:<15}")

        # Flow Rules
        flows = get_flow_rules(dpid)
        print(f"\n  📜 Flow Rules ({len(flows)} rules):")
        for i, flow in enumerate(flows, 1):
            priority = flow.get("priority", 0)
            match = flow.get("match", {})
            actions = flow.get("actions", [])
            pkt_count = flow.get("packet_count", 0)
            print(f"\n     Rule #{i}:")
            print(f"       Priority : {priority}")
            print(f"       Match    : {match if match else '(Mọi gói tin)'}")
            print(f"       Actions  : {actions}")
            print(f"       Packets  : {pkt_count}")

    print_header("KIỂM TRA HOÀN TẤT")
    print(f"\n  Tất cả {len(switches)} switch đang hoạt động bình thường.")
    print(f"  Bạn đã sẵn sàng để chạy script tự động hóa VLAN! 🚀\n")


if __name__ == "__main__":
    main()
