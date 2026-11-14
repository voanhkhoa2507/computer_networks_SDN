"""
Tunnel Manager - Quản lý đường hầm GRE Overlay
================================================
Mô phỏng chức năng của vSmart trong việc ra lệnh cho vEdge
tự động thiết lập các đường hầm IPsec/GRE giữa các site.

Trong Cisco SD-WAN thực tế:
  vSmart gửi thông tin TLOC (Transport Location) cho các vEdge.
  Các vEdge tự đàm phán và dựng tunnel IPsec với nhau.

Trong đồ án này:
  Python Controller kết nối Telnet vào từng Edge Router,
  kiểm tra tunnel đã tồn tại chưa, nếu chưa thì gõ lệnh
  Linux 'ip tunnel add...' để tạo đường hầm GRE.
"""

import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import time
import logging

log = logging.getLogger("TunnelManager")


class TunnelManager:
    def __init__(self, timeout=5):
        self.timeout = timeout

    # ─────────────────────────────────────────────
    # HÀM PHỤ TRỢ: Gửi lệnh và chờ kết quả
    # ─────────────────────────────────────────────
    def _open_shell(self, mgmt_ip):
        """Mở kết nối Telnet và trả về đối tượng tn đã vào được shell"""
        tn = telnetlib.Telnet(mgmt_ip, 23, timeout=self.timeout)
        tn.write(b"\n")
        tn.read_until(b"# ", timeout=self.timeout)
        return tn

    def _run(self, tn, cmd, delay=0.4):
        """Gửi lệnh Linux và đọc kết quả"""
        tn.write(cmd.encode('ascii') + b"\n")
        time.sleep(delay)
        return tn.read_very_eager().decode('utf-8', errors='ignore')

    # ─────────────────────────────────────────────
    # KIỂM TRA TUNNEL ĐÃ TỒN TẠI CHƯA
    # ─────────────────────────────────────────────
    def _tunnel_exists(self, tn, tunnel_name):
        """
        Kiểm tra xem tunnel đã được tạo trên router chưa.
        Gõ 'ip link show <tên>' và đọc kết quả trả về.
        """
        out = self._run(tn, f"ip link show {tunnel_name}", delay=0.4)
        if "can't find device" in out.lower() or "does not exist" in out.lower() or "not found" in out.lower():
            return False
        # Nếu tồn tại, output Linux sẽ chứa format "tun-mpls:" hoặc "tun-mpls@" hoặc "mtu"
        return f"{tunnel_name}:" in out or f"{tunnel_name}@" in out or "mtu" in out.lower()

    # ─────────────────────────────────────────────
    # TẠO MỘT TUNNEL GRE
    # ─────────────────────────────────────────────
    def _create_tunnel(self, tn, tunnel_cfg):
        """
        Tạo đường hầm GRE trên Linux bằng lệnh 'ip tunnel add'.
        Các bước:
          1. Tạo tunnel (xác định local/remote WAN IP)
          2. Bật interface tunnel lên
          3. Gán Overlay IP cho tunnel
        """
        name = tunnel_cfg['name']
        local_wan = tunnel_cfg['local_wan_ip']
        remote_wan = tunnel_cfg['remote_wan_ip']
        overlay_ip = tunnel_cfg['overlay_ip']  # Dạng "10.100.1.1/30"

        log.info(f"    Đang tạo tunnel [{name}]: {local_wan} → {remote_wan} (overlay: {overlay_ip})")

        # Bước 1: Tạo GRE tunnel
        self._run(tn, f"ip tunnel add {name} mode gre remote {remote_wan} local {local_wan} ttl 255")

        # Bước 2: Bật interface tunnel
        self._run(tn, f"ip link set {name} up")

        # Bước 3: Gán Overlay IP
        self._run(tn, f"ip addr add {overlay_ip} dev {name}")

        # Xác nhận lại
        verify = self._run(tn, f"ip addr show {name}", delay=0.5)
        if overlay_ip.split('/')[0] in verify:
            log.info(f"    ✓ Tunnel [{name}] đã tạo thành công!")
            return True
        else:
            log.error(f"    ✗ Tunnel [{name}] tạo thất bại. Kết quả: {verify[:100]}")
            return False

    # ─────────────────────────────────────────────
    # XÓA MỘT TUNNEL GRE
    # ─────────────────────────────────────────────
    def _delete_tunnel(self, tn, tunnel_name):
        """Xóa tunnel GRE khỏi router (dùng khi đường WAN bị xóa khỏi YAML)"""
        log.info(f"    Đang xóa tunnel [{tunnel_name}]...")
        self._run(tn, f"ip link set {tunnel_name} down")
        self._run(tn, f"ip tunnel del {tunnel_name}")
        log.info(f"    ✓ Đã xóa tunnel [{tunnel_name}]")

    # ─────────────────────────────────────────────
    # THIẾT LẬP TẤT CẢ TUNNEL CHO MỘT EDGE ROUTER
    # ─────────────────────────────────────────────
    def setup_tunnels_for_edge(self, edge):
        """
        Đọc danh sách tunnel mong muốn từ cấu hình của một Edge,
        kiểm tra từng tunnel, tạo nếu chưa có.
        Trả về: dict {tunnel_name: True/False}
        """
        eid = edge['edge_id']
        mgmt_ip = edge['mgmt_ip']
        tunnels = edge.get('tunnels', [])

        if not tunnels:
            log.info(f"[{eid}] Không có tunnel nào được khai báo.")
            return {}

        results = {}
        log.info(f"[{eid}] Đang kiểm tra {len(tunnels)} tunnel(s)...")

        try:
            tn = self._open_shell(mgmt_ip)

            for tunnel_cfg in tunnels:
                tname = tunnel_cfg['name']

                if self._tunnel_exists(tn, tname):
                    log.info(f"  → Tunnel [{tname}] đã tồn tại, bỏ qua.")
                    results[tname] = True
                else:
                    log.info(f"  → Tunnel [{tname}] chưa có, đang tạo mới...")
                    ok = self._create_tunnel(tn, tunnel_cfg)
                    results[tname] = ok

            tn.close()

        except Exception as e:
            log.error(f"[{eid}] Lỗi kết nối tới {mgmt_ip}: {e}")
            for t in tunnels:
                results[t['name']] = False

        return results

    # ─────────────────────────────────────────────
    # THIẾT LẬP TẤT CẢ TUNNEL CHO TOÀN BỘ MẠNG
    # ─────────────────────────────────────────────
    def setup_all_tunnels(self, sites):
        """
        Duyệt toàn bộ site registry, thiết lập tunnel cho mọi Edge Router.
        Đây là hàm chính được gọi từ Controller khi khởi động.
        Trả về: True nếu tất cả tunnel OK, False nếu có lỗi.
        """
        log.info("=" * 50)
        log.info("THIẾT LẬP ĐƯỜNG HẦM GRE OVERLAY (Tunnel Setup)")
        log.info("=" * 50)

        all_ok = True

        for site_id, site_data in sites.items():
            log.info(f"\n[Site: {site_data['name']}]")

            for edge in site_data.get('edges', []):
                result = self.setup_tunnels_for_edge(edge)

                # Kiểm tra xem có tunnel nào thất bại không
                failed = [t for t, ok in result.items() if not ok]
                if failed:
                    log.warning(f"  ✗ Các tunnel thất bại: {failed}")
                    all_ok = False

        if all_ok:
            log.info("\n✓ Tất cả tunnel đã sẵn sàng!")
        else:
            log.warning("\n✗ Một số tunnel gặp sự cố, kiểm tra log ở trên.")

        return all_ok

    # ─────────────────────────────────────────────
    # LẤY TRẠNG THÁI TUNNEL (Dùng cho Dashboard)
    # ─────────────────────────────────────────────
    def get_tunnel_status(self, edge):
        """
        Lấy trạng thái hiện tại của tất cả tunnel trên một Edge Router.
        Trả về dict: {tunnel_name: {"state": "UP/DOWN", "overlay_ip": "..."}}
        """
        mgmt_ip = edge['mgmt_ip']
        tunnels = edge.get('tunnels', [])
        status = {}

        try:
            tn = self._open_shell(mgmt_ip)

            for tunnel_cfg in tunnels:
                tname = tunnel_cfg['name']
                out = self._run(tn, f"ip link show {tname}", delay=0.3)

                if "state UP" in out:
                    state = "UP"
                elif "state DOWN" in out or "state UNKNOWN" in out:
                    state = "DOWN"
                elif "does not exist" in out or tname not in out:
                    state = "NOT_CREATED"
                else:
                    state = "UNKNOWN"

                status[tname] = {
                    "state": state,
                    "overlay_ip": tunnel_cfg['overlay_ip'],
                    "color": tunnel_cfg.get('color', 'unknown')
                }

            tn.close()

        except Exception as e:
            log.error(f"Lỗi lấy trạng thái tunnel từ {mgmt_ip}: {e}")

        return status


if __name__ == "__main__":
    import yaml
    import os
    import sys

    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    if hasattr(sys.stderr, 'reconfigure'):
        sys.stderr.reconfigure(encoding='utf-8')

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s"
    )

    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.abspath(os.path.join(base_dir, "..", "..", "configs", "sdwan_sites.yaml"))

    print("\n" + "=" * 60)
    print("KIỂM TRA & THIẾT LẬP ĐƯỜNG HẦM GRE SD-WAN")
    print("=" * 60)

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        sites = data.get("sites", {})
    except Exception as e:
        print(f"[Lỗi] Không đọc được file cấu hình {config_path}: {e}")
        sys.exit(1)

    mgr = TunnelManager()
    success = mgr.setup_all_tunnels(sites)

    print("\n" + "-" * 60)
    print("TRẠNG THÁI CÁC ĐƯỜNG HẦM (TUNNEL STATUS):")
    print("-" * 60)
    for site_id, site in sites.items():
        for edge in site.get("edges", []):
            eid = edge["edge_id"]
            st = mgr.get_tunnel_status(edge)
            for tname, info in st.items():
                print(f"  [{eid}] {tname:10s} | IP: {info['overlay_ip']:16s} | State: {info['state']} | Color: {info['color']}")
    print("=" * 60 + "\n")
