import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import time
import os
import sys

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

class RouteDistributor:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def _send_cmd(self, tn, cmd, wait_for=b"# "):
        """Hàm phụ trợ để gửi lệnh và đợi kết quả"""
        tn.write(cmd.encode('ascii') + b"\n")
        time.sleep(0.3)
        return tn.read_until(wait_for, timeout=self.timeout).decode('utf-8', errors='ignore')

    def push_route(self, mgmt_ip, destination_subnet, next_hop_ip):
        """Bơm một static route vào mạng Overlay thông qua vtysh"""
        print(f"[RouteDistributor] Dang bom route {destination_subnet} qua {next_hop_ip} vao Router {mgmt_ip}...")
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=self.timeout)
            
            # Kích hoạt shell
            tn.write(b"\n")
            tn.read_until(b"# ", timeout=self.timeout)
            
            # Vào chế độ cấu hình của FRR
            self._send_cmd(tn, "vtysh")
            self._send_cmd(tn, "configure terminal")
            
            # Thực thi lệnh bơm route
            self._send_cmd(tn, f"ip route {destination_subnet} {next_hop_ip}")
            
            # Lưu lại cấu hình
            self._send_cmd(tn, "end")
            self._send_cmd(tn, "write")
            self._send_cmd(tn, "exit") # Thoát khỏi vtysh
            
            tn.close()
            print(f"  [+] Da bom route thanh cong!")
            return True
            
        except Exception as e:
            print(f"  [-] Loi khi day route vao {mgmt_ip}: {e}")
            return False
            
    def remove_route(self, mgmt_ip, destination_subnet, next_hop_ip):
        """Xóa một static route khi đường truyền có vấn đề"""
        print(f"[RouteDistributor] Dang xoa route {destination_subnet} qua {next_hop_ip} khoi Router {mgmt_ip}...")
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=self.timeout)
            tn.write(b"\n")
            tn.read_until(b"# ", timeout=self.timeout)
            
            self._send_cmd(tn, "vtysh")
            self._send_cmd(tn, "configure terminal")
            
            # Thêm chữ 'no' để xóa route
            self._send_cmd(tn, f"no ip route {destination_subnet} {next_hop_ip}")
            
            self._send_cmd(tn, "end")
            self._send_cmd(tn, "write")
            self._send_cmd(tn, "exit")
            
            tn.close()
            print(f"  [+] Da xoa route thanh cong!")
            return True
            
        except Exception as e:
            print(f"  [-] Loi khi xoa route: {e}")
            return False

    def batch_update_routes(self, mgmt_ip, route_ops):
        """
        Thuc thi nhieu thao tac route trong 1 phien Telnet duy nhat (cuc nhanh).
        route_ops: danh sach tuple (action, subnet, next_hop), vi du:
          [('del', '10.0.10.0/24', '10.100.1.1'), ('add', '10.0.10.0/24', '10.100.2.1'), ...]
        """
        if not route_ops:
            return True
        print(f"[RouteDistributor] Cap nhat hang loat {len(route_ops)} route tren Router {mgmt_ip}...")
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=self.timeout)
            tn.write(b"\r\n")
            time.sleep(0.3)
            tn.read_very_eager()

            tn.write(b"vtysh\r\nconfigure terminal\r\n")
            time.sleep(0.3)

            for op, subnet, next_hop in route_ops:
                if op == 'del':
                    tn.write(f"no ip route {subnet} {next_hop}\r\n".encode('ascii'))
                elif op == 'add':
                    # Xoa tat ca nexthop cu truoc khi add de tranh hien tuong ECMP Multipath
                    if mgmt_ip == "172.16.1.144":  # HQ-Edge-1
                        tn.write(f"no ip route {subnet} 10.100.1.2\r\n".encode('ascii'))
                        tn.write(f"no ip route {subnet} 10.255.1.2\r\n".encode('ascii'))
                    elif mgmt_ip == "172.16.1.145":  # BR-Edge
                        tn.write(f"no ip route {subnet} 10.100.1.1\r\n".encode('ascii'))
                        tn.write(f"no ip route {subnet} 10.100.2.1\r\n".encode('ascii'))
                    tn.write(f"ip route {subnet} {next_hop}\r\n".encode('ascii'))

            tn.write(b"end\r\nwrite\r\nexit\r\n")
            time.sleep(0.8)
            tn.close()
            print(f"  [+] Da cap nhat hang loat {len(route_ops)} routes thanh cong chi trong 1 giay!")
            return True
        except Exception as e:
            print(f"  [-] Loi cap nhat hang loat tren {mgmt_ip}: {e}")
            return False

# Cấp quyền import thư mục bằng cách tạo file __init__.py trống
with open(os.path.join(os.path.dirname(__file__), '__init__.py'), 'w') as f:
    pass
