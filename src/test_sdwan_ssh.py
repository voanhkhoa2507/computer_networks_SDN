import yaml
import telnetlib
import os
import time

def load_sites(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)

def test_connection(ip, hostname):
    print(f"\n[*] Đang thử kết nối trực tiếp tới {hostname} ({ip})...")
    try:
        # Mở kết nối
        tn = telnetlib.Telnet(ip, 23, timeout=5)
        
        # Vì telnetd -l /bin/sh bỏ qua đăng nhập, ta chỉ cần gõ Enter để mồi shell
        tn.write(b"\n")
        
        # Đợi hiện ra dấu nhắc lệnh #
        tn.read_until(b"# ", timeout=3)
        print(f"  [+] Chui vào shell thành công: {hostname}!")
        
        # Test gửi lệnh lấy hostname
        tn.write(b"hostname\n")
        time.sleep(0.5)
        out = tn.read_very_eager().decode('utf-8', errors='ignore')
        
        lines = out.split('\n')
        clean_hostname = lines[1].strip() if len(lines) > 1 else out.strip()
        print(f"  [+] Hostname thực tế: {clean_hostname}")
        
        # Test chạy lệnh show route trong vtysh
        tn.write(b"vtysh -c 'show ip route'\n")
        time.sleep(1)
        route_out = tn.read_very_eager().decode('utf-8', errors='ignore')
        
        # Lọc kết quả để in ra màn hình
        route_preview = route_out[:250] + "..." if len(route_out) > 250 else route_out
        print(f"  [+] Bảng định tuyến (trích xuất):\n{route_preview}\n")
        
        tn.close()
        return True
    except Exception as e:
        print(f"  [-] Kết nối thất bại: {str(e)}")
        return False

if __name__ == "__main__":
    config_path = os.path.join(os.path.dirname(__file__), "..", "configs", "sdwan_sites.yaml")
    
    try:
        data = load_sites(config_path)
        print("Đã load cấu hình sdwan_sites.yaml thành công!")
        
        for site_id, site_data in data['sites'].items():
            for edge in site_data['edges']:
                test_connection(edge['mgmt_ip'], edge['edge_id'])
                
    except Exception as e:
        print(f"Lỗi: {e}")
