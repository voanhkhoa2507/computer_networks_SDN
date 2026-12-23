# Tự động hóa cấu hình VLAN và SD-WAN theo mô hình Intent sử dụng AI, Python và SDN

**Đồ án Tốt nghiệp — Khoa Công nghệ Thông tin, Đại học Tôn Đức Thắng (TDTU)**  
- **Tên tiếng Anh:** *AI-Assisted Intent-Based VLAN and SD-WAN Automation using Python and SDN*  
- **Giảng viên hướng dẫn:** ThS. Lê Viết Thanh  
- **Sinh viên thực hiện:** Võ Anh Khoa (`52300211`) & Đặng Ngọc Kim Khánh (`52300208`)

---

## 1. Giới thiệu hệ thống

Hệ thống cung cấp nền tảng quản trị mạng doanh nghiệp đa chi nhánh tích hợp **SDN (Ryu + OpenFlow 1.3)**, **SD-WAN (FRRouting + GRE Overlay)**, **Intent-Based Networking (IBN)** và **Học máy dự báo sớm nghẽn đường truyền WAN (Random Forest)** trên mô hình **3 Site (`HQ`, `Branch 1`, `Branch 2`)**, **7 Open vSwitch**, **4 Edge Router** và **4 đường hầm GRE Overlay**.

### Các tính năng chính
- **Topology & Sơ đồ mạng 3 Site:** Giám sát trực quan 7 OVS (`DPID 1–7`), 4 Edge Router, 4 đường hầm GRE kèm RTT/Loss/Throughput thời gian thực.
- **Tự động hóa SDN (VLAN & ACL):** Quản lý VLAN, cổng Access/Trunk và ma trận ACL liên VLAN tập trung qua YAML hoặc Web Dashboard, tự động đẩy OpenFlow 1.3 xuống OVS và đồng bộ sub-interface gateway trên FRR Router.
- **SD-WAN Đa chi nhánh & AAR theo SLA:** Tự động dựng GRE tunnel, phân phối bảng định tuyến hai chiều, chuyển mạch dự phòng BFD failover/recovery và điều phối tuyến nhận thức ứng dụng theo 4 mức SLA.
- **Intent Studio (IBN Pipeline 5 bước):** Hiểu câu lệnh nghiệp vụ tiếng Việt (VLAN, Access/Trunk, ACL, SLA, Steering) → chặn câu lệnh mơ hồ/xung đột/ngoài phạm vi → sinh đa phương án → tiền kiểm an toàn 5 tầng → xếp hạng đa tiêu chí MCDA → xem trước **Dry-Run Diff** → phê duyệt → thực thi Live → hậu kiểm 2 tầng (Control & Data Plane) → tự động **Rollback** khi lỗi.
- **AI Dự báo sớm nghẽn WAN:** Mô hình **Random Forest** (`congestion_model.pkl`, 12 đặc trưng, ngưỡng `0.40`, chân trời `15s`) phân biệt nghẽn hàng đợi thật với suy hao vật lý, tự sinh 2–3 phương án ứng cứu và hỗ trợ cổng an toàn 10 điều kiện (`CONDITIONAL_AUTONOMOUS`).
- **Runtime Config Drift Audit:** Phát hiện sai lệch cấu hình phát sinh lúc đang chạy (`OVS_FLOW_MISSING`, `TRUNK_VLAN_MISMATCH`, `ROUTER_SUBIF_MISSING`, `SDWAN_ROUTE_DRIFT`, `TELEMETRY_ANOMALY`) và hỗ trợ khôi phục tự động 1-click.
- **Multi-Site Inventory & Audit Log:** Tổng hợp tài nguyên động theo từng chi nhánh (Switch Port Manager, SD-WAN Uplinks) kèm nhật ký kiểm toán bất biến.

---

## 2. Cấu trúc thư mục

```text
.
├── configs/                               # Nguồn cấu hình tập trung (Source of Truth)
│   ├── vlan_config.yaml                   # Khai báo 7 OVS, Access/Trunk & VLAN
│   ├── vlan_meta.yaml                     # Mô tả VLAN, Subnet, Gateway, SLA
│   ├── security_policies.yaml             # Ma trận bảo mật ACL liên VLAN
│   └── sdwan_sites.yaml                   # Cấu hình 3 Site, Edge Router & GRE tunnel
├── data/                                  # Trạng thái runtime & nhật ký kiểm toán
│   ├── sdwan_status.json
│   ├── telemetry_state.json
│   ├── logs/change_log.json
│   └── decision/
├── ml_engine/                             # Mô hình ML dự báo nghẽn WAN
│   ├── saved_models/
│   │   ├── congestion_model.pkl           # Mô hình Random Forest production (sẵn sàng chạy)
│   │   └── model_metadata.json            # 12 đặc trưng & ngưỡng quyết định (0.40)
│   ├── datasets/processed/
│   │   └── real_wan_telemetry_clean.csv   # Bộ dữ liệu sạch (324 mẫu từ GNS3)
│   ├── train_congestion_real.py
│   ├── wan_telemetry_collector.py
│   └── wan_traffic_generator.py
├── src/                                   # Mã nguồn ứng dụng Python
│   ├── app.py                             # Web Dashboard & REST API (cổng 5005)
│   ├── routes_phase3.py                   # Blueprint Intent, Decision, Inventory & Drift
│   ├── controller.py                      # Bộ điều khiển SD-WAN (BFD, Failover, AAR/SLA)
│   ├── auto_vlan.py                       # Biên dịch YAML -> OpenFlow 1.3
│   ├── automation_service.py              # Dịch vụ điều phối thực thi dùng chung
│   ├── config.py                          # Cấu hình kết nối Ryu Controller
│   ├── ryu_client.py                      # Client giao tiếp Ryu REST API
│   ├── sdwan/                             # GRE Overlay, Route, Sub-if & Topology
│   ├── intent/                            # Intent Pipeline 5 bước
│   ├── decision/                          # Approval, Gateway, Verify, ML & Config Drift
│   ├── inventory/                         # Quản lý tài nguyên động đa chi nhánh
│   └── templates/                         # Giao diện Web (login.html, dashboard.html)
├── requirements.txt
└── README.md
```

---

## 3. Yêu cầu môi trường

- **Python:** `3.10` – `3.12`
- **Mô phỏng mạng:** GNS3 & GNS3 VM (`7` Open vSwitch, `4` FRRouting Edge Router, `2` ISP Router, các máy trạm VPCS)
- **SDN Controller:** Ryu Controller (`ryu.app.ofctl_rest`, OpenFlow 1.3 cổng `6653`, REST API cổng `8080`)

---

## 4. Hướng dẫn cài đặt & khởi chạy

### Bước 1: Cài đặt thư viện Python
```bash
pip install -r requirements.txt
```
> Mô hình `congestion_model.pkl` và `model_metadata.json` đã được đóng gói sẵn nên có thể chạy dự báo ngay sau khi cài thư viện.

### Bước 2: Khởi động GNS3 Lab & Ryu Controller
1. Mở project GNS3 và khởi động toàn bộ node (`7` OVS, `4` Edge Router, `2` ISP, VPCS).
2. Khởi chạy Ryu Controller:
   ```bash
   ryu-manager ryu.app.ofctl_rest
   ```
3. Kiểm tra địa chỉ IP của Ryu trong `src/config.py` và IP quản trị Edge Router trong `configs/sdwan_sites.yaml`.

### Bước 3: Khởi chạy Web Dashboard & Controller
```bash
cd src
python app.py
```

### Bước 4: Đăng nhập giao diện quản trị
- **URL:** `http://127.0.0.1:5005`
- **Tài khoản / Mật khẩu:** `admin` / `admin`

### (Tùy chọn) Huấn luyện lại mô hình Random Forest
```bash
python ml_engine/train_congestion_real.py
```
