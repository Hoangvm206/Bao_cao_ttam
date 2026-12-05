# Báo cáo Cải tiến & Đánh giá Kỹ thuật Plugin `otsd-graph`


## Tổng quan đối chiếu 5 phần & các điểm đã hoàn thiện

| Phần | Hạng mục trọng tâm | Bổ sung & sửa lỗi sau phản biện | Tệp liên quan |
| :-: | :--- | :--- | :--- |
| **1** | **JSON Schema** | Dùng **Ajv** validate thật `config.json` (+4 test âm tính), bật `additionalProperties: false` toàn bộ object, thêm regex strict IPv4/CIDR/`agentId`, ghi rõ đã đối chiếu mapping thật trên `.25` | [config.schema.json], [loader.test.ts]|
| **2** | **Purdue Network Model** | Giải thích lý do thiết kế OTSD=L4 & OTSA=L3.5; chuẩn hóa thuật ngữ (ISA-95 dựa trên Purdue/PERA, L3.5 IDMZ là quy ước ngành, tham chiếu IEC 62443); nêu rõ đơn giản hóa đồ thị, giả định `1 zone = 1 tầng`, cách xử lý IP lạ & lưu ý dữ liệu mô phỏng | [constants.ts], [transform.ts]|
| **3** | **Giao diện đồ thị** | Chụp ảnh thật trước/sau trên Chrome kèm đo số cặp node chồng & số cạnh cắt nhau; thêm thông báo + nút **Hoàn tác** khi tự bật `includeLan`; ghi rõ quy tắc sắp xếp cố định & lưu ý màn hình cảm ứng | [graph-canvas.tsx], [graph-app.tsx] |
| **4** | **Webhook & Stress-test** | Đo lặp **5 lần (`mean ± stddev`)** cả `mixed` & `unique`; đo thật **Chrome Long Tasks = 0**, DOM batches, JS heap; làm rõ ring buffer 100 là replay buffer; phân tích nút thắt `wazuh-integratord`; bật **verify TLS mặc định** + **rate limit 429** | [alerts.ts], [custom-otsd-graph.py], [stress-test-alerts.js] |
| **5** | **Disconnect Evaluation** | Đối chiếu chuẩn Wazuh 4.14 (`agents_disconnection_time` 15m, `agents_disconnection_alert_time` 0s); tách rõ độ trễ mô phỏng cục bộ (đo 5 lần lấy **trung vị**) vs timeline đầu-cuối VM thật; hỗ trợ Rule `504`/`503`/`506` + **debounce 3s** | [wazuh_client.ts], [eval-disconnect.js]|

---

## Phần 1 — Chuẩn hóa JSON Schema & Validate bằng Ajv

### 1.1. Ràng buộc chặt trong [config.schema.json])
- Khai báo `"$schema": "http://json-schema.org/draft-07/schema#"`, cho phép key `` `$schema` `` ở gốc và đặt `"additionalProperties": false` trên root cùng toàn bộ các object cấu trúc cố định (`otsd`, `zones[]`, `otsaNodes[]`, `tiers[]`, `tiers[].scope`, `natRules[]`, `natEndpoint`, `defaults`, `edgeSeverityRules`, `alerts`, `stateIndices`, `indices.*`, `profiles[]`, `profiles[].match`).
- `purdueLevel` dùng `"enum": [0, 1, 2, 3, 3.5, 4, 5]`.
- Ràng buộc định dạng chặt chẽ qua regex:
  - `definitions.ipv4`: kiểm tra từng octet đúng dải `0..255`.
  - `definitions.cidr`: IPv4 + prefix `/0..32`.
  - `definitions.agentId`: `"^\\d{3,}$"` (chuỗi số ≥ 3 chữ số, ví dụ `"000"`, `"044"`).
- **Quy tắc nghiệp vụ bổ sung bằng code tại [loader.ts]:** Vì JSON Schema Draft-07 không diễn tả tự nhiên các ràng buộc liên phần tử, `validateGraphConfig()` kiểm tra thêm: (1) cấm ghép cặp `wazuh-archives-*` và `wazuh-alerts-*` giữa các tầng (`isArchivesAlertsPair`) để chống đếm trùng; (2) cấm hai OTSA có `lanCidrs` chồng lấn (`cidrsOverlap`); (3) kiểm tra tên `otsa` trong `natRules` phải tồn tại trong `otsaNodes`.

### 1.2. Kết quả kiểm thử validate thật bằng Ajv ([loader.test.ts])
Test đơn vị dùng thư viện **Ajv** (`/home/node/kbn/node_modules/ajv`) biên dịch trực tiếp `config.schema.json` và chạy kiểm chứng:
- `validate(config.json)` trả về **`true`** (0 lỗi).
- **4 kịch bản âm tính đều bị Ajv từ chối (`false`)**: (1) thêm key lạ `unexpectedKey` tại root (`additionalProperties: false`); (2) IP sai dải `'999.1.1.1'`; (3) `purdueLevel: 6` ngoài enum; (4) `agentId: 'abc'` sai pattern `^\d{3,}$`.

### 1.3. Đối chiếu tên trường với dữ liệu thực tế trên máy lab `10.30.20.25`
Các trường `indices` và `stateIndices` trong `config.json` đã được đối chiếu trực tiếp (chỉ-đọc) trên index thật của cụm Wazuh `4.14.9` tại `10.30.20.25`:
- Index `wazuh-archives-4.x-*` (`8.076.881` docs) và `wazuh-alerts-4.x-*` (`3.812` docs): log tường lửa `pf` / `sshd` sử dụng `data.srcip`, `data.dstip`, `data.dstport`, `data.protocol`, `data.action`, `data.dstuser`, `rule.level`, cùng `data.interface` (`vmx0`, `vtnet0`, `vtnet1`, `lo0`, `wg0`) và `data.direction` (`in`/`out`); log IDS Suricata sử dụng `data.src_ip`, `data.dest_ip`, `data.dest_port`, `data.proto`, `data.alert.severity`, `data.in_iface`.
- Định danh nguồn đẩy log nằm ở `agent.id`, `agent.name`, `agent.ip`.

---

## Phần 2 — Phân tầng theo mô hình Purdue (Purdue Network Model)

### 2.1. Chuẩn hóa thuật ngữ & cơ sở thiết kế tầng (`OTSD = L4`, `OTSA = L3.5`)
- **Thuật ngữ chuẩn:** Tiêu chuẩn công nghiệp **ISA-95 (IEC 62264)** xây dựng phân cấp chức năng dựa trên **mô hình tham chiếu Purdue (PERA)**. Trong kiến trúc ISA-95 gốc có các mức `Level 0..4`; riêng mức **Level 3.5 (Industrial DMZ — vùng đệm OT/IT)** là **quy ước thực hành phổ biến của ngành an ninh OT** nhằm cô lập luồng dữ liệu giữa mạng doanh nghiệp và mạng điều khiển. Cách phân chia này bổ trợ trực tiếp cho **IEC 62443** (*Zones & Conduits* — chia phân khu bảo mật theo vùng `zones` và đường truyền có kiểm soát `conduits` qua firewall/NAT).
- **Lý do thiết kế gán `OTSD = L4`, `OTSA = L3.5`:**
  1. **OTSD (`10.30.20.25`) là máy chủ quản trị/giám sát tập trung (SIEM/Wazuh Manager)** đặt ở trung tâm điều hành mạng quản trị IT/Doanh nghiệp, không tham gia trực tiếp điều khiển thiết bị hiện trường nên phù hợp đặt ở **Level 4**.
  2. **Các OTSA (`otsa-sa01..sa04`) là tường lửa biên OPNsense** đứng chặn giữa OTSD/mạng ngoài với từng phân xưởng OT phía sau (kiêm định tuyến, IDS Suricata và dịch địa chỉ NAT), đóng đúng vai trò vùng đệm kiểm soát kết nối (**Level 3.5 — IDMZ**).
- **Giả định `1 zone (CIDR) = 1 tầng Purdue`:** Trong phiên bản hiện tại, `purdueLevel` của thiết bị nội bộ được suy từ dải mạng (`zones[].cidr`) mà nó thuộc về (ví dụ `192.168.56.0/24 → L1`, `192.168.20.0/24 → L2`, `10.40.50.0/24 → L3`). Nếu thực tế một subnet bị dùng lẫn cả PLC và trạm HMI/PC, tất cả node trong subnet đó sẽ mang chung bậc Purdue đã gán cho zone — cần tách VLAN/subnet theo đúng vai trò để phản ánh chính xác.
- **Xử lý node chưa xác định tầng (IP lạ / IP ngoài Internet / User):** Các IP không khớp `otsd`, `otsaNodes` hay bất kỳ dải `zones` nào (ví dụ `8.8.8.8`) giữ `purdueLevel = null` (hiển thị *"Chưa gán tầng / Bên ngoài"* trong chi tiết); khi bật bố cục phân tầng Purdue (`runPurdueLayout`), hệ thống xếp các IP ngoài/chưa rõ tầng ở dải trên cùng (`External / Unknown`, `y = 180` cùng hàng quản trị/ngoài) và `user` ở dải `Operators` (`y = 0`), tách biệt hoàn toàn với các tầng OT bên dưới.

### 2.2. Đơn giản hóa luồng trên đồ thị triển khai thực tế
```mermaid
flowchart TD
    L4["L4 Enterprise/Quản trị: OTSD (10.30.20.25) & IP Ngoài (External/Unknown)"] -->|"Tầng lõi (L3.5 ↔ L4): SSH, HTTP, Wazuh"| L35["L3.5 IDMZ Firewall: OTSA (otsa-sa01..sa04)"]
    L35 -.->|"Đơn giản hóa triển khai: OTSA làm Gateway/NAT trực tiếp tới subnet sau nó"| L3["L3 OT Operations: Máy chủ nội bộ (10.40.50.0/24)"]
    L35 -.->|"Tách nhánh LAN theo từng OTSA (IEC 62443 Zone/Conduit)"| L2["L2 Supervisory: Trạm vận hành HMI (192.168.20.0/24)"]
    L35 -.->|"NAT Port-Forward / Giám sát biên tới PLC"| L1["L1 Basic Control: PLC / Gateway (192.168.56.0/24, 192.168.10.0/24)"]
```

> [!IMPORTANT]
> Trong Purdue lý thuyết, luồng nghiệp vụ đi tuần tự qua từng tầng liền kề (`L4 ↔ L3.5 ↔ L3 ↔ L2 ↔ L1`). Việc đồ thị hiện vẽ cạnh từ **L3.5 (OTSA)** nối thẳng tới các subnet **L1 / L2 / L3** là **sự đơn giản hóa mô hình hóa kết nối mạng vật lý** tại bài toán OTSD–OTSA: từng con OTSA vừa là firewall biên kiêm router/NAT phục vụ trực tiếp các phân khu nội bộ gắn sau cổng LAN của nó.
>
> Cặp lưu lượng `192.168.56.10 → 192.168.56.40` trong [seed-dev-data.js]có chứa `web`, `smb`, `dns` bên cạnh `modbus`, `ssh` chỉ là **dữ liệu mô phỏng tổng hợp để kiểm thử giao diện đa giao thức** (thực tế dải L1 OT thường hạn chế tối đa các giao thức IT như SMB/HTTP).

---

## Phần 3 — Cải tiến giao diện đồ thị & bằng chứng trực quan

### 3.1. Cải tiến hiển thị đa giao thức, bung LAN & thao tác 1 cú bấm
- **Sắp xếp cố định & rút gọn nhãn cạnh (`formatEdgeLabel`):** Các dịch vụ trên cạnh luôn được loại trùng và sắp xếp tất định theo 2 khóa: nhóm ưu tiên OT/bảo mật (`modbus → s7 → ssh → rdp → smb → vnc`) đứng trước, các giao thức còn lại giữ thứ tự bảng chữ cái cố định (`localeCompare`) để nhãn cạnh **không bao giờ nhảy đổi thứ tự** mỗi lần làm mới. Khi có `> 2` giao thức, cạnh chỉ hiện 2 giao thức đầu + `, +N` (cắt ellipsis quá `145px`); toàn bộ danh sách đầy đủ nằm trong **Tooltip** và các chip `EuiBadge` ở bảng **Chi tiết kết nối**.
- **Lưu ý thiết bị cảm ứng:** Tooltip chỉ kích hoạt khi rê chuột (`mouseover`) trên desktop; trên màn hình cảm ứng/tablet, người vận hành chỉ cần **chạm vào node hoặc cạnh** để xem toàn bộ thông tin đầy đủ trong bảng **Selection info** bên phải và 4 tab bên dưới.
- **Thông báo + Hoàn tác khi tự bật `includeLan`:** Khi bấm chip giao thức trên một thiết bị nội bộ sau OTSA (lúc đang tắt *Mở sẵn mạng LAN*), `GraphApp` tự bật `includeLan` để giữ trọn ngữ cảnh đường đi qua OTSA, đồng thời hiện thanh thông báo phía trên đồ thị: *"Đã tự bật hiển thị mạng LAN để xem đầy đủ kết nối của …"* kèm nút **`Hoàn tác`** (khôi phục bộ lọc trước đó chỉ bằng 1 bấm — đã kiểm chứng chạy thực tế trên Chrome).

### 3.2. Bằng chứng trước/sau & chỉ số đo

Đã đo trực tiếp qua `window.__otsdGraphMetrics` trong **Google Chrome Headless (`1440×900`)** trên cùng bộ dữ liệu `10.30.20.35` (`otsa-sa01`):

| Trạng thái đồ thị | Số node lá hiển thị | Số cạnh | Cặp node chồng lấn (`overlappingNodePairs`) | Số giao cắt cạnh (`edgeCrossings`) |
| :--- | :---: | :---: | :---: | :---: |
| **Trước bung LAN (`fcose` — Tầng lõi)** | `11` | `11` | **`0`** | **`0`** |
| **Sau bung LAN — Bố cục Tự do (`fcose`)** | `12` | `13` | **`0`** | **`4`** |
| **Sau bung LAN — Bố cục Phân tầng Purdue (`L4 → L1`)** | `12` | `13` | **`0`** | **`3`** *(giảm `25%`)* |


---

## Phần 4 — Tích hợp `ossec.conf`, Bảo mật Webhook & Đánh giá bão 1.000 cảnh báo

### 4.1. Kiến trúc tiếp nhận, chống nghẽn & phạm vi bài đo
- **Cảnh báo về nút thắt trên Wazuh Manager (`wazuh-integratord`):** Theo kiến trúc chuẩn của Wazuh 4.14, daemon `wazuh-integratord` **khởi tạo 1 tiến trình hệ điều hành riêng cho mỗi cảnh báo khớp bộ lọc** khi gọi script custom `/var/ossec/integrations/custom-otsd-graph`. Vì vậy nút thắt thật ngoài thực tế khi có bão hàng nghìn alert/giây nằm ở tầng spawn process của `wazuh-integratord` trên máy chủ Wazuh Manager, không phải ở tầng Node.js Webhook.
  - **Cách giảm tải tại nguồn trong [ossec.conf.snippet.xml]:** Lọc chặt ngay trong `<integration>` bằng `<level>7</level>` (hoặc `<level>10</level>`) kết hợp `<rule_id>` cho các rule đặc biệt cần theo dõi ở level 3 như `503,504,506`; với hệ thống EPS rất lớn, cân nhắc chuyển sang Filebeat hoặc hàng đợi cục bộ thay cho script theo từng alert.
  - **Phạm vi bài đo:** Script [stress-test-alerts.js] POST trực tiếp vào `/api/otsd_graph/alerts/webhook` để **đo giới hạn chịu tải và cơ chế chống nghẽn của tầng Webhook → `AlertBus` SSE → React UI**, tách biệt khỏi chi phí spawn Python của `wazuh-integratord`.
- **Khóa dedup & làm rõ vai trò Ring Buffer 100:**
  - `AlertBus` gộp trùng trong cửa sổ `15 giây` theo khóa 6 trường **`(ruleId, srcIp, dstIp, user, agentName, severity)`** và giữ bộ đếm **`xN`** trực tiếp trên thẻ cảnh báo (`occurrenceCount`) để kỹ sư không bị che mất dấu hiệu tấn công kéo dài.
  - **Lưu ý về `maxBufferSize = 100`:** Bộ đệm vòng 100 phần tử trong RAM **chỉ dùng để phát lại danh sách gần nhất (`snapshot` / `/alerts/recent`) cho các tab trình duyệt mới mở**; trong khi **100% cảnh báo hợp lệ (`1.000/1.000` ở kịch bản `unique`) đều được đẩy đủ qua luồng SSE** tới các tab đang mở và được lưu trữ đầy đủ dài hạn trên OpenSearch (`wazuh-alerts-4.x-*`), không bị mất dữ liệu.
- **Đánh đổi của Cooldown 5 giây:** Khi bật công tắc *Tự mở đồ thị khi có cảnh báo Cao / Nghiêm trọng*, giao diện giãn cách tối thiểu `5 giây` giữa 2 lần đổi tâm đồ thị; do đó trong cơn bão cảnh báo đa nguồn, đồ thị tự động có thể trễ tối đa `5 giây` so với sự kiện mới nhất để đổi lại việc không làm treo Cytoscape canvas.

### 4.2. Các lớp bảo mật Webhook đã áp dụng

| Biện pháp bảo mật | Trạng thái & triển khai |
| :--- | :--- |
| **Xác thực bí mật hằng số thời gian** | So sánh `X-OTSD-Webhook-Secret` bằng `crypto.timingSafeEqual` ([alerts.ts] |
| **Xác thực chứng chỉ TLS mặc định** | [custom-otsd-graph.py] đặt **bật verify TLS mặc định** (`OTSD_WEBHOOK_INSECURE=0`), hỗ trợ `OTSD_WEBHOOK_CA_BUNDLE` cho Private CA; chạy kiểm chứng từ chối self-signed cert (exit 4 `CERTIFICATE_VERIFY_FAILED`) khi không bật flag lab |
| **Giới hạn tốc độ (Rate Limiting)** | `WebhookRateLimiter` cửa sổ trượt 60s (`alerts.webhookRateLimitPerMin`, mặc định `12.000 req/phút` — trả **HTTP 429** nếu vượt ngưỡng) |
| **Bảo vệ secret** | Hỗ trợ đọc từ biến môi trường `OTSD_GRAPH_WEBHOOK_SECRET`, không ghi secret vào log phản hồi hay chuỗi log ứng dụng; hướng dẫn không commit secret thật trong [README.md] |

### 4.3. Kết quả đo Server (lặp 5 lần có warm-up, `N = 1.000`, `concurrency = 20`)

| Chỉ số đo (`mean ± stddev`) | Kịch bản `mixed` (25 mẫu lặp lại) | Kịch bản `unique` (1.000 cảnh báo khác nhau) |
| :--- | :--- | :--- |
| **Thành công / Tổng lỗi (5 lần)** | **`5.000 / 5.000`** (`0` lỗi) | **`5.000 / 5.000`** (`0` lỗi) |
| **Thời gian hoàn thành 1.000 req** | **`1.152,04 ± 93,07 ms`** | **`1.110,42 ± 70,30 ms`** |
| **Thông lượng (`throughput`)** | **`873,40 ± 66,54 req/s`** | **`904,04 ± 55,27 req/s`** |
| **Độ trễ HTTP (`avg` / `p50`)** | `22,64 ± 1,94 ms` / `20,09 ± 2,00 ms` | `21,77 ± 1,46 ms` / `19,64 ± 1,74 ms` |
| **Độ trễ HTTP (`p95` / `p99`)** | `32,27 ± 3,24 ms` / `99,75 ± 8,53 ms` | `32,06 ± 1,73 ms` / `84,47 ± 13,64 ms` |
| **Số frame SSE đẩy ra (`150 ms` batch)** | **`8,20 ± 0,40` frame** | **`21,00 ± 0,00` frame** (`1 alert` + `20 alert_batch`) |
| **Gộp trùng / Replay buffer / Dropped** | `975` gộp trùng / giữ `25` / **`0` dropped** | `0` gộp trùng (`100%` qua SSE) / replay giữ `100` / **`0` dropped** |

> *(Ghi chú: Ở phép chạy lặp có warm-up 200 request trước, thông lượng giữa `mixed` ~873 req/s và `unique` ~904 req/s nằm trong cùng sai số chuẩn 1σ, khắc phục nhiễu cold-start của lượt chạy đơn trước đây.)*

### 4.4. Kết quả đo trực tiếp trên trình duyệt Google Chrome khi hứng bão 1.000 cảnh báo

Đo thực tế trên **Google Chrome Headless (`1440×900`)** đang mở **Live Alerts Flyout** kết nối SSE trong suốt quá trình script bắn 1.000 cảnh báo (`mixed`, `concurrency = 20`):

| Chỉ số trình duyệt (Chrome CDP) | Giá trị đo thực tế | Ý nghĩa |
| :--- | :--- | :--- |
| **Số Long Tasks (`> 50 ms`, `PerformanceObserver`)** | **`0` Long Tasks** | Luồng giao diện chính (Main Thread) **không bị block lần nào > 50 ms** |
| **Max Long Task / Total Blocking Time (TBT)** | **`0 ms` / `0 ms`** | Phản hồi thao tác người dùng tức thì |
| **Số đợt cập nhật DOM (`MutationObserver` trên Flyout)** | **`10` batches** (`210` mutation records) | Đúng với `~8–10` batch SSE thay vì `1.000` lần render rời rạc |
| **Chênh lệch bộ nhớ JS Heap (`usedJSHeapSize`)** | **`+39,93 MB`** (gồm toàn bộ page + Cytoscape) | Kiểm soát tốt trong phiên hứng bão, thẻ cảnh báo hiển thị gọn `25` thẻ (`x40`) |
| **Nhịp `requestAnimationFrame` quan sát trong `3,96 s`** | `2,3 fps` *(lưu ý kỹ thuật bên dưới)* | Headless Chrome tự giảm tần suất rAF khi canvas đứng yên không chạy animation |


---

## Phần 5 — Đánh giá kịch bản Ngắt kết nối thiết bị 

### 5.1. Thông số thật của Wazuh `4.14` & phân tách 2 cơ chế
1. **Cơ chế 1 — Theo dõi trạng thái Agent qua Wazuh (`Rule 504 / 503 / 506` + `agentCache`):**
   - Trong tài liệu chính thức của Wazuh `4.14`, tham số ngưỡng phát hiện agent mất kết nối nằm trong khối `<global>` của `/var/ossec/etc/ossec.conf` là **`agents_disconnection_time`** (mặc định **`15m`**) và **`agents_disconnection_alert_time`** (mặc định **`0s`** — phát sinh ngay **Rule 504 `Ossec agent disconnected`** sau khi hết `agents_disconnection_time`).
   - Khi agent được tắt êm (*graceful stop* qua `systemctl stop wazuh-agent`), agent chủ động gửi thông báo dừng dẫn đến **Rule 506** gần như ngay lập tức (thường vài giây); ngược lại nếu **rút cáp/tắt NIC đột ngột**, Manager phải chờ hết trọn `agents_disconnection_time` (`15m`) mới đánh dấu `disconnected` và sinh Rule 504.
   - Chiều phục hồi: Plugin xử lý cả **Rule 503 (`Ossec agent started`)** cùng nhóm `agent_started` / `agent_stopped` trong [alerts.ts] để xóa cache, giúp node tự chuyển từ **xám nét đứt (`inactive`)** về **hoạt động bình thường (`active`)** khi thiết bị kết nối lại.
   - **Chống bão gọi Wazuh API & ước lượng tải TTL `300s → 30s`:** Hàm `resetAgentCacheDebounced(3000)` trong [wazuh_client.ts] đảm bảo dù xảy ra bão 1.000 Rule 504 khi mất mạng diện rộng, cache cũng **chỉ xóa tối đa 1 lần mỗi 3 giây** (đã có test debounce + in-flight single-flight deduplication). Việc hạ TTL định kỳ từ `300s` xuống `30s` tăng tần suất gọi `GET /agents?limit=500` tối đa từ `0,2 req/phút` lên **`~2 req/phút`** khi có truy vấn liên tục (rất nhẹ đối với Wazuh Manager API).
2. **Cơ chế 2 — Lọc cửa sổ lưu lượng (`now-15m` vs `now-24h`) & giới hạn với thiết bị không có Agent:**
   - **Cơ chế 2 thực chất phát hiện *"không có lưu lượng trong cửa sổ thời gian"*, KHÔNG phải *"thiết bị đã chết"*:** một thiết bị im lặng bình thường quá 15 phút cũng biến mất khỏi đồ thị `now-15m` (nhưng vẫn còn nguyên trong `now-24h` với mốc `lastSeen` đóng băng).
   - **Thiết bị OT không cài Agent (PLC/RTU):** Cơ chế 1 (Rule 504/503/506) **không áp dụng được** cho PLC/RTU không cài agent; các thiết bị này chỉ được nhận biết gián tiếp qua **log lưu lượng / cảnh báo IDS của OTSA biên (`pf` / `suricata`)** trong Cơ chế 2 hoặc mất luồng ping/heartbeat ở OTSA.

### 5.2. Số liệu đo mô phỏng cục bộ (lặp 5 lần lấy trung vị) vs Timeline VM thực tế

> [!WARNING]
> Máy lab `.25` đang đặt quy tắc **chỉ-đọc** và môi trường local hiện dùng Docker mô phỏng OpenSearch + OSD (chưa dựng VM agent Vagrant để rút NIC thật). Vì vậy bảng dưới đây **tách bạch rõ** phần **đo thật trong cụm Docker local (`eval-disconnect.js --runs 5`)** và phần **tổng thời gian đầu-cuối trên VM thật**.

| Hạng mục đo (`eval-disconnect.js --runs 5`) | Trung vị (`Median`) | Khoảng (`Min – Max`) | Ghi chú cơ chế |
| :--- | :---: | :---: | :--- |
| **Chặng Plugin: Webhook Rule `504` → `resetAgentCacheDebounced` → SSE** | **`155,20 ms`** | `6,23 – 156,18 ms` | Lần 1 bắn ngay (`6,23 ms`); các lần 2–5 liên tiếp đi qua cửa sổ gộp `150 ms` |
| **Truy vấn OpenSearch lúc đang hoạt động (log 2p trước, `now-15m`)** | **`47 ms`** | `42 – 141 ms` | `present = true` (xuất hiện đầy đủ) |
| **Truy vấn OpenSearch sau im lặng > 15p (log 20p trước, `now-15m`)** | **`41 ms`** | `33 – 76 ms` | `present = false` (rút khỏi bản đồ hoạt động `15m`) |
| **Truy vấn điều tra cùng thời điểm trên (khung `now-24h`)** | **`42 ms`** | `25 – 60 ms` | `present = true` (giữ mốc `lastSeen` đóng băng để truy vết) |

**Quy trình đo timeline đầu-cuối đầy đủ trên VM Vagrant / Lab thật (khi triển khai lên hệ thống thật):**
Để đo trọn vẹn `t0 (ngắt thật) → Manager phát hiện → Rule 504/506 → Webhook → SSE → UI đổi xám`:
1. Mở Connection Graph trỏ vào agent thử nghiệm (bật *Tự làm mới 15s*) và chạy đồng thời log timestamp từ đồng hồ NTP đồng bộ.
2. **Kịch bản A (Tắt êm / Graceful Stop):** Ghi mốc `t0` lúc chạy `vagrant ssh -c "sudo systemctl stop wazuh-agent"`; ghi `t1` khi `/var/ossec/logs/alerts/alerts.json` xuất hiện Rule `506`; ghi `t2` khi `custom-otsd-graph.py` đẩy Webhook tới OSD; ghi `t3` khi UI chuyển xám.
3. **Kịch bản B (Đứt mạng đột ngột / Hard Disconnect):** Ghi `t0` lúc ngắt NIC (`ip link set eth1 down` hoặc `vagrant halt -f`); ghi `t1` khi hết `agents_disconnection_time` (`15m` mặc định, hoặc chỉnh lab xuống `60s` nếu cần test nhanh) và Manager ghi Rule `504`; đo tiếp `t2`, `t3` qua Webhook → SSE → UI.
