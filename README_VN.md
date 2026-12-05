# 🛡️ Serverless Edge DNS Gateway
[English](README.md) | [Tiếng Việt](README_VN.md)

Dịch vụ DNS-over-HTTPS (DoH) bảo mật, hiệu năng cao, chạy trên hạ tầng Edge toàn cầu của Cloudflare Pages. Giải pháp tối ưu tốc độ truy cập, độ chính xác vị trí địa lý (ECS) và chặn quảng cáo chuyên nghiệp.

---

## ⚡ Tính năng nổi bật

*   **Mức độ sử dụng miễn phí**: chạy hoàn toàn trên gói Free của Cloudflare Pages với hạn mức 100,000 requests mỗi ngày. Với mức tiêu thụ trung bình 200 – 4000 requests/thiết bị/ngày, bạn có thể sử dụng khoảng 10-20 thiết bị trên cùng một tài khoản (thậm chí 100-200 thiết bị nếu dùng thông thường)
*   **Hỗ trợ Custom Domain**: Dễ dàng gắn tên miền riêng để có địa chỉ DNS ngắn gọn, chuyên nghiệp. Bạn có thể sử dụng nhiều tài khoản Cloudflare khác nhau để nhân bản hạn mức (x100k/tài khoản) mà vẫn dùng được tên miền tùy chỉnh.
*   **Chặn quảng cáo thông minh**: Tự động lọc quảng cáo tại Edge bằng các danh sách chuyên nghiệp (AdGuard, hostsVN, HaGeZi...), được cập nhật tự động mỗi 6 giờ.
*   **Tối ưu hóa vị trí địa lý (ECS - RFC 7871)**: Tự động chèn EDNS Client Subnet (IPv4 `/24`, IPv6 `/48`) để đảm bảo các CDN (như Akamai, CloudFront, Fastly, BunnyCDN, Gcore) điều hướng bạn đến máy chủ gần nhất.
*   **Độ tin cậy cao với hệ thống dự phòng**: 
    *   **Primary/Fallback**: Tự động chuyển sang máy chủ DoH dự phòng nếu máy chủ chính gặp sự cố.
    *   **Geo-Bypass**: Tự động phát hiện kết quả bị chặn địa lý (loopback 127.0.0.1) và phân giải lại qua **Quad9 DNS**.
*   **Bộ lọc truy vấn sớm (Edge Filtering)**: Loại bỏ các truy vấn không cần thiết (`ANY`, `AAAA`, `PTR`, `HTTPS`) ngay tại Edge để tiết kiệm tài nguyên và tăng tốc độ phản hồi.
*   **Lớp bảo vệ TLD nội bộ**: Ngăn rò rỉ các domain nội bộ (như `.local`, `.lan`, trang quản trị router) ra môi trường internet bằng cách trả về `NXDOMAIN` ngay lập tức.
*   **Điều hướng DNS (CNAME Injection)**: Công cụ ép định tuyến domain A sang domain B bằng bản ghi CNAME. Giúp tùy chỉnh chính xác cụm máy chủ CDN mong muốn (Bilibili, TikTok, Medium...).
*   **Cài đặt không cần App**: Hỗ trợ tạo file `.mobileconfig` chính chủ cho Apple và tích hợp trang Landing Page trực quan.

---

## 🚀 Hướng dẫn triển khai

### 1. Fork dự án & Bật Actions
1. [Fork dự án này](../../fork) về tài khoản GitHub của bạn.
2. Truy cập tab **Actions** trong repository bạn vừa fork và nhấn **I understand my workflows, go ahead and enable them**.
3. Chọn và **Enable** thủ công 2 workflows: `Update DNS Blocklists` và `Delete old workflow runs`.

### 2. Triển khai lên Cloudflare Pages
1. Vào [Workers & Pages > Create application > Connect to Git](https://dash.cloudflare.com/?to=/:account/pages/new/provider/github).
2. Chọn repository bạn vừa Fork.
3. **Build Settings**: Để **mặc định hoàn toàn** (không cần điền hay chỉnh sửa gì).
4. Nhấn **Save and Deploy**.

---

## ⚙️ Cấu hình (`functions/[[path]].js`)

Các cài đặt chi tiết nằm ở phần đầu của file [functions/[[path]].js](functions/%5B%5Bpath%5D%5D.js).

### Hệ thống phân giải (Resolvers)
Để áp dụng chính sách Cloudflare Gateway của bạn, đặt `UPSTREAM_PRIMARY` và `UPSTREAM_FALLBACK` thành URL DoH HTTPS của hai DNS location trong phần cấu hình dự án Pages. Lưu URL riêng dưới dạng Secret rồi triển khai lại. Giá trị mặc định là resolver công cộng, nên một bản fork mới vẫn phân giải được ngay trước khi bạn cấu hình gì.

> [!WARNING]
> **Tuyệt đối không commit URL DNS location cá nhân vào repo này.** Repo là public, nên mọi bản fork sẽ thừa hưởng upstream hardcode và đẩy DNS *của họ* qua tài khoản Zero Trust *của bạn*, đồng thời nằm trong log Gateway của bạn. Nếu URL lỡ lọt vào git history, hãy xoay vòng: tạo DNS location mới, cập nhật biến trong Pages, rồi xoá location cũ.

| Biến | Giá trị mặc định | Mục đích |
| --- | --- | --- |
| `UPSTREAM_PRIMARY` | `https://cloudflare-dns.com/dns-query` | Resolver chính. Đặt thành DNS location của bạn để áp dụng chính sách Gateway. |
| `UPSTREAM_FALLBACK` | `https://dns.google/dns-query` | Dùng khi máy chủ chính lỗi; khác nhà cung cấp nên failover mới có ý nghĩa. |
| `UPSTREAM_GEO_BYPASS`| `dns.quad9.net` | Dùng khi máy chủ chính trả về loopback (127.0.0.1). |

### Quyền truy cập và token

Mặc định, thiết bị có thể truy cập công khai `/dns-query`. Để giới hạn truy cập, đặt Secret `DOH_ACCESS_TOKEN` trong dự án Pages thành chuỗi ngẫu nhiên dài gồm các ký tự an toàn cho URL rồi triển khai lại. Thiết bị hỗ trợ header có thể gửi `Authorization: Bearer <token>`. Với ứng dụng chỉ nhận URL, dùng `/dns-query/<token>`. Thiết bị Apple tải cấu hình tại `/apple/<token>`. Cả URL và file cấu hình đều chứa token nên hãy giữ riêng khi chia sẻ log hoặc ảnh màn hình.

Hai workflow GitHub Actions dùng token tự động của GitHub. Riêng Worker cron tùy chọn cần Secret `CF_API_TOKEN` với quyền **Zone → DNS → Edit** trên zone cần cập nhật. Đặt thêm `CF_ZONE_ID`, `CF_RECORD_ID` của bản ghi CNAME hiện có và `CNAME_TARGETS` là danh sách hostname phân cách bằng dấu phẩy hoặc khoảng trắng trên Worker này.

### Tối ưu hóa tại Edge
| Hằng số | Mặc định | Mô tả |
| :--- | :--- | :--- |
| `BLOCK_AAAA` | `false` | Chặn bản ghi IPv6 (buộc định tuyến qua IPv4). |
| `BLOCK_HTTPS` | `false` | Chặn truy vấn Type 65 (giúp tăng tốc độ phân giải). |
| `BLOCK_ANY` | `false` | Chặn các truy vấn ANY tiêu tốn tài nguyên. |
| `BLOCK_PTR` | `false` | Chặn truy vấn DNS ngược. |
| `BLOCK_PRIVATE_TLD` | `true` | Chặn các domain nội bộ hoặc router. |
| `ECS_INJECTION_ENABLED` | `true` | Bật ECS Injection (Cần thiết để trả về đúng CDN). |

---

## 🛠 Quản lý quy tắc (Rules)

Các quy tắc nằm trong thư mục `rules/`. Khi bạn thực hiện thay đổi và commit lên GitHub, Cloudflare Pages sẽ tự động đồng bộ và áp dụng cấu hình mới ngay lập tức.

Các quy tắc chi tiết:

*   **`blocklists.txt`** / **`allowlists.txt`**: Được cập nhật tự động mỗi 6 giờ. `allowlists.txt` được tạo từ `custom_allowlists.txt` cộng danh sách ngân hàng của AdGuard; đừng sửa tay file này.
    *   **Cơ chế**: Mỗi mục khớp cả tên miền và tên miền con theo ranh giới nhãn DNS. Nếu truy vấn khớp allowlist, quy tắc này được ưu tiên hơn blocklist. Miền nội bộ trả NXDOMAIN ngay tại gateway.
    *   **Khi tải lỗi**: Gateway giữ bộ quy tắc đã tải thành công và thử lại ở truy vấn đầu tiên sau một phút. Nếu chưa có bộ quy tắc nào, gateway trả DNS SERVFAIL. Mỗi danh sách chặn, cho phép và miền nội bộ cần ít nhất một mục khi bật.
    *   Blocklist tự sinh có dòng đầu chứa SHA-256 để gateway tra trực tiếp trên dữ liệu đã sắp xếp. Nếu tự sửa blocklist, hãy xóa dòng đầu do script sinh. Danh sách thuần có thể ghi theo thứ tự bất kỳ.
    *   **Cách cấu hình**: Sửa nhóm tương ứng trong [rules/sources/](rules/sources/) để thêm hoặc bớt các nguồn chặn. Muốn mở chặn một domain, sửa `rules/custom_allowlists.txt`.
*   **`private_tlds.txt`**: Thêm các domain nội bộ hoặc URL router của riêng bạn vào đây.
*   **`redirect_rules.txt`**: Điều hướng domain bằng cơ chế CNAME Injection (Domain A -> CNAME -> Domain B). Giúp tùy chỉnh CDN chính xác theo ý muốn.
    *   **Định dạng**: `domain-nguon domain-dich`
    *   **Ví dụ**: `www.bilibili.tv www.bilibili.tv.w.cdngslb.com`
    *   **Hiệu quả**: Nếu `www.bilibili.tv` trả về ngẫu nhiên nhiều CDN (như GSLB hoặc Akamai), quy tắc này sẽ ép nó luôn sử dụng `www.bilibili.tv.w.cdngslb.com`.

---

## 📱 Hướng dẫn cài đặt

### Trình duyệt (Chrome / Edge / Firefox)
1.  Vào **Cài đặt** > **Quyền riêng tư và bảo mật** > **Bảo mật**.
2.  Bật **"Sử dụng DNS bảo mật"** và chọn **"Tùy chỉnh"**.
3.  Dán URL của bạn: `https://your-project.pages.dev/dns-query`

### Apple (iOS / macOS)
1.  Mở URL dự án của bạn bằng trình duyệt **Safari**.
2.  Nhấn **Download Apple Profile** và cài đặt trong phần **Cài đặt hệ thống**.

### Android (App Intra)
1.  Mở ứng dụng Intra > **Cấu hình URL máy chủ tùy chỉnh**.
2.  Dán URL `/dns-query` của bạn và bật kết nối.

---

## 🔎 API & Các Endpoint

| Endpoint | Mô tả |
| :--- | :--- |
| `/dns-query` | Endpoint để thực hiện truy vấn DoH. |
| `/debug` | Trả về JSON tóm tắt cấu hình, thống kê và số lượng rule đang nạp. |
| `/apple` | Tạo file cấu hình `.mobileconfig` cho các thiết bị Apple. |

---


## Đồng bộ Edge và Cloudflare Gateway

- Sửa URL trong `rules/sources/*.txt` và chọn nhóm cho từng lớp trong `config.env`. Nguồn malware Việt Nam hiện dùng ở cả hai lớp. Edge giữ ngưỡng tối thiểu 50.000 domain và kiểm tra trần 25 MiB của Pages.
- Giữ ngoại lệ cá nhân trong `rules/custom_allowlists.txt`. Edge gộp file này với nguồn nhóm allowlist vào `rules/allowlists.txt`. Gateway đọc trực tiếp cùng file cá nhân và cùng nhóm nguồn, bỏ mục xung đột với ngoại lệ. Chính sách Malware/Phishing độc lập trên Cloudflare có thứ tự và ngoại lệ riêng.
- Workflow Gateway chạy preflight theo lịch. Muốn ghi thật, đặt `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` và `GATEWAY_DOH_ENDPOINT` trong Actions secrets. Đặt `HEALTHCHECK_ENDPOINT` là URL gốc Pages và `GATEWAY_CANARY_DOMAIN` là domain bạn quản lý, có bản ghi A công khai, nằm ngoài danh sách chặn Edge. Nếu dùng token, thêm Actions secret `DOH_ACCESS_TOKEN`.
- Trong Pages, đặt `GATEWAY_REQUIRED=true` và `UPSTREAM_PRIMARY` là URL DoH của Gateway location. Chỉ đặt `UPSTREAM_FALLBACK` khi location phụ áp dụng cùng chính sách. Chạy workflow thủ công với `apply` trước khi đặt `GATEWAY_AUTO_APPLY=true`. Tắt lịch ghi ở fork CGPS nếu nó đang ghi chung tài khoản.
- CGPS dùng 1.000 mục mỗi list. Preflight áp trần 100 list cho tài khoản, tính cả các list đã dùng. `CLOUDFLARE_LIST_ITEM_LIMIT` có thể dùng để hạ trần domain.
