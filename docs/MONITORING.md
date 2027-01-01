# Giám sát DNS

Mở đường dẫn `/dashboard` trên tên miền HTTPS của Worker hoặc chọn **DNS dashboard** ở cuối trang chủ. Nhập giá trị `DOH_ACCESS_TOKEN` của Worker. Nếu chỉ cấu hình `DOH_TOKEN`, dùng giá trị đó. Nên [tách token quản trị và token thiết bị](SETUP_WORKERS.md). Khi cả hai đều trống, API trả về HTTP 401.

Trang đăng nhập là tài nguyên tĩnh công khai. Trình duyệt gửi token qua header `Authorization: Bearer` tới `/metrics` cùng nguồn. Token chỉ nằm trong bộ nhớ trang. Đăng xuất hoặc tải lại trang để xoá token. Tránh đưa token vào URL hoặc ảnh chụp màn hình.

## Đọc số liệu

- Chọn **15 phút** hoặc **60 phút** và nhấn **Làm mới** để xem tình hình mới nhất. Chọn một cột để xem số truy vấn và số bị chặn trong phút đó. Mỗi lần tải số liệu dùng một request Worker. Trang không tự động gọi API theo lịch.
- Ở chế độ mặc định **Phiên hiện tại**, mỗi phản hồi là thống kê của **một isolate**. Cloudflare có thể chọn isolate khác sau mỗi lần đọc. Cửa sổ tính cả phút hiện tại và đặt lại khi isolate khởi động lại. Mốc đầu tiên trên trang là phút có truy vấn đầu tiên của isolate. Không suy ra lưu lượng toàn tài khoản từ các số này.
- **Truy vấn** tính các yêu cầu DNS chuẩn đã được Worker xử lý, bao gồm truy vấn DoH của healthcheck. Không tính lỗi xác thực, truy vấn sai định dạng, OPTIONS, thao tác đọc `/health` hay `/metrics`.
- **Chặn tại edge** gồm tên miền bị lọc, tên miền nội bộ và loại truy vấn bị tắt. Tỷ lệ bằng số bị chặn chia cho tổng truy vấn. Không suy đoán hành động chặn của Gateway hoặc NextDNS từ IP trả về.
- **Độ trễ** đo từ lúc Worker nhận xử lý DoH đến khi tạo phản hồi. Có tính thời gian đọc R2 và chờ upstream, không tính đường truyền giữa thiết bị và Worker. Ở chế độ từng phiên, P50 và P95 là cận trên của khoảng đo tương ứng. Truy vấn trả lời tại chỗ có thể hiện 0 ms do độ phân giải đồng hồ Workers. Dấu gạch ngang nghĩa là chưa đủ dữ liệu.
- **Lượt thử lỗi** tính các lần gọi Gateway lỗi hoặc trả về SERVFAIL có thể thử lại. Một truy vấn có thể gặp hai lỗi rồi vẫn thành công. Circuit đang mở bỏ qua lần gọi nên không tính thêm lỗi. **SERVFAIL** đếm phản hồi DNS có mã 2 đến client. **Fail-open** đếm phản hồi do NextDNS dự phòng trả về sau khi Gateway lỗi, không tính định tuyến NextDNS theo tên miền.
- **Cache quy tắc** tính từ lúc isolate khởi động. Hit rate là `hits / (hits + misses)` của Cache API khi đọc bộ quy tắc. Các lần đọc trực tiếp từ RAM và chỉ mục nhúng không tăng số đếm. Đây là cache quy tắc, không đo cache câu trả lời DNS của thiết bị.
- **Lượt đọc R2** (`rules_io.r2_reads`) đếm số lần thử đọc quy tắc từ R2, kể cả lần đọc lỗi hoặc do kiểm tra sức khoẻ. **Dùng chung lượt tải** (`rules_io.shard_followers`) đếm số truy vấn gặp một phần bộ lọc đang được tải trong cùng isolate. Nếu lượt tải đầu bị gián đoạn hoặc quá chậm, truy vấn sau có thể tự đọc lại. Vì vậy số này không đo trực tiếp số lượt đọc tiết kiệm được. `rules_io.manifest_cache_hits` (chỉ có trong JSON của `/metrics`) là 1 nếu isolate khởi động bằng `latest.json` từ cache tại edge thay vì đọc R2. Nếu số này luôn là 0 ở mọi isolate, Cache API không có tác dụng trên tên miền đang dùng.
- **Truy vấn lặp** (`dns_repeats`) ước tính lợi ích nếu Worker có cache câu trả lời DNS. Worker **chưa** có cache này và mọi truy vấn vẫn đi Gateway. `queries` là số truy vấn được Gateway trả lời (không tính SERVFAIL và fail-open). `hits_60s` và `hits_3600s` là số truy vấn mà cache trong isolate đã có thể trả lời, khi giữ câu trả lời theo TTL nhưng tối đa 60 giây hoặc 1 giờ. Tỷ lệ lặp bằng `hits / queries`.
  - Số liệu tính từ lúc isolate khởi động, không theo cửa sổ 15 hay 60 phút. Để gộp nhiều lần đọc, chỉ lấy lần đọc cuối của mỗi isolate. Hai lần đọc có `first_query` khác nhau là từ hai isolate khác nhau.
  - Mỗi isolate chỉ thấy truy vấn của chính nó, nên cache dùng chung cả trung tâm dữ liệu có thể đạt tỷ lệ cao hơn.
  - Worker chỉ giữ mã băm 32 bit của tối đa 1.000 câu hỏi cho mỗi mức trong RAM, không giữ tên miền.

## Tổng hợp nhiều isolate (tuỳ chọn)

Mặc định không ghi số liệu vào R2, không tạo dataset và không xuất dữ liệu. Nếu cần lịch sử qua nhiều isolate, thêm binding sau ở cấp cao nhất của `wrangler.jsonc` rồi triển khai lại Worker.

```json
"analytics_engine_datasets": [
  { "binding": "DNS_ANALYTICS", "dataset": "edge_dns_metrics" }
]
```

Khi bật, mỗi truy vấn được tính gửi một điểm dữ liệu gồm năm số theo thứ tự thời gian xử lý (ms), cờ chặn tại edge, số lần Gateway lỗi, cờ fail-open và cờ SERVFAIL. Không gửi tên miền, IP, token, URL hoặc nội dung DNS. Analytics Engine gắn thời gian ghi. Kiểm tra [hạn mức dùng chung của tài khoản](https://developers.cloudflare.com/analytics/analytics-engine/pricing/) trước khi bật. Thống kê cục bộ vẫn chạy nếu ghi thất bại.

### Bật chế độ Toàn hệ thống

Đặt `DOH_ACCESS_TOKEN` cho quản trị và `DOH_TOKEN` cho thiết bị thành hai giá trị khác nhau. Tạo API token riêng với quyền **Account → Account Analytics → Read** chỉ cho tài khoản chứa dataset. Không dùng token triển khai. Tại thư mục repo, chạy từng lệnh và nhập giá trị khi Wrangler yêu cầu. Không đưa token Cloudflare vào Git, dashboard DNS hoặc tin nhắn.

```sh
npx wrangler secret put DNS_ANALYTICS_ACCOUNT_ID
npx wrangler secret put DNS_ANALYTICS_READ_TOKEN
```

Lệnh đầu nhận Account ID gồm 32 ký tự thập lục phân, lệnh sau nhận API token chỉ đọc. Đăng nhập lại bằng `DOH_ACCESS_TOKEN`. Khi có đủ cấu hình, `/metrics` trả về `global_enabled: true` và menu phạm vi có thêm **Toàn hệ thống**. Có thể gọi trực tiếp `/metrics?scope=global&minutes=15` hoặc thay `15` bằng `60` với cùng Bearer token. HTTP 503 cho biết chưa đủ cấu hình, HTTP 502 cho biết Worker không đọc được báo cáo.

Báo cáo bao gồm các phút đã kết thúc của tất cả phiên ghi vào `edge_dns_metrics`. Số liệu có thể đến trễ và được ước tính theo trọng số lấy mẫu. P50 và P95 tính trên toàn khoảng thời gian. Thống kê cache, R2, trạng thái Gateway và chi tiết lý do chặn chỉ có ở **Phiên hiện tại**. Mỗi lượt tải báo cáo mới dùng tối đa hai truy vấn SQL. Trong cùng một phút, mỗi isolate dùng lại báo cáo đã tải thành công cho cùng tài khoản và cùng khoảng thời gian.

### Truy vấn trực tiếp

Có thể dùng [SQL API của Cloudflare](https://developers.cloudflare.com/analytics/analytics-engine/get-started/) để tổng hợp 24 giờ qua với trọng số lấy mẫu.

```sql
SELECT
  SUM(_sample_interval) AS queries,
  SUM(_sample_interval * double1) / SUM(_sample_interval) AS mean_ms,
  SUM(_sample_interval * double2) / SUM(_sample_interval) AS block_ratio,
  SUM(_sample_interval * double3) AS gateway_errors,
  SUM(_sample_interval * double4) AS fail_open,
  SUM(_sample_interval * double5) AS servfail
FROM edge_dns_metrics
WHERE timestamp >= NOW() - INTERVAL '1' DAY
```
