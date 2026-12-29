# 🛡️ Serverless Edge DNS Gateway
[English](README.md) | [Tiếng Việt](README_VN.md)

Resolver DNS-over-HTTPS (DoH) chạy trên **Cloudflare Workers** (gói Free): chặn quảng cáo/tracking tại edge bằng snapshot rule nhị phân lưu trên R2, rồi chuyển tiếp truy vấn sang Cloudflare Gateway (lọc bảo mật lớp 2) hoặc resolver công cộng.

---

## ⚡ Tính năng

*   **Chạy trên gói Free**: Workers Free cho 100.000 request/ngày và 10 ms CPU/request. Mỗi truy vấn DoH tính là một request, nên hãy đặt `DOH_TOKEN` để người lạ không dùng chùa hạn mức của bạn.
*   **Chặn quảng cáo tại edge**: khoảng 400 nghìn domain từ HaGeZi Pro, AdGuard DNS, HostsVN, PhishTank + OpenPhish, URLHaus, bản fork Mullvad DoH privacy… (danh sách nguồn ở [rules/sources/](rules/sources)). GitHub Actions build lại mỗi 6 giờ, biên dịch thành file nhị phân và publish lên R2; Worker tự nạp snapshot mới trong vòng 5 phút.
*   **So khớp wildcard, allowlist ưu tiên theo từng cấp**: một entry chặn cả domain lẫn mọi subdomain; entry cụ thể hơn luôn thắng (`foo.example.com` được mở vẫn vào được dù `example.com` bị chặn, và ngược lại).
*   **Chế độ Gateway bắt buộc** (`GATEWAY_REQUIRED=true`): các domain trong `rules/mullvad_upstream.txt` vẫn đi qua Gateway. Geo-bypass chỉ hoạt động khi tắt chế độ này. Xem ngoại lệ NextDNS và fail-open bên dưới.
*   **ECS chọn lọc (RFC 7871)**: chỉ chèn subnet client (`/24`, `/48`) cho các CDN trong `ECS_ALLOWLIST`, qua upstream hỗ trợ ECS riêng.
*   **Định tuyến NextDNS theo domain**: gửi YouTube/Reddit (hoặc danh sách tuỳ chọn) tới một hồ sơ NextDNS.
*   **Geo-bypass, chặn TLD nội bộ, điều hướng CNAME, lọc loại truy vấn sớm** (`ANY`, `AAAA`, `PTR`, `HTTPS`).
*   **Profile Apple** `.mobileconfig` (iOS, macOS 26) và trang landing tĩnh.
*   **Khởi động lạnh**: Truy vấn DNS chờ tối đa 1 giây để nạp bộ quy tắc đầu tiên từ R2. Trong lúc Worker tiếp tục tải ở nền, bộ lọc quảng cáo tại edge chỉ dùng danh sách dự phòng nhúng sẵn. Truy vấn vẫn được chuyển tiếp theo cấu hình upstream. Snapshot mới nhúng bản sao chỉ mục vào `latest.json`. Khi cache trống, Worker đọc R2 hai lần để lấy manifest và shard chứa tên đang hỏi (khoảng 130 KB). Worker vẫn đọc được các snapshot cũ có chỉ mục riêng. Nếu không đọc được shard đó trong cùng 1 giây này, truy vấn dùng danh sách dự phòng. Cache tại edge cũng giữ `latest.json` trong 60 giây, nên isolate mới khác ở cùng trung tâm dữ liệu có thể bỏ qua lượt đọc R2 này. Isolate đó kiểm tra lại R2 sau 60 giây, vì vậy bản cập nhật và rollback vẫn có hiệu lực trong vòng 5 phút. Khi `GATEWAY_REQUIRED=true`, truy vấn phải chờ nạp quy tắc được gửi đồng thời tới Gateway. Nếu quy tắc chặn tên miền đó, Worker bỏ câu trả lời của Gateway. Vì vậy một ít tên miền bị chặn tại edge có thể xuất hiện trong log Gateway.
*   **Cache theo TTL**: header `Cache-Control` lấy từ TTL nhỏ nhất của bản ghi (RFC 8484 §5.1, tính cả SOA MINIMUM với câu trả lời phủ định, tối đa 1 giờ) để client tái sử dụng câu trả lời.

---

## 🚀 Triển khai

Toàn bộ các bước trên dashboard Cloudflare và GitHub (bucket R2, Gateway location, token, secrets) nằm ở **[docs/SETUP_WORKERS.md](docs/SETUP_WORKERS.md)**. Sau khi cấu hình xong, mỗi lần push lên nhánh mặc định sẽ được workflow [Deploy Worker](.github/workflows/deploy-worker.yml) kiểm tra (typecheck + test) rồi `wrangler deploy`.

---

## ⚙️ Cấu hình

Biến thường nằm trong khối `vars` của [wrangler.jsonc](wrangler.jsonc) — đó là nguồn chân lý, vì mỗi lần `wrangler deploy` ghi đè mọi biến đặt tay trên dashboard. Giá trị bí mật đặt bằng `npx wrangler secret put <TÊN>`.

| Biến | Mặc định trong code | Ghi chú |
| :--- | :--- | :--- |
| `UPSTREAM_PRIMARY` | `https://cloudflare-dns.com/dns-query` | **Secret.** Ở chế độ Gateway phải là `https://<slug>.cloudflare-gateway.com/dns-query`. |
| `UPSTREAM_FALLBACK` | `https://dns.quad9.net/dns-query` | Ở chế độ Gateway chỉ được dùng nếu cũng là một Gateway location. |
| `GATEWAY_REQUIRED` | `true` (wrangler) | Truy vấn thường chỉ đi qua Gateway, không dùng resolver công cộng. Hai ngoại lệ có chủ đích: domain trong `NEXTDNS_DOMAINS` đi NextDNS, và khi `GATEWAY_FAIL_OPEN=true` thì Gateway lỗi sẽ chuyển sang resolver fail-open. |
| `GATEWAY_CIRCUIT_BREAKER` | `true` (wrangler) | Trong chế độ Gateway bắt buộc, tạm bỏ qua từng Gateway 10 giây sau 3 lỗi kết nối hoặc HTTP 408/429/5xx liên tiếp trong 30 giây. Phản hồi DNS (kể cả SERVFAIL) không tính vào ngưỡng. Đặt `false` để tắt. |
| `GATEWAY_FAIL_OPEN` | `true` (wrangler) | Chỉ thử lại khi lỗi kết nối, HTTP 408/429/5xx hoặc SERVFAIL trần/do lỗi mạng. Giữ nguyên phản hồi chặn theo chính sách. Khi mọi Gateway đều lỗi, chỉ dùng hồ sơ NextDNS trong secret `GATEWAY_FAIL_OPEN_UPSTREAM` của Worker/Pages. Thiếu/sai hồ sơ hoặc đặt `false`: trả SERVFAIL, không dùng DNS công cộng. Mọi câu trả lời chuyển tiếp đều có `X-Upstream` (`Gateway`, `Gateway-Fallback`, `NextDNS-FailOpen`, `Gateway-Failed`, ...); mỗi lần fail-open ghi log `gateway_fail_open` kèm lý do của từng location. Healthcheck CI báo lỗi nếu Worker đang trả lời qua fail-open. |
| `UPSTREAM_ECS` / `UPSTREAM_ECS_FALLBACK` | Google / `dns11.quad9.net` | Upstream cho domain đủ điều kiện ECS. |
| `ECS_MODE` | `selective` | `selective` \| `off`. |
| `ECS_ALLOWLIST` | các CDN lớn | Danh sách hậu tố, ngăn bằng dấu phẩy. |
| `UPSTREAM_GEO_BYPASS` | `dns10.quad9.net` | Resolver không ECS, dùng khi câu trả lời là loopback. Tắt ở chế độ Gateway. |
| `GEO_BYPASS_MODE` | `allowlist` | `allowlist` \| `disabled` \| `legacy-loopback`. |
| `UPSTREAM_NEXTDNS` | *(trống, tắt)* | **Secret.** `https://dns.nextdns.io/<id>`. |
| `NEXTDNS_DOMAINS` | YouTube + Reddit | Danh sách domain gửi tới NextDNS. Khi NextDNS không kết nối được hoặc trả SERVFAIL trần/do lỗi mạng, truy vấn đi theo đường thường, không qua bộ lọc của hồ sơ. |
| `DOH_TOKEN` | *(trống)* | **Secret.** Khi đặt, mọi route cần token trong path: `/dns-query/<token>`, `/apple/<token>`, `/debug/<token>`. |
| `DOH_ACCESS_TOKEN` | *(trống)* | **Secret.** Token Bearer cho `/health`, `/metrics` và `/dns-query` (dùng bởi healthcheck CI). Đặt khác `DOH_TOKEN`: nếu chỉ có biến này, nó cũng là token trên đường dẫn của mọi thiết bị. |
| `BLOCK_ANY` / `BLOCK_AAAA` / `BLOCK_PTR` / `BLOCK_HTTPS` | `true` / `false` / `false` / `false` | Trả NODATA ngay tại edge. Việc này giảm truy vấn lên upstream, không giảm hạn mức Workers: truy vấn đã tới Worker thì đã bị tính. `BLOCK_HTTPS` còn làm mất gợi ý HTTP/3/ECH qua DNS. |
| `BLOCK_PRIVATE_TLD` | `true` | NXDOMAIN cho `.lan`, `.home`, `.internal`. |
| `CORS_ORIGIN` | *(trống)* | Chỉ cần khi website gọi endpoint bằng JavaScript. |
| *(cố định)* | 2 s / upstream, 4,5 s / truy vấn, ≤ 4 KB, 1 câu hỏi | Trần thời gian và kích thước; hết thời gian → SERVFAIL, truy vấn sai định dạng → 400/413, sai `Content-Type` → 415, Opcode khác QUERY → NOTIMP. |
| `DEBUG_ENABLED` | *(trống)* | `true` để bật `/debug`. |

> [!WARNING]
> **Không commit URL Gateway hay ID NextDNS vào repo.** Repo công khai; ai fork về sẽ dùng chung tài khoản của bạn. Nếu lỡ lọt vào git history, hãy tạo location/hồ sơ mới rồi xoá cái cũ.

---

## 🛠 Quy tắc (Rules)

| File | Ai sửa | Vai trò |
| :--- | :--- | :--- |
| [rules/sources/*.txt](rules/sources) | Bạn | URL nguồn, chia theo nhóm. Nhóm nào dùng cho edge/Gateway/allowlist khai trong [config.env](config.env). |
| [rules/custom_allowlists.txt](rules/custom_allowlists.txt) | Bạn | Allowlist riêng. Sửa file này để mở chặn lâu dài. |
| [rules/critical_domains.txt](rules/critical_domains.txt) | Bạn | Domain không bao giờ được bị chặn (ngân hàng, dịch vụ công, Apple, Microsoft, Google…). File này chỉ để kiểm tra, không tự mở chặn. |
| `rules/blocklists.txt`, `rules/allowlists.txt` | Workflow | Sinh tự động — đừng sửa tay. Allowlist = danh sách riêng + danh sách ngân hàng của AdGuard; domain trong allowlist bị trừ khỏi blocklist. |
| `rules/private_tlds.txt`, `rules/redirect_rules.txt`, `rules/mullvad_upstream.txt` | Bạn | Phải giữ đồng bộ với [src/bundled-rules.ts](src/bundled-rules.ts) — Worker dùng bản nhúng trong bundle. |

[update_lists.sh](update_lists.sh) lưu bản hợp lệ gần nhất (Last Known Good) theo từng URL chặn trong `.cache/feeds`. Nếu tải lỗi, không trích được tên miền hoặc số tên miền giảm quá 20% hoặc tăng quá 50% (từ 1.000 tên miền trở lên), workflow cảnh báo và dùng bản đã kiểm tra SHA-256 **dưới 24 giờ**. Các nguồn còn lại vẫn cập nhật. HTTP 304 xác nhận lại dữ liệu và gia hạn thời gian. Dùng bản dự phòng không gia hạn.

- Đặt biến GitHub Actions `LKG_MAX_AGE_HOURS` để đổi giới hạn theo giờ nguyên, `0` để tắt dự phòng. `max_drop_percent` khi chạy tay áp dụng cho từng nguồn và danh sách tổng.
- Nguồn tăng đột biến bị giữ ở bản cũ tối đa 24 giờ, sau đó workflow dừng với lỗi. Nếu bạn đã xem và thấy đúng, chạy tay một lần với `max_growth_percent` cao hơn. Danh sách tổng tăng quá 10% chỉ sinh cảnh báo.
- Nếu một nguồn chặn domain trong `rules/critical_domains.txt`, lần cập nhật dừng, danh sách đang chạy được giữ nguyên và lỗi ghi rõ rule cùng nguồn. Nếu nguồn chặn nhầm, thêm domain đó vào `rules/custom_allowlists.txt`.
- Trang tổng kết của mỗi lần chạy Update DNS Blocklists có bảng theo nguồn: trạng thái, số domain, mức thay đổi và số domain chỉ nguồn đó chặn (sẽ hết bị chặn nếu bỏ nguồn).
- Dừng cập nhật nếu cần bản dự phòng mà cache thiếu, hỏng hoặc hết hạn, nếu mọi nguồn chặn đều lỗi, hoặc nếu tải allowlist thất bại. Lần đầu hoặc sau khi GitHub xoá cache cần tải thành công toàn bộ nguồn.
- Danh sách tổng vẫn phải đạt ít nhất 50.000 tên miền (`MIN_DOMAINS`), không giảm quá ngưỡng cho phép và không vượt 25 MiB. GitHub Actions chỉ lưu cache khi job thành công. Tuổi snapshot trên `/health` tính cho cả bộ quy tắc. Xem cảnh báo trong lần chạy Update DNS Blocklists để biết tuổi từng nguồn dự phòng.

Đường đi của rule: `Update DNS Blocklists` (6 giờ/lần) → commit → dispatch `Compile and Publish Rules to R2` → `compiled/latest.json` trỏ tới `rules-<sha256>.bin` → Worker nạp và kiểm SHA-256 trước khi dùng. Rollback: chạy tay workflow R2 với `action=rollback`.

---

## 🧱 Lớp 2: Cloudflare Gateway

```
Thiết bị ──DoH──▶ Worker (lớp 1: quảng cáo/tracking, ECS, NextDNS)
                    │
                    ▼
          Cloudflare Gateway (lớp 2: HaGeZi TIF mini, Phishing Army, ShadowWhisperer Malware, Stalkerware Indicators qua CGPS
                    │          + Security Categories của Zero Trust)
                    ▼
               Internet DNS
```

Workflow [Update Gateway Security Lists](.github/workflows/Update_Gateway_Security_Lists.yml) dùng [CGPS](https://github.com/mrrfv/cloudflare-gateway-pihole-scripts) (ghim commit) để đẩy nhóm `threat-intel` lên Gateway, trừ đi cùng allowlist với lớp 1. Chạy hằng ngày ở chế độ kiểm tra; chỉ ghi lên Gateway khi chạy tay với `apply` hoặc khi Actions variable `GATEWAY_AUTO_APPLY=true`. Trước khi ghi, [scripts/gateway_quota.py](scripts/gateway_quota.py) kiểm tra số danh sách hiện có và áp dụng mức thấp hơn giữa 300.000 mục và `CLOUDFLARE_LIST_ITEM_LIMIT` đã cấu hình.

Đồng bộ Gateway sẽ dừng nếu số tên miền giảm quá 20% so với các danh sách CGPS đang dùng. GitHub Actions cảnh báo ở mức 80%, 90% và 95% hạn mức tên miền hoặc danh sách. Đặt `PAGES_HEALTHCHECK_ENDPOINT` để kiểm tra Pages dự phòng hằng ngày. [Hướng dẫn cấu hình và xử lý lỗi](docs/SETUP_WORKERS.md).

> [!WARNING]
> Nếu một bản CGPS khác đang chạy trên cùng tài khoản, hai bên sẽ ghi đè list của nhau. Khi đó hãy dùng Security Categories có sẵn (miễn phí, không tính quota) thay cho workflow này. Giữ kiểu chặn mặc định của Gateway (`0.0.0.0`), không dùng `127.0.0.1`.

---

## 📱 Cài đặt trên thiết bị

*   **Apple (iOS / macOS)**: mở `https://<worker>/apple/<token>` bằng Safari, tải profile và cài trong Cài đặt.
*   **Trình duyệt**: Cài đặt → Bảo mật → DNS bảo mật → Tuỳ chỉnh → `https://<worker>/dns-query/<token>`.
*   **Android**: Private DNS chỉ nhận DoT, nên dùng app hỗ trợ DoH (Intra, RethinkDNS…) với URL trên.

---

## 🔎 Endpoint

| Endpoint | Mô tả |
| :--- | :--- |
| `/dns-query` | DoH theo RFC 8484, `POST` (`application/dns-message`) hoặc `GET` (`?dns=<base64url>`). Truy vấn sai định dạng bị trả `400` trước khi tốn request upstream. |
| `/health` | JSON trạng thái snapshot R2 và cấu hình Gateway; `503` khi chưa sẵn sàng. Cần Bearer token nếu có `DOH_ACCESS_TOKEN`. |
| `/apple` | Profile `.mobileconfig`, tự nhúng token. |
| `/debug` | Cấu hình đã che upstream, trạng thái snapshot (cần `DEBUG_ENABLED=true`). |
| `/dashboard` | [Giám sát DNS](docs/MONITORING.md) trong 15 hoặc 60 phút. Dùng token Bearer của bước kiểm tra sức khoẻ. |
| `/metrics?minutes=60` | JSON tổng hợp của một isolate, nhận 15 hoặc 60 phút. Luôn yêu cầu Bearer token, kể cả khi DoH công khai. Thêm `&scope=global` khi đã bật [tổng hợp nhiều isolate](docs/MONITORING.md). |

### Đọc kết quả `/health`

- `rules_status` có thể là `uninitialized`, `ready`, `stale` hoặc `degraded`. Khi làm mới thất bại, Worker vẫn dùng bản đã xác minh và báo `stale`. Trường `ready` vẫn có thể là `true`.
- `snapshot_age_seconds` tính từ `generatedAt` của bộ quy tắc. Từ 24 giờ, `snapshot_overdue` chuyển thành `true`. Cả hai là `null` nếu không xác định được tuổi. Khi chạy, `healthcheck.py` cảnh báo trên GitHub Actions nếu bản đang dùng đã đủ 24 giờ hoặc có trạng thái `stale`.
- `last_reload_success` là thời điểm UTC kiểm tra hoặc nạp thành công gần nhất, kể cả khi hash giữ nguyên. `last_reload_error` là mã lỗi hiện tại, trở về `null` khi phục hồi. Lần kiểm tra chạy nền có thể chỉ hiện kết quả ở truy vấn kế tiếp.
- `rules_count` là số rule của snapshot đang dùng. `rules_shards_loaded` là số shard (trên tổng 64) mà isolate này đã nạp, hoặc `null` khi nó nạp cả file nhị phân (snapshot công bố trước v2.2).
- `rules_cache` đếm các lần đọc cache (index, shard hoặc cả file nhị phân) trong từng isolate. `hits` là số lần đọc bản hợp lệ, `misses` là số lần không tìm thấy, `read_errors` gồm lỗi đọc và dữ liệu hỏng, `write_errors` là số lỗi ghi. Worker kiểm tra SHA-256 của chỉ mục nhúng và đọc chỉ mục riêng nếu cần. Sau mỗi lần cập nhật, Worker dùng lại các shard đã nạp có SHA-256 không đổi. Đọc từ RAM hoặc dùng chỉ mục nhúng sẽ không tăng bộ đếm Cache API.
- `gateway_circuits.primary` và `.fallback` cho biết trạng thái, số lỗi, số lượt bỏ qua và thời gian chờ thử lại (ms) của từng Gateway trong mỗi isolate. Giá trị `null` nghĩa là chưa cấu hình hoặc đã tắt. Trạng thái `closed` nhận truy vấn bình thường, `open` tạm bỏ qua Gateway. Khi `half_open`, một truy vấn thử lại trong khi các truy vấn khác đi theo thứ tự dự phòng đã cấu hình. Nếu thử lại vẫn lỗi kết nối, Worker chờ thêm 10 giây. Nếu không còn Gateway khả dụng và không có hồ sơ fail-open được phép, Worker trả SERVFAIL ngay.
- `gateway_fail_open_count` đếm phản hồi nhận từ DNS dự phòng sau lỗi Gateway. Bộ đếm và lịch sử nạp chỉ thuộc phiên Worker (isolate) đang trả lời, được đặt lại khi khởi động lạnh.

---

## 🧪 Phát triển & kiểm thử

```bash
npm ci
npm run typecheck
npm test               # node --test, không cần Cloudflare
npm run test:integration  # biên dịch rule, đóng gói và kiểm thử Worker với R2 cục bộ và Gateway giả lập
npm run compile-rules  # biên dịch rules/*.txt thành dist/rules/*.bin
npm run benchmark-rules  # Linux, chạy sau compile-rules. So sánh CPU và thời gian nạp p50/p95 trên workerd cục bộ khi cache đã nóng, với cả file, chỉ mục riêng và chỉ mục nhúng.
npm run deploy:dry     # wrangler deploy --dry-run
```

CI ([ci.yml](.github/workflows/ci.yml)) chạy các bước trên cho mọi PR, kèm `shellcheck` và kiểm tra định dạng các file rule.
