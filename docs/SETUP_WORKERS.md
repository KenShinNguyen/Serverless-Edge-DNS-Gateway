# Dựng lại từ đầu trên Workers

Tài liệu này liệt kê những bước **không có code nào thay thế được**. Chúng nằm trên dashboard Cloudflare và trong secrets của GitHub, nên `git clone` rồi `npm install` không đủ để hệ thống chạy.

Thứ tự dưới đây có chủ ý: mỗi bước kiểm chứng được ngay, và không bước nào làm gián đoạn dịch vụ đang chạy.

---

## 0. Những gì code đã lo

Không cần đụng tới: parser DNS wire-format, engine rule nhị phân, pipeline build blocklist, publish lên R2 kèm rollback, và bộ test tự động. Chúng chạy tự động qua GitHub Actions.

## 1. Bucket R2

Dashboard → **R2 Object Storage** → tạo bucket tên `dns-compiled-rules`.

Tên phải khớp `wrangler.jsonc` (`r2_buckets[0].bucket_name`). Đổi tên thì phải sửa cả hai nơi.

## 2. Token R2 cho GitHub Actions

R2 → **API Tokens** → **Create Account API token** (không phải User token: User token chết theo tài khoản cá nhân, không hợp cho CI).

- Permission: **Object Read & Write**
- Bucket: `dns-compiled-rules` — cẩn thận đừng chọn nhầm bucket staging nếu có

Trang kết quả hiện Access Key ID và Secret Access Key **đúng một lần**. Chép cả hai ngay.

## 3. Gateway DNS location

Zero Trust → **Gateway** → **DNS Locations** → Add a location.

Mở location vừa tạo, lấy **DoH subdomain**: `https://<slug>.cloudflare-gateway.com/dns-query`.

Slug đó là bí mật — ai có nó là dùng được Gateway của bạn. Đừng commit vào repo.

Kiểm chứng trước khi đi tiếp:

```bash
curl -sS -H 'accept: application/dns-json' \
  'https://<slug>.cloudflare-gateway.com/dns-query?name=example.com&type=A'
```

Phải thấy `"Status":0` kèm `Answer`.

> `isGatewayLocation()` chỉ kiểm **hình dạng** URL bằng regex, không kiểm location có sống. Gõ sai slug một ký tự thì `/health` vẫn báo `gateway_upstream_configured: true` trong khi mọi truy vấn SERVFAIL. Luôn test bằng `curl` trước.

## 4. Token Cloudflare cho deploy

Dashboard → **My Profile → API Tokens** → Create Token.

Quyền tối thiểu:

| Scope | Quyền |
|---|---|
| Account → Workers Scripts | Edit |
| Account → Workers R2 Storage | Edit |

Lấy thêm **Account ID** ở trang chủ dashboard.

## 5. Secrets trên GitHub

Repo → Settings → Secrets and variables → **Actions**.

| Secret | Nguồn |
|---|---|
| `CLOUDFLARE_WORKERS_API_TOKEN` | Bước 4 |
| `CLOUDFLARE_ACCOUNT_ID` | Bước 4 |
| `R2_ACCESS_KEY_ID` | Bước 2 |
| `R2_SECRET_ACCESS_KEY` | Bước 2 |
| `R2_ENDPOINT` | `https://<account-id>.r2.cloudflarestorage.com` |
| `GATEWAY_DOH_ENDPOINT` | Bước 3 |
| `DOH_ACCESS_TOKEN` | Chuỗi ngẫu nhiên bạn tự sinh |

Biến (tab **Variables**, không phải Secrets):

| Variable | Giá trị |
|---|---|
| `HEALTHCHECK_ENDPOINT` | URL Worker, **không có đường dẫn phía sau** |
| `GATEWAY_CANARY_DOMAIN` | Một domain bạn chắc chắn Gateway sẽ chặn |

## 6. Deploy lần đầu

```bash
npm ci
npx wrangler deploy
```

Wrangler sẽ hỏi đăng nhập nếu chạy tay. Kết quả in ra URL `https://serverless-edge-dns-gateway.<subdomain>.workers.dev` — đó là endpoint DoH của bạn.

Workflow **Deploy Worker** kiểm thử bản đóng gói bằng Miniflare với R2 cục bộ trước khi triển khai. Sau khi triển khai, `python3 scripts/healthcheck.py deploy` kiểm tra `HEALTHCHECK_ENDPOINT` bằng Bearer token đã cấu hình. Worker phải báo đúng `GITHUB_SHA`, sẵn sàng với R2, chặn `doubleclick.net` và phân giải `google.com` ra IP công cộng.

Nếu phiên bản cũ vẫn đang phục vụ hoặc R2 chưa sẵn sàng, workflow thử tối đa 10 lần, cách nhau 20 giây. Nếu bước xác minh thất bại, workflow báo lỗi và bản vừa triển khai vẫn hoạt động. Kiểm tra log trước khi quyết định rollback. Workflow cập nhật danh sách tiếp tục kiểm tra hash riêng vì R2 có thể thay đổi độc lập với mã Worker.

## 7. Secrets trên Worker

Những giá trị này **không** nằm trong `wrangler.jsonc` vì chúng là bí mật hoặc riêng theo từng deployment:

```bash
npx wrangler secret put DOH_TOKEN            # token trên đường dẫn: /dns-query/<token>
npx wrangler secret put DOH_ACCESS_TOKEN     # token Bearer cho healthcheck
npx wrangler secret put UPSTREAM_PRIMARY     # URL Gateway DoH từ bước 3
npx wrangler secret put GATEWAY_FAIL_OPEN_UPSTREAM   # URL DoH hồ sơ NextDNS
npx wrangler secret put UPSTREAM_FALLBACK    # (khuyến nghị) URL DoH của Gateway location thứ hai
```

Đặt `DOH_TOKEN` và `DOH_ACCESS_TOKEN` **khác nhau**. Nếu chỉ có `DOH_ACCESS_TOKEN`,
Worker dùng nó làm luôn token trên đường dẫn, nên mọi thiết bị đều giữ token đọc được
`/health`. Tách hai token trên Worker đang chạy mà không làm thiết bị mất kết nối:

1. Đặt `DOH_TOKEN` bằng **giá trị hiện tại** của `DOH_ACCESS_TOKEN`. Thiết bị không phải cài lại.
2. Đặt `DOH_ACCESS_TOKEN` trên Worker thành chuỗi ngẫu nhiên mới.
3. Cập nhật secret `DOH_ACCESS_TOKEN` trên GitHub cùng giá trị mới. Giữa bước 2 và 3,
   healthcheck trong Actions sẽ báo 401.
4. Client nào gửi token cũ qua `Authorization: Bearer` tới `/dns-query` phải đổi sang
   token mới, hoặc chuyển sang dạng `/dns-query/<DOH_TOKEN>`.

`UPSTREAM_FALLBACK` phải là một Gateway location **khác** `UPSTREAM_PRIMARY`
(`https://<slug>.cloudflare-gateway.com/dns-query`). Ở chế độ gateway, mọi giá trị
không phải `*.cloudflare-gateway.com` đều bị bỏ qua. Thiếu nó thì chỉ cần Gateway
chính chập chờn là truy vấn rơi ngay sang fail-open. Đặt bằng `secret put`, không
đặt làm biến thường trên dashboard: mỗi lần `wrangler deploy` xoá các biến thường
không có trong `wrangler.jsonc`.

Đặt secret riêng cho Worker và Pages R2 nếu dùng cả hai, **trước khi chuyển phiên bản**.
Dùng URL hồ sơ dạng `https://dns.nextdns.io/<ID>` hoặc `https://doh3.dns.nextdns.io/<ID>`
(ID gồm 6 chữ hoặc số, có thể thêm `/<thiết bị>`). Không đưa URL thật vào Git hoặc log.
Với `GATEWAY_FAIL_OPEN=true`, trường `gateway_fail_open` trong `/health` chỉ xác nhận
cấu hình đúng dạng, không xác nhận hồ sơ thuộc tài khoản nào hay đang hoạt động.
Nếu thiếu/sai URL, mọi Gateway đều lỗi thì trả SERVFAIL, không chuyển DNS công cộng.
Đặt `GATEWAY_FAIL_OPEN=false` để tắt đường dự phòng này.

Biến không bí mật (`GATEWAY_REQUIRED`, `GATEWAY_FAIL_OPEN`, `GATEWAY_CIRCUIT_BREAKER`, ...)
nằm trong khối `vars` của `wrangler.jsonc` và được ghi lại ở mỗi lần deploy. Sửa
chúng trong file đó, không sửa trên dashboard.

## 8. Nạp rules lần đầu

Chạy workflow theo thứ tự:

1. **Update DNS Blocklists** — build blocklist từ các nguồn trong `rules/sources/`, commit, rồi tự gọi publish lên R2
2. **Update Gateway Security Lists** với `verify_r2_pages=true` — kiểm chứng toàn chuỗi

Xong thì `/health` phải trả về:

```json
{ "ready": true, "rules_source": "r2", "gateway_required": true }
```

## 9. Cài lên thiết bị

Mở `https://<worker-url>/apple/<DOH_TOKEN>` trên iPhone hoặc Mac để tải profile, rồi cài.

Trên macOS 15 trở xuống: cài là xong. Trên **macOS 26 (Tahoe)**: profile phải khai `PayloadScope: System` — repo đã làm sẵn, nhưng nếu bạn thấy lỗi *"The 'VPN Service' payload could not be installed"* thì đó là dấu hiệu khoá này bị thiếu.

Trên iOS, cài xong **chưa đủ**: vào Settings → General → **VPN, DNS & Device Management** → **DNS** → chọn profile. Để ở *Automatic* thì profile nằm im.

---

## Những thứ đã làm mất thời gian, ghi lại để khỏi lặp

**Một thiết bị chỉ có một resolver.** Nếu máy đang chạy NextDNS, AdGuard hay 1.1.1.1 app, chúng sẽ tranh nhau. Tệ hơn: NextDNS có tính năng chặn resolver DoH bên thứ ba, nó sẽ chặn chính domain Worker của bạn — và vì tên miền Worker phải được phân giải bằng resolver hệ thống *trước* khi DoH hoạt động, bạn sẽ **mất mạng hoàn toàn** chứ không chỉ mất lọc.

Dấu hiệu nhận biết: `openssl s_client` trả về chứng chỉ của một CA lạ thay vì CA công cộng.

**Kiểm tra hạn mức Gateway trước khi đồng bộ.** `EDGE_GROUPS` gồm ads-tracking, privacy và security. `GATEWAY_GROUPS` chỉ nhận threat-intel (HaGeZi TIF Mini, Phishing Army, ShadowWhisperer Malware và Stalkerware Indicators). Danh sách Gateway không làm tăng kích thước snapshot R2 của Worker. Script tính tối đa 300 danh sách × 1.000 mục và kiểm tra số danh sách còn trống khi chạy `apply`. Nếu tài khoản có hạn mức thấp hơn, đặt secret `CLOUDFLARE_LIST_ITEM_LIMIT` tương ứng.

Khi có đủ thông tin xác thực, cả lần chạy thử và lần ghi đều đọc số mục thực tế trong các danh sách `CGPS List - Chunk N`. Workflow dừng trước khi ghi nếu số tên miền sau khi CGPS lọc giảm quá 20%. Lần đồng bộ đầu tiên chưa có mốc so sánh. Danh sách rỗng sau khi trừ allowlist luôn bị từ chối trước khi thêm tên miền kiểm tra.

Khi gặp cảnh báo hoặc lỗi, mở bước **Check final CGPS plan** trong GitHub Actions.

- Ở các mức 80%, 90% và 95%, workflow cảnh báo riêng cho số tên miền và số danh sách. Mỗi loại chỉ hiện mức cao nhất đã đạt. Hạn mức danh sách tính cả danh sách của dịch vụ khác.
- Nếu số tên miền giảm bất thường, kiểm tra nguồn `threat-intel` và các allowlist. Chạy thử với `apply=false`. Nếu đã xác nhận mức giảm là chủ đích, đặt `max_drop_percent` (số nguyên từ 0 đến 99) khi chạy tay với `apply=true`. Lịch tự động vẫn dùng 20%.
- Nếu thiếu thông tin xác thực, chạy thử chỉ kiểm tra hạn mức tên miền. Khi ghi, bắt buộc đọc được dữ liệu Gateway.

**Allowlist phải đặt ở cả hai tầng.** Gateway gỡ false positive bằng thứ tự policy (Allow nằm trên Block); edge gỡ bằng `rules/custom_allowlists.txt`. Hai cơ chế khác nhau, không biết đến nhau. Thêm vào một nơi thôi thì tầng còn lại vẫn chặn.

**`X-Blocked` cho biết tầng nào chặn.** Response có header đó là edge chặn; không có mà vẫn hỏng là Gateway chặn.

## Kiểm tra Pages dự phòng

Đặt biến GitHub Actions `PAGES_HEALTHCHECK_ENDPOINT` thành URL gốc HTTPS của Pages.
Giữ `HEALTHCHECK_ENDPOINT` trỏ tới Worker chính. Pages cần binding `RULES_BUCKET`
tới cùng bucket R2 và dùng cùng Bearer token với bước kiểm tra Worker.

Pages chạy đúng mã của Worker (`functions/[[path]].js` chỉ chuyển tiếp vào
`src/index.ts`), nhưng **không** đọc `wrangler.jsonc`: đặt trong Pages → Settings →
Environment variables cùng các biến như Worker, gồm `GATEWAY_REQUIRED`,
`GATEWAY_FAIL_OPEN`, `GATEWAY_CIRCUIT_BREAKER`, `UPSTREAM_PRIMARY`,
`UPSTREAM_FALLBACK` và `GATEWAY_FAIL_OPEN_UPSTREAM`. Biến Pages có hiệu lực từ lần
deploy Pages kế tiếp.
Chạy **Update Gateway Security Lists** với riêng `verify_pages_fallback=true`
trước khi chuyển tải. Khi đã đặt `PAGES_HEALTHCHECK_ENDPOINT`, job `standby` cũng chạy hằng ngày, độc lập với job cập nhật Gateway. Job kiểm tra runtime, hash binary, chặn quảng cáo và phân giải DNS. Nếu có `GATEWAY_CANARY_DOMAIN`, Pages phải bật `GATEWAY_REQUIRED=true` và trả về `0.0.0.0` cho tên miền này qua Gateway chính hoặc phụ. Phản hồi từ NextDNS fail-open sẽ làm kiểm tra thất bại.

Job này chỉ kiểm tra khả năng phục vụ của Pages. Khi Worker gặp sự cố, cần chuyển thiết bị sang URL DoH của Pages hoặc sử dụng cơ chế chuyển tuyến đã cấu hình riêng.

Khi chạy thủ công tại thư mục gốc, dùng Node 24 và chạy `npm run compile-rules`
ngay trước `python3 scripts/healthcheck.py edge` hoặc `python3 scripts/healthcheck.py pages`.
Hash trong `dist/rules/latest.json` phải tương ứng với bản cần kiểm tra, kể cả khi rollback.
Các thao tác ghi R2 (`publish`, `rollback`, `unrevoke`) yêu cầu nhánh mặc định.
