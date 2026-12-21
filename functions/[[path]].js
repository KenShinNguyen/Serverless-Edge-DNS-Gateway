// Cloudflare Pages — bản dự phòng của Worker.
//
// Pages chạy đúng mã của Worker (src/index.ts), không còn runtime riêng. Trước
// đây file này giữ một handler cũ ~1.100 dòng chỉ chạy khi Pages thiếu binding
// RULES_BUCKET: không có fail-open, circuit breaker hay X-Upstream, và gắn cứng
// upstream cá nhân trong repo public. Worker vốn đã xử lý việc thiếu binding
// (dùng blocklist dự phòng nhúng sẵn, /health báo chưa sẵn sàng), nên mọi
// request đều đi thẳng vào đó.
//
// Cấu hình đặt trong Pages > Settings > Environment variables, cùng tên biến
// với Worker (GATEWAY_REQUIRED, UPSTREAM_PRIMARY, UPSTREAM_FALLBACK, ...).
import worker from '../src/index.ts';

export async function onRequest(context) {
  return worker.fetch(context.request, context.env, context);
}
