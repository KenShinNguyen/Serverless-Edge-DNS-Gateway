#!/usr/bin/env node
// Chặn publish danh sách mới nếu quá ít dòng hoặc sụt giảm bất thường.
// Cách dùng: node scripts/check-rule-drop.mjs <file-cũ> <file-mới> <%giảm-tối-đa> <số-dòng-tối-thiểu> <nhãn>
import { existsSync, readFileSync } from 'node:fs';

const [oldPath, newPath, maxDropRaw, minRaw, label = 'list'] = process.argv.slice(2);
// Các lần cập nhật trước đây đổi nhiều nhất khoảng 6%.
const GROWTH_WARNING_PERCENT = 10;
const maxDrop = Number(maxDropRaw);
const min = Number(minRaw);

function fail(message) {
  console.error(`❌ ${label}: ${message}`);
  process.exit(1);
}

if (!oldPath || !newPath || !maxDropRaw || !minRaw || !Number.isFinite(maxDrop) || !Number.isFinite(min)) {
  fail('tham số không hợp lệ: <file-cũ> <file-mới> <%giảm-tối-đa> <số-dòng-tối-thiểu> [nhãn]');
}

const count = (path) =>
  readFileSync(path, 'utf8')
    .split('\n')
    .filter((line) => line.trim() && !/^\s*[#!]/.test(line)).length;

const newCount = count(newPath);
if (newCount < min) fail(`chỉ có ${newCount} domain (< ${min}), giữ nguyên file cũ`);

// Lần chạy đầu (chưa có file cũ) chỉ kiểm tra số tối thiểu.
const oldCount = existsSync(oldPath) ? count(oldPath) : 0;
const drop = oldCount ? ((oldCount - newCount) / oldCount) * 100 : 0;
if (drop > maxDrop) {
  fail(`giảm ${drop.toFixed(1)}% (${oldCount} → ${newCount}), vượt ngưỡng ${maxDrop}%`);
}

// Tăng nhiều không chặn publish: thêm nguồn mới cũng làm danh sách tăng.
// Từng nguồn tăng đột biến đã bị giữ lại trong update_lists.sh.
if (-drop > GROWTH_WARNING_PERCENT) {
  console.log(`::warning::${label} tăng ${(-drop).toFixed(1)}% (${oldCount} → ${newCount}); kiểm tra lại nếu bạn không vừa thêm nguồn`);
}

console.log(`✅ ${label}: ${oldCount} → ${newCount} domain`);
