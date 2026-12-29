# Schedule and payment-query optimization — 2026-12-29

## [F008][S002] Scope and measurement

Read-only local execution against the production database for 2026-12-29,
12 active coaches. No student/payment writes or WhatsApp sends were performed.
These timings include local-to-database network round trips, not production API
latency. Measurements were sequential samples, not a controlled load test.

- Baseline day schedule: 353 SQL statements, 65 enrollments loaded, 7 output
  sessions, 43.601 seconds.
- Optimized day schedule: 29 SQL statements, 7 enrollments loaded, 7 output
  sessions, 5.003 seconds (another sample: 5.547 seconds).
- Exact old/new output comparison in one read-only transaction: equal, 7 rows.
- Roster enrichment is unchanged: 10 SQL statements for 20 students.

Batch attendance, category ownership/labels and overrides within each coach
projection. Reuse confirmed slots and redeemed credits; compute historical totals
once per displayed course. Filter SQL dates before the cap, including scheduled
and rescheduled overrides moved into the requested window. No materialized views,
schema changes, cross-request balance caches or changes to debit rules.

## [F005][S003] Payment work

Successful payment-related mutation routes alone wake the existing worker;
unrelated authentication, check-in and scheduling actions do not. The daily idle
fallback remains. Category label/ownership lookups are scoped to one payment
projection and cleared on exit, including exceptions.

Baseline payment projection: 98 SQL statements / 13.694 seconds, 1 pending row.
Later optimized sample: 31 SQL statements / 5.825 seconds, 0 pending rows.
Live payment state changed between samples, so these payment timings are not an
equal-input speedup claim. Notification eligibility rules were not changed.

## [F007][S004] Release limitations

The existing Pillow 13.1.0.dev0 pin cannot be resolved by pip-audit from PyPI;
the dependency scan reports no known vulnerabilities among audited packages.
Production deployment is separate from a Git release tag. A tag alone does not
confirm that this code is running on Render.

## 繁體中文摘要

相同日期排程 SQL 由 353 次減至 29 次，完整輸出一致，保留改期、出勤及
小數堂數規則。耗時包含本機網絡往返，不代表正式站 SLA。
付款統計樣本的即時資料有變，不作嚴格前後速度比較。Git 標籤不等於已部署。
