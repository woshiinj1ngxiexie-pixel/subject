# Stage 13 — 建議與修正建議 (recommendations.md)

測試時間：2026-12-07T06:55:50.036762+00:00

## 建議

1. **Gateway 啟動穩定性**：`gateway_wrapper.py` 僅傳遞 `MCP_HMAC_SECRET`，未傳遞 `QUARANTINE_HMAC_SECRET`，導致 `QuarantineManager` 初始化崩潰 (Fail-closed)。建議在 `gateway_wrapper.py` 中亦傳遞 `QUARANTINE_HMAC_SECRET`。

2. **Multi-server 模式**：`proxy_stdio.py` multi-server 模式僅對第一個 server 發送 `initialize`，導致 `document_server` 未完成初始化。建議對所有 server 發送 `initialize`。

3. **tools/list 不經過防護**：`tools/list` 的回應不經過 `_apply_guard` (Semantic Guard/HMAC)，建議考慮是否需要對工具列表進行內容掃描。

4. **子行程 E2E 測試**：因 Hermes Gateway (PID 2079) 已佔用 port 8765，`proxy_stdio.py` 子行程無法啟動。建議在獨立環境中執行子行程 E2E 測試。

5. **Adaptive Rules 重新啟用**：`activate_rule()` 僅允許 `approved` → `active`，不支援 `disabled` → `active`。建議支援從 `disabled` 重新啟用。

## 結論

總計 135 個測試案例，126 個 PASS，2 個 FAIL，7 個 NOT TESTED。