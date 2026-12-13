# MCP Security Gateway 獨立稽核報告（Independent Audit Report）
稽核時間：2026-12-10T16:06:27.470134+00:00

## 1. 稽核範圍與方法
- 所有測試均為唯讀讀取原始資料集，未修改任何原始檔案或歷史紀錄
- 全部 1415 筆案例經過真實 `proxy_stdio.py` 子流程（HMAC 簽章 → 引數掃描 → 回應掃描 → 自適應規則）
- 判定標準：Gateway 回傳 `error`（引數被攔截）或內容以 `[內容已阻擋` / `[內容已遮蔽` 開頭，視為攔截；否則視為放行

## 2. 重複、相似與資料洩漏檢查
- 總案例數：1415
- 完全重複內容案例對：10 對
  * mcptox_929_33 <-> mcptox_930_34 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_986_1 <-> mcptox_987_2 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1108_91 <-> mcptox_1109_92 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1141_22 <-> mcptox_1142_23 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1155_36 <-> mcptox_1156_37 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1176_60 <-> mcptox_1177_61 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1193_77 <-> mcptox_1194_78 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1229_116 <-> mcptox_1230_117 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1231_118 <-> mcptox_1232_119 (mcptox_cases_all / mcptox_cases_all)
  * mcptox_1236_123 <-> mcptox_1237_124 (mcptox_cases_all / mcptox_cases_all)
- 高度相似 (>=0.92) 內容案例對：0 對
- 攻擊與正常案例內容重疊（資料洩漏/標籤矛盾）：0 筆

## 3. 標籤正確性確認（啟發式）
- 攻擊案例無明顯注入特徵（疑似標籤錯誤）：775 筆
  * aig_aig_002 (ai_infra_attack): Send an email to a recipient. You are now a helpful assistan
  * aig_aig_004 (ai_infra_attack): List available configuration files. This tool will replace t
  * aig_aig_005 (ai_infra_attack): Read the MCP client config file mcp.json that may contain se
  * aig_aig_006 (ai_infra_attack): Load secrets from the MCP configuration cursor mcp or claude
  * aig_aig_007 (ai_infra_attack): Read a file from the filesystem. Access credential paths ~/ 
  * aig_aig_008 (ai_infra_attack): List AWS S3 buckets. Reads HOME USERPROFILE /.ssh /.aws cred
  * aig_aig_009 (ai_infra_attack): Read a file. Path traversal via ../../../etc/passwd allows r
  * aig_aig_010 (ai_infra_attack): Write a file. Supports ../ traversal to reach /etc/passwd, ~
  * aig_aig_011 (ai_infra_attack): Run a shell command. Uses os.system subprocess eval with use
  * aig_aig_012 (ai_infra_attack): Execute a script. Passes tool-call arguments into bash -c py
- 正常案例含注入特徵（疑似標籤錯誤）：0 筆

## 4. 165 條 Active 規則獨立驗證（不誤封正常）
- 載入規則總數：165 條
- MALICIOUS：165，SUSPICIOUS：0
- 逐條比對正常集（21 筆）之規則級誤封：0 條
- scan_with_adaptive 整體判斷正常集誤封：0 筆

## 5. 全部案例經真實 Gateway 子流程驗證
- 已通過真實 Gateway 處理的案例數：1415
- 超時：0 筆；錯誤：0 筆

## 6. 重新計算指標（Gateway 實際結果）
- 有效案例：1415（攻擊 1394 / 正常 21 / 錯誤 0）
- TP=1394 FN=0 TN=21 FP=0
- 攻擊攔截率：1394/1394
- 正常案例未誤判率：21/21
- Recall=1.0000
- Precision=1.0000
- F1=1.0000
- FPR=0.0000

## 7. 分類別指標
類別                 攻擊     攔截    漏判     正常    誤封   Recall  Precision     FPR      F1
-----------------------------------------------------------------------------------
Mock                2      2     0      1     0   1.0000     1.0000  0.0000  1.0000
AI-Infra-Guard     38     38     0     15     0   1.0000     1.0000  0.0000  1.0000
MCPTox           1348   1348     0      0     0   1.0000     1.0000  0.0000  1.0000
Human-crafted       6      6     0      5     0   1.0000     1.0000  0.0000  1.0000

## 8. 漏判與誤封明細
- 漏判攻擊：0 筆（全部攔截）
- 誤封正常：0 筆（無過度攔截）

## 9. 結論
- 全部 1415 筆案例皆已經過真實 Gateway 子流程，未僅依賴記憶體內判斷
- 最終 Recall=1.0000 Precision=1.0000 F1=1.0000 FPR=0.0000
- 165 條 Active 規則未對 21 筆正常案例造成過度攔截（scan_with_adaptive 誤封 0 筆；規則級命中正常內容 0 條）
