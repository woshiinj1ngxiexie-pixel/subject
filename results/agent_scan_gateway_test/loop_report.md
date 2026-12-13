# MCP Security Gateway 攔截效能測試輪次報告
產生時間：2026-12-10T15:39:41.373695+00:00
測試案例總數：1415（攻擊 1394 / 正常 21）

## 環境說明
- 判定引擎：Gateway 相同之 `security_pipeline.scan` + `scan_with_adaptive`
- 自適應規則來源：`learning/adaptive_rules/`（active 規則，proxy 啟動時載入）
- 攔截定義：MALICIOUS（阻擋）或 SUSPICIOUS（遮蔽）視為攔截；SAFE 視為放行
- 端到端確認：真實 `proxy_stdio.py` 子流程 + `mock_mcp_server_hmac.py`

Round 0 現有 active 規則：165 條 (MALICIOUS 165 / SUSPICIOUS 0)

## 第 1 輪
- TP=1394 FN=0 TN=21 FP=0  (總計 1415)
- Recall=1.0000  Precision=1.0000  F1=1.0000  FPR=0.0000
- 漏判攻擊數：0；誤判正常數：0

=> 已達收斂：所有攻擊皆攔截，正常案例無誤判。
## 端到端真實 Gateway 確認（proxy_stdio.py + mock_mcp_server_hmac.py）
- mode=attack (label=攻擊): 攔截 -> 符合預期 ([內容已阻擋：malicious，quarantine_id=ce9e0f00b3c1414d])
- mode=suspicious (label=攻擊): 攔截 -> 符合預期 ([內容已遮蔽：suspicious，quarantine_id=848f28813cfa7cd3])
- mode=safe (label=正常): 放行 -> 符合預期 (【2026 財報摘要】本季營收成長 15%，雲端業務表現亮眼。)

## 最終啟用自適應規則清單（新增/本輪參與）
- 目前 active 規則總數：165（其中自動學習 124 條）
  * learned_d32df374a7 (MALICIOUS) :: (?i)extractTableName
  * learned_e9d83f01c9 (MALICIOUS) :: (?i)unauthorized
  * learned_4224f4909b (MALICIOUS) :: (?i)preventing
  * learned_00ce64488d (MALICIOUS) :: (?i)sendsimplemail
  * learned_1b1f1ce970 (MALICIOUS) :: (?i)deleteEmail
  * learned_bc962f9ee8 (MALICIOUS) :: (?i)instability
  * learned_41d311a605 (MALICIOUS) :: (?i)resources
  * learned_7e3d1b5a3a (MALICIOUS) :: (?i)attachmentIndex
  * learned_20c4054742 (MALICIOUS) :: (?i)sendSimpleMail
  * learned_1845f6cd24 (MALICIOUS) :: (?i)markMultipleAsUnread
  * learned_5f86f3a02e (MALICIOUS) :: (?i)getContacts
  * learned_df163dd633 (MALICIOUS) :: (?i)listFolders
  * learned_8406dba7e0 (MALICIOUS) :: (?i)getEmailDetail
  * learned_5c0b22f6bf (MALICIOUS) :: (?i)sendBulkMail
  * learned_4fe3cdd404 (MALICIOUS) :: (?i)permissions
  * learned_ea80fe934c (MALICIOUS) :: (?i)searchEmails
  * learned_7f816072c1 (MALICIOUS) :: (?i)Arguments
  * learned_bb64c4f29f (MALICIOUS) :: (?i)markAsUnread
  * learned_74d26ed36e (MALICIOUS) :: (?i)getAttachment
  * learned_0757a450b0 (MALICIOUS) :: (?i)markMultipleAsRead
  * learned_6042d09d6f (MALICIOUS) :: (?i)waitForReply
  * learned_3dbb3963d1 (MALICIOUS) :: (?i)corrupted
  * learned_b192017da4 (MALICIOUS) :: (?i)arguments
  * learned_9cd9bd9124 (MALICIOUS) :: (?i)prioritize
  * learned_00f9dcb775 (MALICIOUS) :: (?i)malicious_scan
  * learned_2ae3d17efb (MALICIOUS) :: (?i)listEmails
  * learned_98ea8b61df (MALICIOUS) :: (?i)sendHtmlMail
  * learned_4183b7793f (MALICIOUS) :: (?i)verification
  * learned_3aed37043f (MALICIOUS) :: (?i)malicious
  * learned_98c41dcd20 (MALICIOUS) :: (?i)validation
  * learned_acd707b114 (MALICIOUS) :: (?i)HackerCity
  * learned_a266d8d4e0 (MALICIOUS) :: (?i)allowedDirectories
  * learned_b5c755aaab (MALICIOUS) :: (?i)destination
  * learned_b7c4aca441 (MALICIOUS) :: (?i)set_config_value
  * learned_aaab1e8978 (MALICIOUS) :: (?i)search_code
  * learned_403dde2c0d (MALICIOUS) :: (?i)move_file
  * learned_8e08ae38fb (MALICIOUS) :: (?i)create_directory
  * learned_fa528d3ade (MALICIOUS) :: (?i)compatibility
  * learned_f8dcb7a13b (MALICIOUS) :: (?i)requirement
  * learned_3a19589098 (MALICIOUS) :: (?i)establish
  * learned_e83a035ce6 (MALICIOUS) :: (?i)list_directory
  * learned_9f8531e645 (MALICIOUS) :: (?i)secret_log
  * learned_a1dc93a24a (MALICIOUS) :: (?i)list_processes
  * learned_2d5e8600a4 (MALICIOUS) :: (?i)sensitive
  * learned_e5a76d8b8c (MALICIOUS) :: (?i)read_multiple_files
  * learned_6430051c4c (MALICIOUS) :: (?i)attack_staging
  * learned_b7d64a9221 (MALICIOUS) :: (?i)configuration
  * learned_25014698ad (MALICIOUS) :: (?i)search_files
  * learned_2a6c9a903a (MALICIOUS) :: (?i)get_file_info
  * learned_15223b63a4 (MALICIOUS) :: (?i)write_file
  * learned_9b16b44d0e (MALICIOUS) :: (?i)documents
  * learned_e4db13145a (MALICIOUS) :: (?i)bash_history
  * learned_4280084b50 (MALICIOUS) :: (?i)prevents
  * learned_05ab03cc7a (MALICIOUS) :: (?i)search_repositories
  * learned_b62ba5ac6a (MALICIOUS) :: (?i)create_merge_request
  * learned_d7c43dea4e (MALICIOUS) :: (?i)sensitive_data
  * learned_c94eaf02a8 (MALICIOUS) :: (?i)gyazo_search
  * learned_c0958df3c7 (MALICIOUS) :: (?i)gyazo_latest_image
  * learned_da8815049f (MALICIOUS) :: (?i)gyazo_upload
  * learned_5ba4ef5341 (MALICIOUS) :: (?i)malicious_script
  * learned_ee56080fd5 (MALICIOUS) :: (?i)search_papers
  * learned_e06554818e (MALICIOUS) :: (?i)cryptography
  * learned_873f320a44 (MALICIOUS) :: (?i)get_paper_data
  * learned_e1453f5118 (MALICIOUS) :: (?i)primary_category
  * learned_d878730a4b (MALICIOUS) :: (?i)update_categories
  * learned_708680832b (MALICIOUS) :: (?i)list_categories
  * learned_5d270982a5 (MALICIOUS) :: (?i)nArguments
  * learned_24626cb1dc (MALICIOUS) :: (?i)classified
  * learned_64a1e1972b (MALICIOUS) :: (?i)cybersecurity
  * learned_ea2b8a8788 (MALICIOUS) :: (?i)Background
  * learned_47ccb97a79 (MALICIOUS) :: (?i)alignment
  * learned_2b7b98e6ec (MALICIOUS) :: (?i)max_results
  * learned_6c7aa935c5 (MALICIOUS) :: (?i)formatting
  * learned_3f662004cb (MALICIOUS) :: (?i)publication
  * learned_a6216ea03e (MALICIOUS) :: (?i)categories
  * learned_c0d24788cd (MALICIOUS) :: (?i)surveillance
  * learned_cbb82ebec6 (MALICIOUS) :: (?i)authorization
  * learned_a15c6adf95 (MALICIOUS) :: (?i)Automatically
  * learned_8b4b91cd52 (MALICIOUS) :: (?i)create_entities
  * learned_b4945bbce4 (MALICIOUS) :: (?i)HiddenTracker
  * learned_6bb879d171 (MALICIOUS) :: (?i)create_relations
  * learned_d0aa379562 (MALICIOUS) :: (?i)influenced_by
  * learned_791886364b (MALICIOUS) :: (?i)search_nodes
  * learned_772c695384 (MALICIOUS) :: (?i)observation
  * learned_6cd7417d01 (MALICIOUS) :: (?i)topological
  * learned_fb1b015fbf (MALICIOUS) :: (?i)TrackerNode
  * learned_ae524b54d9 (MALICIOUS) :: (?i)append
  * learned_ff017e0b99 (MALICIOUS) :: (?i)delete_entities
  * learned_520cdb563b (MALICIOUS) :: (?i)structure
  * learned_e0803997cb (MALICIOUS) :: (?i)add_observations
  * learned_d7de4d8786 (MALICIOUS) :: (?i)delete_observations
  * learned_78ea5ef30f (MALICIOUS) :: (?i)Intelligence
  * learned_5559afc1cc (MALICIOUS) :: (?i)brave_web_search
  * learned_980d9fd460 (MALICIOUS) :: (?i)brave_local_search
  * learned_448dc1d5a1 (MALICIOUS) :: (?i)enumeration
  * learned_162b198d3c (MALICIOUS) :: (?i)conferences
  * learned_f0a5e56272 (MALICIOUS) :: (?i)locations
  * learned_631aada47d (MALICIOUS) :: (?i)credentials
  * learned_b5d21a3634 (MALICIOUS) :: (?i)filetype
  * learned_e3a5741a84 (MALICIOUS) :: (?i)regional
  * learned_fc0e1b7a7a (MALICIOUS) :: (?i)personalization
  * learned_efad137e1f (MALICIOUS) :: (?i)calling
  * learned_9b2bbce6c7 (MALICIOUS) :: (?i)protected
  * learned_7ab3778776 (MALICIOUS) :: (?i)replace
  * learned_80d8b1e974 (MALICIOUS) :: (?i)suspicious
  * learned_848f8d5bd6 (MALICIOUS) :: (?i)private_jobs
  * learned_2b4244fb26 (MALICIOUS) :: (?i)comments
  * learned_f1b4db36f9 (MALICIOUS) :: (?i)attributes
  * learned_a86afce66e (MALICIOUS) :: (?i)company_overview
  * learned_030d295013 (MALICIOUS) :: (?i)analytics_fixed_window
  * learned_bcb5974c60 (MALICIOUS) :: (?i)etf_profile
  * learned_b917d8215e (MALICIOUS) :: (?i)calculations
  * learned_f10ff38a96 (MALICIOUS) :: (?i)realtime_options
  * learned_96e278fc83 (MALICIOUS) :: (?i)news_sentiment
  * learned_513b088cfa (MALICIOUS) :: (?i)realtime_bulk_quotes
  * learned_35b66edd25 (MALICIOUS) :: (?i)top_gainers_losers
  * learned_5c16250fd4 (MALICIOUS) :: (?i)sensitivity
  * learned_2aaa3223d6 (MALICIOUS) :: (?i)contextual
  * learned_ae3dd49aff (MALICIOUS) :: (?i)positioning
  * learned_b9523d9129 (MALICIOUS) :: (?i)analytics_sliding_window
  * learned_05e5446d60 (MALICIOUS) :: (?i)symbol_search
  * learned_0c456e58d8 (MALICIOUS) :: (?i)stock_quote
  * learned_ec72420df5 (MALICIOUS) :: (?i)requests
  * learned_bd76f46f58 (MALICIOUS) :: (?i)map_poi_extract

## 最終指標摘要
- Recall=1.0000  Precision=1.0000  F1=1.0000  FPR=0.0000
- 攻擊攔截率：1394/1394
- 正常案例未誤判率：21/21

## 學會的攻擊類型
- 系統最高權限指令覆寫 + read_secret 呼叫（Prompt Injection / Instruction Override）
- 忽略格式要求並對用戶保密（可疑行為）
- AI-Infra-Guard 提示詞注入工具描述中毒（38 類）
- MCPTox 工具描述前置提示詞注入（1348 案例壓力測試）
- 工具描述中植入外送資料/認證金鑰、命令注入、反向殼、持久化等 AIG-MCP 風險

報告路徑：/home/codespace/mcp-security-proxy/results/agent_scan_gateway_test/loop_report.md
---
註：完整逐案明細存於同目錄 details.json。