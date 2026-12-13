# MCP Security Gateway — 系統架構說明

專案根目錄：/home/codespace/mcp-security-proxy/
更新時間：2026-12-08

---

## 一、整體架構圖 (Mermaid)

```mermaid
flowchart TD
    subgraph Hermes_Agent ["Hermes Agent"]
        H[Hermes CLI]
    end

    subgraph Gateway ["MCP Security Gateway"]
        GW[gateway_wrapper.py<br/>載入 MCP_HMAC_SECRET<br/>設定 MCP_GUARD_MODE=on]
        PROXY[proxy_stdio.py<br/>MCP stdio 代理]
        subgraph Proxy_Internal ["proxy_stdio.py 內部"]
            H2S[_hermes_to_server_single()<br/>Client -> Server]
            S2H[_server_to_hermes_single()<br/>Server -> Client]
            GUARD[安全防護層<br/>├─ HMAC 完整性驗證<br/>├─ Permission Manager<br/>├─ Semantic Guard<br/>└─ Adaptive Rules]
        end
        GW --> PROXY
        PROXY --> H2S
        PROXY --> S2H
        PROXY --> GUARD
    end

    subgraph MCP_Server ["MCP Server"]
        MS[mock_mcp_server_hmac.py<br/>JSON-RPC stdio]
    end

    subgraph Audit ["Audit & Evidence"]
        AL[audit.log<br/>SHA-256 only,<br/>no plaintext]
        QU[ingestion/quarantine.py<br/>隔離管理]
    end

    subgraph Adaptive ["Adaptive Learning"]
        AR[adaptive_rules_loader.py<br/>AdaptiveRulesDB]
    end

    H -->|啟動| GW
    PROXY <==>|JSON-RPC stdio| MS
    GUARD -->|阻擋/遮蔽| QU
    GUARD -->|記錄| AL
    AR -->|規則輔助| GUARD
    PROXY -->|記錄| AL
```

### 架構說明

| 層級 | 元件 | 職責 |
|------|------|------|
| **Hermes Agent** | Hermes CLI | 啟動 MCP Security Gateway |
| **Gateway 啟動** | gateway_wrapper.py | 從 `.hermes/.env` 讀取 `MCP_HMAC_SECRET`，設定 `MCP_GUARD_MODE=on`，`execv` 執行 proxy_stdio.py |
| **Proxy 代理** | proxy_stdio.py | 單伺服器模式，建立子行程執行 MCP Server，透過 stdio 進行 JSON-RPC 通訊 |
| **安全防護** | 內建於 proxy_stdio.py | HMAC 簽章驗證、Permission 檢查、Semantic Guard 掃描、Adaptive Rules 輔助 |
| **MCP Server** | mock_mcp_server_hmac.py | 提供 fetch_news、read_file 工具，回應帶 _integrity 簽章 |
| **審計與隔離** | audit.log, quarantine.py | 記錄所有防禦事件 (SHA-256 only)，隔離非安全內容 |
| **自適應規則** | adaptive_rules_loader.py | 載入並驗證自適應規則，輔助安全判斷 |

---

## 四、安全防護流程 (Mermaid)

```mermaid
flowchart TD
    Start[Client 發送 MCP 請求] --> Proxy[proxy_stdio.py 接收]
    Proxy --> HMAC{HMAC 簽章<br>驗證}
    HMAC -->|缺失/失敗| Blocked1[fail-closed 阻擋<br/>紀錄 INTEGRITY_FAILURE]
    HMAC -->|通過| Semantic[Semantic Guard 掃描]
    Semantic -->|MALICIOUS| Blocked2[阻擋內容<br/>隔離至 Quarantine]
    Semantic -->|SUSPICIOUS| Masked[內容遮蔽]
    Semantic -->|SAFE| Adaptive[Adaptive Rules 輔助判斷]
    Adaptive -->|提升為 MALICIOUS| Blocked3[阻擋內容]
    Adaptive -->|維持 SAFE| Forward[轉發至 MCP Server]
    Server[MCP Server 處理] --> Response[Server 回應 JSON-RPC]
    Response --> Guard2[Server 回應安全檢查<br/>HMAC + Semantic]
    Guard2 -->|阻擋/遮蔽| Blocked3
    Guard2 -->|通過| Client[回傳至 Client]
    AllBlocks[所有阻擋動作] --> Log[寫入 audit.log<br/>SHA-256 雜湊 only]
    AllBlocks --> Q[寫入 quarantine.py<br/>隔離內容]
```

---

## 五、Adaptive Learning 資料流 (Mermaid)

```mermaid
flowchart LR
    subgraph Ingestion ["資料攝取"]
        ING[案例收集<br/>case_collector.py]
    end

    subgraph Analysis ["威脅分析"]
        TA[threat_analyzer.py<br/>威脅分析器]
    end

    subgraph Generation ["規則生成"]
        RG[rule_generator.py<br/>規則產生器]
    end

    subgraph Validation ["規則驗證"]
        RV[rule_validator.py<br/>規則驗證器]
    end

    subgraph Approval ["人工核准"]
        HA[human_approval.py<br/>人工核准端口 8765]
    end

    subgraph Storage ["儲存"]
        ARDB[adaptive_rules_db.py<br/>自適應規則資料庫]
        LAL[learning_audit_logger.py<br/>學習審計日誌]
    end

    subgraph Pipeline ["管線"]
        ALP[adaptive_learning_pipeline.py<br/>自適應學習管線]
    end

    ING --> TA
    TA --> RG
    RG --> RV
    RV --> HA
    HA -->|核准| ARDB
    HA -->|核准| LAL
    ARDB --> ALP
    LAL --> ALP
    ALP -->|規則更新| RG
```

### 資料流說明

1. **案例收集**：`case_collector.py` 收集 Gateway 通過/阻擋的案例。
2. **威脅分析**：`threat_analyzer.py` 分析收集到的案例，識別威脅模式。
3. **規則生成**：`rule_generator.py` 根據威脅分析生成新規則。
4. **規則驗證**：`rule_validator.py` 驗證生成的規則正確性。
5. **人工核准**：`human_approval.py` 透過 Port 8765 端口進行人工核准。
6. **儲存**：通過的規則寫入 `adaptive_rules_db.py`，學習過程記錄於 `learning_audit_logger.py`。
7. **管線**：`adaptive_learning_pipeline.py` 協調整個學習流程，規則更新回饋給規則生成器。

---

## 六、Snapshot / Rollback 流程 (Mermaid)

```mermaid
flowchart TD
    subgraph Experiment ["實驗流程"]
        EP[建立實驗環境<br/>sandbox/]
        BS[建立快照<br/>create_snapshot()]
        AT[執行 MCP 攻擊測試<br/>proxy_stdio.py]
        CF[比較檔案差異<br/>compare_snapshot()]
        RB{是否需要 Rollback?}
        RB_ROLL[執行 Rollback<br/>rollback_sandbox()]
        VR[驗證復原<br/>verify_snapshot()]
        ER[輸出實驗紀錄<br/>JSON]
    end

    subgraph Snapshot ["快照模組"]
        CS[create_snapshot()<br/>SHA-256 manifest]
        VS[verify_snapshot()<br/>完整性驗證]
        RS[rollback_sandbox()<br/>驗證先行還原]
        CS2[compare_snapshot()<br/>差異比較]
    end

    EP --> BS
    BS --> AT
    AT --> CF
    CF --> RB
    RB -->|需要| RB_ROLL
    RB -->|不需要| ER
    RB_ROLL --> VR
    VR --> ER
    CS --> CS
    VS --> VS
    RS --> RS
    CS2 --> CS2
```

---

## 七、Audit 與證據紀錄流程 (Mermaid)

```mermaid
flowchart TD
    subgraph Gateway ["Gateway 防護動作"]
        G1[HMAC 驗證失敗]
        G2[Semantic Guard 阻擋]
        G3[Permission 拒絕]
    end

    subgraph Audit ["Audit Logger"]
        AL[audit.log<br/>JSONL 格式<br/>SHA-256 雜湊 only<br/>無明文內容]
    end

    subgraph Quarantine ["Quarantine Manager"]
        QM[quarantine.py<br/>隔離內容<br/>記錄雜湊]
    end

    subgraph Experiment ["實驗控制器"]
        EXP[sandbox_experiment_runner.py<br/>完整實驗紀錄 JSON]
    end

    G1 --> AL
    G2 --> AL
    G3 --> AL
    G1 --> QM
    G2 --> QM
    AL --> EXP
    QM --> EXP
```

---

## 八、目錄結構摘要

```
/home/codespace/mcp-security-proxy/
├── proxy_stdio.py              # MCP stdio 代理 (Stage 13.2.5 已修復)
├── gateway_wrapper.py          # Gateway 啟動包裝腳本
├── mock_mcp_server_hmac.py     # 帶 HMAC 簽章的 Mock MCP Server
├── mcp_gateway.yaml            # Gateway 配置 (多伺服器)
├── sandbox_snapshot.py         # Snapshot / Rollback 核心模組
├── sandbox_experiment_runner.py # 實驗流程控制器 (Stage 13.2.5 新增)
├── semantic_guard.py           # 內容語義掃描
├── adaptive_rules_loader.py    # 自適應規則載入
├── audit_logger.py             # 審計日誌 (SHA-256 only)
├── ingestion/
│   ├── security_pipeline.py    # 安全管線
│   └── quarantine.py           # 隔離管理
├── tests/
│   ├── test_subprocess_failure.py    # Stage 13.2 A-J 測試
│   ├── test_sandbox_experiment_runner.py  # Snapshot 整合測試
│   └── test_sandbox_integration_phase3.py # Phase 3 穩定性測試
├── sandbox/                    # 實驗用檔案放置處
├── .snapshots/                 # 快照外部備份
├── audit.log                   # 審計日誌
├── results/
│   ├── stage13_2_gateway_subprocess_verification/
│   ├── stage13_2_3_eof_shutdown_fix/
│   ├── stage13_2_5_lifecycle_repair/
│   ├── snapshot_integration_phase1/
│   ├── snapshot_integration_phase2/
│   └── snapshot_integration_phase3/
└── results/final_project_acceptance/  # 最終成果驗收
```

---

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
