# Stage 13.2 — proxy_stdio.py 差異分析 (proxy_stdio_diff.md)

測試時間：2026-12-07

## 一、diff 結果

`diff proxy_stdio.py.bak.stage13_2 proxy_stdio.py` 僅有一行差異：

```
27a28
> from adaptive_rules_db import AdaptiveRulesDB
```

## 二、差異詳情

| 位置 | 內容 | 類型 |
|------|------|------|
| 第 28 行 (新增) | `from adaptive_rules_db import AdaptiveRulesDB` | 新增導入語句 |

## 三、AdaptiveRulesDB import 是否必要

**是必要的。**

證據：`proxy_stdio.py` 第 357 行（`__init__` 方法）直接使用了 `AdaptiveRulesDB()`：

```python
self.rules_db = AdaptiveRulesDB()
```

如果沒有這個 import，`proxy_stdio.py` 啟動時會拋出：

```
NameError: name 'AdaptiveRulesDB' is not defined. Did you mean: 'AdaptiveRulesLoader'?
```

這會導致 Gateway 無法啟動，所有子行程測試都無法進行。

## 四、該修改是否可能造成其他錯誤

**不會。** 分析如下：

1. `adaptive_rules_db.py` 已存在於專案中，是 Stage 10-12 的正式模組。
2. `AdaptiveRulesDB` 類別已在該模組中正確定義。
3. 這個 import 僅用於實例化 `self.rules_db`，不改變任何邏輯。
4. 已備份原始檔案：`proxy_stdio.py.bak.stage13_2` (SHA-256: b07494538832bb70665ca8c54d5c0727badb449bcb352b16c3d6bdfa2d202a7d)。

## 五、結論

`proxy_stdio.py` 的修復是必要的最小變更，僅補充缺失的導入語句，不會引入新錯誤。Gateway 子行程測試失敗的根本原因**不在 proxy_stdio.py**，而在 Mock Server 本身（見 `mock_server_analysis.md`）。
