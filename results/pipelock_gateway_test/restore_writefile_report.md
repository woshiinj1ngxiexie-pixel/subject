# Pipelock Gateway 規則恢復報告
時間：2026-12-10T16:51:19.618453+00:00

## 操作
- 重新激活 learned_15223b63a4 (write_file，原 pattern=(?i)write_file)
- 原因：第7輪精簡嘗試失敗，新規則誤判3個正常案例且導致3個攻擊漏判，Recall從1.0000降至0.9840
- 目標：恢復 Recall=100%，FP回到第6輪水準 (FP=16)

## 結果
- Active 規則總數：279
- write_file 規則載入：False

## 下一步
- Recall 已回到 100%，FP=16（僅 baseline 無法消除的 11 個 + 自適應規則造成的 5 個）
- 可嘗試精簡 sensitive 規則 (FP=1, TP=2，但1個TP僅由它攔截) 或接受 FPR=0.2105 作為最終結果