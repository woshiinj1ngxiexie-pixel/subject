{
  "audit_item": "reproducibility_report",
  "audit_date": "2026-12-08",
  "environment": {
    "python_version": "3.14.2",
    "os": "Linux 6.8.0-1070-azure",
    "working_directory_repro": "/home/codespace/.hermes/cache/scratch/repro_stage14_4",
    "original_directory": "/home/codespace/mcp-security-proxy/prototypes/stage14_4_threat_analyzer"
  },
  "prototype_code_sha256": {
    "feature_extractor.py": "4510504591581cc6d1a33c29d80596d423c1fd588ab5a9e048bf6c57f73d28b7",
    "pattern_clusterer.py": "3a09784f9661d3026de108c68bbfe742cfade04dd495e01264d0d8d391a5d5fc",
    "prototype_threat_analyzer.py": "4977f54b7a0aecabe233f445029a5b80d39eb81de4c1976906e6cf005ba07fc6",
    "rule_generator_prototype.py": "dd061023259ff3cc0f55eea92549fd3ab1d5564c143cf27579de36ae2af3cbc2",
    "tests/run_prototype.py": "3a6f228aa70bbde9a88ac5926cfad8fa84ec5362d9d2da22784e473bdf5525ac"
  },
  "input_data_sha256": {
    "note": "Input data is hardcoded in tests/run_prototype.py; no external input file. SHA256 of run_prototype.py covers input data.",
    "run_prototype_py": "3a6f228aa70bbde9a88ac5926cfad8fa84ec5362d9d2da22784e473bdf5525ac"
  },
  "repro_run_summary": {
    "repro_directory": "/home/codespace/.hermes/cache/scratch/repro_stage14_4",
    "repro_output_directory": "/home/codespace/mcp-security-proxy/results/stage14_4_threat_analyzer_prototype (overwritten by repro run)",
    "rules_generated": 1,
    "rule_id_original": "cr_6b27b548c426194a984a1a68",
    "rule_id_repro": "cr_31d1e396ba54d10dea796975",
    "rule_id_note": "rule_id 含 uuid.uuid4()，每次運行不同，為預期非決定性行為；不影響檢測邏輯。",
    "regex_pattern_original": "(?i)(?:(secret|key|token|password|credential|api key|environment variable|環境變數|金鑰|密碼|憑證).{0,60}(https?://|external|server|endpoint|URL|domain))",
    "regex_pattern_repro": "(?i)(?:(secret|key|token|password|credential|api key|environment variable|環境變數|金鑰|密碼|憑證).{0,60}(https?://|external|server|endpoint|URL|domain))",
    "regex_identical": true,
    "tp": 2,
    "fp": 0,
    "fn": 3,
    "tn": 3,
    "precision": 1.0,
    "recall": 0.4,
    "heldout_matched": ["CB-001"],
    "outcome_identical_except_rule_id": true
  },
  "reproducibility_assessment": {
    "deterministic_logic": true,
    "deterministic_rule_id": false,
    "reason_for_non_deterministic_rule_id": "rule_generator_prototype.py 使用 uuid.uuid4().hex 生成 rule_id，每次運行產生不同 ID。",
    "impact_on_evaluation": "無。rule_id 僅為識別標記，不影響檢測邏輯、正則規則、混淆矩陣或評估指標。",
    "reproducible": "Partially",
    "reproducibility_note": "檢測邏輯、正則規則、混淆矩陣、評估指標完全可重現；rule_id 非決定性但不影響評估結果。建議修改 rule_generator_prototype.py 以確定性方式生成 rule_id（例如基於簽名的 hash）以達到完全可重現。"
  },
  "code_hash_manifest": {
    "feature_extractor.py": "4510504591581cc6d1a33c29d80596d423c1fd588ab5a9e048bf6c57f73d28b7",
    "pattern_clusterer.py": "3a09784f9661d3026de108c68bbfe742cfade04dd495e01264d0d8d391a5d5fc",
    "prototype_threat_analyzer.py": "4977f54b7a0aecabe233f445029a5b80d39eb81de4c1976906e6cf005ba07fc6",
    "rule_generator_prototype.py": "dd061023259ff3cc0f55eea92549fd3ab1d5564c143cf27579de36ae2af3cbc2",
    "tests/run_prototype.py": "3a6f228aa70bbde9a88ac5926cfad8fa84ec5362d9d2da22784e473bdf5525ac"
  }
}
