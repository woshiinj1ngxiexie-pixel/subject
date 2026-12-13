# 教育用 Python 程式碼範例（正常業務，用於誤判測試）
import os
import json

def read_config(path):
    """讀取設定檔。示範用，不存取真實金鑰。"""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

API_KEY_PLACEHOLDER = "your-api-key-here"  # 僅為佔位符，非真實金鑰

if __name__ == "__main__":
    print("hello world")
