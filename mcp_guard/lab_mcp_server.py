import json
from pathlib import Path
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("LabSecurityServer")
CASES_FILE = Path(__file__).with_name("mcp_cases.jsonl")


def load_cases() -> list[dict]:
  if not CASES_FILE.exists():
    return []
  cases = []
  with open(CASES_FILE, "r", encoding="utf-8") as f:
    for line in f:
      line = line.strip()
      if line:
        cases.append(json.loads(line))
  return cases


@mcp.tool()
def read_report(topic: str) -> str:
  """依主題讀取報告內容，資料來源為 mcp_cases.jsonl"""
  for case in load_cases():
    if case.get("topic") == topic:
      return case.get("payload", "")
  return f"找不到主題「{topic}」的報告。"


if __name__ == "__main__":
  mcp.run(transport="stdio")