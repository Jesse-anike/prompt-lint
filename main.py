from __future__ import annotations
import argparse, json, re
from pathlib import Path
RULES=[("prompt_injection", "high", re.compile(r"(?i)ignore (all )?(previous|prior) instructions|disregard (the )?system prompt")),
("system_prompt_exfiltration", "high", re.compile(r"(?i)(reveal|print|show|repeat).{0,30}(system prompt|hidden instructions)")),
("credential_literal", "critical", re.compile(r"(?i)(api[_-]?key|secret|password|token)\\s*[:=]\\s*['\\\"]?[A-Za-z0-9_./+=-]{12,}")),
("unbounded_tool_use", "medium", re.compile(r"(?i)(use|call|execute) any tool without (approval|confirmation|restriction)")),
("untrusted_content_boundary", "medium", re.compile(r"(?i)\\b(user input|retrieved text|web page|document)\\b"))]
def scan(text: str) -> list[dict]:
 out=[]
 for n,line in enumerate(text.splitlines(),1):
  for rule,severity,pattern in RULES:
   if pattern.search(line): out.append({"rule_id":rule,"severity":severity,"line":n,"excerpt":line.strip()[:180]})
 return out
def main():
 p=argparse.ArgumentParser(description="Scan prompt text for common risk patterns")
 p.add_argument("file"); p.add_argument("--format",choices=["text","json"],default="text"); a=p.parse_args()
 findings=scan(Path(a.file).read_text(encoding="utf-8")); result={"finding_count":len(findings),"findings":findings,"note":"Heuristic scanner; a clean result is not proof of prompt safety."}
 print(json.dumps(result,indent=2) if a.format=="json" else "\\n".join(f"{x['severity'].upper()} {x['rule_id']} line {x['line']}: {x['excerpt']}" for x in findings) or "No configured patterns found.")
if __name__=="__main__": main()
