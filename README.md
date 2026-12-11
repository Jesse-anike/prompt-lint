# PROMPT LINT — Static Prompt Risk Scanner

A rules-based static analyzer for unsafe prompt patterns, exposed credentials, and weak tool-use boundaries.

## Features
- Detect instruction override and system-prompt exfiltration patterns.
- Flag likely hard-coded secrets and API keys.
- Emit JSON findings with severity, rule ID, and line number.

## Run
```bash
python -m unittest discover -s tests -v
python main.py samples/prompt.txt
python main.py samples/prompt.txt --format json
```
Python 3.10+, standard library only. Heuristics are not a proof of safety. Author: Anike-Moses Melie Jesse. MIT License.
