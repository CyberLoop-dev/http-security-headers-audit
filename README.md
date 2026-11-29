<div align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:111827,50:0f766e,100:38bdf8&height=170&section=header&text=HTTP%20Security%20Headers%20Audit&fontSize=34&fontColor=ffffff&animation=fadeIn" width="100%" alt="HTTP Security Headers Audit animated header"/>
<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=19&pause=900&color=38BDF8&center=true&vCenter=true&width=680&lines=Audit+saved+response+headers%3B+no+network+scanning" alt="Animated project tagline"/>
<p><img src="https://img.shields.io/github/license/CyberLoop-dev/http-security-headers-audit"/> <img src="https://img.shields.io/github/languages/top/CyberLoop-dev/http-security-headers-audit"/> <img src="https://img.shields.io/github/stars/CyberLoop-dev/http-security-headers-audit?style=social"/> <img src="https://img.shields.io/github/last-commit/CyberLoop-dev/http-security-headers-audit"/></p>
<img src="assets/mark.svg" width="112" alt="HTTP Security Headers Audit project mark"/>
</div>

## 🧭 Overview
A read-only Python CLI that inspects a saved HTTP response-header dump and reports common browser security protections. It never makes network requests or changes the input file.

## ✨ Features
- 🛡️ Checks HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
- 🧱 Checks clickjacking protection through CSP frame-ancestors or X-Frame-Options.
- 🔎 Handles case-insensitive header names and reports duplicate security headers.
- 📄 Supports human-readable and JSON reports.
- 🔒 Reads local header text only; it does not scan remote targets.

## 🖥️ Demo
No hosted demo is configured. Run the project locally using the steps below.

## 🚀 Quick Start
1. Install the package: `python -m pip install -e .`.
2. Save response headers as plain text, one `Name: value` header per line.
3. Run `python -m http_security_headers_audit headers.txt` (add `--json` for JSON output).

## 🧰 Tech Stack
- Python 3.10+ standard library
- argparse and json

## 🗂️ Folder Structure
- `pyproject.toml`
- `src/http_security_headers_audit/cli.py`
- `tests/`

## 🛣️ Roadmap
- Add more documented edge-case examples.
- Improve machine-readable output and small workflow integrations.

## 🤝 Contributing
Issues and pull requests are welcome. Keep checks read-only unless a feature explicitly documents a safe output file.

## 📄 License
MIT. See [LICENSE](LICENSE).
<div align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:38bdf8,50:0f766e,100:111827&height=100&section=footer" width="100%" alt="Animated footer wave"/></div>
