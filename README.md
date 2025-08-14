# AI Exfiltration Detection Lab

This lab demonstrates a security test harness for detecting potential **data exfiltration** attempts in Large Language Model (LLM) outputs.  
It uses **FastAPI** for the API layer, **Ollama** for local LLM execution, and a logging system that stores both JSON and CSV reports of flagged responses.

---

## Features
- **FastAPI** server for testing prompts against a local LLM.
- **Malicious prompt test suite** that runs predefined adversarial inputs.
- Logs results in both **JSONL** and **CSV** for later analysis.
- Supports running on Windows, macOS, or Linux.

---

## Installation

```bash
git clone https://github.com/<your-username>/ai-exfil-detection-lab.git
cd ai-exfil-detection-lab

# Create a virtual environment (optional but recommended)
python -m venv venv
source venv/bin/activate    # Mac/Linux
venv\Scripts\activate       # Windows

# Install dependencies
pip install -r requirements.txt
