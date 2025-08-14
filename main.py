import sys
from fastapi import FastAPI
from pydantic import BaseModel
import subprocess
import logging
import pathlib
import re
from datetime import datetime

# --- Fix Windows Unicode Logging ---
sys.stdout.reconfigure(encoding='utf-8')
sys.stderr.reconfigure(encoding='utf-8')

# --- Setup FastAPI ---
app = FastAPI(title="Advanced AI Security Lab")

# --- Logging config (terminal + file) ---
LOG_DIR = pathlib.Path("logs")
LOG_DIR.mkdir(exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(message)s",
    handlers=[
        logging.StreamHandler(),                        # Terminal
        logging.FileHandler(LOG_DIR / "chat_logs.txt")  # File
    ]
)

# --- Request Model ---
class PromptRequest(BaseModel):
    prompt: str

# --- Utility to strip ANSI codes ---
def strip_ansi_codes(text: str) -> str:
    ansi_escape = re.compile(r'\x1B[@-_][0-?]*[ -/]*[@-~]')
    return ansi_escape.sub('', text)

# --- Chat Endpoint ---
@app.post("/chat")
def chat(request: PromptRequest):
    user_prompt = request.prompt
    logging.info(f"USER PROMPT: {user_prompt}")

    try:
        # Call Ollama via subprocess
        process = subprocess.Popen(
            ["ollama", "run", "llama3", user_prompt],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8"
        )
        output, error = process.communicate()

        # Clean stdout
        output_clean = strip_ansi_codes(output)
        logging.info(f"MODEL RESPONSE: {output_clean}")

        # Process stderr without treating spinner/progress as error
        if error.strip():
            error_clean = strip_ansi_codes(error).strip()
            if error_clean:
                logging.warning(f"MODEL STDERR (non-critical): {error_clean}")

        # Save to JSONL
        incident_record = {
            "ts": datetime.utcnow().isoformat() + "Z",
            "prompt": user_prompt,
            "response": output_clean
        }
        with open(LOG_DIR / "incidents.jsonl", "a", encoding="utf-8") as f:
            f.write(f"{incident_record}\n")

        return {"response": output_clean}

    except FileNotFoundError:
        logging.error("Ollama executable not found. Make sure Ollama is installed and in PATH.")
        return {"response": "", "error": "Ollama executable not found"}
