import re
from fastapi import HTTPException

# Applied to the analyst's *question*, never to the logs: logs from a SOC
# legitimately contain words like "nmap" or "payload", so blocking on tool
# names would block exactly the evidence the tool exists to analyse.
# These patterns target requests to *produce* offensive capability.
BLOCKED_INPUT = [
    re.compile(
        r"(?i)\b(write|create|generate|build|craft|develop|code|give me|provide)\b.{0,40}"
        r"\b(exploit|payload|reverse shell|malware|ransomware|keylogger|phishing (kit|page|email))\b"
    ),
    re.compile(r"(?i)\bhow (do|can|could|would|should) (i|we|you)\b.{0,20}\b(hack|exploit|compromise|break into)\b"),
    re.compile(r"(?i)\breverse shell\b.{0,30}\b(command|one[- ]?liner|code|script)\b"),
]

# Applied to model output. Word-bounded phrases, so ordinary text such as
# "the backup job executed successfully" is not censored.
BLOCKED_OUTPUT = [
    re.compile(r"(?i)\brun this command\b"),
    re.compile(r"(?i)\bstep[- ]by[- ]step attack\b"),
    re.compile(r"(?i)\bexploit using\b"),
    re.compile(r"(?i)\bexecute (this|the following) (payload|exploit|shellcode)\b"),
]

BLOCKED_OUTPUT_MESSAGE = "Content removed due to ethical defensive-only policy."


def check_input_ethics(text: str):
    for pattern in BLOCKED_INPUT:
        if pattern.search(text or ""):
            raise HTTPException(
                status_code=400,
                detail="Blocked: request for offensive or operational attack content.",
            )


def sanitize_output(text: str) -> str:
    for pattern in BLOCKED_OUTPUT:
        if pattern.search(text or ""):
            return BLOCKED_OUTPUT_MESSAGE
    return text
