import os
import json
from langchain_groq import ChatGroq
from langchain_core.prompts import PromptTemplate
from prompts.analyze_prompt import ANALYZE_PROMPT
from prompts.chat_prompt import CHAT_PROMPT
from services import signatures
from services.text_utils import question_terms, select_log_context, wrap_untrusted
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama-3.1-8b-instant", api_key=os.getenv("GROQ_API_KEY"), temperature=0.1
)

analyze_prompt = PromptTemplate(
    template=ANALYZE_PROMPT, input_variables=["role", "logs", "pattern"]
)

chat_prompt = PromptTemplate(
    template=CHAT_PROMPT, input_variables=["role", "logs", "report", "question"]
)

CHAT_LOG_CHARS = 6000
CHAT_REPORT_CHARS = 4000


def analyze_logs(role, logs, pattern):
    return (
        (analyze_prompt | llm)
        .invoke({"role": role, "logs": wrap_untrusted(logs), "pattern": pattern})
        .content
    )


def ask_question(role, logs, report, question):
    question = str(question or "")
    logs = str(logs or "")
    suspicious = [
        line
        for line in logs.splitlines()
        if signatures.detect_attack_types(line)
        or any(k in line.lower() for k in signatures.ERROR_KEYWORDS)
    ]
    # Keep lines that mention what the analyst asked about (IPs, users, hosts),
    # then suspicious lines, instead of only the head and tail of the file.
    safe_logs = select_log_context(
        logs,
        max_chars=CHAT_LOG_CHARS,
        priority_terms=question_terms(question),
        priority_lines=suspicious,
    )
    safe_report = _compact_report(report)

    return (
        (chat_prompt | llm)
        .invoke(
            {
                "role": role,
                "logs": wrap_untrusted(safe_logs),
                "report": safe_report,
                "question": question,
            }
        )
        .content
    )


def _truncate_text(text: str, max_chars: int = 4000) -> str:
    if len(text) <= max_chars:
        return text

    head = int(max_chars * 0.7)
    tail = max_chars - head
    return (
        f"{text[:head]}\n\n[TRUNCATED FOR TOKEN LIMIT]\n\n{text[-tail:]}"
    )


def _short(value, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def _compact_report(report) -> str:
    if isinstance(report, dict):
        metrics = report.get("metrics") or {}
        correlations = [
            {
                "verdict": c.get("verdict"),
                "confidence": c.get("confidence"),
                "attack_campaign": c.get("attack_campaign"),
                "ip_correlation": c.get("ip_correlation"),
                "time_correlation": c.get("time_correlation"),
                "event_count": len(c.get("events") or []),
                "reasoning": _short(c.get("reasoning"), 300),
            }
            for c in (report.get("correlation_results") or [])[:10]
        ]
        attacks = [
            {
                "log_entry": _short(a.get("log_entry"), 200),
                "detected_patterns": a.get("detected_patterns"),
                "occurrences": a.get("occurrences", 1),
            }
            for a in (report.get("attack_details") or [])[:10]
        ]
        compact = {
            "severity": report.get("severity"),
            "severity_score": report.get("severity_score"),
            "analysis_summary": _short(
                report.get("analysis_summary")
                or report.get("attack_story")
                or report.get("explanation"),
                1200,
            ),
            "potential_impact": _short(report.get("potential_impact"), 400),
            "recommendations": (report.get("recommendations") or [])[:5],
            "cves": (report.get("cves") or [])[:10],
            "event_count": metrics.get("event_count"),
            "top_ips": (metrics.get("top_ips") or [])[:5],
            "attack_count": len(report.get("attack_details") or []),
            "attacks": attacks,
            "correlation_count": len(report.get("correlation_results") or []),
            "correlations": correlations,
        }
        # The report embeds LLM output derived from untrusted logs, so it is
        # fenced as data too.
        return wrap_untrusted(
            _truncate_text(json.dumps(compact, ensure_ascii=True), max_chars=CHAT_REPORT_CHARS)
        )

    return wrap_untrusted(_truncate_text(str(report or ""), max_chars=CHAT_REPORT_CHARS))
