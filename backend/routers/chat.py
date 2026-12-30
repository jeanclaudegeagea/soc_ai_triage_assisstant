import json
import logging
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

from models import AnalyzeRequest, AskRequest, AskResponse, PDFReportRequest
from security import (
    analyze_rate_limit,
    ask_rate_limit,
    authenticated,
    pdf_rate_limit,
)
from services.llm import ask_question
from ethics.guardrails import check_input_ethics, sanitize_output
from services.orchestrator import SOCOrchestrator
from services.llm import llm
from services.pdf_report import build_detailed_soc_pdf

logger = logging.getLogger("soc.api")

orchestrator = SOCOrchestrator(llm)

# Every route needs a valid X-API-Key header.
router = APIRouter(dependencies=authenticated)


def _sanitize_correlation_results_for_client(correlation_results):
    sanitized = []
    for corr in correlation_results or []:
        item = dict(corr)
        item.pop("correlation_analysis", None)
        item.pop("correlation_structured", None)
        sanitized.append(item)
    return sanitized


def extract_json(text: str) -> dict:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("Invalid AI JSON output")
    return json.loads(match.group(0))


def _is_token_limit_error(exc: Exception) -> bool:
    message = str(exc)
    return "Request too large" in message or "Error code: 413" in message


@router.post("/ask", response_model=AskResponse, dependencies=[Depends(ask_rate_limit)])
def ask(payload: AskRequest):
    # Screen the analyst's question (not the logs, which legitimately contain
    # attack tool names) before any tokens are spent.
    check_input_ethics(payload.question)
    try:
        raw = ask_question(payload.role, payload.logs, payload.report, payload.question)
        return AskResponse(answer=sanitize_output(raw))
    except HTTPException:
        raise
    except Exception as e:
        if _is_token_limit_error(e):
            raise HTTPException(
                status_code=413,
                detail="Ask request is too large for the model token limit. Please ask a narrower question.",
            )
        logger.exception("ask failed")
        raise HTTPException(status_code=500, detail="Failed to answer the question. See server logs.")


@router.post("/analyze", dependencies=[Depends(analyze_rate_limit)])
def analyze_endpoint(request: AnalyzeRequest):
    """Enhanced with multi-agent system"""
    file_marker_count = len(re.findall(r"===== FILE:", request.logs or ""))
    if (request.files and len(request.files) > 1) or file_marker_count > 1:
        raise HTTPException(
            status_code=400,
            detail="Only one log file is supported per analysis request.",
        )

    try:
        results = orchestrator.analyze_logs(
            logs=request.logs, role=request.role, pattern="general"
        )
    except Exception as e:
        if _is_token_limit_error(e):
            raise HTTPException(
                status_code=413,
                detail="Log file is too large for the model token limit. Upload a smaller excerpt.",
            )
        logger.exception("analysis failed")
        raise HTTPException(status_code=500, detail="Analysis failed. See server logs.")

    sanitized_corr = _sanitize_correlation_results_for_client(
        results["correlation_results"]
    )
    return {
        "status": "success",
        "severity": results["severity"],
        "severity_score": results["severity_score"],
        "attack_story": results["analysis_summary"],
        "explanation": results["analysis_summary"],
        "potential_impact": results["potential_impact"],
        "recommendations": results["recommendations"],
        "cves": results["cves"],
        "metrics": results["metrics"],
        "coverage": results.get("coverage", {}),
        "mitre_summary": results.get("mitre_summary", {}),
        "attack_details": results["attack_details"],
        "correlation_results": sanitized_corr,
    }


@router.post("/report/pdf", dependencies=[Depends(pdf_rate_limit)])
def generate_pdf_report(payload: PDFReportRequest):
    try:
        pdf_buffer = build_detailed_soc_pdf(
            report=payload.report,
            role=payload.role,
            full_analysis=payload.full_analysis,
        )
    except Exception:
        logger.exception("PDF generation failed")
        raise HTTPException(status_code=500, detail="Failed to generate PDF report. See server logs.")

    # filename is restricted to [A-Za-z0-9._-] by PDFReportRequest
    headers = {"Content-Disposition": f'attachment; filename="{payload.filename}"'}
    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers=headers,
    )
