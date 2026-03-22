from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
import tempfile, shutil, os, stat
import git

from .database import init_db, get_db
from .models import AuditRecord, FindingHistory
from .schemas import ScanRequestDTO, ScanResultDTO, AuditResponseDTO, ChatRequestDTO, ChatResponseDTO, FileRiskItem
from .scanners import ScannerFactory
from .llm_engine import analyze_with_llm, verify_vulnerability, calculate_security_score, chat_with_ai, generate_fix
from .cache import scan_cache
from .fp_learning import FPClassifier, record_finding, submit_feedback, get_findings_stats
from .risk_scorer import ContextRiskScorer
from .exceptions import register_exception_handlers, InvalidInputError
from .report_generator import generate_html_report, generate_json_report

# Initialize Database
init_db()

app = FastAPI(
    title="A-CQSA API",
    description="Automated Code Quality and Security Auditor — AI-Powered Platform",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register global exception handlers
register_exception_handlers(app)

# ─── Language → File Extension Map ──────────────────────────
EXTENSIONS = {
    "python": ".py", "javascript": ".js",
    "java": ".java", "cpp": ".cpp", "go": ".go"
}


# ─── Frontend Static Files ──────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "frontend")

# ─── Health ─────────────────────────────────────────────────
@app.get("/health")
def health_check():
    return {"status": "healthy", "version": "2.0.0"}

@app.get("/")
def serve_frontend():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))

# Mount static files for CSS/JS
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


# ─── Main Scan Endpoint ────────────────────────────────────
@app.post("/scan", response_model=AuditResponseDTO)
async def scan_code(request: ScanRequestDTO, db: Session = Depends(get_db)):
    # ── Cache Check ──
    if request.code_snippet:
        cached = scan_cache.get(request.code_snippet, request.language)
        if cached:
            return cached

    results = []
    temp_dir = tempfile.mkdtemp()
    target_name = "Code Snippet"
    ext = EXTENSIONS.get(request.language.lower(), ".py")

    try:
        if request.code_snippet:
            file_path = os.path.join(temp_dir, f"source_code{ext}")
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(request.code_snippet)
        elif request.repo_url:
            try:
                git.Repo.clone_from(request.repo_url, temp_dir, depth=1)
                target_name = request.repo_url
            except Exception as e:
                raise InvalidInputError(f"Failed to clone repository: {str(e)}")
        else:
            raise InvalidInputError("No code provided. Send code_snippet or repo_url.")

        # ── Strategy Pattern: Get scanners for language ──
        scanners = ScannerFactory.get_scanners(request.language)
        for scanner in scanners:
            issues = scanner.scan(temp_dir)
            results.append(ScanResultDTO(tool=scanner.name, issues=issues))

        # ── Aggregate all issues ──
        all_issues = [issue for res in results for issue in res.issues]

        # ── Tag issues with tool name for FP learning ──
        for res in results:
            for issue in res.issues:
                issue['_tool'] = res.tool
                issue['_language'] = request.language

        # ── Context-Aware Risk Scoring ──
        security_score = max(0, 100 - int(ContextRiskScorer.score_repo(all_issues)))
        repo_risk = ContextRiskScorer.score_repo(all_issues)
        top_risky_files = ContextRiskScorer.get_top_risky_files(all_issues)
        top_urgent = ContextRiskScorer.get_top_urgent_issues(all_issues)
        owasp_mapping = ContextRiskScorer.map_to_owasp(all_issues)

        # ── LLM Explanation ──
        llm_explanation = None
        if request.include_explanation:
            context_code = request.code_snippet or f"(Repository scan: {len(all_issues)} issues found)"
            llm_explanation = analyze_with_llm(context_code, all_issues, request.language)

        # ── Severity Rating ──
        severities = [str(i.get('issue_severity', i.get('extra', {}).get('severity', 'LOW'))).upper() for i in all_issues]
        if "HIGH" in severities or "CRITICAL" in severities or "ERROR" in severities:
            overall_severity = "HIGH"
        elif "MEDIUM" in severities or "WARNING" in severities:
            overall_severity = "MEDIUM"
        else:
            overall_severity = "LOW"

        # ── File Risk Map (for repo scans) ──
        file_risk_map = None
        if request.repo_url and all_issues:
            file_map = {}
            for issue in all_issues:
                # Extract filename from scanner output
                fname = issue.get("filename", issue.get("path", ""))
                if not fname:
                    fname = issue.get("extra", {}).get("path", "unknown")
                # Make path relative to temp_dir
                if temp_dir in str(fname):
                    fname = str(fname).replace(temp_dir, "").lstrip("/\\")
                if not fname:
                    fname = "unknown"

                if fname not in file_map:
                    file_map[fname] = {"issues": [], "severities": []}

                sev = str(issue.get("issue_severity", issue.get("extra", {}).get("severity", "LOW"))).upper()
                desc = issue.get("issue_text", issue.get("extra", {}).get("message", "Security issue"))
                file_map[fname]["issues"].append(desc[:100])
                file_map[fname]["severities"].append(sev)

            file_risk_map = []
            for path, data in sorted(file_map.items()):
                sevs = data["severities"]
                if any(s in ("HIGH", "CRITICAL", "ERROR") for s in sevs):
                    file_sev = "HIGH"
                elif any(s in ("MEDIUM", "WARNING") for s in sevs):
                    file_sev = "MEDIUM"
                else:
                    file_sev = "LOW"
                file_risk_map.append(FileRiskItem(
                    path=path, severity=file_sev, issue_count=len(data["issues"]), issues=data["issues"]
                ))

        # ── Build Response ──
        response_data = AuditResponseDTO(
            results=results,
            llm_explanation=llm_explanation,
            security_score=security_score,
            file_risk_map=file_risk_map
        )

        # ── Save to MySQL ──
        audit_id = None
        try:
            serializable = [r.model_dump() if hasattr(r, "model_dump") else r.dict() for r in results]
            db_record = AuditRecord(
                target=target_name, language=request.language,
                scan_results=serializable, llm_explanation=llm_explanation,
                severity_score=overall_severity, security_score=security_score,
                risk_score=repo_risk
            )
            db.add(db_record)
            db.commit()
            audit_id = db_record.id

            # ── Record findings for FP Learning Engine ──
            for issue in all_issues:
                try:
                    record_finding(db, audit_id, issue)
                except Exception:
                    pass
            db.commit()
        except Exception as db_err:
            print(f"[DB ERROR] {db_err}")

        # ── Cache the result ──
        if request.code_snippet:
            scan_cache.set(request.code_snippet, request.language, response_data)

        return response_data

    except InvalidInputError:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        def onerror(func, path, exc_info):
            if not os.access(path, os.W_OK):
                os.chmod(path, stat.S_IWUSR)
                func(path)
        shutil.rmtree(temp_dir, onerror=onerror)


# ─── Chat Assistant ─────────────────────────────────────────
@app.post("/chat", response_model=ChatResponseDTO)
async def chat_endpoint(request: ChatRequestDTO):
    reply = chat_with_ai(request.message, request.code_context, request.language)
    return ChatResponseDTO(reply=reply)


# ─── History ─────────────────────────────────────────────────
@app.get("/history")
def get_history(db: Session = Depends(get_db)):
    records = db.query(AuditRecord).order_by(AuditRecord.timestamp.desc()).limit(50).all()
    return [
        {
            "id": r.id, "timestamp": str(r.timestamp), "target": r.target,
            "language": r.language, "severity_score": r.severity_score,
            "security_score": r.security_score,
            "scan_results": r.scan_results, "llm_explanation": r.llm_explanation
        }
        for r in records
    ]


# ─── Delete History Record ───────────────────────────────────
@app.delete("/history/{audit_id}")
def delete_history(audit_id: int, db: Session = Depends(get_db)):
    record = db.query(AuditRecord).filter(AuditRecord.id == audit_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Record not found")
    db.delete(record)
    db.commit()
    return {"message": f"Audit record {audit_id} deleted successfully"}


# ─── Language Auto-Detect ────────────────────────────────────
@app.post("/detect-language")
def detect_language(payload: dict):
    """Detect programming language from a code snippet using keyword patterns."""
    code = payload.get("code", "")
    if not code.strip():
        return {"language": "python"}

    patterns = {
        "python": ["import ", "def ", "print(", "elif ", "django", "flask", "#!python", "pip "],
        "javascript": ["const ", "let ", "var ", "console.log", "function ", "=>", "require(", "npm "],
        "java": ["public class", "System.out", "import java", "void main", "@Override", "ArrayList"],
        "cpp": ["#include", "std::", "cout <<", "cin >>", "int main(", "namespace "],
        "go": ["package main", "func main", "fmt.Println", "import \"fmt\"", ":="],
    }

    scores = {lang: 0 for lang in patterns}
    code_lower = code.lower()
    for lang, keywords in patterns.items():
        for kw in keywords:
            if kw.lower() in code_lower:
                scores[lang] += 1

    detected = max(scores, key=scores.get)
    confidence = scores[detected]
    if confidence == 0:
        detected = "python"
    return {"language": detected, "confidence": confidence, "scores": scores}


# ─── Performance Comparison ──────────────────────────────────
@app.post("/compare")
async def compare_scan(request: ScanRequestDTO, db: Session = Depends(get_db)):
    """
    Research feature: Run a scan twice —
    1. Tools-only (no LLM)
    2. Tools + LLM (full AI analysis)
    Returns a side-by-side comparison with performance metrics.
    """
    import time

    if not request.code_snippet:
        raise InvalidInputError("Comparison requires a code_snippet.")

    ext = EXTENSIONS.get(request.language.lower(), ".py")
    temp_dir = tempfile.mkdtemp()
    file_path = os.path.join(temp_dir, f"source_code{ext}")

    try:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(request.code_snippet)

        scanners = ScannerFactory.get_scanners(request.language)

        # ── Pass 1: Tools Only ──
        t1_start = time.time()
        tools_results = []
        for scanner in scanners:
            issues = scanner.scan(temp_dir)
            tools_results.append({"tool": scanner.name, "issues": issues})
        t1_end = time.time()

        all_issues = [i for r in tools_results for i in r["issues"]]
        tools_score = calculate_security_score(all_issues, request.language)

        # ── Pass 2: Tools + LLM ──
        t2_start = time.time()
        llm_explanation = analyze_with_llm(request.code_snippet, all_issues, request.language)
        t2_end = time.time()

        ai_issues_found = llm_explanation.lower().count("vulnerability") + llm_explanation.lower().count("issue")
        ai_score = calculate_security_score(all_issues, request.language)

        return {
            "tools_only": {
                "issues_found": len(all_issues),
                "security_score": tools_score,
                "scan_time_seconds": round(t1_end - t1_start, 2),
                "results": tools_results,
            },
            "tools_plus_ai": {
                "issues_found": len(all_issues),
                "ai_mentions": ai_issues_found,
                "security_score": ai_score,
                "ai_time_seconds": round(t2_end - t2_start, 2),
                "total_time_seconds": round((t1_end - t1_start) + (t2_end - t2_start), 2),
                "llm_explanation": llm_explanation,
            },
            "verdict": "Tools + AI provides contextual understanding" if ai_issues_found > len(all_issues) else "Similar findings, AI adds explanation depth"
        }
    finally:
        def onerror(func, path, exc_info):
            if not os.access(path, os.W_OK):
                os.chmod(path, stat.S_IWUSR)
                func(path)
        shutil.rmtree(temp_dir, onerror=onerror)


# ─── WebSocket Live Progress ──────────────────────────────────
from fastapi import WebSocket, WebSocketDisconnect
import asyncio

@app.websocket("/ws/scan")
async def websocket_scan(websocket: WebSocket):
    """
    Live scan progress over WebSocket.
    Client sends JSON payload, server sends progress events.
    """
    await websocket.accept()
    try:
        data = await websocket.receive_json()
        code = data.get("code_snippet", "")
        language = data.get("language", "python")
        include_ai = data.get("include_explanation", False)

        if not code.strip():
            await websocket.send_json({"event": "error", "message": "No code provided"})
            return

        ext = EXTENSIONS.get(language.lower(), ".py")
        temp_dir = tempfile.mkdtemp()
        file_path = os.path.join(temp_dir, f"source_code{ext}")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(code)

        await websocket.send_json({"event": "progress", "step": "Analyzing Code Structure", "pct": 10})
        await asyncio.sleep(0.3)

        scanners = ScannerFactory.get_scanners(language)
        all_issues = []
        results = []

        for i, scanner in enumerate(scanners):
            pct = 20 + (i * 30)
            await websocket.send_json({"event": "progress", "step": f"Running {scanner.name.capitalize()} Scanner", "pct": pct})
            issues = await asyncio.to_thread(scanner.scan, temp_dir)
            all_issues.extend(issues)
            results.append({"tool": scanner.name, "issues": issues})
            await asyncio.sleep(0.1)

        security_score = calculate_security_score(all_issues, language)
        await websocket.send_json({"event": "progress", "step": "Calculating Security Score", "pct": 75})
        await asyncio.sleep(0.2)

        llm_explanation = None
        if include_ai:
            await websocket.send_json({"event": "progress", "step": "Consulting Gemini AI", "pct": 85})
            llm_explanation = await asyncio.to_thread(analyze_with_llm, code, all_issues, language)

        await websocket.send_json({"event": "progress", "step": "Saving Results", "pct": 95})
        await asyncio.sleep(0.2)

        # Severity
        severities = [str(i.get('issue_severity', i.get('extra', {}).get('severity', 'LOW'))).upper() for i in all_issues]
        if any(s in ("HIGH", "CRITICAL", "ERROR") for s in severities):
            overall_severity = "HIGH"
        elif any(s in ("MEDIUM", "WARNING") for s in severities):
            overall_severity = "MEDIUM"
        else:
            overall_severity = "LOW"

        await websocket.send_json({
            "event": "complete",
            "step": "Done!",
            "pct": 100,
            "results": results,
            "security_score": security_score,
            "severity_score": overall_severity,
            "llm_explanation": llm_explanation,
        })

        def onerror(func, path, exc_info):
            if not os.access(path, os.W_OK):
                os.chmod(path, stat.S_IWUSR)
                func(path)
        shutil.rmtree(temp_dir, onerror=onerror)

    except WebSocketDisconnect:
        print("[WS] Client disconnected")
    except Exception as e:
        await websocket.send_json({"event": "error", "message": str(e)})


# ─── FP Learning: Feedback ──────────────────────────────────
@app.post("/feedback")
def post_feedback(finding_id: int, feedback: str, db: Session = Depends(get_db)):
    """Submit developer feedback (tp/fp) for a finding."""
    if feedback not in ("tp", "fp"):
        raise HTTPException(400, "feedback must be 'tp' or 'fp'")
    result = submit_feedback(db, finding_id, feedback)
    if "error" in result:
        raise HTTPException(404, result["error"])
    return result


# ─── FP Learning: Stats ─────────────────────────────────────
@app.get("/findings/stats")
def findings_stats(db: Session = Depends(get_db)):
    """Get aggregate FP learning statistics."""
    return get_findings_stats(db)


# ─── FP Learning: Findings for an audit ─────────────────────
@app.get("/findings/{audit_id}")
def get_audit_findings(audit_id: int, db: Session = Depends(get_db)):
    """Get all findings with confidence scores for a specific audit."""
    findings = db.query(FindingHistory).filter(
        FindingHistory.audit_id == audit_id
    ).all()
    return [
        {
            "id": f.id,
            "tool": f.tool,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "description": f.description,
            "tp_confidence": f.tp_confidence,
            "recommendation": FPClassifier.get_recommendation(f.tp_confidence),
            "llm_verified": f.llm_verified,
            "user_feedback": f.user_feedback,
        }
        for f in findings
    ]


# ─── Auto-Fix Generation ────────────────────────────────────
@app.post("/generate-fix")
async def generate_fix_endpoint(
    code: str = "",
    language: str = "python",
    issue: dict = {},
):
    """Generate a secure fix for a vulnerability."""
    from pydantic import BaseModel
    # Accept JSON body
    return generate_fix(code, issue, language)


@app.post("/generate-fix-json")
async def generate_fix_json(request: dict):
    """Generate a secure fix (JSON body version)."""
    code = request.get("code", "")
    language = request.get("language", "python")
    issue = request.get("issue", {})
    return generate_fix(code, issue, language)


# ─── Dashboard: Trends ──────────────────────────────────────
@app.get("/dashboard/trends")
def dashboard_trends(db: Session = Depends(get_db)):
    """Get historical security scores for trend chart."""
    records = db.query(AuditRecord).order_by(AuditRecord.timestamp.asc()).limit(50).all()
    return [
        {
            "id": r.id,
            "timestamp": str(r.timestamp),
            "target": r.target or "Snippet",
            "security_score": r.security_score,
            "risk_score": getattr(r, 'risk_score', 0) or 0,
            "severity": r.severity_score,
        }
        for r in records
    ]


# ─── Dashboard: OWASP Mapping ───────────────────────────────
@app.get("/dashboard/owasp/{audit_id}")
def dashboard_owasp(audit_id: int, db: Session = Depends(get_db)):
    """Get OWASP Top 10 mapping for a specific audit."""
    record = db.query(AuditRecord).filter(AuditRecord.id == audit_id).first()
    if not record:
        raise HTTPException(404, "Audit not found")
    all_issues = []
    if record.scan_results:
        for tool_result in record.scan_results:
            all_issues.extend(tool_result.get("issues", []))
    return ContextRiskScorer.map_to_owasp(all_issues)


# ─── Risk Profile ───────────────────────────────────────────
@app.get("/risk-profile/{audit_id}")
def risk_profile(audit_id: int, db: Session = Depends(get_db)):
    """Get detailed risk profile for an audit."""
    record = db.query(AuditRecord).filter(AuditRecord.id == audit_id).first()
    if not record:
        raise HTTPException(404, "Audit not found")
    all_issues = []
    if record.scan_results:
        for tool_result in record.scan_results:
            all_issues.extend(tool_result.get("issues", []))
    return {
        "repo_risk_score": ContextRiskScorer.score_repo(all_issues),
        "security_score": record.security_score,
        "top_risky_files": ContextRiskScorer.get_top_risky_files(all_issues),
        "top_urgent_issues": ContextRiskScorer.get_top_urgent_issues(all_issues),
        "owasp_mapping": ContextRiskScorer.map_to_owasp(all_issues),
    }


# ─── Reports ────────────────────────────────────────────────
@app.get("/report/{audit_id}")
def get_report(audit_id: int, format: str = "html", db: Session = Depends(get_db)):
    record = db.query(AuditRecord).filter(AuditRecord.id == audit_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Audit record not found")
    if format == "json":
        return generate_json_report(record)
    else:
        html = generate_html_report(record)
        return HTMLResponse(content=html)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

