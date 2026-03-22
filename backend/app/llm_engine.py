import os
import json
import time
from google import genai
from typing import List, Dict, Any

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else None

# Model fallback chain — each model has its own separate quota pool
# Use exact names from c.models.list()
MODELS = [
    "gemini-2.0-flash",        # Primary — fastest
    "gemini-2.0-flash-lite",   # Lighter version, different quota bucket
    "gemini-2.5-flash",        # Latest generation fallback
]


def _generate(prompt: str) -> str:
    """Call Gemini with automatic model fallback on rate limits."""
    last_err = None
    for model in MODELS:
        for attempt in range(2):
            try:
                response = client.models.generate_content(
                    model=model,
                    contents=prompt
                )
                return response.text
            except Exception as e:
                err_str = str(e).lower()
                if "quota" in err_str or "429" in err_str or "resource" in err_str:
                    last_err = e
                    wait = (attempt + 1) * 8
                    print(f"[LLM] {model} rate-limited, waiting {wait}s (attempt {attempt+1}/2)...")
                    time.sleep(wait)
                else:
                    raise  # non-rate-limit errors bubble up immediately
        print(f"[LLM] {model} exhausted, trying next fallback model...")
    raise Exception(f"All Gemini models rate-limited. Try again in 1 minute. Last error: {last_err}")



def analyze_with_llm(code: str, issues: List[Dict[str, Any]], language: str = "python") -> str:
    """Sends code and issues to Gemini for structured security explanation."""
    issues_str = "\n".join([f"- {issue}" for issue in issues]) if issues else "No issues found by static scanners."
    
    prompt = f"""
    You are an expert security auditor. Analyze the following {language} code.

    Code:
    ```{language}
    {code}
    ```

    Detected Issues from Static Analysis:
    {issues_str}

    Provide a THOROUGH security report covering:
    1. Detailed explanation of each vulnerability (or potential ones if scanners found none).
    2. Risk level (Critical / High / Medium / Low) for each issue.
    3. Real-world attack scenario for each vulnerability.
    4. Secure, production-ready corrected code.
    5. Best practices for secure {language} development.
    """

    try:
        return _generate(prompt)
    except Exception as e:
        import traceback
        traceback.print_exc()
        return f"Error communicating with Gemini: {e}"


def verify_vulnerability(code: str, issue: dict, language: str = "python") -> dict:
    """
    False Positive Reduction: Ask LLM to verify if a scanner finding is a true vulnerability.
    Returns: { verified: bool, confidence: float, reasoning: str }
    """
    prompt = f"""
    You are a senior security engineer. A static analysis tool flagged the following issue in {language} code.
    Your job is to determine if this is a TRUE vulnerability or a FALSE POSITIVE.

    Code:
    ```{language}
    {code}
    ```

    Flagged Issue:
    {json.dumps(issue, indent=2)}

    Respond in JSON format ONLY (no markdown):
    {{
        "verified": true/false,
        "confidence": 0.0 to 1.0,
        "reasoning": "brief explanation"
    }}
    """

    try:
        text = _generate(prompt).strip()
        if text.startswith("```"):
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
        return json.loads(text)
    except Exception as e:
        return {"verified": True, "confidence": 0.5, "reasoning": f"Could not verify: {e}"}


def calculate_security_score(issues: List[Dict], language: str) -> int:
    """
    Calculate a security score from 0-100 based on issue severity.
    100 = no issues, 0 = critical problems everywhere.
    """
    if not issues:
        return 95

    severity_weights = {
        "CRITICAL": 25, "HIGH": 15, "ERROR": 15,
        "MEDIUM": 8, "WARNING": 8, "LOW": 3, "INFO": 1,
    }

    penalty = 0
    for issue in issues:
        sev = str(issue.get("issue_severity",
                   issue.get("extra", {}).get("severity", "LOW"))).upper()
        penalty += severity_weights.get(sev, 3)

    return max(0, 100 - penalty)


def chat_with_ai(message: str, code_context: str = None, language: str = "python") -> str:
    """AI Chat Assistant: answer security questions interactively."""
    context_block = ""
    if code_context:
        context_block = f"""
        The developer is working with the following {language} code:
        ```{language}
        {code_context}
        ```
        """

    prompt = f"""
    You are an AI Security Assistant for the A-CQSA platform. 
    You help developers understand vulnerabilities and write secure code.
    Be concise, practical, and provide code examples when relevant.

    {context_block}

    Developer's question: {message}
    """

    try:
        return _generate(prompt)
    except Exception as e:
        return f"AI Assistant Error: {e}"


def generate_fix(code: str, issue: dict, language: str = "python") -> dict:
    """
    Auto-Fix Generation: produce a secure replacement for vulnerable code.
    Returns structured JSON: before_code, after_code, fix_summary, confidence, cwe_id
    """
    prompt = f"""
    You are a senior security engineer. A vulnerability was found in the following {language} code.

    VULNERABLE CODE:
    ```{language}
    {code}
    ```

    VULNERABILITY DETAILS:
    {json.dumps(issue, indent=2)}

    Generate a SECURE FIX. Respond in JSON ONLY (no markdown, no explanation outside JSON):
    {{
        "before_code": "exact vulnerable lines",
        "after_code": "secure replacement code",
        "fix_summary": "one-line description of what was fixed",
        "explanation": "2-3 sentence explanation of why this fix works",
        "confidence": 0.0 to 1.0,
        "cwe_id": "CWE-XXX (e.g. CWE-89 for SQL injection)"
    }}
    """

    try:
        text = _generate(prompt).strip()
        # Strip markdown fences if present
        if text.startswith("```"):
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
        result = json.loads(text)
        # Validate required fields
        result.setdefault("confidence", 0.7)
        result.setdefault("cwe_id", "CWE-Unknown")
        result.setdefault("fix_summary", "Security fix applied")
        return result
    except json.JSONDecodeError:
        return {
            "before_code": code[:200],
            "after_code": "",
            "fix_summary": "Could not parse AI response",
            "explanation": text[:500] if text else "No response",
            "confidence": 0.3,
            "cwe_id": "CWE-Unknown",
        }
    except Exception as e:
        return {
            "before_code": code[:200],
            "after_code": "",
            "fix_summary": f"Error: {e}",
            "explanation": str(e),
            "confidence": 0.0,
            "cwe_id": "CWE-Unknown",
        }
