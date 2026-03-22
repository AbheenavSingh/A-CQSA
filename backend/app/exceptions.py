from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


class ScannerError(Exception):
    """Raised when a scanner fails to execute."""
    pass

class LLMTimeoutError(Exception):
    """Raised when the LLM API times out or fails."""
    pass

class InvalidInputError(Exception):
    """Raised when user input is invalid."""
    pass


def register_exception_handlers(app):
    """Register global exception handlers on the FastAPI app."""

    @app.exception_handler(ScannerError)
    async def scanner_error_handler(request: Request, exc: ScannerError):
        return JSONResponse(
            status_code=500,
            content={"error": "scanner_error", "detail": str(exc)}
        )

    @app.exception_handler(LLMTimeoutError)
    async def llm_timeout_handler(request: Request, exc: LLMTimeoutError):
        return JSONResponse(
            status_code=504,
            content={"error": "llm_timeout", "detail": str(exc)}
        )

    @app.exception_handler(InvalidInputError)
    async def invalid_input_handler(request: Request, exc: InvalidInputError):
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_input", "detail": str(exc)}
        )

    @app.exception_handler(Exception)
    async def generic_error_handler(request: Request, exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "detail": str(exc)}
        )
