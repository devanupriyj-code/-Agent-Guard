import logging
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from app.models import DetectRequest, DetectResponse, HealthResponse
from app.detector import detect_threats


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


app = FastAPI(
    title="AgentGuard Threat Detection",
    description="Detects prompt injection, sensitive information, and PII before tools/APIs execute.",
    version="1.0.0"
)


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.error(f"Internal error while processing request: {exc}", exc_info=True)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/health", response_model=HealthResponse)
async def health_check():
    return HealthResponse(status="healthy")


@app.post("/detect", response_model=DetectResponse)
async def detect_threats_endpoint(request: DetectRequest):
    try:
        result = detect_threats(
            text=request.text,
            source=request.source.value,
            user_intent=request.user_intent
        )

        logger.info(
            "Detection completed: threats=%s scores=pi:%.2f secrets:%.2f pii:%.2f (input length=%d)",
            result.threats,
            result.prompt_injection,
            result.sensitive_information,
            result.pii,
            len(request.text)
        )

        return DetectResponse(
            prompt_injection=result.prompt_injection,
            sensitive_information=result.sensitive_information,
            pii=result.pii,
            threat_detected=result.threat_detected,
            threats=result.threats,
            reasons=result.reasons,
            details={k: [asdict(d) for d in v] for k, v in result.details.items()}
        )

    except Exception as e:
        logger.error("Detection failed: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Detection failed")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)