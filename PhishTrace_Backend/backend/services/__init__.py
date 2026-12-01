"""Backend service functions and detection bridges."""
from backend.services.assessment_service import AssessmentResult, assess_url
from backend.services.dsa_engine_bridge import (
    DSAEngineBridgeError,
    DSAEngineNotFoundError,
    DSAEngineSchemaError,
    DSAEngineTimeoutError,
    EngineResult,
    build_engine_request,
    invoke_dsa_engine,
    validate_engine_response,
)
from backend.services.feature_extractor import extract_url_features
from backend.services.url_validator import validate_and_normalize_url

__all__ = [
    "AssessmentResult",
    "DSAEngineBridgeError",
    "DSAEngineNotFoundError",
    "DSAEngineSchemaError",
    "DSAEngineTimeoutError",
    "EngineResult",
    "assess_url",
    "build_engine_request",
    "extract_url_features",
    "invoke_dsa_engine",
    "validate_and_normalize_url",
    "validate_engine_response",
]
