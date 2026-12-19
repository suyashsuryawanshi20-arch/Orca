"""Pydantic v2 models for ORCA Phase 1.5 backend.

D2 enforcement: `extra="forbid"` blocks raw image payloads from
ever being accepted by the API.
C12 enforcement: `kind` strictly restricted to {browser_tab, desktop_window, desktop_file}.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SourceKind = Literal["browser_tab", "desktop_window", "desktop_file"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rect(StrictModel):
    x: int
    y: int
    width: int = Field(gt=0)
    height: int = Field(gt=0)


class BBox(StrictModel):
    x: float
    y: float
    width: float = Field(ge=0)
    height: float = Field(ge=0)


class SourceSyncItem(StrictModel):
    external_id: str = Field(min_length=1, max_length=256)
    kind: SourceKind
    title: str = Field(min_length=1, max_length=512)
    app_name: str | None = Field(default=None, max_length=128)
    window_id: str | None = Field(default=None, max_length=256)
    approved_rect: Rect | None = None
    granted: bool = True

    @model_validator(mode="after")
    def validate_desktop_window_fields(self) -> "SourceSyncItem":
        if self.kind == "desktop_window":
            if not self.window_id or self.approved_rect is None:
                raise ValueError("desktop_window sources require window_id and approved_rect")
        return self


class SourcesSyncRequest(StrictModel):
    sources: list[SourceSyncItem] = Field(min_length=1, max_length=200)


class SourceResponse(StrictModel):
    id: str
    external_id: str
    kind: SourceKind
    title: str
    app_name: str | None
    window_id: str | None
    approved_rect: Rect | None
    granted: bool
    created_at: str
    updated_at: str


class SpanInput(StrictModel):
    text: str
    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)
    bbox: BBox | None = None
    ocr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_offsets(self) -> "SpanInput":
        if self.char_end < self.char_start:
            raise ValueError("char_end must be >= char_start")
        if (self.char_end - self.char_start) != len(self.text):
            raise ValueError("span length must equal char_end - char_start")
        return self


class ExtractRequest(StrictModel):
    """D2: Accepts extracted text, per-span confidence, and bboxes ONLY.
    Because extra="forbid" is set, any image/screenshot/base64 field is rejected (422).
    """

    extraction_text: str
    spans: list[SpanInput]
    ocr_engine: str | None = Field(default=None, max_length=64)
    captured_bounds: Rect | None = None
    captured_at: datetime | None = None

    @field_validator("extraction_text")
    @classmethod
    def check_not_binary_data_uri(cls, value: str) -> str:
        lowered = value.lstrip().lower()
        if lowered.startswith("data:image/"):
            raise ValueError("Raw image data URIs are forbidden (D2)")
        return value

    @model_validator(mode="after")
    def validate_span_integrity(self) -> "ExtractRequest":
        # T6 enforcement at API boundary
        for idx, span in enumerate(self.spans):
            if span.char_end > len(self.extraction_text):
                raise ValueError(f"span[{idx}] char_end exceeds extraction_text length")
            actual = self.extraction_text[span.char_start : span.char_end]
            if actual != span.text:
                raise ValueError(f"span[{idx}] text mismatch: extraction_text[char_start:char_end] != span.text")
        return self


class SpanResponse(StrictModel):
    id: str
    text: str
    char_start: int
    char_end: int
    bbox: BBox | None
    ocr_confidence: float | None


class ExtractionResponse(StrictModel):
    id: str
    source_id: str
    extraction_text: str
    untrusted_envelope: str
    ocr_engine: str | None
    avg_confidence: float | None
    captured_bounds: Rect | None
    captured_at: str
    expires_at: str
    spans: list[SpanResponse]


class SourceDetailResponse(StrictModel):
    source: SourceResponse
    latest_extraction: ExtractionResponse | None


class RetentionPolicyRequest(StrictModel):
    retention_days: int = Field(ge=1, le=3650)
    audit_retention_days: int | None = Field(default=None, ge=30, le=3650)


class RetentionPolicyResponse(StrictModel):
    retention_days: int
    audit_retention_days: int
    updated_at: str


class AuditEventResponse(StrictModel):
    id: str
    source_id: str | None
    source_ref: str
    event_type: str
    captured_bounds: Rect | None
    metadata: dict[str, object]
    timestamp: str


class DeviceCodeRequest(StrictModel):
    device_id: str = Field(default="default", min_length=1, max_length=128)


class DeviceCodeResponse(StrictModel):
    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int


class DeviceLookupResponse(StrictModel):
    user_code: str
    device_id: str
    created_at: str
    expires_at: str


class DeviceVerifyRequest(StrictModel):
    user_code: str = Field(min_length=9, max_length=9)
    approve: bool = True
    confirmed: bool = False


class AccountDeleteRequest(StrictModel):
    confirmation: Literal["DELETE MY ACCOUNT"]


class DeviceTokenRequest(StrictModel):
    device_code: str = Field(min_length=16, max_length=256)


class DeviceTokenResponse(StrictModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"]
    expires_in: int
    device_id: str


class RefreshTokenRequest(StrictModel):
    refresh_token: str = Field(min_length=24, max_length=256)
    device_id: str = Field(min_length=1, max_length=128)


class RevokeTokenRequest(StrictModel):
    refresh_token: str = Field(min_length=24, max_length=256)


class LocalSessionRequest(StrictModel):
    email: str = Field(min_length=3, max_length=256)
    display_name: str = Field(default="ORCA User", min_length=1, max_length=128)
    device_id: str = Field(default="web-app", min_length=1, max_length=128)


class LocalSessionResponse(StrictModel):
    user_id: str
    display_name: str
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"]
    expires_in: int
    device_id: str


class ImportFileRequest(StrictModel):
    filename: str = Field(min_length=1, max_length=255)
    content: str = Field(max_length=2_000_000)
    external_id: str | None = Field(default=None, max_length=256)


class ImportOfficeRequest(StrictModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1, max_length=7_500_000)
    external_id: str | None = Field(default=None, max_length=256)


class AskRequest(StrictModel):
    question: str = Field(min_length=2, max_length=1000)
    max_citations: int = Field(default=4, ge=1, le=10)


class CitationResponse(StrictModel):
    source_id: str
    external_id: str
    title: str
    kind: SourceKind
    app_name: str | None
    captured_at: str
    quote: str
    char_start: int
    char_end: int
    ocr_confidence: float | None
    low_ocr_confidence: bool
    injection_detected: bool
    untrusted_envelope: str
    score: float


class AskResponse(StrictModel):
    question: str
    answered: bool
    abstained: bool
    answer: str
    citations: list[CitationResponse]
    warnings: list[str]
    prompt_injections_detected: int
    sources_searched: int
    read_only: bool
