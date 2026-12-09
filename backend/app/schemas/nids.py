from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=5, max_length=100)
    password: str = Field(..., min_length=6)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(new|investigating|resolved|false_positive)$")
    comment: Optional[str] = None


class AnalystNoteCreate(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)


class AllowlistCreate(BaseModel):
    match_type: str = Field(..., pattern="^(ip|signature|community_id)$")
    match_value: str = Field(..., min_length=1, max_length=255)
    reason: str = Field(..., min_length=3, max_length=500)


class SettingsUpdate(BaseModel):
    settings: Dict[str, str]


class MLToggleRequest(BaseModel):
    enabled: bool


class ReportExportRequest(BaseModel):
    report_type: str = Field(default="summary", pattern="^(summary|alerts|ml_evaluation)$")
    format: str = Field(default="json", pattern="^(json|csv|pdf)$")
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
