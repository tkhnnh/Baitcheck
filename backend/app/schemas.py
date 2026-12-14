from pydantic import BaseModel, Field

class EmailIn(BaseModel):
    sender: str
    reply_to: str | None = None
    subject: str
    body_text: str
    urls: list[str] = []
    spf_pass: bool | None = None
    # Signals computed on-device by the extension (e.g. sender history). Only
    # whitelisted codes are scored; see main.CLIENT_SIGNAL_CODES.
    client_signals: list["Signal"] = Field(default_factory=list, max_length=10)
    
    
   
class Signal(BaseModel):
    code: str
    message: str
    weight: int
    severity: str
    
    
class AnalyzeResponse(BaseModel):
    score: int
    verdict: str
    signals: list[Signal]
    # Checks that crashed or timed out, so a "Safe" verdict is not mistaken
    # for a full scan.
    skipped_checks: list[str] = []


EmailIn.model_rebuild()
