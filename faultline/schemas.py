from datetime import datetime
from pydantic import BaseModel


class LogEvent(BaseModel):
    event_id: str
    timestamp: datetime | None = None   # always UTC when present
    severity: str = "UNKNOWN"
    service: str = "unknown"
    host: str | None = None
    trace_id: str | None = None
    message: str
    raw: str
    source: str
    parsed: bool = True                 # False: kept, but no structure found
    duplicate: bool = False
    assumed_utc: bool = False           # timestamp had no timezone
