"""Turn JSON-lines, CSV and plain-text logs into LogEvent records."""
import csv, json, re
from datetime import datetime, timezone
from pathlib import PurePath
from config.settings import LOG_EXTENSIONS, MAX_LINES, MAX_UPLOAD_BYTES
from faultline.schemas import LogEvent

TS = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?")
LEVEL = re.compile(r"\b(DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL|FATAL)\b", re.I)
SERVICE = re.compile(r"\[([\w.-]+)\]|\bservice=([\w.-]+)")
HOST = re.compile(r"\bhost=([\w.-]+)")
TRACE = re.compile(r"\btrace_?id=([\w-]+)", re.I)
ALIASES = {"WARNING": "WARN", "FATAL": "CRITICAL"}


def _time(text):
    """Return (UTC datetime or None, whether UTC was assumed)."""
    try:
        value = datetime.fromisoformat(str(text).strip().replace(",", ".").replace("Z", "+00:00"))
    except ValueError:
        return None, False
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc), True
    return value.astimezone(timezone.utc), False


def _level(text):
    word = str(text or "UNKNOWN").strip().upper()
    return ALIASES.get(word, word)


def _from_fields(data):
    data = {str(k).lower(): v for k, v in data.items() if v not in (None, "")}
    message = data.get("message") or data.get("msg")
    if message is None:
        return None
    stamp, assumed = _time(data.get("timestamp") or data.get("time") or "")
    return dict(timestamp=stamp, assumed_utc=assumed, message=str(message),
                severity=_level(data.get("severity") or data.get("level")),
                service=str(data.get("service", "unknown")),
                host=str(data["host"]) if "host" in data else None,
                trace_id=str(data["trace_id"]) if "trace_id" in data else None)


def _from_text(line):
    ts, level, service = TS.search(line), LEVEL.search(line), SERVICE.search(line)
    host, trace = HOST.search(line), TRACE.search(line)
    if not (ts or level):
        return None
    message = line
    for match in (ts, level, service, host, trace):
        if match:
            message = message.replace(match.group(0), "", 1)
    stamp, assumed = _time(ts.group(0)) if ts else (None, False)
    return dict(timestamp=stamp, assumed_utc=assumed,
                severity=_level(level.group(1) if level else None),
                service=(service.group(1) or service.group(2)) if service else "unknown",
                host=host.group(1) if host else None,
                trace_id=trace.group(1) if trace else None,
                message=" ".join(message.split()) or line)


def _records(lines, is_csv):
    """Yield (raw_text, fields or None)."""
    if is_csv:
        reader = csv.reader(lines)
        try:
            header = next(reader, [])
            start = reader.line_num
            for row in reader:
                raw = "\n".join(lines[start:reader.line_num])
                start = reader.line_num
                if row:
                    ok = len(row) == len(header)
                    yield raw, _from_fields(dict(zip(header, row))) if ok else None
        except csv.Error as error:
            raise ValueError(f"The CSV file is malformed: {error}") from error
        return
    for line in lines:
        if not line.strip():
            continue
        if line.lstrip().startswith("{"):
            try:
                yield line, _from_fields(json.loads(line))
            except (json.JSONDecodeError, RecursionError):
                yield line, None
        else:
            yield line, _from_text(line)


def parse_log(filename: str, content: bytes) -> list[LogEvent]:
    suffix = PurePath(filename).suffix.lower()
    if suffix not in LOG_EXTENSIONS:
        raise ValueError("Unsupported file type. Upload a .log, .txt or .csv file.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise ValueError("The file is larger than the 10 MB limit.")
    if b"\x00" in content:
        raise ValueError("This looks like a binary file. Save the log as UTF-8 text.")
    lines = content.decode("utf-8-sig", errors="replace").splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError(f"The file has more than {MAX_LINES:,} lines.")
    events, seen = [], set()
    for number, (raw, fields) in enumerate(_records(lines, suffix == ".csv"), 1):
        fields = fields if fields is not None else dict(message=raw, parsed=False)
        events.append(LogEvent(event_id=f"EVT-{number:05d}", raw=raw, source=filename,
                               duplicate=raw in seen, **fields))
        seen.add(raw)
    if not events:
        raise ValueError("The file has no log records.")
    return events
