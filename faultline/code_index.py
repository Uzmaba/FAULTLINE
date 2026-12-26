"""Read a source ZIP in memory and search it. Nothing is written, imported or run."""
import io, re, stat, zipfile
from pathlib import PurePosixPath
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".cs", ".sql", ".json", ".yaml", ".yml", ".toml", ".md", ".txt"}
MAX_ZIP, MAX_FILES, MAX_FILE, MAX_TOTAL = 10_000_000, 500, 1_000_000, 20_000_000
SECRET = re.compile(r"""(?i)((?:api_?key|secret|password|passwd|token)\w*["']?\s*[:=]\s*)(["'])[^"'\n]+\2""")
URL_PASSWORD = re.compile(r"(\w+://[^/\s:]+:)[^@\s]+@")


def redact(text: str) -> str:
    return URL_PASSWORD.sub(r"\1[REDACTED]@", SECRET.sub(r"\1\2[REDACTED]\2", text))


def read_zip(data: bytes) -> dict[str, str]:
    if len(data) > MAX_ZIP:
        raise ValueError("The ZIP is larger than 10 MB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError(f"The ZIP has more than {MAX_FILES} entries.")
        files, total = {}, 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or re.match(r"[A-Za-z]:", name) or ".." in name.split("/"):
                raise ValueError(f"Unsafe path in ZIP: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"Symlinks are not allowed: {name}")
            if info.is_dir() or PurePosixPath(name).suffix.lower() not in EXTENSIONS:
                continue
            with archive.open(info) as handle:
                content = handle.read(MAX_FILE + 1)
            total += len(content)
            if len(content) > MAX_FILE or total > MAX_TOTAL:
                raise ValueError("The extracted source is too large.")
            files[name] = redact(content.decode("utf-8", errors="replace"))
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
        raise ValueError("The ZIP is damaged, encrypted or uses unsupported compression.") from error
    if not files:
        raise ValueError("No supported source files were found in the ZIP.")
    return files


def _words(text: str) -> str:
    """Split snake_case and camelCase so identifiers match log words."""
    return re.sub(r"([a-z])([A-Z])", r"\1 \2", text).replace("_", " ").lower()


class CodeIndex:
    def __init__(self, files: dict[str, str]):
        self.chunks = []
        for path, text in files.items():
            lines = text.splitlines()
            for start in range(0, len(lines), 25):
                part = lines[start:start + 30]
                self.chunks.append((path, start + 1, start + len(part), "\n".join(part)))
        if not self.chunks:
            raise ValueError("The source files are empty.")
        self.vectorizer = TfidfVectorizer(preprocessor=_words, stop_words="english")
        self.matrix = self.vectorizer.fit_transform(c[3] for c in self.chunks)

    def search(self, query: str, limit: int = 5) -> list[dict]:
        scores = cosine_similarity(self.vectorizer.transform([query]), self.matrix)[0]
        analyze = self.vectorizer.build_analyzer()
        results = []
        for i in scores.argsort()[::-1][:limit]:
            if scores[i] <= 0:
                break
            path, start, end, text = self.chunks[i]
            results.append(dict(path=path, start=start, end=end, text=text, score=float(scores[i]),
                                terms=sorted(set(analyze(query)) & set(analyze(text)))))
        return results
