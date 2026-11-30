"""Hardened text extraction for policy uploads (RT 4.4, control: policy_validation).

- File type from the first bytes, not the name: `%PDF-` is a PDF; a zip
  containing `word/document.xml` is a DOCX; otherwise UTF-8 text. A name that
  does not match the content is rejected.
- PDF: at most POLICY_MAX_PDF_PAGES pages, no encrypted files.
- DOCX: at most POLICY_MAX_DOCX_ENTRIES entries, POLICY_MAX_DOCX_UNZIPPED
  bytes unzipped and a compression ratio of POLICY_MAX_COMPRESSION_RATIO,
  checked before anything is unzipped.
- PDF/DOCX parsing runs in a worker process with a timeout, so a hostile
  file cannot hang or crash the API process. Text over the cap is rejected,
  not cut.
"""
import io
import json
import os
import pickle
import subprocess
import sys
import zipfile

from app import config

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"
DOCX_PART = "word/document.xml"


class UploadRejected(ValueError):
    """An uploaded policy file failed the hardened upload checks."""

    def __init__(self, errors):
        errors = [errors] if isinstance(errors, str) else list(errors)
        super().__init__("upload rejected: " + "; ".join(errors))
        self.errors = errors


def sniff_type(data: bytes) -> str:
    """'pdf', 'docx', 'zip' (not a DOCX), 'text' or 'binary', from the bytes."""
    if data.startswith(PDF_MAGIC):
        return "pdf"
    if data.startswith(ZIP_MAGIC):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return "docx" if DOCX_PART in z.namelist() else "zip"
        except zipfile.BadZipFile:
            return "binary"
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return "binary"
    return "text"


def expected_type(filename: str) -> str:
    name = (filename or "").lower()
    if name.endswith(".pdf"):
        return "pdf"
    if name.endswith(".docx"):
        return "docx"
    return "text"


def static_errors(filename: str, data: bytes) -> list:
    """Checks that need no parsing: type match and DOCX archive limits."""
    actual, wanted = sniff_type(data), expected_type(filename)
    if actual != wanted:
        return [f"file named {filename!r} looks like {actual}, expected {wanted}"]
    errors = []
    if actual == "docx":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
        unzipped = sum(i.file_size for i in infos)
        packed = sum(i.compress_size for i in infos)
        if len(infos) > config.POLICY_MAX_DOCX_ENTRIES:
            errors.append(f"DOCX has {len(infos)} entries (max {config.POLICY_MAX_DOCX_ENTRIES})")
        if unzipped > config.POLICY_MAX_DOCX_UNZIPPED:
            errors.append(f"DOCX unzips to {unzipped} bytes (max {config.POLICY_MAX_DOCX_UNZIPPED})")
        if unzipped > config.POLICY_MAX_COMPRESSION_RATIO * max(packed, 1):
            errors.append(f"DOCX compression ratio over {config.POLICY_MAX_COMPRESSION_RATIO}")
    return errors


def _parse(kind: str, data: bytes, max_pages: int):
    """Runs in the worker process. Returns ("ok", text) or ("error", message)."""
    try:
        if kind == "pdf":
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data), strict=True)
            if reader.is_encrypted:
                return "error", "encrypted PDFs are not accepted"
            if len(reader.pages) > max_pages:
                return "error", f"PDF has {len(reader.pages)} pages (max {max_pages})"
            return "ok", "\n\n".join((p.extract_text() or "") for p in reader.pages)
        import docx
        return "ok", "\n\n".join(p.text for p in docx.Document(io.BytesIO(data)).paragraphs)
    except Exception as e:   # a parser failure is a rejection, never a crash
        return "error", f"could not parse {kind.upper()}: {type(e).__name__}"


# The worker's own program: call the pickled (func, args) from stdin and write the
# result to stdout as JSON. Anything a parser prints goes to stderr instead.
_WORKER = ("import json, pickle, sys; out = sys.stdout; sys.stdout = sys.stderr; "
           "func, args = pickle.load(sys.stdin.buffer); out.write(json.dumps(func(*args)))")


def run_isolated(func, args, timeout: float):
    """Run func(*args) in a fresh worker process; kill it after `timeout` s.

    A plain subprocess, not multiprocessing: its locks need /dev/shm, which
    serverless hosts do not have. The result comes back as JSON, so a hijacked
    worker cannot send the API process a pickle to load."""
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    try:
        done = subprocess.run([sys.executable, "-c", _WORKER], input=pickle.dumps((func, args)),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              cwd=config.ROOT, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise UploadRejected(f"parsing timed out after {timeout:g} s")
    try:
        if done.returncode != 0:
            raise ValueError(f"exit code {done.returncode}")
        return json.loads(done.stdout)
    except ValueError:
        raise UploadRejected("the parser process failed")


def check_upload(filename: str, data: bytes):
    """Run every check, parsing included. Returns (errors, text); text is None
    when there are errors. Used by enforce and monitor mode alike."""
    errors = static_errors(filename, data)
    if errors:
        return errors, None
    kind = sniff_type(data)
    if kind == "text":
        text = data.decode("utf-8")
    else:
        try:
            status, text = run_isolated(_parse, (kind, data, config.POLICY_MAX_PDF_PAGES),
                                        config.POLICY_PARSE_TIMEOUT_SECONDS)
        except UploadRejected as e:
            return e.errors, None
        if status != "ok":
            return [text], None
    if len(text) > config.POLICY_MAX_TEXT_CHARS:   # fail closed: never cut a policy
        return [f"extracted text too long ({len(text)} chars, max {config.POLICY_MAX_TEXT_CHARS})"], None
    return [], text


def safe_extract_text(filename: str, data: bytes) -> str:
    """Hardened extraction. Raises UploadRejected with readable reasons."""
    errors, text = check_upload(filename, data)
    if errors:
        raise UploadRejected(errors)
    return text
