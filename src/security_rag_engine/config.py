import os
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_FULL_KB = str(_REPO_ROOT / "backend" / "rag" / "data" / "chroma_db")
_DEFAULT_FALLBACK_DB = str(Path(__file__).resolve().parent / "chroma_security_db")

LM_STUDIO_URL = os.getenv("LM_STUDIO_URL", "http://localhost:11434/v1")
MODEL_NAME = os.getenv("MODEL_NAME", "qwen2.5:7b")
CHROMA_PERSIST_DIR = os.getenv("CHROMA_PERSIST_DIR", _DEFAULT_FALLBACK_DB)
FULL_KB_CHROMA_DIR = os.getenv("FULL_KB_CHROMA_DIR", _DEFAULT_FULL_KB)
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")
TEMPERATURE = float(os.getenv("TEMPERATURE", "0.1"))
RAG_DISTANCE_THRESHOLD = float(os.getenv("RAG_DISTANCE_THRESHOLD", "0.58"))
