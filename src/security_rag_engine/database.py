import os
import chromadb
from chromadb.utils import embedding_functions
from config import CHROMA_PERSIST_DIR, FULL_KB_CHROMA_DIR, EMBEDDING_MODEL

_EF_CACHE = None


def get_chroma_client(path: str | None = None):
    return chromadb.PersistentClient(path=path or CHROMA_PERSIST_DIR)


from pathlib import Path


def _enable_local_hf_cache_if_present() -> None:
    """Skip outbound HuggingFace Hub checks when the embedding model is cached locally."""
    hub_dir = Path(os.getenv("HF_HOME") or (Path.home() / ".cache" / "huggingface")) / "hub"
    slug = EMBEDDING_MODEL.replace("/", "--")
    candidates = [hub_dir / f"models--{slug}", hub_dir / f"models--sentence-transformers--{slug}"]
    if any(p.exists() for p in candidates):
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")


def get_embedding_function():
    global _EF_CACHE
    if _EF_CACHE is None:
        _enable_local_hf_cache_if_present()
        _EF_CACHE = embedding_functions.SentenceTransformerEmbeddingFunction(model_name=EMBEDDING_MODEL)
    return _EF_CACHE


def get_collection(name: str = "security_knowledge"):
    client = get_chroma_client(CHROMA_PERSIST_DIR)
    ef = get_embedding_function()
    collection = client.get_or_create_collection(
        name=name,
        embedding_function=ef
    )
    return collection


def get_knowledge_collection(name: str = "security_knowledge"):
    """Prefer the populated multi-source ChromaDB corpus when present."""
    if FULL_KB_CHROMA_DIR and os.path.isdir(FULL_KB_CHROMA_DIR):
        try:
            client = chromadb.PersistentClient(path=FULL_KB_CHROMA_DIR)
            col = client.get_collection(name=name)
            if col.count() > 0:
                return col
        except Exception:
            pass
    return get_collection(name=name)
