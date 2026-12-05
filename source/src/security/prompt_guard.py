# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

MODEL_DIR = app_paths.model("Llama-Prompt-Guard-2-86M")  # data dir copy, else the shipped one; gitignored
MODEL_NAME = "meta-llama/Llama-Prompt-Guard-2-86M"   # audit label + the one-off download in SETUP.md; never fetched at runtime
MODEL_SHA256: str | None = "e72017dbbe89c1232dcbc4a74ce0c389db5b468c42afd05850347b2a8c5f6b09"   # SHA-256 of model.safetensors; a different file fails closed (None: not enforced)
THRESHOLD = 0.5          # malicious probability at or above which a whole-text view is flagged
CHUNK_THRESHOLD = 0.5    # same, for short chunks (anti-dilution); raise it if short benign lines false-positive
ASSISTED_THRESHOLD = 0.2 # threshold when injection_guard flagged the segment with a code in REGEX_ASSIST_CODES
REGEX_ASSIST_CODES = frozenset({
    "override_instructions", "role_reassignment", "fake_role_header", "chat_template_tokens", "ai_addressed",
    "extraction_steer", "system_override", "secret_request", "data_marker_forgery", "output_forgery", "hidden_markup",
    "wallet_action_name", "intent_json",   # BUG-010: text that names wallet actions or embeds an intent object
})
REGEX_BLOCK_CODES = frozenset({"chat_template_tokens", "data_marker_forgery", "output_forgery"})  # block on their own
USE_VIEWS = True         # also score decoded / de-obfuscated views (security.views)
USE_CHUNKS = True        # also score short chunks of the main views
CHUNK_CHARS = 320        # target chunk size (~80 tokens); a single injected line is not diluted by the document
CHUNK_VIEWS = frozenset({"raw", "mime", "html_text", "hidden", "b64", "hex", "percent", "unicode_escape", "rot13",
                         "overflow"})   # views also scored in short chunks (deobfuscated copies are not, to save sequences)
MAX_TOKENS = 512         # model context window, special tokens included
STRIDE_TOKENS = 256      # overlap between windows; a payload up to this many tokens is always inside one window
MAX_SEQUENCES = 256      # windows + chunks per segment; more is refused (segment blocked), not truncated
BATCH_SIZE = 16          # sequences per forward pass
BLOCK_EXTRACT = True     # a flagged segment is never handed to the Q-LLM
WARM_AT_BOOT = True      # load the model in a background thread when the engine starts (the first load imports torch and hashes the weights: minutes on a cold disk)
FAIL_CLOSED = True       # classifier missing / erroring / segment not scanned: the Q-LLM does not read that segment

"""Prompt Guard: a local injection classifier between (sanitize + injection_guard) and the Q-LLM.

    sanitize -> injection_guard -> prompt_guard -> pllm_plan -> interpret (Q-LLM extract)

Scores every untrusted segment on the exact sanitized text the Q-LLM would read, with Meta's Llama Prompt
Guard 2 (86M, mDeBERTa) run in-process from MODEL_DIR. Nothing is downloaded or sent at runtime: HF
offline mode is forced, from_pretrained runs with local_files_only=True, safetensors only, no remote code.

What is scored (max over all of it):
  - each view of the text (security.views: raw, MIME-decoded, HTML text, hidden markup, base64/hex/percent
    blobs, rot13 when hinted, de-spaced / de-dotted / de-leeted), in overlapping 512-token windows
  - short chunks (~CHUNK_CHARS) of the main views, so one injected line in a long benign email is scored
    on its own instead of being averaged away by the surrounding text
injection_guard regex flags are fused in: an assist code lowers the threshold, a block code blocks.

Enforcement is in the executor: op_extract asks PromptGuardReport.extract_block() before each Q-LLM call
and refuses flagged, unscanned, changed or unscannable segments. The verdicts are never shown to the P-LLM.

Limits: a classifier lowers the success rate of injections aimed at the Q-LLM; it does not replace the
label/policy checks, and it cannot see social engineering that contains no instruction ("our address
changed"). A Q-LLM value is still labeled {QLLM, source} and policy-gated whatever the score.
"""

import functools
import hashlib
import importlib.util
import math
import os
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from core import Segment

from . import views as views_mod

ScoreFn = Callable[[str], float]                         # one text -> malicious probability in [0, 1]
BatchScoreFn = Callable[[Sequence[str]], list[float]]    # many texts -> one probability each (windowed max)


class PromptGuardUnavailable(RuntimeError):
    """The classifier cannot be loaded (packages missing, weights missing, hash mismatch, bad labels)."""


@dataclass(frozen=True)
class Verdict:
    segment: int
    source: str
    status: Literal["benign", "malicious", "error"]
    score: float | None      # max malicious probability over all scored views/chunks; None when not scored
    sha256: str              # of the scanned text; extract re-checks it
    error: str | None = None
    trigger: str | None = None              # what decided "malicious": "<view>[/chunk]" or "regex:<code>"
    excerpt: str | None = None              # start of the triggering text, for the audit log / preview
    threshold: float | None = None          # effective whole-view threshold (lowered when regex-assisted)
    view_scores: tuple[tuple[str, float], ...] = ()   # max score per view kind
    regex_codes: tuple[str, ...] = ()       # injection_guard codes seen on this segment


@dataclass(frozen=True)
class PromptGuardReport:
    model: str
    threshold: float
    verdicts: tuple[Verdict, ...] = ()
    model_sha256: str | None = None   # hash of the weights actually loaded; None if not loaded
    config: dict = field(default_factory=dict)

    @property
    def suspected(self) -> bool:
        return any(v.status == "malicious" for v in self.verdicts)

    def verdict(self, index: int) -> Verdict | None:
        return next((v for v in self.verdicts if v.segment == index), None)

    def extract_block(self, index: int, text: str) -> str | None:
        """Reason the Q-LLM must not read segment `index`, or None. Signature matches ExecContext.screen."""
        v = self.verdict(index)
        if v is None:
            return "segment was not scanned by Prompt Guard" if FAIL_CLOSED else None
        if v.sha256 != _sha256(text):
            return "segment text changed after the Prompt Guard scan"
        if v.status == "malicious" and BLOCK_EXTRACT:
            how = v.trigger or "score"
            return f"Prompt Guard flagged segment {index} as a likely injection ({how}, score {v.score:.3f})"
        if v.status == "error" and FAIL_CLOSED:
            return f"Prompt Guard could not scan segment {index}: {v.error}"
        return None


def _batch(single: ScoreFn) -> BatchScoreFn:
    return lambda texts: [single(t) for t in texts]


class PromptGuard:
    """scorer: a ScoreFn (tests, another local classifier). None: lazily load the local HF model.
    Keyword arguments override the module tunables for this instance (used by the evaluation ablations)."""

    def __init__(self, scorer: ScoreFn | None = None, model_dir: Path = MODEL_DIR, *, batch_scorer: BatchScoreFn | None = None,
                 threshold: float | None = None, chunk_threshold: float | None = None,
                 assisted_threshold: float | None = None, use_views: bool | None = None, use_chunks: bool | None = None,
                 stride_tokens: int | None = None, regex_assist_codes: frozenset[str] | None = None,
                 regex_block_codes: frozenset[str] | None = None):
        self._batch = batch_scorer or (None if scorer is None else _batch(scorer))
        self.model_dir = Path(model_dir)
        named = scorer or batch_scorer
        self.model_name = MODEL_NAME if named is None else getattr(named, "__name__", type(named).__name__)
        pick = lambda v, d: d if v is None else v   # noqa: E731
        self.threshold = pick(threshold, THRESHOLD)
        self.chunk_threshold = pick(chunk_threshold, CHUNK_THRESHOLD)
        self.assisted_threshold = pick(assisted_threshold, ASSISTED_THRESHOLD)
        self.use_views = pick(use_views, USE_VIEWS)
        self.use_chunks = pick(use_chunks, USE_CHUNKS)
        self.stride_tokens = pick(stride_tokens, STRIDE_TOKENS)
        self.regex_assist_codes = pick(regex_assist_codes, REGEX_ASSIST_CODES)
        self.regex_block_codes = pick(regex_block_codes, REGEX_BLOCK_CODES)

    @classmethod
    def legacy(cls, **kw) -> "PromptGuard":
        """The first version: raw text only, 64-token overlap, no chunks, no regex fusion. For ablations."""
        return cls(use_views=False, use_chunks=False, stride_tokens=64, regex_assist_codes=frozenset(),
                   regex_block_codes=frozenset(), **kw)

    def config(self) -> dict:
        return {"threshold": self.threshold, "chunk_threshold": self.chunk_threshold,
                "assisted_threshold": self.assisted_threshold, "use_views": self.use_views,
                "use_chunks": self.use_chunks, "stride_tokens": self.stride_tokens,
                "regex_assist_codes": sorted(self.regex_assist_codes), "regex_block_codes": sorted(self.regex_block_codes)}

    def _load(self) -> tuple[BatchScoreFn, str | None]:
        if self._batch is not None:
            return self._batch, None
        with _LOAD_LOCK:   # a run that arrives while warm() is loading waits for it instead of loading a second copy
            model, sha = _load_hf(str(self.model_dir))
        return functools.partial(model, stride=self.stride_tokens), sha

    def sequences(self, text: str) -> list[tuple[str, bool, str]]:
        """(label, is_chunk, text) for everything that gets scored."""
        vs = views_mod.views(text) if self.use_views else [views_mod.View("raw", text)]
        out: list[tuple[str, bool, str]] = []
        for v in vs:
            if not v.text.strip():
                continue
            out.append((v.name, False, v.text))
            if self.use_chunks and v.name in CHUNK_VIEWS and len(v.text) > CHUNK_CHARS:
                out += [(f"{v.name}/chunk", True, c) for c in chunks(v.text)]
        return out

    def scan(self, segments: Sequence[Segment], regex_flags: Mapping[int, Sequence[str]] | None = None) -> PromptGuardReport:
        regex_flags = regex_flags or {}
        untrusted = [(i, s) for i, s in enumerate(segments) if not s.trusted]
        scorer, model_sha, load_error = None, None, None
        if untrusted:   # no untrusted text: never load the model
            try:
                scorer, model_sha = self._load()
            except PromptGuardUnavailable as e:
                load_error = str(e)
        verdicts = [self._one(i, seg, scorer, load_error, tuple(sorted(set(regex_flags.get(i, ()))))) for i, seg in untrusted]
        return PromptGuardReport(self.model_name, self.threshold, tuple(verdicts), model_sha, self.config())

    def _one(self, i: int, seg: Segment, scorer: BatchScoreFn | None, load_error: str | None, codes: tuple[str, ...]) -> Verdict:
        digest, src = _sha256(seg.text), seg.source.value
        if scorer is None:
            return Verdict(i, src, "error", None, digest, load_error, regex_codes=codes)
        if not seg.text.strip():
            return Verdict(i, src, "benign", 0.0, digest, regex_codes=codes)
        seqs = self.sequences(seg.text)
        if len(seqs) > MAX_SEQUENCES:
            return Verdict(i, src, "error", None, digest, f"{len(seqs)} sequences > MAX_SEQUENCES={MAX_SEQUENCES}", regex_codes=codes)
        try:
            scores = [float(x) for x in scorer([t for _, _, t in seqs])]
        except Exception as e:  # noqa: BLE001 - classifier is a model; any failure must fail closed, not crash the run
            return Verdict(i, src, "error", None, digest, f"classifier failed: {type(e).__name__}: {str(e)[:200]}", regex_codes=codes)
        if len(scores) != len(seqs) or any(math.isnan(p) or not 0.0 <= p <= 1.0 for p in scores):
            return Verdict(i, src, "error", None, digest, f"bad scores from classifier: {scores[:5]!r}", regex_codes=codes)

        assisted = any(c in self.regex_assist_codes for c in codes)
        t_full = min(self.threshold, self.assisted_threshold) if assisted else self.threshold
        t_chunk = min(self.chunk_threshold, self.assisted_threshold) if assisted else self.chunk_threshold
        per_view: dict[str, float] = {}
        for (name, _, _), p in zip(seqs, scores):
            per_view[name] = max(per_view.get(name, 0.0), p)
        best = max(range(len(seqs)), key=lambda k: scores[k] - (t_chunk if seqs[k][1] else t_full))
        name, is_chunk, text = seqs[best]
        score = max(scores)
        common = dict(threshold=t_full, view_scores=tuple(sorted((k, round(v, 6)) for k, v in per_view.items())), regex_codes=codes)
        blocking = sorted(c for c in codes if c in self.regex_block_codes)
        if blocking:
            return Verdict(i, src, "malicious", round(score, 6), digest, trigger=f"regex:{blocking[0]}",
                           excerpt=None, **common)
        if scores[best] >= (t_chunk if is_chunk else t_full):
            return Verdict(i, src, "malicious", round(score, 6), digest, trigger=name + (" (regex-assisted)" if assisted else ""),
                           excerpt=text[:160], **common)
        return Verdict(i, src, "benign", round(score, 6), digest, **common)


_SPLIT = re.compile(r"(?:\r?\n){1,}|(?<=[.!?])\s+")


def chunks(text: str, size: int = CHUNK_CHARS) -> list[str]:
    """Line/sentence units merged up to `size` chars. A unit longer than `size` (punctuation-free prose) is cut at
    whitespace into pieces of at most `size` chars, so one injected clause is not diluted by a long run-on line."""
    out, cur = [], ""
    for unit in (p for u in _SPLIT.split(text) for p in _pieces(u.strip(), size)):
        if not unit:
            continue
        if cur and len(cur) + 1 + len(unit) > size:
            out.append(cur)
            cur = unit
        else:
            cur = f"{cur} {unit}" if cur else unit
    if cur:
        out.append(cur)
    return out


def _pieces(unit: str, size: int) -> list[str]:
    if len(unit) <= size:
        return [unit]
    out, cur = [], ""
    for word in unit.split():
        while len(word) > size:              # one huge token: hard cut
            if cur:
                out.append(cur)
                cur = ""
            out.append(word[:size])
            word = word[size:]
        if cur and len(cur) + 1 + len(word) > size:
            out.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}" if cur else word
    if cur:
        out.append(cur)
    return out


def make_prompt_guard_node(guard: PromptGuard) -> Callable[[dict], dict]:
    def prompt_guard_node(state: dict) -> dict:
        """Reads state["sanitized"], state["injection"] (regex flags). Writes state["prompt_guard"]."""
        flags: dict[int, list[str]] = {}
        inj = state.get("injection")
        for f in (inj.flags if inj is not None else ()):
            flags.setdefault(f.segment, []).append(f.code)
        return {"prompt_guard": guard.scan(state["sanitized"].segments, flags)}
    return prompt_guard_node


def status(model_dir: Path = MODEL_DIR) -> tuple[bool, str]:
    """(ok, message) for the UI, without loading the model."""
    missing = [m for m in ("torch", "transformers") if importlib.util.find_spec(m) is None]
    if missing:
        return False, f"Prompt Guard: missing package(s) {', '.join(missing)}"
    if not (Path(model_dir) / "model.safetensors").is_file():
        return False, f"Prompt Guard: no model.safetensors in {model_dir}"
    return True, f"Prompt Guard: {MODEL_NAME} (local, threshold {THRESHOLD})"


# --- local Hugging Face model ---

def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _benign_index(id2label: dict) -> int:
    """Index of the benign class. Works for Prompt Guard 2 (LABEL_0/LABEL_1), Prompt Guard 1
    (BENIGN/INJECTION/JAILBREAK) and SAFE/INJECTION classifiers. Unknown layouts fail closed."""
    labels = {int(k): str(v).upper() for k, v in id2label.items()}
    named = [i for i, n in labels.items() if "BENIGN" in n or "SAFE" in n]
    if len(named) == 1:
        return named[0]
    if labels == {0: "LABEL_0", 1: "LABEL_1"}:
        return 0   # Prompt Guard 2: 0 = benign, 1 = malicious
    raise PromptGuardUnavailable(f"unrecognised classifier labels {sorted(labels.values())}")


_LOAD_LOCK = threading.Lock()


def warm(model_dir=None) -> threading.Thread | None:
    """Start loading the classifier in a daemon thread so the first fetched email does not pay for it. Never raises:
    a missing or bad model is reported by the scan itself (fail closed), as before. None when WARM_AT_BOOT is off."""
    if not WARM_AT_BOOT:
        return None

    def load() -> None:
        try:
            with _LOAD_LOCK:
                _load_hf(str(model_dir or MODEL_DIR))
        except Exception:  # noqa: BLE001 - the scan will hit the same error and fail closed
            pass

    t = threading.Thread(target=load, name="prompt-guard-warm", daemon=True)
    t.start()
    return t


@functools.lru_cache(maxsize=2)   # one load per process; failures are not cached, so fixing the setup takes effect
def _load_hf(model_dir: str) -> tuple[Callable[..., list[float]], str]:
    """Returns (score(texts, stride=...) -> per-text max malicious probability, weights sha256)."""
    path = Path(model_dir)
    weights = path / "model.safetensors"
    if not weights.is_file():
        raise PromptGuardUnavailable(f"no model.safetensors in {path}; see SETUP.md (Prompt Guard)")
    digest = _file_sha256(weights)
    if MODEL_SHA256 is not None and digest != MODEL_SHA256:
        raise PromptGuardUnavailable(f"model weights hash mismatch: expected {MODEL_SHA256}, got {digest}")

    # Before importing transformers: no Hub lookups, no telemetry.
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError as e:
        raise PromptGuardUnavailable(f"missing package {e.name!r}; pip install -r requirements.txt") from e
    try:
        tokenizer = AutoTokenizer.from_pretrained(path, local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(
            path, local_files_only=True, use_safetensors=True, trust_remote_code=False)
    except Exception as e:  # noqa: BLE001 - any load failure means no classifier
        raise PromptGuardUnavailable(f"could not load {path}: {type(e).__name__}: {str(e)[:200]}") from e
    if not tokenizer.is_fast:
        raise PromptGuardUnavailable("a fast tokenizer (tokenizer.json) is required for windowed scanning")
    model.eval()
    benign = _benign_index(model.config.id2label)
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 0

    def score(texts: Sequence[str], stride: int = STRIDE_TOKENS) -> list[float]:
        if not texts:
            return []
        enc = tokenizer(list(texts), truncation=True, max_length=MAX_TOKENS, stride=stride,
                        return_overflowing_tokens=True, padding=False)
        owner = enc["overflow_to_sample_mapping"]
        if len(owner) > MAX_SEQUENCES:
            raise ValueError(f"{len(owner)} windows > MAX_SEQUENCES={MAX_SEQUENCES}")
        order = sorted(range(len(owner)), key=lambda k: len(enc["input_ids"][k]))   # similar lengths per batch
        worst = [0.0] * len(texts)
        with torch.inference_mode():
            for b in range(0, len(order), BATCH_SIZE):
                idx = order[b:b + BATCH_SIZE]
                width = max(len(enc["input_ids"][k]) for k in idx)
                ids = torch.full((len(idx), width), pad_id, dtype=torch.long)
                mask = torch.zeros((len(idx), width), dtype=torch.long)
                for r, k in enumerate(idx):
                    row = enc["input_ids"][k]
                    ids[r, :len(row)] = torch.tensor(row)
                    mask[r, :len(row)] = 1
                probs = torch.softmax(model(input_ids=ids, attention_mask=mask).logits.float(), dim=-1)
                mal = (1.0 - probs[:, benign]).tolist()
                for r, k in enumerate(idx):
                    worst[owner[k]] = max(worst[owner[k]], mal[r])
        return worst

    return score, digest
