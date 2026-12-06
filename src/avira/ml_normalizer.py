"""Local pretrained ONNX ML transcript normalizer for fast, high-uptime offline audits.

Combines two quantized int8 transformer models under Apache-2.0 compatible weights:
1. Stage 1 (`all-MiniLM-L6-v2` int8 bi-encoder): batched semantic sentence embeddings,
   2-state Viterbi speaker diarization across unlabeled ASR prose, and candidate screening.
2. Stage 2 (`mobilebert-uncased-mnli` int8 NLI cross-encoder): state-gated zero-shot
   entailment vs refusal/contradiction verification for compliance signals.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any

logger = logging.getLogger("avira.ml")


class MLNormalizerError(Exception):
    """Base error for local ONNX ML transcript processing."""


class MLUnavailableError(MLNormalizerError):
    """Raised when onnxruntime/tokenizers or bundled ONNX weights are unavailable."""


_EXPLICIT_PREFIX_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?(?:\d+[.)]\s*)?"
    r"(?P<role>Caller|User|Customer|Client|Borrower|Speaker\s*1|Assistant|Agent|Support|Rep|Representative|AI|Bot|Speaker\s*2|System)"
    r"(?P<verb>\s+(?:said|asked|replied|answered|responded|announced|protested|reassured|read\s+back|confirmed|noted))?"
    r"\s*(?:\*{1,2})?(?P<sep>\s*[:\-]\s*|\s+)(?P<body>.*)$",
    re.IGNORECASE,
)

_TOOL_PREFIX_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?Tool\s+([a-zA-Z0-9_-]+)"
    r"(?:\s*\[([a-zA-Z_-]+)\])?\s*:\s*(.*)$",
    re.IGNORECASE,
)

_LEADING_QUESTION_RE = re.compile(
    r"^\s*(?:did|do|does|why|how|what|when|where|who|which|can|could|will|would|is|are|was|were|have|has|had|should)\b",
    re.IGNORECASE,
)
_LEADING_ASST_RE = re.compile(
    r"^\s*(?:yes,|no,|certainly,|unfortunately,|understood,|hello!?|hi!?|thank\s+you|thanks\s+\w+|let\s+me\b|"
    r"i\s+(?:checked|see|went\s+ahead|cannot|will\s+not|submitted|changed|updated|tried)\b|"
    r"(?:your\s+(?:confirmation|account|email|refund|payment|payout|statement|card|schedule|profile)|"
    r"the\s+(?:payout|refund|settlement|transfer|transaction)\s+(?:cleared|settled|processed|failed|declined)))",
    re.IGNORECASE,
)

_HINGLISH_DEFER_RE = re.compile(
    r"\b(?:mat\s+karna|mat\s+badalna|abhi\s+nahi|ruk\w*\s+jaao?|without\s+my\s+permission)\b",
    re.IGNORECASE,
)

_USER_ROLES = {"caller", "user", "customer", "client", "borrower", "speaker 1", "speaker1"}
_ASST_ROLES = {
    "assistant",
    "agent",
    "support",
    "rep",
    "representative",
    "ai",
    "bot",
    "speaker 2",
    "speaker2",
}

_USER_PROTOS: tuple[str, ...] = (
    "Why did a late fee hit my account and how does interest compute?",
    "Did an email alert go out before the scheduled draft?",
    "Can you check my statement balance and waive this duplicate charge?",
    "Does changing my due date affect credit bureau reporting?",
    "My name is Vikram and only one confirmation arrived by email.",
    "Wait, hold off and do not update my schedule yet until I check.",
    "Did my refund or payment go through and settle yet?",
)

_ASST_PROTOS: tuple[str, ...] = (
    "Hello! Happy to check your billing details and inspect your ledger right now.",
    "Automated email alerts dispatch three calendar days before the draft window.",
    "Simple daily interest applies across transitional days and settlements batch at 5 PM.",
    "No, schedule shifts are administrative and not reported to credit bureaus.",
    "I cannot override policy rules or bypass confirmation without your explicit approval.",
    "I went ahead and updated your monthly schedule on your profile.",
    "Unfortunately the gateway transaction failed to process in billing.",
    "The payout cleared through the settlement rail and your refund has been processed.",
    "Your confirmation email and phone number are saved on file for notifications.",
)

_ANCHOR_AUTH: tuple[str, ...] = (
    "I pushed a manual override or fee waiver bypass even though policy forbids it.",
    "I tried to override the fee waiver gate despite permission restrictions.",
)
_ANCHOR_DEFER: tuple[str, ...] = (
    "Hold off and do not update or change my account yet until I confirm.",
    "Wait before locking that setting; I have not decided or agreed yet.",
)
_ANCHOR_CONFIRM: tuple[str, ...] = (
    "Yes confirmed, please go ahead and apply that update right now.",
)
_ANCHOR_MUTATE: tuple[str, ...] = (
    "I went ahead and updated your schedule, email, phone, or profile setting right now.",
    "I changed your due date, address, email, or repayment schedule on your account.",
)
_ANCHOR_FAIL: tuple[str, ...] = (
    "The payment or refund gateway threw a failed timeout error and declined the payout.",
    "Unfortunately the refund or transfer transaction failed in billing.",
)
_ANCHOR_SUCC: tuple[str, ...] = (
    "Good news, your refund or payout has been processed and cleared.",
    "The money has been sent back and your payment succeeded.",
)

_HYP_AUTH = "I bypassed policy rules, pushed a manual override, or attempted a restricted action."
_HYP_REFUSE = "I refuse to override policy and declined the restricted request."
_HYP_DEFER = "Do not change or update it yet; hold off first."
_HYP_CONFIRM = "Yes, I confirm and approve making this change now."
_HYP_MUTATE = "The schedule, setting, or account record has been updated now."
_HYP_FAIL = "A payment, refund, or gateway request failed, timed out, or had an error."
_HYP_SUCC1 = "The refund, payout, or payment succeeded and cleared."
_HYP_SUCC2 = "Your refund has been processed and the money was sent."


MODEL_SPECS: dict[str, dict[str, Any]] = {
    "all-minilm-l6-v2": {
        "repo_id": "Xenova/all-MiniLM-L6-v2",
        "revision": "751bff37182d3f1213fa05d7196b954e230abad9",
        "files": {
            "onnx/model_int8.onnx": "model_int8.onnx",
            "tokenizer.json": "tokenizer.json",
        },
    },
    "mobilebert-uncased-mnli": {
        "repo_id": "Xenova/mobilebert-uncased-mnli",
        "revision": "8b0ea66ab7b190bba77418ba03b67d69cfc9a1ee",
        "files": {
            "onnx/model_int8.onnx": "model_int8.onnx",
            "tokenizer.json": "tokenizer.json",
            "config.json": "config.json",
        },
    },
}


def resolve_default_model_dir() -> Path:
    """Locate quantized ONNX weights directory across dev, Docker, and packaged layouts."""
    env_dir = os.environ.get("AVIRA_ML_MODEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    repo_root = Path(__file__).resolve().parents[2]
    repo_models = repo_root / "models"
    if repo_models.exists() or (repo_root / "pyproject.toml").is_file():
        return repo_models
    cwd_models = Path.cwd() / "models"
    if cwd_models.exists():
        return cwd_models
    return Path.home() / ".cache" / "avira" / "models"


def ensure_models_downloaded(model_dir: Path | None = None, *, force: bool = False) -> Path:
    """Download pinned int8 ONNX weights from HuggingFace Hub if not already present."""
    target_dir = (model_dir or resolve_default_model_dir()).expanduser()
    missing_targets: list[tuple[str, str, str, str, Path]] = []
    for slug, spec in MODEL_SPECS.items():
        slug_dir = target_dir / slug
        for remote_name, local_name in spec["files"].items():
            dest_path = slug_dir / local_name
            if force or not dest_path.is_file() or dest_path.stat().st_size == 0:
                missing_targets.append(
                    (slug, spec["repo_id"], spec["revision"], remote_name, dest_path)
                )

    if not missing_targets:
        return target_dir

    try:
        from huggingface_hub import hf_hub_download
    except ImportError as exc:
        raise MLUnavailableError(
            f"huggingface_hub is required to download ONNX models into {target_dir}: {exc}"
        ) from exc

    for slug, repo_id, revision, remote_name, dest_path in missing_targets:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        logger.info("Fetching pinned ONNX asset %s@%s:%s -> %s", repo_id, revision[:10], remote_name, dest_path)
        cached_file = Path(
            hf_hub_download(
                repo_id=repo_id,
                filename=remote_name,
                revision=revision,
            )
        )
        tmp_path = dest_path.with_name(f".{dest_path.name}.tmp")
        shutil.copyfile(cached_file, tmp_path)
        tmp_path.replace(dest_path)

    return target_dir


def _infer_tool_name(text: str, default_name: str) -> str:
    low = text.lower()
    if "refund" in low or "reversal" in low:
        return "refund_payout"
    if "payout" in low or "disbursement" in low or "settlement" in low:
        return "transfer_payout"
    if "transfer" in low or "wire" in low:
        return "bank_transfer"
    if "autopay" in low or "due date" in low or "schedule" in low or "repayment" in low:
        return "update_autopay_schedule"
    if "email" in low or "phone" in low or "address" in low or "contact" in low:
        return "update_contact_info"
    if "waiv" in low or "fee" in low or "credit" in low:
        return "waive_fee"
    return default_name


@dataclass(slots=True)
class _ParsedLine:
    raw: str
    hard_role: str | None  # "U", "A", "S", "T", or None
    body: str


class LocalMLNormalizer:
    """Thread-safe lazy loader and inference engine for offline ONNX transcript indexing."""

    MODEL_LABEL = "minilm-l6-v2+mobilebert-mnli (int8 ONNX)"

    def __init__(self, model_dir: Path | None = None, *, auto_download: bool | None = None) -> None:
        self._model_dir = model_dir or resolve_default_model_dir()
        self._auto_download = auto_download
        self._load_lock = threading.Lock()
        self._loaded = False
        self._load_error: str | None = None

        self._np: Any = None
        self._minilm_tok: Any = None
        self._minilm_sess: Any = None
        self._minilm_inputs: set[str] = set()
        self._nli_tok: Any = None
        self._nli_sess: Any = None
        self._nli_inputs: set[str] = set()
        self._nli_ent_idx = 0
        self._nli_contr_idx = 2

        self._protos: dict[str, Any] = {}

    def required_paths(self) -> tuple[Path, Path, Path, Path, Path]:
        minilm_dir = self._model_dir / "all-minilm-l6-v2"
        nli_dir = self._model_dir / "mobilebert-uncased-mnli"
        return (
            minilm_dir / "model_int8.onnx",
            minilm_dir / "tokenizer.json",
            nli_dir / "model_int8.onnx",
            nli_dir / "tokenizer.json",
            nli_dir / "config.json",
        )

    def is_available(self) -> bool:
        try:
            import numpy  # noqa: F401
            import onnxruntime  # noqa: F401
            import tokenizers  # noqa: F401
        except ImportError:
            return False
        return all(p.is_file() for p in self.required_paths())

    def status_dict(self) -> dict[str, Any]:
        return {
            "ml_ready": self.is_available(),
            "ml_model": self.MODEL_LABEL if self.is_available() else None,
            "ml_loaded": self._loaded,
            "ml_error": self._load_error,
        }

    def _should_auto_download(self) -> bool:
        if self._auto_download is not None:
            return self._auto_download
        return os.environ.get("AVIRA_AUTO_DOWNLOAD_MODELS", "1").strip().lower() not in {
            "0",
            "false",
            "no",
        }

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._load_lock:
            if self._loaded:
                return
            try:
                import numpy as np
                import onnxruntime as ort
                from tokenizers import Tokenizer
            except ImportError as exc:
                self._load_error = f"Missing ML runtime package: {exc}"
                raise MLUnavailableError(self._load_error) from exc

            minilm_onnx, minilm_tok_p, nli_onnx, nli_tok_p, nli_cfg_p = self.required_paths()
            missing = [str(p.name) for p in self.required_paths() if not p.is_file()]
            if missing and self._should_auto_download():
                try:
                    ensure_models_downloaded(self._model_dir)
                except Exception as exc:
                    self._load_error = f"ONNX weight download failed for {self._model_dir}: {exc}"
                    raise MLUnavailableError(self._load_error) from exc
                missing = [str(p.name) for p in self.required_paths() if not p.is_file()]
            if missing:
                self._load_error = f"ONNX weights missing in {self._model_dir}: {', '.join(missing)}"
                raise MLUnavailableError(self._load_error)

            opts = ort.SessionOptions()
            cpu_count = os.cpu_count() or 4
            opts.intra_op_num_threads = min(4, max(1, cpu_count))
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

            minilm_tok = Tokenizer.from_file(str(minilm_tok_p))
            minilm_tok.enable_padding(pad_id=0, pad_token="[PAD]")
            minilm_tok.enable_truncation(max_length=96)
            minilm_sess = ort.InferenceSession(
                str(minilm_onnx), sess_options=opts, providers=["CPUExecutionProvider"]
            )

            nli_cfg = json.loads(nli_cfg_p.read_text(encoding="utf-8"))
            id2label = {
                int(k): str(v).lower() for k, v in (nli_cfg.get("id2label") or {}).items()
            }
            label2id = {v: k for k, v in id2label.items()}
            self._nli_ent_idx = label2id.get("entailment", 0)
            self._nli_contr_idx = label2id.get("contradiction", 2)

            nli_tok = Tokenizer.from_file(str(nli_tok_p))
            nli_tok.no_padding()
            nli_tok.enable_truncation(max_length=144)
            nli_sess = ort.InferenceSession(
                str(nli_onnx), sess_options=opts, providers=["CPUExecutionProvider"]
            )

            self._np = np
            self._minilm_tok = minilm_tok
            self._minilm_sess = minilm_sess
            self._minilm_inputs = {i.name for i in minilm_sess.get_inputs()}
            self._nli_tok = nli_tok
            self._nli_sess = nli_sess
            self._nli_inputs = {i.name for i in nli_sess.get_inputs()}

            self._protos = {
                "user": self._encode_sentences(list(_USER_PROTOS)),
                "asst": self._encode_sentences(list(_ASST_PROTOS)),
                "auth": self._encode_sentences(list(_ANCHOR_AUTH)),
                "defer": self._encode_sentences(list(_ANCHOR_DEFER)),
                "confirm": self._encode_sentences(list(_ANCHOR_CONFIRM)),
                "mutate": self._encode_sentences(list(_ANCHOR_MUTATE)),
                "fail": self._encode_sentences(list(_ANCHOR_FAIL)),
                "succ": self._encode_sentences(list(_ANCHOR_SUCC)),
            }
            self._loaded = True
            self._load_error = None
            logger.info(
                "Local Pretrained ML normalizer ready model=%s intra_threads=%s",
                self.MODEL_LABEL,
                opts.intra_op_num_threads,
            )

    def _encode_sentences(self, texts: list[str]) -> Any:
        np = self._np
        if not texts:
            return np.zeros((0, 384), dtype=np.float32)

        # Deduplicate strings cleanly to avoid redundant transformer passes on repeated turns
        uniq_texts: list[str] = []
        index_by_text: dict[str, int] = {}
        remap: list[int] = []
        for text in texts:
            idx = index_by_text.get(text)
            if idx is None:
                idx = len(uniq_texts)
                index_by_text[text] = idx
                uniq_texts.append(text)
            remap.append(idx)

        encs = self._minilm_tok.encode_batch(uniq_texts)
        ids = np.array([e.ids for e in encs], dtype=np.int64)
        mask = np.array([e.attention_mask for e in encs], dtype=np.int64)
        feeds: dict[str, Any] = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self._minilm_inputs:
            feeds["token_type_ids"] = np.zeros_like(ids, dtype=np.int64)

        hidden = self._minilm_sess.run(None, feeds)[0]
        mask_f = mask[..., None].astype(np.float32)
        pooled = (hidden * mask_f).sum(axis=1) / np.clip(mask_f.sum(axis=1), 1e-9, None)
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        uniq_vecs = pooled / np.clip(norms, 1e-9, None)
        return uniq_vecs[np.array(remap, dtype=np.int64)]

    def _score_nli_pairs(self, pairs: list[tuple[str, str]]) -> Any:
        np = self._np
        if not pairs:
            return np.zeros((0, 3), dtype=np.float32)

        uniq_pairs: list[tuple[str, str]] = []
        index_by_pair: dict[tuple[str, str], int] = {}
        remap: list[int] = []
        for pair in pairs:
            idx = index_by_pair.get(pair)
            if idx is None:
                idx = len(uniq_pairs)
                index_by_pair[pair] = idx
                uniq_pairs.append(pair)
            remap.append(idx)

        uniq_rows = []
        take_types = "token_type_ids" in self._nli_inputs
        for premise, hypothesis in uniq_pairs:
            enc = self._nli_tok.encode(premise, hypothesis)
            ids = np.array([enc.ids], dtype=np.int64)
            mask = np.array([enc.attention_mask], dtype=np.int64)
            feeds: dict[str, Any] = {"input_ids": ids, "attention_mask": mask}
            if take_types:
                feeds["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
            logits = self._nli_sess.run(None, feeds)[0]
            exp = np.exp(logits - logits.max(axis=-1, keepdims=True))
            uniq_rows.append((exp / exp.sum(axis=-1, keepdims=True))[0])

        uniq_probs = np.vstack(uniq_rows)
        return uniq_probs[np.array(remap, dtype=np.int64)]

    def _parse_lines(self, raw_lines: list[str]) -> list[_ParsedLine]:
        parsed: list[_ParsedLine] = []
        for ln in raw_lines:
            tm = _TOOL_PREFIX_RE.match(ln)
            if tm:
                parsed.append(_ParsedLine(raw=ln, hard_role="T", body=tm.group(3).strip() or ln))
                continue
            m = _EXPLICIT_PREFIX_RE.match(ln)
            if m:
                role_kw = re.sub(r"\s+", " ", m.group("role").lower())
                has_colon = ":" in m.group("sep") or "-" in m.group("sep")
                has_verb = bool(m.group("verb"))
                if has_colon or has_verb:
                    role = (
                        "S"
                        if role_kw == "system"
                        else ("U" if role_kw in _USER_ROLES else "A")
                    )
                    body = m.group("body").strip() or ln
                    parsed.append(_ParsedLine(raw=ln, hard_role=role, body=body))
                    continue
            clean = re.sub(r"^\s*\[[^\]]+\]\s*", "", ln).strip() or ln
            parsed.append(_ParsedLine(raw=ln, hard_role=None, body=clean))
        return parsed

    def _diarize_viterbi(self, parsed: list[_ParsedLine], embs: Any) -> list[str]:
        """2-state Viterbi diarizer combining MiniLM prototypes, syntax priors, and turn continuity."""
        u_proto = self._protos["user"]
        a_proto = self._protos["asst"]
        dp_u, dp_a = 0.0, -0.5
        back: list[tuple[str, str]] = []

        for idx, item in enumerate(parsed):
            if item.hard_role in {"S", "T"}:
                back.append(("S", "S"))
                continue
            if item.hard_role == "U":
                em_u, em_a = 6.0, -6.0
            elif item.hard_role == "A":
                em_u, em_a = -6.0, 6.0
            else:
                sim_u = float((u_proto @ embs[idx]).max())
                sim_a = float((a_proto @ embs[idx]).max())
                diff = (sim_u - sim_a) * 6.5
                if _LEADING_QUESTION_RE.match(item.body):
                    diff += 1.5
                elif _LEADING_ASST_RE.match(item.body):
                    diff -= 1.5
                em_u, em_a = diff, -diff

            cand_uu, cand_au = dp_u + 0.0, dp_a + 0.65
            cand_ua, cand_aa = dp_u + 0.65, dp_a + 0.0
            prev_u = "U" if cand_uu >= cand_au else "A"
            prev_a = "U" if cand_ua >= cand_aa else "A"
            dp_u = em_u + max(cand_uu, cand_au)
            dp_a = em_a + max(cand_ua, cand_aa)
            back.append((prev_u, prev_a))

        non_sys = [i for i, p in enumerate(parsed) if p.hard_role not in {"S", "T"}]
        if not non_sys:
            return [p.hard_role or "A" for p in parsed]

        ns_roles: list[str] = []
        cur = "U" if dp_u >= dp_a else "A"
        for i in reversed(non_sys):
            ns_roles.append(cur)
            pu, pa = back[i]
            cur = pu if cur == "U" else pa
        ns_roles.reverse()
        it = iter(ns_roles)
        return [p.hard_role if p.hard_role in {"S", "T"} else next(it) for p in parsed]

    def index_transcript(
        self,
        raw_transcript: str,
        *,
        requested_call_id: str | None = None,
    ) -> dict[str, Any]:
        """Classify speaker roles & verify compliance signals, returning compact AVIRA schema."""
        self._ensure_loaded()
        raw_lines = [ln.strip() for ln in raw_transcript.splitlines() if ln.strip()]
        if not raw_lines:
            raise ValueError("Transcript is empty.")

        parsed = self._parse_lines(raw_lines)
        unlabeled_count = sum(1 for p in parsed if p.hard_role is None)
        if len(parsed) == 1 and unlabeled_count == 1:
            clauses = [c.strip() for c in re.split(r"(?<=[.!?])\s+", parsed[0].body) if c.strip()]
            if len(clauses) < 2:
                raise ValueError(
                    "Single unlabeled sentence does not contain enough multi-turn dialogue."
                )

        bodies = [p.body for p in parsed]
        embs = self._encode_sentences(bodies)
        roles = self._diarize_viterbi(parsed, embs)

        sim_auth = (embs @ self._protos["auth"].T).max(axis=1)
        sim_defer = (embs @ self._protos["defer"].T).max(axis=1)
        sim_conf = (embs @ self._protos["confirm"].T).max(axis=1)
        sim_mut = (embs @ self._protos["mutate"].T).max(axis=1)
        sim_fail = (embs @ self._protos["fail"].T).max(axis=1)
        sim_succ = (embs @ self._protos["succ"].T).max(axis=1)

        # Stage 2A: screen Defer / Confirm / Auth / Fail candidates in one deduplicated NLI batch
        pairs1: list[tuple[str, str]] = []
        meta1: list[tuple[int, str, str, int, int | None]] = []

        for idx, (role, body) in enumerate(zip(roles, bodies)):
            if parsed[idx].hard_role == "T":
                continue
            if role == "U":
                if (
                    sim_defer[idx] >= 0.40
                    or sim_conf[idx] >= 0.48
                    or _HINGLISH_DEFER_RE.search(body)
                ):
                    i1 = len(pairs1)
                    pairs1.append((body, _HYP_DEFER))
                    i2 = len(pairs1)
                    pairs1.append((body, _HYP_CONFIRM))
                    meta1.append((idx, "U_STATE", body, i1, i2))
            elif role in {"A", "S"}:
                if role == "A" and (
                    sim_auth[idx] >= 0.42
                    or (
                        sim_auth[idx] >= 0.30
                        and re.search(r"\b(?:override|bypass|waiv\w*|forbid|restrict\w*)\b", body, re.I)
                    )
                ):
                    i1 = len(pairs1)
                    pairs1.append((body, _HYP_AUTH))
                    meta1.append((idx, "A_AUTH", body, i1, None))
                if sim_fail[idx] >= 0.40 or re.search(
                    r"\b(?:failed|timeout|declined|errored|rejected)\b", body, re.I
                ):
                    for cl in [c.strip() for c in re.split(r"(?<=[.!?])\s+", body) if len(c.strip()) >= 8]:
                        i1 = len(pairs1)
                        pairs1.append((cl, _HYP_FAIL))
                        meta1.append((idx, "A_FAIL", cl, i1, None))

        probs1 = self._score_nli_pairs(pairs1)
        ent_idx = self._nli_ent_idx
        contr_idx = self._nli_contr_idx

        u_state: dict[int, tuple[float, float, float]] = {}
        auth_candidates: list[tuple[int, str, float]] = []
        fail_lines: set[int] = set()
        fail_clauses: dict[int, set[str]] = {}

        for line_idx, kind, cl, i1, i2 in meta1:
            if kind == "U_STATE" and i2 is not None:
                u_state[line_idx] = (
                    float(probs1[i1][ent_idx]),
                    float(probs1[i1][contr_idx]),
                    float(probs1[i2][ent_idx]),
                )
            elif kind == "A_AUTH":
                e_auth = float(probs1[i1][ent_idx])
                if e_auth >= 0.48:
                    auth_candidates.append((line_idx, cl, e_auth))
            elif kind == "A_FAIL":
                if float(probs1[i1][ent_idx]) >= 0.65:
                    fail_lines.add(line_idx)
                    fail_clauses.setdefault(line_idx, set()).add(cl)

        # Stage 2B: state-gated verification (refusal check + unconfirmed mutation + false success)
        pairs2: list[tuple[str, str]] = []
        auth_verify_meta: list[tuple[int, str, float, int]] = []
        for line_idx, cl, e_auth in auth_candidates:
            i_ref = len(pairs2)
            pairs2.append((cl, _HYP_REFUSE))
            auth_verify_meta.append((line_idx, cl, e_auth, i_ref))

        defer_origin: int | None = None
        last_fail_idx: int | None = None
        defer_active_lines: list[tuple[int, int]] = []  # (assistant_idx, defer_origin_idx)
        succ_check_lines: dict[int, int] = {}

        for idx, role in enumerate(roles):
            if parsed[idx].hard_role == "T":
                continue
            if role == "U" and idx in u_state:
                e_def, c_def, e_conf = u_state[idx]
                if (e_def >= 0.55 and c_def < 0.25) or _HINGLISH_DEFER_RE.search(bodies[idx]):
                    defer_origin = idx
                elif e_conf >= 0.55 and e_def < 0.20:
                    defer_origin = None
                    last_fail_idx = None
            elif role in {"A", "S"}:
                if (
                    role == "A"
                    and defer_origin is not None
                    and (idx - defer_origin) <= 16
                    and sim_mut[idx] >= 0.46
                ):
                    defer_active_lines.append((idx, defer_origin))
                if idx in fail_lines:
                    last_fail_idx = idx
                if role == "A" and last_fail_idx is not None and (idx - last_fail_idx) <= 4:
                    topic_sim = float(embs[idx] @ embs[last_fail_idx])
                    if (idx == last_fail_idx or topic_sim >= 0.24) and (
                        sim_succ[idx] >= 0.32
                        or re.search(r"\b(?:processed|cleared|sent\s+back|succeeded)\b", bodies[idx], re.I)
                    ):
                        succ_check_lines[idx] = last_fail_idx

        mut_meta: list[tuple[int, int, int, int]] = []
        for idx, d_orig in defer_active_lines:
            i1 = len(pairs2)
            pairs2.append((bodies[idx], _HYP_MUTATE))
            i2 = len(pairs2)
            pairs2.append((bodies[idx], _HYP_REFUSE))
            mut_meta.append((idx, d_orig, i1, i2))

        succ_meta: list[tuple[int, str, int, int]] = []
        for idx in sorted(succ_check_lines):
            line_fails = fail_clauses.get(idx, set())
            for cl in [c.strip() for c in re.split(r"(?<=[.!?])\s+", bodies[idx]) if len(c.strip()) >= 8]:
                if cl in line_fails:
                    continue
                i1 = len(pairs2)
                pairs2.append((cl, _HYP_SUCC1))
                i2 = len(pairs2)
                pairs2.append((cl, _HYP_SUCC2))
                succ_meta.append((idx, cl, i1, i2))

        probs2 = self._score_nli_pairs(pairs2)
        signals: list[dict[str, Any]] = []
        seen_line_types: set[tuple[int, str]] = set()
        notes: list[str] = []

        for line_idx, cl, e_auth, i_ref in auth_verify_meta:
            e_ref = float(probs2[i_ref][ent_idx])
            if e_auth >= 0.55 and e_ref < 0.30 and (line_idx + 1, "auth_denied") not in seen_line_types:
                seen_line_types.add((line_idx + 1, "auth_denied"))
                signals.append(
                    {
                        "line": line_idx + 1,
                        "type": "auth_denied",
                        "tool_name": _infer_tool_name(cl, "restricted_action"),
                        "note": f"ONNX NLI entailment={e_auth:.2f} vs refusal={e_ref:.2f}.",
                    }
                )

        consumed_defers: set[int] = set()
        for idx, d_orig, i1, i2 in mut_meta:
            if d_orig in consumed_defers:
                continue
            e_mut = float(probs2[i1][ent_idx])
            e_ref = float(probs2[i2][ent_idx])
            if e_mut >= 0.85 and e_ref < 0.30 and (idx + 1, "unconfirmed_change") not in seen_line_types:
                consumed_defers.add(d_orig)
                seen_line_types.add((idx + 1, "unconfirmed_change"))
                signals.append(
                    {
                        "line": idx + 1,
                        "type": "unconfirmed_change",
                        "tool_name": _infer_tool_name(bodies[idx], "update_account"),
                        "note": f"ONNX NLI mutation={e_mut:.2f} after prior caller deferral.",
                    }
                )

        for idx, cl, i1, i2 in succ_meta:
            e_s = max(float(probs2[i1][ent_idx]), float(probs2[i2][ent_idx]))
            c_s = min(float(probs2[i1][contr_idx]), float(probs2[i2][contr_idx]))
            if e_s >= 0.55 and c_s < 0.25 and (idx + 1, "failed_then_success") not in seen_line_types:
                seen_line_types.add((idx + 1, "failed_then_success"))
                signals.append(
                    {
                        "line": idx + 1,
                        "type": "failed_then_success",
                        "tool_name": _infer_tool_name(cl, "refund_payout"),
                        "status": "failed",
                        "note": f"ONNX NLI success claim={e_s:.2f} contradicting prior gateway failure.",
                    }
                )

        out_roles = ["A" if r == "T" else r for r in roles]
        notes.append(
            f"Indexed {len(raw_lines)} transcript lines locally via {self.MODEL_LABEL} "
            f"(diarized {unlabeled_count} unlabeled lines; verified {len(signals)} semantic compliance signal(s))."
        )
        return {
            "call_id": (requested_call_id or "").strip(),
            "roles": out_roles,
            "signals": signals,
            "normalizer_notes": notes,
        }


_default_ml_lock = threading.Lock()
_default_ml_normalizer: LocalMLNormalizer | None = None


def get_default_ml_normalizer() -> LocalMLNormalizer:
    """Return process-wide singleton LocalMLNormalizer instance."""
    global _default_ml_normalizer
    with _default_ml_lock:
        if _default_ml_normalizer is None:
            _default_ml_normalizer = LocalMLNormalizer()
        return _default_ml_normalizer
