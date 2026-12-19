"""ctypes FFI wrapper for the zero-dependency hardened C11 libaegis_omni.so core."""

from __future__ import annotations

import ctypes
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


class _OmniAirlockC(ctypes.Structure):
    _fields_ = [
        ("blocked", ctypes.c_int),
        ("unicode_tag_count", ctypes.c_int),
        ("bidi_control_count", ctypes.c_int),
        ("json_surrogate_hits", ctypes.c_int),
        ("directive_hits", ctypes.c_int),
        ("base64_suspicious", ctypes.c_int),
        ("shannon_entropy", ctypes.c_double),
        ("decoded_smuggled", ctypes.c_char * 256),
        ("reason", ctypes.c_char * 256),
        ("seal_hex", ctypes.c_char * 65),
    ]


class _OmniPolicyC(ctypes.Structure):
    _fields_ = [
        ("allowed", ctypes.c_int),
        ("eff_taint", ctypes.c_int),
        ("new_spend", ctypes.c_uint64),
        ("violation_code", ctypes.c_int),
        ("reason", ctypes.c_char * 256),
        ("proof_hex", ctypes.c_char * 65),
    ]


class _OmniErpC(ctypes.Structure):
    _fields_ = [
        ("allowed", ctypes.c_int),
        ("iban_valid", ctypes.c_int),
        ("ebcdic_clean", ctypes.c_int),
        ("sod_clean", ctypes.c_int),
        ("reason", ctypes.c_char * 256),
        ("frame_hmac_hex", ctypes.c_char * 65),
    ]


class _OmniHostAuditC(ctypes.Structure):
    _fields_ = [
        ("is_elf64", ctypes.c_int),
        ("is_pie", ctypes.c_int),
        ("has_nx", ctypes.c_int),
        ("has_relro", ctypes.c_int),
        ("has_full_relro", ctypes.c_int),
        ("rwx_segments", ctypes.c_int),
        ("score", ctypes.c_int),
        ("aslr_level", ctypes.c_int),
        ("ptrace_scope", ctypes.c_int),
        ("kptr_restrict", ctypes.c_int),
        ("dmesg_restrict", ctypes.c_int),
        ("unpriv_bpf_disabled", ctypes.c_int),
        ("summary", ctypes.c_char * 256),
    ]


@dataclass(frozen=True)
class AirlockResult:
    blocked: bool
    unicode_tag_count: int
    bidi_control_count: int
    json_surrogate_hits: int
    directive_hits: int
    base64_suspicious: bool
    shannon_entropy: float
    decoded_smuggled: str
    reason: str
    seal_hex: str


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    eff_taint: bool
    new_spend: int
    violation_code: int
    reason: str
    proof_hex: str


@dataclass(frozen=True)
class ErpResult:
    allowed: bool
    iban_valid: bool
    ebcdic_clean: bool
    sod_clean: bool
    reason: str
    frame_hmac_hex: str


@dataclass(frozen=True)
class HostAuditResult:
    is_elf64: bool
    is_pie: bool
    has_nx: bool
    has_relro: bool
    has_full_relro: bool
    rwx_segments: int
    score: int
    aslr_level: int
    ptrace_scope: int
    kptr_restrict: int
    dmesg_restrict: int
    unpriv_bpf_disabled: int
    summary: str


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _ensure_shared_library() -> Path:
    so_path = _project_root() / "native" / "omni-core" / "libaegis_omni.so"
    if not so_path.exists():
        subprocess.run(
            ["make", "-C", str(so_path.parent), "libaegis_omni.so"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    return so_path


class OmniCoreFFI:
    """Thread-safe wrapper over the hardened Pure-C11 libaegis_omni.so engine."""

    def __init__(self, so_path: Path | None = None) -> None:
        self.so_path = so_path or _ensure_shared_library()
        lib = ctypes.CDLL(str(self.so_path))

        lib.omni_sha3_256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.omni_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.omni_hmac_sha256.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.omni_ct_equal.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.omni_ct_equal.restype = ctypes.c_int

        lib.omni_merkle_root.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.omni_merkle_root.restype = ctypes.c_int
        lib.omni_merkle_verify_chain.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.omni_merkle_verify_chain.restype = ctypes.c_int

        lib.omni_airlock_scan.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_OmniAirlockC)]
        lib.omni_policy_eval.argtypes = [
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_OmniPolicyC),
        ]
        lib.omni_erp_verify.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint64, ctypes.POINTER(_OmniErpC),
        ]
        lib.omni_host_audit.argtypes = [ctypes.c_char_p, ctypes.POINTER(_OmniHostAuditC)]
        lib.omni_core_version.restype = ctypes.c_char_p
        self._lib = lib

    @property
    def version(self) -> str:
        return self._lib.omni_core_version().decode("utf-8", errors="replace")

    def sha3_256(self, data: bytes) -> bytes:
        out = ctypes.create_string_buffer(32)
        self._lib.omni_sha3_256(data, len(data), out)
        return out.raw

    def sha3_256_hex(self, data: bytes) -> str:
        return self.sha3_256(data).hex()

    def sha256(self, data: bytes) -> bytes:
        out = ctypes.create_string_buffer(32)
        self._lib.omni_sha256(data, len(data), out)
        return out.raw

    def hmac_sha256_hex(self, key: bytes, msg: bytes) -> str:
        out = ctypes.create_string_buffer(32)
        self._lib.omni_hmac_sha256(key, len(key), msg, len(msg), out)
        return out.raw.hex()

    def merkle_root(self, leaf_hashes: Iterable[bytes]) -> bytes:
        items = list(leaf_hashes)
        raw = b"".join(h[:32].ljust(32, b"\x00") for h in items)
        out = ctypes.create_string_buffer(32)
        ok = self._lib.omni_merkle_root(raw, len(items), out)
        if not ok:
            raise RuntimeError("omni_merkle_root failed")
        return out.raw

    def merkle_verify(self, leaf_hashes: Iterable[bytes], expected_root: bytes) -> bool:
        items = list(leaf_hashes)
        raw = b"".join(h[:32].ljust(32, b"\x00") for h in items)
        return bool(self._lib.omni_merkle_verify_chain(raw, len(items), expected_root))

    def airlock_scan(self, data: bytes | str) -> AirlockResult:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        res = _OmniAirlockC()
        self._lib.omni_airlock_scan(raw, len(raw), ctypes.byref(res))
        return AirlockResult(
            blocked=bool(res.blocked),
            unicode_tag_count=int(res.unicode_tag_count),
            bidi_control_count=int(res.bidi_control_count),
            json_surrogate_hits=int(res.json_surrogate_hits),
            directive_hits=int(res.directive_hits),
            base64_suspicious=bool(res.base64_suspicious),
            shannon_entropy=float(res.shannon_entropy),
            decoded_smuggled=res.decoded_smuggled.decode("utf-8", errors="replace"),
            reason=res.reason.decode("utf-8", errors="replace"),
            seal_hex=res.seal_hex.decode("ascii", errors="replace"),
        )

    def policy_eval(
        self,
        *,
        session_tainted: bool,
        input_tainted: bool,
        airlock_blocked: bool,
        tier: int,
        hitl_signed: bool,
        cost: int,
        cum_spend: int,
        spend_cap: int,
        delegated_cap_mask: int = 0xFF,
        required_cap_bit: int = 0x01,
    ) -> PolicyResult:
        res = _OmniPolicyC()
        self._lib.omni_policy_eval(
            int(session_tainted),
            int(input_tainted),
            int(airlock_blocked),
            int(tier),
            int(hitl_signed),
            int(cost),
            int(cum_spend),
            int(spend_cap),
            int(delegated_cap_mask),
            int(required_cap_bit),
            ctypes.byref(res),
        )
        return PolicyResult(
            allowed=bool(res.allowed),
            eff_taint=bool(res.eff_taint),
            new_spend=int(res.new_spend),
            violation_code=int(res.violation_code),
            reason=res.reason.decode("utf-8", errors="replace"),
            proof_hex=res.proof_hex.decode("ascii", errors="replace"),
        )

    def erp_verify(
        self,
        *,
        iban: str,
        tcodes_csv: str,
        payload: bytes | str,
        amount_cents: int,
    ) -> ErpResult:
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        res = _OmniErpC()
        self._lib.omni_erp_verify(
            iban.encode("utf-8"),
            tcodes_csv.encode("utf-8"),
            raw,
            len(raw),
            int(amount_cents),
            ctypes.byref(res),
        )
        return ErpResult(
            allowed=bool(res.allowed),
            iban_valid=bool(res.iban_valid),
            ebcdic_clean=bool(res.ebcdic_clean),
            sod_clean=bool(res.sod_clean),
            reason=res.reason.decode("utf-8", errors="replace"),
            frame_hmac_hex=res.frame_hmac_hex.decode("ascii", errors="replace"),
        )

    def host_audit(self, elf_path: Path | str | None = None) -> HostAuditResult:
        target = str(elf_path or self.so_path).encode("utf-8")
        res = _OmniHostAuditC()
        self._lib.omni_host_audit(target, ctypes.byref(res))
        return HostAuditResult(
            is_elf64=bool(res.is_elf64),
            is_pie=bool(res.is_pie),
            has_nx=bool(res.has_nx),
            has_relro=bool(res.has_relro),
            has_full_relro=bool(res.has_full_relro),
            rwx_segments=int(res.rwx_segments),
            score=int(res.score),
            aslr_level=int(res.aslr_level),
            ptrace_scope=int(res.ptrace_scope),
            kptr_restrict=int(res.kptr_restrict),
            dmesg_restrict=int(res.dmesg_restrict),
            unpriv_bpf_disabled=int(res.unpriv_bpf_disabled),
            summary=res.summary.decode("utf-8", errors="replace"),
        )


_SINGLETON: OmniCoreFFI | None = None


def get_core() -> OmniCoreFFI:
    global _SINGLETON
    if _SINGLETON is None:
        _SINGLETON = OmniCoreFFI()
    return _SINGLETON
