"""ctypes FFI wrapper for the zero-dependency hardened C11 libaegis_omni.so core."""

from __future__ import annotations

import ctypes
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

_UINT64_MAX = (1 << 64) - 1
_UINT32_MAX = (1 << 32) - 1
_INT32_MIN = -(1 << 31)
_INT32_MAX = (1 << 31) - 1
_CORE_LOCK = threading.Lock()


def _as_bytes(data: bytes | bytearray | memoryview) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"Expected bytes-like object, got {type(data).__name__}")


def _validate_uint(name: str, value: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}")
    if value < 0 or value > maximum:
        raise ValueError(f"{name} out of range [0, {maximum}]: {value}")
    return value


def _validate_int32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}")
    if value < _INT32_MIN or value > _INT32_MAX:
        raise ValueError(f"{name} out of int32 range [{_INT32_MIN}, {_INT32_MAX}]: {value}")
    return value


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
        with _CORE_LOCK:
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

    def sha3_256(self, data: bytes | bytearray | memoryview) -> bytes:
        raw = _as_bytes(data)
        out = ctypes.create_string_buffer(32)
        self._lib.omni_sha3_256(raw, len(raw), out)
        return out.raw

    def sha3_256_hex(self, data: bytes | bytearray | memoryview) -> str:
        return self.sha3_256(data).hex()

    def sha256(self, data: bytes | bytearray | memoryview) -> bytes:
        raw = _as_bytes(data)
        out = ctypes.create_string_buffer(32)
        self._lib.omni_sha256(raw, len(raw), out)
        return out.raw

    def hmac_sha256_hex(
        self,
        key: bytes | bytearray | memoryview,
        msg: bytes | bytearray | memoryview,
    ) -> str:
        kraw = _as_bytes(key)
        mraw = _as_bytes(msg)
        out = ctypes.create_string_buffer(32)
        self._lib.omni_hmac_sha256(kraw, len(kraw), mraw, len(mraw), out)
        return out.raw.hex()

    def ct_equal(
        self,
        a: bytes | bytearray | memoryview,
        b: bytes | bytearray | memoryview,
    ) -> bool:
        ab = _as_bytes(a)
        bb = _as_bytes(b)
        if len(ab) != len(bb):
            return False
        return bool(self._lib.omni_ct_equal(ab, bb, len(ab)))

    def merkle_root(self, leaf_hashes: Iterable[bytes]) -> bytes:
        items = [_as_bytes(h) for h in leaf_hashes]
        for idx, h in enumerate(items):
            if len(h) != 32:
                raise ValueError(f"Merkle leaf #{idx} must be exactly 32 bytes, got {len(h)}")
        raw = b"".join(items)
        out = ctypes.create_string_buffer(32)
        ok = self._lib.omni_merkle_root(raw, len(items), out)
        if not ok:
            raise RuntimeError("omni_merkle_root failed")
        return out.raw

    def merkle_verify(self, leaf_hashes: Iterable[bytes], expected_root: bytes) -> bool:
        root_b = _as_bytes(expected_root)
        if len(root_b) != 32:
            return False
        items = [_as_bytes(h) for h in leaf_hashes]
        if any(len(h) != 32 for h in items):
            return False
        raw = b"".join(items)
        return bool(self._lib.omni_merkle_verify_chain(raw, len(items), root_b))

    def airlock_scan(self, data: bytes | bytearray | memoryview | str) -> AirlockResult:
        raw = data.encode("utf-8") if isinstance(data, str) else _as_bytes(data)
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
        c_tier = _validate_int32("tier", tier)
        c_cost = _validate_uint("cost", cost, _UINT64_MAX)
        c_cum = _validate_uint("cum_spend", cum_spend, _UINT64_MAX)
        c_cap = _validate_uint("spend_cap", spend_cap, _UINT64_MAX)
        c_mask = _validate_uint("delegated_cap_mask", delegated_cap_mask, _UINT32_MAX)
        c_req = _validate_uint("required_cap_bit", required_cap_bit, _UINT32_MAX)
        res = _OmniPolicyC()
        self._lib.omni_policy_eval(
            int(bool(session_tainted)),
            int(bool(input_tainted)),
            int(bool(airlock_blocked)),
            c_tier,
            int(bool(hitl_signed)),
            c_cost,
            c_cum,
            c_cap,
            c_mask,
            c_req,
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
        payload: bytes | bytearray | memoryview | str,
        amount_cents: int,
    ) -> ErpResult:
        if not isinstance(iban, str) or not isinstance(tcodes_csv, str):
            raise TypeError("iban and tcodes_csv must be strings")
        c_amount = _validate_uint("amount_cents", amount_cents, _UINT64_MAX)
        raw = payload.encode("utf-8") if isinstance(payload, str) else _as_bytes(payload)
        if "\x00" in iban or "\x00" in tcodes_csv:
            frame = f"AEGIS-WIRE|NUL-REJECTED|{c_amount}|0".encode("utf-8")
            mac_hex = self.hmac_sha256_hex(b"AEGIS-OMNI-SAP-COBOL-SETTLEMENT-KEY-V1", frame)
            return ErpResult(
                allowed=False,
                iban_valid="\x00" not in iban,
                ebcdic_clean=False,
                sod_clean="\x00" not in tcodes_csv,
                reason="ERP BLOCK [NUL Byte Injection]: Embedded NUL byte rejected in IBAN or SAP T-Codes",
                frame_hmac_hex=mac_hex,
            )
        res = _OmniErpC()
        self._lib.omni_erp_verify(
            iban.encode("utf-8"),
            tcodes_csv.encode("utf-8"),
            raw,
            len(raw),
            c_amount,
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
        target_str = str(elf_path or self.so_path)
        if "\x00" in target_str:
            raise ValueError("elf_path must not contain embedded NUL bytes")
        target = target_str.encode("utf-8")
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
        with _CORE_LOCK:
            if _SINGLETON is None:
                _SINGLETON = OmniCoreFFI()
    return _SINGLETON
