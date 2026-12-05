"""Forced-decoding backend: compressed streams + XOR (stage ``analysis``).

Some payloads are not merely hidden - they are *encoded*.  This backend tries
to force them out without any knowledge of the encoder:

``(a) compressed streams``
    Scan for zlib (``78 01/9C/DA``), gzip (``1f 8b 08``), bzip2 (``BZh``) and
    xz (``fd 37 7a 58 5a 00``) headers and try to decompress from each offset
    with hard output/time caps.  A stream is accepted only when the decoded
    bytes look meaningful (an executable/archive header, mostly printable
    text, or a real entropy drop versus the compressed input).

``(b) single-byte XOR``
    High-entropy regions (packed/high-entropy sections and PE overlays, up to
    4 MiB sampled) are tried against all 255 non-zero keys; hits are scored on
    structured markers (a *validated* PE/e_lfanew, ELF, Mach-O, ZIP, MEI,
    ``UPX!``) plus printable ratio, then the whole region is decoded and
    re-validated before being saved.

``(c) repeating-key XOR (2..8 bytes)``
    Cheap known-plaintext attack: assume the plaintext starts with a classic
    header (``MZ\\x90\\x00\\x03\\x00\\x00\\x00``, ``\\x7fELF..``, ``PK\\x03\\x04..``)
    and derive the key bytes directly.  The derived key is only accepted when
    the rest of the decoded window validates as a real executable/archive.

Decoded outputs are saved as artifacts, recorded in
``rep.tool_results["crypto"]`` (``streams_found`` / ``xor_keys`` / ``decoded``)
and handed to the regular pipeline via
:meth:`revdec.backends.base.Context.analyze_child`.
"""
from __future__ import annotations

import bz2
import hashlib
import lzma
import os
import struct
import time
import zipfile
import io
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..model import Report
from ..util import entropy, human_size
from .base import STAGE_ANALYSIS, Backend, Context

# ------------------------------------------------------------------ limits
MAX_SCAN_INPUT = 128 * 1024 * 1024      # how many bytes we look at
MAX_DECODED = 64 * 1024 * 1024          # cap per decoded stream/blob
MAX_TOTAL_DECODED = 192 * 1024 * 1024   # cap across the whole backend run
MAX_STREAMS_ACCEPTED = 5
MAX_STREAM_ATTEMPTS = 96
MAX_XOR_REGIONS = 4
MAX_XOR_SAMPLE = 4096                   # bytes inspected per region
MAX_XOR_BYTES = 4 * 1024 * 1024         # total bytes sampled for XOR attacks
MIN_PAYLOAD = 256
MAX_CHILDREN = 3
CHILD_TIME_BUDGET = 90.0
STREAM_TIME_BUDGET = 30.0               # whole compressed-stream phase
STREAM_OP_BUDGET = 3.0                  # one candidate decompression
MIN_ENTROPY = 7.0                       # "high entropy" threshold

CONTAINER_FORMATS = {
    "bundle", "apk", "jar", "asar", "javaclass", "pdf", "zip", "7z", "rar",
    "cab", "cfb", "dmg", "tar", "gzip", "bzip2", "xz", "zstd", "iso", "doc",
    "visio",
}
# whole-file formats the archive backend already decompresses; carving an
# embedded stream inside them would just duplicate work
SKIP_STREAMS_FORMATS = {"gzip", "bzip2", "xz", "zstd"}

PE_MACHINES = {
    0x014C, 0x8664, 0xAA64, 0x01C0, 0x01C4, 0x0200, 0x5032, 0x5064,
    0x6264, 0xA641, 0x01F1, 0x0001, 0x0002,
}
MACHO_THIN = {
    b"\xce\xfa\xed\xfe": (False, 32), b"\xcf\xfa\xed\xfe": (False, 64),
    b"\xfe\xed\xfa\xce": (True, 32), b"\xfe\xed\xfa\xcf": (True, 64),
}
MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
# classic known plaintext prefixes, used to derive repeating-XOR keys
KNOWN_PREFIXES: Sequence[Tuple[bytes, str]] = (
    (b"MZ\x90\x00\x03\x00\x00\x00", "pe"),
    (b"MZ\x90\x00\x00\x00\x00\x00", "pe"),
    (b"\x7fELF\x02\x01\x01", "elf"),
    (b"\x7fELF\x01\x01\x01", "elf"),
    (b"PK\x03\x04\x14\x00", "zip"),
)
XOR_TABLES = [bytes((b ^ key) & 0xFF for b in range(256)) for key in range(256)]
# 1 for printable ASCII / whitespace, 0 otherwise (C-speed ratio via translate)
PRINTABLE_TABLE = bytes(
    1 if (32 <= b < 127 or b in (9, 10, 13)) else 0 for b in range(256))


class CryptoBackend(Backend):
    """Compressed-stream carving + single/repeating-key XOR brute force."""

    name = "crypto"
    stage = STAGE_ANALYSIS
    priority = 10
    description = ("force-decode zlib/gzip/bz2/xz streams and single-byte / "
                   "repeating-key XOR obfuscation")

    # ------------------------------------------------------------- capability
    def supports(self, rep: Report) -> bool:
        if not os.path.isfile(rep.path):
            return False
        if rep.format in CONTAINER_FORMATS:
            return False
        if rep.format not in ("pe", "elf", "macho", "dex", "unknown",
                              "dos-mz", "executable"):
            return False
        if isinstance(rep.tool_results.get("crypto"), dict):
            return False
        try:
            return os.path.getsize(rep.path) >= MIN_PAYLOAD
        except OSError:
            return False

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        if (getattr(ctx, "installer", False)
                and getattr(ctx.opts, "profile", "balanced") == "fast"
                and rep.size > 96 << 20):
            rep.tool_results["crypto"] = {"skipped": True,
                                      "reason": "huge installer (fast profile)"}
            return
        started = time.monotonic()
        block: Dict[str, Any] = {
            "streams_found": [],
            "streams_count": 0,
            "xor_keys": [],
            "xor_keys_count": 0,
            "decoded": [],
            "warnings": [],
        }
        rep.tool_results["crypto"] = block
        try:
            size = os.path.getsize(rep.path)
            scan = min(size, MAX_SCAN_INPUT)
            with open(rep.path, "rb") as fh:
                data = fh.read(scan)
        except OSError as exc:
            rep.error(self.name, f"cannot read file: {exc}")
            return
        if len(data) < MIN_PAYLOAD:
            return
        block["scanned_bytes"] = len(data)

        children = 0
        budget = max(10.0, float(ctx.opts.timeout or 240) * 0.5)
        # ---- (a) compressed streams --------------------------------------
        if not self._skip_streams(rep):
            try:
                children += self._compressed_streams(
                    rep, ctx, data, block, started, budget, children)
            except Exception as exc:  # defensive: never kill the pipeline
                block["warnings"].append(
                    f"compressed-stream phase failed: "
                    f"{type(exc).__name__}: {exc}")
                rep.error(self.name, f"compressed-stream phase: {exc}")
        # ---- (b)/(c) XOR -------------------------------------------------
        try:
            children += self._xor_attacks(rep, ctx, data, block, started,
                                          budget, children)
        except Exception as exc:
            block["warnings"].append(
                f"XOR phase failed: {type(exc).__name__}: {exc}")
            rep.error(self.name, f"XOR phase: {exc}")

        block["streams_count"] = len(block["streams_found"])
        block["xor_keys_count"] = len(block["xor_keys"])
        block["children_analyzed"] = children
        if block["decoded"]:
            methods = ", ".join(sorted({d["method"] for d in block["decoded"]}))
            rep.add_finding(
                "notice", "encoded payload(s) force-decoded",
                f"{len(block['decoded'])} payload(s) recovered via {methods}: "
                + ", ".join(
                    f"{d['method']}@0x{d['offset']:x}"
                    f"->{d.get('payload') or d['bytes']}B"
                    for d in block["decoded"][:6]),
                self.name)
        ctx.emit(f"crypto: streams={block['streams_count']} "
                 f"xor_keys={block['xor_keys_count']} "
                 f"decoded={len(block['decoded'])}")

    # ------------------------------------------------------- (a) streams
    def _compressed_streams(self, rep: Report, ctx: Context, data: bytes,
                            block: Dict[str, Any], started: float,
                            budget: float, children: int) -> int:
        scan = data
        candidates: List[Tuple[int, str]] = []
        for kind, offsets in self._find_stream_headers(scan).items():
            for off in offsets:
                candidates.append((off, kind))
        candidates.sort()
        if not candidates:
            return 0
        block["stream_candidates"] = len(candidates)
        phase_deadline = time.monotonic() + min(
            STREAM_TIME_BUDGET, max(5.0, float(ctx.opts.timeout or 240) / 4))
        attempts = 0
        accepted_ranges: List[Tuple[int, int]] = []
        total_out = 0
        for off, kind in candidates:
            if attempts >= MAX_STREAM_ATTEMPTS:
                block["warnings"].append(
                    f"stream attempt cap ({MAX_STREAM_ATTEMPTS}) reached")
                break
            if len(block["streams_found"]) >= MAX_STREAMS_ACCEPTED:
                break
            if time.monotonic() > phase_deadline:
                block["warnings"].append("compressed-stream time budget "
                                         "exhausted")
                break
            if any(start <= off < end for start, end in accepted_ranges):
                continue
            attempts += 1
            result = self._try_stream(data, off, kind, phase_deadline)
            if not result:
                continue
            out, consumed = result
            total_out += len(out)
            if total_out > MAX_TOTAL_DECODED:
                block["warnings"].append("total decoded-byte cap reached")
                break
            score = self._meaningful_score(out, data[off:off + 4096])
            if score < 5:
                continue
            payload = self._validate_payload(out)
            if payload is None and score < 6:
                continue
            accepted_ranges.append((off, off + max(consumed, 1)))
            entry = {
                "method": kind,
                "offset": off,
                "input_bytes": consumed,
                "output_bytes": len(out),
                "sha256": hashlib.sha256(out).hexdigest()[:16],
                "score": score,
                "payload": payload or "",
            }
            artifact = ctx.save_bytes(
                f"decoded-{kind}-{off:08x}.bin", out)
            entry["artifact"] = artifact
            block["streams_found"].append(entry)
            block["decoded"].append({
                "method": kind + "-stream",
                "offset": off,
                "bytes": len(out),
                "payload": payload or "",
                "artifact": artifact,
                "sha256": entry["sha256"],
            })
            rep.add_artifact("decoded-stream", artifact, self.name,
                             f"{kind} stream at offset 0x{off:x}: "
                             f"{human_size(consumed)} -> {human_size(len(out))}"
                             + (f" ({payload})" if payload else ""))
            rep.add_finding(
                "notice", f"{kind} stream decoded",
                f"{kind} stream at file offset 0x{off:x} decompressed "
                f"{human_size(consumed)} -> {human_size(len(out))}"
                + (f"; payload is a {payload}" if payload else
                   " (text/binary data)"),
                self.name)
            if payload and children < MAX_CHILDREN and \
                    time.monotonic() - started < budget:
                child = self._analyze(rep, ctx, artifact)
                if child is not None:
                    children += 1
                    entry["child_format"] = child.format
        return children

    @staticmethod
    def _find_stream_headers(data: bytes) -> Dict[str, List[int]]:
        found: Dict[str, List[int]] = {}
        # zlib: 78 01 / 78 9C / 78 DA (all satisfy the header checksum mod 31)
        zlib_offsets: List[int] = []
        pos = 0
        limit = min(len(data), MAX_SCAN_INPUT)
        while len(zlib_offsets) < 256:
            off = data.find(b"\x78", pos)
            if off < 0 or off + 2 > limit:
                break
            pos = off + 1
            if data[off + 1] in (0x01, 0x9C, 0xDA):
                zlib_offsets.append(off)
        if zlib_offsets:
            found["zlib"] = zlib_offsets
        for kind, magic in (("gzip", b"\x1f\x8b\x08"), ("bzip2", b"BZh"),
                            ("xz", b"\xfd7zXZ\x00")):
            offsets: List[int] = []
            pos = 0
            while len(offsets) < 128:
                off = data.find(magic, pos)
                if off < 0:
                    break
                pos = off + 1
                if kind == "gzip":
                    flags = data[off + 3] if off + 3 < len(data) else 0
                    if flags & 0xE0:      # reserved bits must be clear
                        continue
                if kind == "bzip2":
                    level = data[off + 3:off + 4]
                    if level not in b"123456789":
                        continue
                offsets.append(off)
            if offsets:
                found[kind] = offsets
        return found

    def _try_stream(self, data: bytes, off: int, kind: str,
                    deadline: float) -> Optional[Tuple[bytes, int]]:
        """Try to decompress one candidate; return (output, input consumed)."""
        op_deadline = min(deadline, time.monotonic() + STREAM_OP_BUDGET)
        try:
            if kind == "zlib":
                obj: Any = zlib.decompressobj()
            elif kind == "gzip":
                obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif kind == "bzip2":
                obj = bz2.BZ2Decompressor()
            elif kind == "xz":
                obj = lzma.LZMADecompressor()
            else:
                return None
        except Exception:
            return None
        out = bytearray()
        pos = off
        chunk = 1 << 18
        end = len(data)
        errors = (zlib.error, OSError, EOFError, ValueError, lzma.LZMAError)
        try:
            while pos < end and len(out) < MAX_DECODED:
                if time.monotonic() > op_deadline:
                    break
                piece = data[pos:pos + chunk]
                remaining = MAX_DECODED - len(out)
                buf = obj.decompress(piece, remaining)
                out.extend(buf)
                unused = getattr(obj, "unused_data", b"")
                unconsumed = getattr(obj, "unconsumed_tail", b"")
                consumed = len(piece) - len(unused) - len(unconsumed)
                pos += max(consumed, 1)
                if getattr(obj, "eof", False):
                    break
                if not piece:
                    break
            if not getattr(obj, "eof", False):
                # truncated stream: only keep clearly-sized partial output
                if len(out) < 4096:
                    return None
            if len(out) < MIN_PAYLOAD:
                return None
            consumed = pos - off if pos > off else len(data) - off
            return bytes(out), max(consumed, 1)
        except errors:
            return None
        except Exception:
            return None

    def _meaningful_score(self, out: bytes, comp_sample: bytes) -> int:
        if len(out) < MIN_PAYLOAD:
            return 0
        head = out[:8]
        if head[:2] == b"MZ" and self._pe_header_ok(out):
            return 14
        if head[:4] == b"\x7fELF" and self._elf_header_ok(out):
            return 14
        if head[:4] in MACHO_THIN and self._macho_header_ok(out):
            return 12
        if head[:4] == b"PK\x03\x04":
            return 10 if self._zip_ok(out) else 0
        if head[:8] == MEI_MAGIC:
            return 12
        if head[:4] == b"\xfd7zXZ\x00" or head[:2] == b"\x1f\x8b" or \
                head[:3] == b"BZh" or head[:6] == b"7z\xbc\xaf\x27\x1c":
            return 6  # nested compressed container
        window = out[:65536]
        printable = window.translate(PRINTABLE_TABLE).count(1)
        ratio = printable / len(window)
        if ratio >= 0.92 and len(out) >= 128:
            return 6
        if ratio >= 0.80 and len(out) >= 1024:
            return 4
        try:
            comp_ent = entropy(comp_sample) if comp_sample else 0.0
            out_ent = entropy(out[:min(len(out), 1 << 20)])
            if out_ent < 6.5 and comp_ent - out_ent >= 1.0:
                return 5
        except Exception:
            pass
        return 0

    # -------------------------------------------------------- (b)/(c) XOR
    def _xor_attacks(self, rep: Report, ctx: Context, data: bytes,
                     block: Dict[str, Any], started: float, budget: float,
                     children: int) -> int:
        regions = self._high_entropy_regions(rep, data)
        if not regions:
            return 0
        block["xor_regions"] = [
            {"offset": off, "length": length} for off, length in regions]
        sampled = 0
        decode_budget = MAX_TOTAL_DECODED
        for off, length in regions:
            if sampled >= MAX_XOR_BYTES:
                break
            sample_len = min(MAX_XOR_SAMPLE, length)
            sample = data[off:off + sample_len]
            sampled += sample_len
            # A region that already parses as a payload needs no XOR attack
            # (this also prevents near-identity key hits on packed binaries).
            if self._header_kind(sample) is not None:
                continue
            # ---- (c) repeating-key XOR from known plaintext -------------
            hits = self._repeating_key_candidates(sample)
            for key, kind in hits[:2]:
                if decode_budget <= 0:
                    break
                blob_len = min(length, MAX_DECODED, decode_budget)
                decoded = self._xor_repeat(data[off:off + blob_len], key)
                payload = self._validate_payload(decoded)
                if payload is None:
                    continue
                if kind != payload:
                    continue  # assumed PE but recovered ELF, etc. -> noise
                decode_budget -= blob_len
                self._accept_xor(rep, ctx, block, off, decoded, payload,
                                 "xor-repeating", key)
                if children < MAX_CHILDREN and \
                        time.monotonic() - started < budget:
                    child = self._analyze(
                        rep, ctx, block["xor_keys"][-1]["artifact"])
                    if child is not None:
                        children += 1
                        block["xor_keys"][-1]["child_format"] = child.format
                break  # one repeating-key hit per region is enough
            # ---- (b) single-byte XOR brute force ------------------------
            best = self._single_byte_best(sample)
            if best is None:
                continue
            key, score = best
            blob_len = min(length, MAX_DECODED, decode_budget)
            if blob_len < MIN_PAYLOAD or score < 12:
                continue
            decoded = data[off:off + blob_len].translate(XOR_TABLES[key])
            payload = self._validate_payload(decoded)
            if payload is None:
                continue
            decode_budget -= blob_len
            self._accept_xor(rep, ctx, block, off, decoded, payload,
                             "xor", bytes([key]))
            if children < MAX_CHILDREN and \
                    time.monotonic() - started < budget:
                child = self._analyze(
                    rep, ctx, block["xor_keys"][-1]["artifact"])
                if child is not None:
                    children += 1
                    block["xor_keys"][-1]["child_format"] = child.format
        return children

    def _single_byte_best(self, sample: bytes) -> Optional[Tuple[int, int]]:
        best: Tuple[int, int] = (0, 0)
        for key in range(1, 256):
            decoded = sample.translate(XOR_TABLES[key])
            score = self._xor_score(decoded)
            if score > best[1]:
                best = (key, score)
        return best if best[1] >= 10 else None

    def _repeating_key_candidates(self, sample: bytes) -> List[Tuple[bytes, str]]:
        out: List[Tuple[bytes, str]] = []
        if len(sample) < 64:
            return out
        for prefix, kind in KNOWN_PREFIXES:
            # derive 2..len(prefix) key bytes from the known plaintext
            for key_len in range(2, min(len(prefix), 8) + 1):
                key = bytes(sample[i] ^ prefix[i] for i in range(key_len))
                # all-zero / degenerate single-byte / near-identity keys are
                # useless (and would "recover" an already-valid payload)
                if len(set(key)) == 1:
                    continue
                if sum(1 for b in key if b) < 2:
                    continue
                decoded = self._xor_repeat(sample[:2048], key)
                score = self._xor_score(decoded)
                if score >= 14:
                    out.append((key, kind))
                    break
            if out:
                break
        # prefer longer (more specific) keys
        out.sort(key=lambda item: -len(item[0]))
        return out

    @staticmethod
    def _xor_repeat(data: bytes, key: bytes) -> bytes:
        if not key:
            return data
        length = len(key)
        out = bytearray(len(data))
        for idx, byte in enumerate(key):
            out[idx::length] = data[idx::length].translate(XOR_TABLES[byte])
        return bytes(out)

    @staticmethod
    def _xor_score(decoded: bytes) -> int:
        if len(decoded) < 64:
            return 0
        head = decoded[:8]
        score = 0
        if head[:2] == b"MZ":
            if CryptoBackend._pe_header_ok(decoded):
                score = 14
            else:
                score = 3
        elif head[:4] == b"\x7fELF":
            score = 14 if CryptoBackend._elf_header_ok(decoded) else 2
        elif head[:4] in MACHO_THIN:
            score = 12 if CryptoBackend._macho_header_ok(decoded) else 2
        elif head[:8] == MEI_MAGIC:
            score = 12
        elif head[:4] == b"PK\x03\x04":
            score = 8
        if b"UPX!" in decoded[:2048]:
            score = max(score, 8)
        window = decoded[:4096]
        printable = window.translate(PRINTABLE_TABLE).count(1)
        ratio = printable / len(window)
        if ratio >= 0.95:
            score += 3
        elif ratio >= 0.85:
            score += 1
        return score

    @staticmethod
    def _already_decoded(block: Dict[str, Any], decoded: bytes) -> bool:
        sha = hashlib.sha256(decoded).hexdigest()[:16]
        return any(d.get("sha256") == sha for d in block.get("decoded") or [])

    def _accept_xor(self, rep: Report, ctx: Context, block: Dict[str, Any],
                    off: int, decoded: bytes, payload: str, method: str,
                    key: bytes) -> None:
        if self._already_decoded(block, decoded):
            return
        key_hex = key.hex() if len(key) > 1 else f"0x{key[0]:02x}"
        artifact = ctx.save_bytes(
            f"decoded-{method}-{off:08x}.bin", decoded)
        entry = {
            "method": method,
            "offset": off,
            "key": key_hex,
            "key_length": len(key),
            "bytes": len(decoded),
            "payload": payload,
            "artifact": artifact,
            "sha256": hashlib.sha256(decoded).hexdigest()[:16],
        }
        block["xor_keys"].append(entry)
        block["decoded"].append({
            "method": method, "offset": off, "key": key_hex,
            "bytes": len(decoded), "payload": payload, "artifact": artifact,
        })
        rep.add_artifact("decoded-xor", artifact, self.name,
                         f"{method} key {key_hex} at offset 0x{off:x}: "
                         f"{human_size(len(decoded))} -> {payload}")
        rep.add_finding(
            "notice", f"XOR-obfuscated payload recovered ({method})",
            f"{'single-byte' if len(key) == 1 else f'{len(key)}-byte repeating'}"
            f" XOR key {key_hex} recovered at file offset 0x{off:x}; "
            f"{human_size(len(decoded))} decoded, payload is a {payload}",
            self.name)

    # ------------------------------------------------------------- regions
    def _high_entropy_regions(self, rep: Report,
                              data: bytes) -> List[Tuple[int, int]]:
        """Pick the regions worth trying the (cheap) XOR brute force on."""
        size = len(data)
        regions: List[Tuple[int, int]] = []
        for sec in rep.sections:
            off = getattr(sec, "raw_offset", 0) or 0
            length = getattr(sec, "raw_size", 0) or 0
            if off <= 0 or length < 512 or off >= size:
                continue
            length = min(length, size - off)
            ent = getattr(sec, "entropy", 0.0) or entropy(
                data[off:off + 4096])
            if ent >= MIN_ENTROPY:
                regions.append((off, min(length, MAX_DECODED)))
        # A dropped/encoded payload is usually appended as a PE overlay.  The
        # validation below is decisive, so this is worth trying even when the
        # overlay looks only moderately random (6.5+ instead of 7.0+).
        if rep.format == "pe" and rep.sections:
            end = 0
            for sec in rep.sections:
                end = max(end, (sec.raw_offset or 0) + (sec.raw_size or 0))
            if 0 < end < size and size - end >= 512:
                tail = size - end
                if entropy(data[end:end + min(4096, tail)]) >= 6.5:
                    regions.append((end, min(tail, MAX_DECODED)))
        # A whole-file XOR blob loses its magic and triages as "unknown", so
        # for those formats always try the file head as a region.
        if rep.format in ("unknown", "executable", "dos-mz"):
            regions.append((0, min(size, MAX_DECODED)))
        elif not regions:
            probe = data[:min(size, 1 << 20)]
            if entropy(probe) >= MIN_ENTROPY:
                regions.append((0, min(size, MAX_DECODED)))
        # dedupe by overlap, cap count
        regions.sort()
        deduped: List[Tuple[int, int]] = []
        for off, length in regions:
            if any(off < p_off + p_len and p_off < off + length
                   for p_off, p_len in deduped):
                continue
            deduped.append((off, length))
        return deduped[:MAX_XOR_REGIONS]

    # ------------------------------------------------------------ validation
    @staticmethod
    def _pe_header_ok(blob: bytes, off: int = 0) -> bool:
        size = len(blob)
        if off + 0x40 > size or blob[off:off + 2] != b"MZ":
            return False
        try:
            e_lfanew = struct.unpack_from("<I", blob, off + 0x3C)[0]
        except struct.error:
            return False
        if not (0x40 <= e_lfanew <= 0x1000):
            return False
        pe = off + e_lfanew
        if pe + 24 > size or blob[pe:pe + 4] != b"PE\x00\x00":
            return False
        try:
            machine, nsect, _ts, _sym, _nsym, opt_size, _chars = \
                struct.unpack_from("<HHIIIHH", blob, pe + 4)
        except struct.error:
            return False
        if machine not in PE_MACHINES or not (1 <= nsect <= 96):
            return False
        if opt_size < 0xE0 or pe + 24 + opt_size > size:
            return False
        magic = struct.unpack_from("<H", blob, pe + 24)[0]
        return magic in (0x10B, 0x20B)

    @staticmethod
    def _elf_header_ok(blob: bytes) -> bool:
        if len(blob) < 52 or blob[:4] != b"\x7fELF":
            return False
        if blob[4] not in (1, 2) or blob[5] not in (1, 2) or blob[6] != 1:
            return False
        endian = "<" if blob[5] == 1 else ">"
        try:
            e_type = struct.unpack_from(endian + "H", blob, 16)[0]
            e_machine = struct.unpack_from(endian + "H", blob, 18)[0]
        except struct.error:
            return False
        if e_type not in (1, 2, 3, 4):
            return False
        if e_machine not in (2, 3, 8, 20, 21, 22, 40, 42, 50, 62, 183, 243,
                             258, 43, 46, 189, 191, 0xF3):
            return False
        # program headers must point inside the blob with sane sizes
        try:
            if blob[4] == 2:
                phoff = struct.unpack_from(endian + "Q", blob, 32)[0]
                phentsize = struct.unpack_from(endian + "H", blob, 54)[0]
                phnum = struct.unpack_from(endian + "H", blob, 56)[0]
                min_ent = 56
            else:
                phoff = struct.unpack_from(endian + "I", blob, 28)[0]
                phentsize = struct.unpack_from(endian + "H", blob, 42)[0]
                phnum = struct.unpack_from(endian + "H", blob, 44)[0]
                min_ent = 32
        except struct.error:
            return False
        if phnum > 0x1000:
            return False
        if phnum and phentsize:
            if phentsize < min_ent or phentsize > 0x100:
                return False
            if not (0 < phoff <= len(blob) - 4):
                return False
        return True

    @staticmethod
    def _macho_header_ok(blob: bytes) -> bool:
        if len(blob) < 28:
            return False
        big = blob[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf")
        fmt = ">" if big else "<"
        try:
            ncmds = struct.unpack_from(fmt + "I", blob, 16)[0]
            sizeofcmds = struct.unpack_from(fmt + "I", blob, 20)[0]
        except struct.error:
            return False
        return 0 < ncmds <= 0x10000 and 0 < sizeofcmds <= 16 << 20

    @staticmethod
    def _zip_ok(blob: bytes) -> bool:
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                return bool(zf.namelist())
        except (zipfile.BadZipFile, OSError, ValueError):
            return False

    def _header_kind(self, blob: bytes) -> Optional[str]:
        """Cheap header-only validation (used to skip already-plain regions)."""
        if len(blob) < MIN_PAYLOAD:
            return None
        if blob[:2] == b"MZ" and self._pe_header_ok(blob):
            return "pe"
        if blob[:4] == b"\x7fELF" and self._elf_header_ok(blob):
            return "elf"
        if blob[:4] in MACHO_THIN and self._macho_header_ok(blob):
            return "macho"
        if blob[:8] == MEI_MAGIC:
            return "pyinstaller"
        return None

    def _validate_payload(self, blob: bytes) -> Optional[str]:
        if len(blob) < MIN_PAYLOAD:
            return None
        if blob[:2] == b"MZ":
            if self._pe_header_ok(blob):
                # prefer a real parse when pefile is available
                try:
                    import pefile  # optional
                    pe = pefile.PE(data=blob, fast_load=True)
                    if not pe.sections:
                        return None
                except ImportError:
                    pass
                except Exception:
                    return None
                return "pe"
            return None
        if blob[:4] == b"\x7fELF" and self._elf_header_ok(blob):
            return "elf"
        if blob[:4] in MACHO_THIN and self._macho_header_ok(blob):
            return "macho"
        if blob[:8] == MEI_MAGIC:
            return "pyinstaller"
        if blob[:4] == b"PK\x03\x04" and self._zip_ok(blob):
            return "zip"
        return None

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _skip_streams(rep: Report) -> bool:
        if rep.format in SKIP_STREAMS_FORMATS:
            return True
        if isinstance(rep.tool_results.get("pyinstaller"), dict):
            return True  # dedicated backend already extracted the CArchive
        sub = (rep.subformat or "").lower()
        return "pyinstaller" in sub or "PyInstaller" in (rep.packed or [])

    def _analyze(self, rep: Report, ctx: Context,
                 path: str) -> Optional[Report]:
        if not os.path.isfile(path):
            block = rep.tool_results.get("crypto")
            if isinstance(block, dict):
                block.setdefault("warnings", []).append(
                    f"decoded payload vanished before analysis: "
                    f"{os.path.basename(path)}")
            return None
        try:
            child = ctx.analyze_child(path, "decoded-payload")
        except Exception as exc:
            block = rep.tool_results.get("crypto")
            if isinstance(block, dict):
                block.setdefault("warnings", []).append(
                    f"child analysis failed: {type(exc).__name__}: {exc}")
            return None
        if child is not None:
            rep.children.append(child)
        return child


BACKENDS = [CryptoBackend]
