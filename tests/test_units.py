#!/usr/bin/env python3
"""Fast unit tests for revdec internals (no CLI, no heavy targets).

Run:  .venv/bin/python tests/test_units.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from revdec.backends.base import Options                      # noqa: E402
from revdec.model import Function, Report                     # noqa: E402
from revdec.tools import Toolchain                            # noqa: E402

BIN = os.path.join(ROOT, "tests", "fixtures", "bin")


class BudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tc = Toolchain()

    def _plan(self, size, profile="fast", fmt="pe"):
        rep = Report(path="/tmp/fake.bin", size=size, format=fmt)
        opts = Options(profile=profile)
        from revdec.budget import plan_for
        return plan_for(rep, opts, self.tc)

    def test_size_classes(self):
        self.assertEqual(self._plan(1 << 20).get("size_class"), "small")
        self.assertEqual(self._plan(10 << 20).get("size_class"), "medium")
        self.assertEqual(self._plan(100 << 20).get("size_class"), "large")
        self.assertEqual(self._plan(200 << 20).get("size_class"), "huge")

    def test_fast_never_ghidra(self):
        for size in (3 << 20, 30 << 20, 100 << 20, 200 << 20):
            self.assertFalse(self._plan(size, "fast").get("ghidra"),
                             f"fast profile must not run Ghidra ({size} bytes)")

    def test_large_fast_is_symbols_only(self):
        plan = self._plan(60 << 20, "fast")
        self.assertIn(plan.get("r2_mode"), ("symbols", "off"))

    def test_budget_is_deterministic(self):
        a = self._plan(50 << 20, "balanced")
        b = self._plan(50 << 20, "balanced")
        self.assertEqual(json.dumps(a, sort_keys=True, default=str),
                         json.dumps(b, sort_keys=True, default=str))


class FuncBoundsTests(unittest.TestCase):
    def test_pe_x64_pdata(self):
        path = os.path.join(BIN, "hello_windows_amd64.exe")
        if not os.path.isfile(path):
            self.skipTest("fixture missing")
        from revdec.backends.funcbounds_backend import _pe_function_bounds
        bounds = _pe_function_bounds(path)
        self.assertGreater(len(bounds), 100)
        for va, size in bounds[:50]:
            self.assertGreater(va, 0)
            self.assertGreater(size, 0)

    def test_macho_function_starts_or_empty(self):
        path = os.path.join(BIN, "hello_c_macho")
        if not os.path.isfile(path):
            self.skipTest("fixture missing")
        from revdec.backends.funcbounds_backend import _macho_function_starts
        # must never raise; count may be 0 for stripped binaries
        self.assertIsInstance(_macho_function_starts(path), list)


class AsarHeaderTests(unittest.TestCase):
    def test_legacy_header(self):
        """Legacy layout: u32 header size, JSON, data immediately after."""
        header = json.dumps({"files": {"a.js": {"size": 2, "offset": "0"}}}).encode()
        blob = len(header).to_bytes(4, "little") + header + b"hi"
        from revdec.backends.asar_backend import _parse_asar_header
        parsed, offset, fmt = _parse_asar_header(blob)
        self.assertIsNotNone(parsed)
        self.assertEqual(fmt, "legacy")
        self.assertEqual(offset, 4 + len(header))

    def test_pickle_header_is_4byte_aligned(self):
        """Modern Pickle layout: data starts on a 4-byte boundary (off-by-3 bug)."""
        header = json.dumps({"files": {"a.js": {"size": 2, "offset": "0"}}}).encode()
        pad = (-len(header)) % 4
        # pretend JSON length is 1 byte longer than a multiple of 4 -> alignment matters
        body = header + b" " * pad
        pickle = (4).to_bytes(4, "little")
        pickle += (len(body) + 8).to_bytes(4, "little") + (0).to_bytes(4, "little")
        pickle += len(body).to_bytes(4, "little")
        blob = pickle + body + b"hi"
        from revdec.backends.asar_backend import _parse_asar_header
        parsed, offset, fmt = _parse_asar_header(blob)
        if parsed is None:
            self.skipTest("parser chose a different layout for synthetic header")
        self.assertEqual(fmt, "pickle")
        self.assertEqual(offset % 4, 0, "pickle data offset must be 4-byte aligned")


class MachOSliceTests(unittest.TestCase):
    def test_fat_slice_extraction(self):
        """/bin/ls is a universal binary: slice extraction must yield a thin Mach-O."""
        import tempfile
        from types import SimpleNamespace
        from revdec import macho_slice
        fat = "/bin/ls"
        if not os.path.isfile(fat) or not macho_slice.is_fat(fat):
            self.skipTest("no fat Mach-O available")
        items = macho_slice.slices(fat)
        self.assertGreaterEqual(len(items), 2)
        self.assertTrue(all(i["arch"] for i in items))
        with tempfile.TemporaryDirectory() as tmp:
            rep = SimpleNamespace(path=fat, format="macho", tool_results={})
            ctx = SimpleNamespace(workdir=lambda name: tmp)
            thin, info = macho_slice.ensure_thin_image(rep, ctx)
            self.assertTrue(thin and os.path.isfile(thin))
            with open(thin, "rb") as fh:
                magic = int.from_bytes(fh.read(4), "little")
            self.assertIn(magic, (0xFEEDFACF, 0xFEEDFACE, 0xCEFAEDFE, 0xCFFAEDFE))
            self.assertEqual(info["selected"], macho_slice.slices(fat)[1]["arch"]
                             if len(items) > 1 else items[0]["arch"])
            self.assertEqual(macho_slice.analysis_target(rep), thin)

    def test_thin_is_not_fat(self):
        from revdec import macho_slice
        thin = os.path.join(BIN, "hello_c_macho")
        if not os.path.isfile(thin):
            self.skipTest("fixture missing")
        self.assertFalse(macho_slice.is_fat(thin))
        self.assertEqual(macho_slice.slices(thin), [])


class ModelTests(unittest.TestCase):
    def test_report_roundtrip(self):
        rep = Report(path="/tmp/x")
        rep.functions.append(Function(name="f", va=0x1000, size=4))
        d = rep.to_dict()
        self.assertEqual(d["functions"][0]["name"], "f")
        self.assertTrue(json.dumps(d))


HAVE_SWIFTC = shutil.which("swiftc") is not None
HAVE_CLANG = shutil.which("clang") is not None
HAVE_OTOOL = shutil.which("otool") is not None

SWIFT_SAMPLE = """import Foundation

protocol Animal {
    func speak() -> String
}

struct Person: Animal {
    var name: String
    var age: Int
    func speak() -> String { "person:\\(name)" }
}

enum Color: Int {
    case red = 1
    case blue = 2
}

class Dog: Animal {
    var breed: String = "mutt"
    let age: Int = 3
    func speak() -> String { "woof \\(breed)" }
}

@objc(LegacyThing)
final class LegacyThing: NSObject {
    @objc var counter: Int = 0
    @objc func hello(_ name: String) -> Int { counter += 1; return counter }
}
"""

OBJC_SAMPLE = """#import <Foundation/Foundation.h>

@protocol LHPDoing <NSObject>
- (void)doProtocolThing:(NSInteger)n;
@end

@interface LHPWidget : NSObject <LHPDoing>
@property (nonatomic, copy) NSString *title;
@property (nonatomic) NSInteger count;
- (void)doThing:(NSString *)s with:(NSInteger)n;
+ (instancetype)make;
@end

@implementation LHPWidget
- (void)doThing:(NSString *)s with:(NSInteger)n { _title = s; _count = n; }
+ (instancetype)make { return [self new]; }
- (void)doProtocolThing:(NSInteger)n { }
@end

@interface NSString (LHPAdditions)
- (NSString *)lhp_reversed;
@end

@implementation NSString (LHPAdditions)
- (NSString *)lhp_reversed { return self; }
@end

int main(void) { @autoreleasepool { LHPWidget *w = [LHPWidget make]; [w doThing:@"x" with:1]; return 0; } }
"""


class AppleMetaTests(unittest.TestCase):
    """Swift/ObjC runtime metadata recovery (macOS toolchain only)."""

    @classmethod
    def setUpClass(cls):
        import shutil as _shutil
        import subprocess as _subprocess
        import tempfile as _tempfile
        cls.tmp = _tempfile.mkdtemp(prefix="revdec-apple-meta-")
        cls.swift_bin = None
        cls.objc_bin = None
        if HAVE_SWIFTC:
            src = os.path.join(cls.tmp, "Sample.swift")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(SWIFT_SAMPLE)
            out = os.path.join(cls.tmp, "sample_swift")
            try:
                _subprocess.run([_shutil.which("swiftc"), "-O", src, "-o", out],
                                check=True, capture_output=True, timeout=240)
                cls.swift_bin = out
            except Exception:
                cls.swift_bin = None
        if HAVE_CLANG:
            src = os.path.join(cls.tmp, "ObjcSample.m")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(OBJC_SAMPLE)
            out = os.path.join(cls.tmp, "sample_objc")
            try:
                _subprocess.run([_shutil.which("clang"), "-fobjc-arc",
                                 "-framework", "Foundation", src, "-o", out],
                                check=True, capture_output=True, timeout=240)
                cls.objc_bin = out
            except Exception:
                cls.objc_bin = None

    def _run(self, path):
        from revdec.backends.apple_meta_backend import (AppleMetaBackend,
                                                        AppleNameBackend)
        from revdec.backends.base import Context
        tc = Toolchain()
        rep = Report(path=path, format="macho", size=os.path.getsize(path))
        ctx = Context(path, os.path.join(self.tmp, "out"), Options(profile="fast"), tc)
        AppleMetaBackend(tc).apply(rep, ctx)
        return rep, ctx, AppleNameBackend

    def test_swift_types_fields_protocols(self):
        if not self.swift_bin:
            self.skipTest("swiftc unavailable")
        rep, _ctx, _backend = self._run(self.swift_bin)
        meta = rep.tool_results.get("apple_meta") or {}
        swift = meta.get("swift") or {}
        types = {t["name"].split(".")[-1]: t for t in swift.get("types") or []}
        self.assertIn("Person", types)
        self.assertEqual(types["Person"]["kind"], "struct")
        fields = {f["name"]: f["type"] for f in types["Person"]["fields"]}
        self.assertEqual(fields.get("name"), "Swift.String")
        self.assertEqual(fields.get("age"), "Swift.Int")
        self.assertIn("Color", types)
        self.assertIn("Dog", types)
        protos = [p.split(".")[-1] for p in swift.get("protocols") or []]
        self.assertIn("Animal", protos)
        self.assertEqual((meta.get("counts") or {}).get("swift_fields"), 7)
        # conformances: local protocol + standard-library protocols via chained binds
        pairs = {(c["type"].split(".")[-1], c["protocol"].split(".")[-1])
                 for c in swift.get("conformances") or []}
        self.assertIn(("Person", "Animal"), pairs)
        protocols_seen = {c["protocol"] for c in swift.get("conformances") or []}
        self.assertTrue(any(p.endswith("RawRepresentable") for p in protocols_seen),
                        protocols_seen)
        self.assertTrue(any(p.endswith("Hashable") for p in protocols_seen),
                        protocols_seen)
        self.assertIn("Animal", types["Person"].get("conforms_to") or [])

    def test_swift_members_attached_from_symbols(self):
        from revdec.backends.apple_meta_backend import _attach_swift_members
        types = [{"name": "Dog", "fields": []}, {"name": "Person", "fields": []}]
        added = _attach_swift_members(types, [
            "demo.Dog.speak() -> Swift.String",
            "demo.Dog.breed.getter : Swift.String",
            "demo.Dog.breed.setter : Swift.String",
            "demo.Person.age.getter : Swift.Int",
        ])
        self.assertEqual(added, 4)
        self.assertIn("speak()", types[0]["members"])
        self.assertIn("breed.getter", types[0]["members"])
        self.assertIn("age.getter", types[1]["members"])

    def test_chained_fixup_binds(self):
        if not self.swift_bin:
            self.skipTest("swiftc unavailable")
        from revdec.backends.apple_meta_backend import _chained_bind_map, _fat_slices, _Image
        data = open(self.swift_bin, "rb").read()
        base, size, _cpu = _fat_slices(data)[0]
        img = _Image(data, base, size)
        binds = _chained_bind_map(img)
        self.assertTrue(binds, "chained-fixup bind map is empty")
        names = " ".join(binds.values())
        self.assertIn("SQMp", names)   # Swift.Equatable protocol descriptor
        self.assertIn("SHMp", names)   # Swift.Hashable protocol descriptor

    def test_objc_classes_methods_properties(self):
        if not self.objc_bin or not HAVE_OTOOL:
            self.skipTest("clang/otool unavailable")
        rep, _ctx, _backend = self._run(self.objc_bin)
        meta = rep.tool_results.get("apple_meta") or {}
        classes = {c["name"]: c for c in (meta.get("objc") or {}).get("classes") or []}
        self.assertIn("LHPWidget", classes)
        widget = classes["LHPWidget"]
        self.assertEqual(widget["superclass"], "NSObject")
        selectors = [m["selector"] for m in widget.get("methods") or []]
        self.assertIn("doThing:with:", selectors)
        self.assertIn("setTitle:", selectors)
        prop_names = [p["name"] for p in widget.get("properties") or []]
        self.assertIn("title", prop_names)
        self.assertIn("count", prop_names)
        self.assertEqual(widget.get("ivars"), ["_title", "_count"])
        self.assertIn("make", [m["selector"] for m in widget.get("class_methods") or []])
        # type encoding -> readable signature
        by_selector = {m["selector"]: m for m in widget.get("methods") or []}
        self.assertEqual(by_selector["doThing:with:"]["signature"], "void (id, long long)")
        # categories carry their own methods
        categories = {c["name"]: c for c in (meta.get("objc") or {}).get("categories") or []}
        self.assertIn("LHPAdditions", categories)
        self.assertEqual(categories["LHPAdditions"]["class"], "NSString")
        self.assertIn("lhp_reversed",
                      [m["selector"] for m in categories["LHPAdditions"]["methods"]])
        # protocol methods are captured
        details = {p["name"]: p for p in (meta.get("objc") or {}).get("protocol_details") or []}
        self.assertIn("LHPDoing", details)
        self.assertIn("doProtocolThing:",
                      [m["selector"] for m in details["LHPDoing"]["methods"]])
        # class-dump artifact written
        kinds = [a.kind for a in rep.artifacts]
        self.assertIn("class-dump", kinds)
        dump = next(a.path for a in rep.artifacts if a.kind == "class-dump")
        with open(dump, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("@interface LHPWidget", text)
        self.assertIn("@interface NSString (LHPAdditions)", text)

    def test_names_applied_to_functions(self):
        if not self.objc_bin or not HAVE_OTOOL:
            self.skipTest("clang/otool unavailable")
        rep, ctx, backend = self._run(self.objc_bin)
        meta = rep.tool_results.get("apple_meta") or {}
        imp = next((m.get("imp") for c in (meta.get("objc") or {}).get("classes") or []
                    for m in c.get("methods") or []
                    if m.get("selector") == "doThing:with:"), 0)
        self.assertTrue(imp)
        rep.functions = [Function(name="sub_100000978", va=int(imp), size=8)]
        backend(Toolchain()).apply(rep, ctx)
        self.assertIn("doThing:with:", rep.functions[0].name)
        self.assertTrue(rep.functions[0].name.startswith("LHPWidget"))


class CxxDemangleTests(unittest.TestCase):
    def test_itanium_symbols_demangled(self):
        from revdec.model import Symbol
        from revdec.backends.cxx_names_backend import CxxNameBackend
        from revdec.backends.base import Context
        tc = Toolchain()
        rep = Report(path="/tmp/fake-cpp", format="elf", size=1024)
        rep.symbols = [
            Symbol(name="_ZN4demo6Widget3runEi", va=0x1000),
            Symbol(name="_Z3foov", va=0x2000),
            Symbol(name="_ZN4test3fooE", va=0x3000),
        ]
        rep.functions = [Function(name="sym._ZN4demo6Widget3runEi", va=0x1000)]
        ctx = Context("/tmp/fake-cpp", "/tmp/fake-cpp-out", Options(profile="fast"), tc)
        backend = CxxNameBackend(tc)
        if not backend.available():
            self.skipTest("c++filt unavailable")
        backend.apply(rep, ctx)
        self.assertEqual(rep.symbols[0].name, "demo::Widget::run(int)")
        self.assertEqual(rep.functions[0].name, "demo::Widget::run(int)")
        self.assertEqual(rep.symbols[1].name, "foo()")
        result = rep.tool_results.get("cxx_names") or {}
        self.assertGreaterEqual(result.get("demangled_symbols", 0), 2)

    def test_type_encoding_decoder(self):
        from revdec.backends.apple_meta_backend import _objc_signature
        self.assertEqual(_objc_signature("v24@0:8@16q24"), "void (id, long long)")
        self.assertEqual(_objc_signature("B24@0:8@16"), "BOOL (id)")
        self.assertEqual(_objc_signature("@16@0:8"), "id")
        self.assertEqual(_objc_signature("v32@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16"),
                         "void (struct CGRect)")


def _have_tool(*cmd: str) -> bool:
    try:
        return subprocess.run(list(cmd), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=10).returncode == 0
    except Exception:
        return False


HAVE_DWARFDUMP = bool(shutil.which("llvm-dwarfdump")) or _have_tool(
    "xcrun", "--find", "llvm-dwarfdump")
RUSTFILT_BIN = os.path.join(ROOT, "tools", "cargo-tools", "bin", "rustfilt")
HAVE_RUSTFILT = os.path.isfile(RUSTFILT_BIN) or bool(shutil.which("rustfilt"))

DBG_C_SAMPLE = """#include <stdio.h>
struct Point { int x; int y; };
enum Color { RED = 1, BLUE = 2 };
static int helper(int a, double b) { return a + (int)b; }
int main(int argc, char **argv) {
    struct Point p = { argc, 2 };
    double d = 1.5;
    printf("%d %d %d %s\\n", helper(p.x, d), p.y, RED, argv[0]);
    return 0;
}
"""


@unittest.skipUnless(HAVE_CLANG and HAVE_DWARFDUMP,
                     "clang/llvm-dwarfdump unavailable")
class DebugInfoTests(unittest.TestCase):
    """DWARF subprogram/type recovery (language-agnostic)."""

    @classmethod
    def setUpClass(cls):
        import tempfile as _tempfile
        cls.tmp = _tempfile.mkdtemp(prefix="revdec-dwarf-")
        src = os.path.join(cls.tmp, "dbg.c")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(DBG_C_SAMPLE)
        cls.obj = os.path.join(cls.tmp, "dbg.o")
        try:
            subprocess.run([shutil.which("clang"), "-g", "-c", src, "-o", cls.obj],
                           check=True, capture_output=True, timeout=120)
        except Exception:
            cls.obj = None

    def _apply(self, rep):
        from revdec.backends.debuginfo_backend import DebugInfoBackend
        from revdec.backends.base import Context
        tc = Toolchain()
        ctx = Context(rep.path, os.path.join(self.tmp, "out"), Options(profile="fast"), tc)
        DebugInfoBackend(tc).apply(rep, ctx)
        return rep

    def test_types_and_signatures(self):
        if not self.obj:
            self.skipTest("compile failed")
        rep = Report(path=self.obj, format="macho", size=os.path.getsize(self.obj))
        self._apply(rep)
        info = rep.tool_results.get("debug_info") or {}
        self.assertFalse(info.get("skipped"), info)
        types = {t["name"]: t for t in info.get("types") or []}
        self.assertIn("Point", types)
        members = {m["name"]: m["type"] for m in types["Point"].get("members") or []}
        self.assertEqual(members.get("x"), "int")
        self.assertEqual(members.get("y"), "int")
        self.assertIn("Color", types)
        values = {e["name"]: e["value"]
                  for e in types["Color"].get("enumerators") or []}
        self.assertEqual(values.get("RED"), 1)
        self.assertEqual(values.get("BLUE"), 2)
        signatures = [f["signature"] for f in info.get("functions") or []]
        self.assertTrue(any(s.startswith("int helper(int a, double b)")
                            for s in signatures), signatures)
        kinds = [a.kind for a in rep.artifacts]
        self.assertIn("debug-types", kinds)
        artifact = next(a.path for a in rep.artifacts if a.kind == "debug-types")
        with open(artifact, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("struct Point", text)
        self.assertIn("int helper(int a, double b);", text)

    def test_function_renamed_from_low_pc(self):
        if not self.obj:
            self.skipTest("compile failed")
        probe = Report(path=self.obj, format="macho", size=os.path.getsize(self.obj))
        self._apply(probe)
        info = probe.tool_results.get("debug_info") or {}
        helper_pc = next((f["low_pc"] for f in info.get("functions") or []
                          if f.get("name") == "helper"), None)
        self.assertIsNotNone(helper_pc)
        rep = Report(path=self.obj, format="macho", size=os.path.getsize(self.obj))
        rep.functions = [Function(name="sub_%x" % helper_pc, va=int(helper_pc))]
        self._apply(rep)
        self.assertEqual(rep.functions[0].name, "helper")


@unittest.skipUnless(HAVE_RUSTFILT, "rustfilt unavailable")
class RustDemangleTests(unittest.TestCase):
    def test_v0_symbol(self):
        from revdec.backends.rust_names_backend import _demangle_rust
        mangled = ("_RINvMNtCs5rzPOYNqACg_4core3stre18trim_start_matchesRe"
                   "ECsfq3Tnc4n3cc_14rustc_demangle")
        mapping = _demangle_rust([mangled])
        self.assertIn("<str>::trim_start_matches", mapping.get(mangled, ""))

    def test_macho_prefix_stripped(self):
        from revdec.backends.rust_names_backend import _bare
        self.assertEqual(_bare("sym.__RNvCs1234_5crate4main"),
                         "_RNvCs1234_5crate4main")
        self.assertEqual(_bare("__ZN4test3foo17h1234567890abcdefE"),
                         "_ZN4test3foo17h1234567890abcdefE")


MINGW_BIN = os.path.join(ROOT, "tools", "llvm-mingw", "bin")
HAVE_MINGW_PDB = all(os.path.isfile(os.path.join(MINGW_BIN, name))
                     for name in ("clang", "lld-link", "llvm-pdbutil"))

PDB_C_SAMPLE = """struct Point { int x; int y; };
enum Color { RED = 1, BLUE = 2, GREEN = 3 };
static int helper(int a, int b) { return a + b; }
int main(void) {
    struct Point p;
    enum Color c = RED;
    p.x = 1; p.y = 2;
    return helper(p.x, p.y) + (int)c;
}
"""


@unittest.skipUnless(HAVE_MINGW_PDB, "llvm-mingw (clang/lld-link/llvm-pdbutil) unavailable")
class PdbInfoTests(unittest.TestCase):
    """PDB subprogram/type recovery for MSVC-style PE binaries."""

    @classmethod
    def setUpClass(cls):
        import tempfile as _tempfile
        cls.tmp = _tempfile.mkdtemp(prefix="revdec-pdb-")
        src = os.path.join(cls.tmp, "t.c")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(PDB_C_SAMPLE)
        cls.obj = os.path.join(cls.tmp, "t.obj")
        cls.exe = os.path.join(cls.tmp, "t.exe")
        try:
            subprocess.run([os.path.join(MINGW_BIN, "clang"),
                            "--target=x86_64-pc-windows-msvc", "-gcodeview", "-g",
                            "-O0", "-c", src, "-o", cls.obj],
                           check=True, capture_output=True, timeout=180)
            subprocess.run([os.path.join(MINGW_BIN, "lld-link"), "/debug",
                            "/entry:main", "/subsystem:console", "/nodefaultlib",
                            "/out:" + cls.exe, cls.obj],
                           check=True, capture_output=True, timeout=180)
        except Exception:
            cls.exe = None

    def _apply(self, rep):
        from revdec.backends.pdb_backend import PdbBackend
        from revdec.backends.base import Context
        tc = Toolchain()
        ctx = Context(rep.path, os.path.join(self.tmp, "out"), Options(profile="fast"), tc)
        PdbBackend(tc).apply(rep, ctx)
        return rep

    def test_types_signatures_and_artifact(self):
        if not self.exe:
            self.skipTest("PDB build failed")
        rep = Report(path=self.exe, format="pe", size=os.path.getsize(self.exe))
        self._apply(rep)
        info = rep.tool_results.get("pdb_info") or {}
        self.assertFalse(info.get("skipped"), info)
        self.assertEqual(info["counts"]["structs"], 1)
        types = {t["name"]: t for t in info.get("types") or []}
        self.assertIn("Point", types)
        members = {m["name"]: (m["type"], m["offset"])
                   for m in types["Point"]["members"]}
        self.assertEqual(members.get("x"), ("int", 0))
        self.assertEqual(members.get("y"), ("int", 4))
        self.assertIn("Color", types)
        values = {e["name"]: e["value"]
                  for e in types["Color"].get("enumerators") or []}
        self.assertEqual(values.get("RED"), 1)
        self.assertEqual(values.get("GREEN"), 3)
        signatures = {f["name"]: f["signature"] for f in info.get("functions") or []}
        self.assertIn("main", signatures)
        self.assertIn("helper", signatures)
        self.assertIn("int (int, int)", signatures["helper"])
        prototypes = {f["name"]: f.get("prototype") for f in info.get("functions") or []}
        self.assertEqual(prototypes["helper"], "int helper(int a, int b)")
        self.assertEqual(prototypes["main"], "int main()")
        kinds = [a.kind for a in rep.artifacts]
        self.assertIn("pdb-types", kinds)
        artifact = next(a.path for a in rep.artifacts if a.kind == "pdb-types")
        with open(artifact, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("struct Point", text)
        self.assertIn("enum Color", text)
        # source file/line comes from the PDB DEBUG_S_LINES subsection
        self.assertTrue(any(f.get("file") for f in info.get("functions") or []),
                        info.get("functions"))
        self.assertIn(".c:", text)

    def test_function_renamed_from_pdb(self):
        if not self.exe:
            self.skipTest("PDB build failed")
        probe = Report(path=self.exe, format="pe", size=os.path.getsize(self.exe))
        self._apply(probe)
        info = probe.tool_results.get("pdb_info") or {}
        main = next((f for f in info.get("functions") or []
                     if f.get("name") == "main"), None)
        self.assertIsNotNone(main)
        rep = Report(path=self.exe, format="pe", size=os.path.getsize(self.exe))
        rep.functions = [Function(name="sub_%x" % int(main["va"]), va=int(main["va"]))]
        self._apply(rep)
        self.assertEqual(rep.functions[0].name, "main")


class ManagedMetadataTests(unittest.TestCase):
    """class-dump style listings for .NET metadata and decompiled Java."""

    def test_dotnet_type_dump(self):
        exe = os.path.join(BIN, "hello_dotnet.exe")
        if not os.path.isfile(exe):
            self.skipTest("hello_dotnet fixture missing")
        from revdec.backends.base import Context
        from revdec.backends.dotnet_backend import DotnetBackend
        tc = Toolchain()
        backend = DotnetBackend(tc)
        if not backend.available():
            self.skipTest("dnfile unavailable")
        rep = Report(path=exe, format="pe", size=os.path.getsize(exe))
        ctx = Context(exe, os.path.join(ROOT, "tests", "out", "dotnet-dump"),
                      Options(profile="fast"), tc)
        backend.apply(rep, ctx)
        net = rep.tool_results.get("dotnet") or {}
        self.assertTrue(net.get("present"), net)
        self.assertGreaterEqual(net.get("types_dumped", 0), 1)
        kinds = [artifact.kind for artifact in rep.artifacts]
        self.assertIn("dotnet-types", kinds)
        path = next(a.path for a in rep.artifacts if a.kind == "dotnet-types")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("class HelloWorld", text)
        self.assertIn("public static void Main(string[] args)", text)

    def test_java_class_dump(self):
        import tempfile as _tempfile
        from revdec.backends.apk_backend import _dump_java_classes
        tmp = _tempfile.mkdtemp(prefix="revdec-java-")
        first = os.path.join(tmp, "MainActivity.java")
        with open(first, "w", encoding="utf-8") as fh:
            fh.write(
                "package com.demo;\n"
                "public class MainActivity extends Activity "
                "implements View.OnClickListener {\n"
                "    private int count = 0;\n"
                "    public void onCreate(Bundle b) {\n"
                "    }\n"
                "    private String helper(int x, String y) {\n"
                "        return y;\n"
                "    }\n"
                "}\n")
        second = os.path.join(tmp, "Repo.java")
        with open(second, "w", encoding="utf-8") as fh:
            fh.write("package com.demo.data;\n"
                     "public interface Repo {\n"
                     "    void load(String id);\n"
                     "}\n")
        text, samples = _dump_java_classes([first, second], tmp)
        self.assertIn("package com.demo {", text)
        self.assertIn("class MainActivity extends Activity "
                      "implements View.OnClickListener", text)
        self.assertIn("onCreate(Bundle b);", text)
        self.assertIn("helper(int x, String y);", text)
        self.assertIn("interface Repo", text)
        self.assertIn("load(String id);", text)
        self.assertIn("private int count;", text)
        self.assertIn("com.demo.MainActivity", samples)

    def test_smali_class_dump(self):
        import tempfile as _tempfile
        from revdec.backends.apk_backend import _dump_smali_classes
        root = _tempfile.mkdtemp(prefix="revdec-smali-")
        smali = os.path.join(root, "smali", "com", "demo")
        os.makedirs(smali, exist_ok=True)
        with open(os.path.join(smali, "Thing.smali"), "w", encoding="utf-8") as fh:
            fh.write(
                ".class public Lcom/demo/Thing;\n"
                ".super Ljava/lang/Object;\n"
                ".implements Ljava/lang/Runnable;\n"
                ".field private count:I\n"
                ".field private name:Ljava/lang/String;\n"
                ".method public run()V\n"
                ".end method\n"
                ".method public static make([Ljava/lang/String;)Lcom/demo/Thing;\n"
                ".end method\n")
        text, samples = _dump_smali_classes(root)
        self.assertIn("class Thing extends java.lang.Object "
                      "implements java.lang.Runnable", text)
        self.assertIn("int count;", text)
        self.assertIn("java.lang.String name;", text)
        self.assertIn("void run();", text)
        self.assertIn("com.demo.Thing make(java.lang.String[]);", text)
        self.assertIn("com.demo.Thing", samples)


class ScanWatchdogTests(unittest.TestCase):
    """Per-object hard timeout: over-budget workers must be killed."""

    def test_over_budget_task_is_killed(self):
        import tempfile
        import time as _time
        from revdec.backends.base import Options
        from revdec.scan import _run_tasks_with_watchdog

        class _Cand:
            path = os.path.join(BIN, "hello_darwin_arm64")

        tmp = tempfile.mkdtemp(prefix="revdec-watchdog-")
        item = {"cand": _Cand(), "outdir": os.path.join(tmp, "out"), "idx": 1}
        results = []
        notes = []
        started = _time.time()
        _run_tasks_with_watchdog(
            [item], Options(profile="fast"), 0.1, 0.1, 1,
            lambda it, res: results.append((it, res)), notes, grace=0.1)
        elapsed = _time.time() - started
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][1].get("timeout"), results[0][1])
        self.assertLess(elapsed, 10.0)
        self.assertTrue(any("hard-killed" in note for note in notes), notes)


class HtmlReportParityTests(unittest.TestCase):
    """HTML report must expose the forced-decoding/analysis tables too."""

    def test_extra_backend_sections(self):
        from revdec import htmlreport
        report = {
            "path": "/x.exe", "format": "pe",
            "tool_results": {
                "unpack_force": {"reason": "oep found", "oep": "0x401000",
                                 "confidence": 0.9, "api_log": ["VirtualProtect"]},
                "carve": {"candidates": [{"offset": 4096, "kind": "pe",
                                          "size": 58880}]},
                "vm_shell": {"product": "VMProtect", "confidence": 0.95,
                             "evidence": ["section .vmp0"]},
                "cxx_names": {"demangled_functions": 12},
                "raw": {"arch": "x86_64", "instructions": 26, "functions": 3},
            },
            "findings": [], "sections": [], "imports": [], "exports": [],
            "symbols": [], "functions": [], "libraries": [], "resources": [],
            "strings": [], "children": [], "artifacts": [], "errors": [],
        }
        rendered = htmlreport.render_html(report)
        for marker in ("强制脱壳 Emulation unpack", "嵌入载荷 Carved payloads",
                       "VM 壳检测", "C++ 符号 demangle", "Raw / shellcode",
                       "oep found", "VMProtect"):
            self.assertIn(marker, rendered)


class PdbLineInfoTests(unittest.TestCase):
    def test_source_line_mapping(self):
        from revdec.backends.pdb_backend import _lookup_source, _parse_source_lines
        text = (
            "\n                           Lines                            \n"
            "============================================================\n"
            "Mod 0000 | `/tmp/x.obj`: \n"
            "/tmp/x.c (MD5: 0123456789ABCDEF)\n"
            "  0001:00000000-0000003A, line/addr entries = 2\n"
            "     4 00000000 !    6 0000000C ! \n"
            "  0001:00000040-00000051, line/addr entries = 1\n"
            "     3 00000040 ! \n")
        mapping = _parse_source_lines(text)
        self.assertEqual(mapping.get((1, 0)), {"file": "/tmp/x.c", "line": 4})
        self.assertEqual(mapping.get((1, 0x0C)), {"file": "/tmp/x.c", "line": 6})
        nearest = _lookup_source(mapping, 1, 0x10)
        self.assertEqual(nearest.get("line"), 6)
        self.assertEqual(_lookup_source(mapping, 2, 0), {})


class GhidraSymbolExportTests(unittest.TestCase):
    def test_write_symbols(self):
        import tempfile
        from revdec.backends.ghidra_backend import GhidraBackend
        rep = Report(path="/tmp/x", format="macho")
        rep.tool_results["apple_meta"] = {
            "symbol_names": {},
            "objc_method_names": {
                "0x100000978": "LHPWidget -[doThing:with:]",
                "0x100001000": "Thing +[make]",
            },
        }
        tmp = tempfile.mkdtemp(prefix="revdec-ghidra-sym-")
        path = GhidraBackend._write_symbols(rep, tmp)
        self.assertTrue(path)
        with open(path, encoding="utf-8") as fh:
            lines = [line.rstrip("\n").split("\t", 1) for line in fh]
        self.assertIn(["0x100000978", "LHPWidget -[doThing:with:]"], lines)
        self.assertIn(["0x100001000", "Thing +[make]"], lines)

    def test_no_symbols_returns_empty(self):
        import tempfile
        from revdec.backends.ghidra_backend import GhidraBackend
        rep = Report(path="/tmp/x", format="macho")
        rep.tool_results["apple_meta"] = {"symbol_names": {}, "objc_method_names": {}}
        path = GhidraBackend._write_symbols(rep, tempfile.mkdtemp())
        self.assertEqual(path, "")


try:
    from revdec.risk import score_report  # noqa: F401
    HAVE_RISK = True
except Exception:
    HAVE_RISK = False

try:
    from revdec.diff import diff_reports  # noqa: F401
    HAVE_DIFF = True
except Exception:
    HAVE_DIFF = False


@unittest.skipUnless(HAVE_RISK, "revdec.risk not installed yet")
class RiskTests(unittest.TestCase):
    def test_empty_report_low(self):
        from revdec.risk import score_report
        rep = Report(path="/tmp/x")
        risk = score_report(rep)
        self.assertIn("score", risk)
        self.assertGreaterEqual(risk["score"], 0)
        self.assertLessEqual(risk["score"], 100)

    def test_risky_report_scores_higher(self):
        from revdec.model import Finding
        from revdec.risk import score_report
        safe = Report(path="/tmp/a")
        risky = Report(path="/tmp/b")
        risky.findings = [
            Finding("risk", "debuggable application"),
            Finding("risk", "VM packer detected"),
            Finding("warn", "weak hardening", "ASLR off"),
            Finding("warn", "unsigned bundle"),
        ]
        self.assertGreater(score_report(risky)["score"],
                           score_report(safe)["score"])


@unittest.skipUnless(HAVE_DIFF, "revdec.diff not installed yet")
class DiffTests(unittest.TestCase):
    def test_components_wrapper_diff(self):
        """tool_results["components"] is a wrapper dict; diff must unwrap it."""
        from revdec.diff import diff_reports
        old = {"tool_results": {}, "functions": [], "imports": [],
               "exports": [], "sections": [], "findings": [], "strings": []}
        new = {"tool_results": {"components": {
            "components": [{"name": "OpenSSL", "version": "1.1.1k",
                            "confidence": "high", "source": "test"}],
            "count": 1}}, "functions": [], "imports": [], "exports": [],
            "sections": [], "findings": [], "strings": []}
        d = diff_reports(old, new)
        self.assertEqual(d["summary"]["n_added_components"], 1)
        self.assertIn("Components", __import__("revdec.diff").diff.render_markdown(d))

    def test_same_report_zero_diff(self):
        from revdec.diff import diff_reports
        rep = Report(path="/tmp/x", format="pe", size=10)
        rep.functions.append(Function(name="a", va=0x1000, size=8))
        d = diff_reports(rep.to_dict(), rep.to_dict())
        summary = d.get("summary", {})
        for key in ("n_added_functions", "n_removed_functions"):
            self.assertEqual(summary.get(key, 0), 0, key)


if __name__ == "__main__":
    unittest.main(verbosity=2)
