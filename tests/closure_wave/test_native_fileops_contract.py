"""Source-level regression for Win32 editor save and profile contracts.

These checks are NOT a substitute for a running Windows editor save test.
"""
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "src/win32app/Win32IDE_FileOps.cpp"


def body_of(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise ValueError(f"missing function: {signature}")
    opening = source.find("{", start)
    if opening < 0:
        raise ValueError(f"missing body: {signature}")
    level = 0
    # The target functions contain no braces embedded in string literals.
    for pos in range(opening, len(source)):
        char = source[pos]
        if char == "{":
            level += 1
        elif char == "}":
            level -= 1
            if level == 0:
                return source[opening + 1:pos]
    raise ValueError(f"unclosed body: {signature}")


def check_contract(source: str) -> list[str]:
    errors = []
    for name in ("getRecentFilesPath()", "writeBinaryFileAtomically("):
        if name not in source:
            errors.append(f"missing {name}")
    if errors:
        return errors
    recent = body_of(source, "getRecentFilesPath()")
    # Documentation may quote a forbidden historic path as an example.
    # A policy test must inspect live statements rather than comments.
    recent_code = "\n".join(line.split("//", 1)[0] for line in recent.splitlines())
    save = body_of(source, "bool writeBinaryFileAtomically(")
    # Required calls must appear in live statements; a comment that merely
    # mentions CREATE_NEW must not satisfy the contract.
    save_code = "\n".join(line.split("//", 1)[0] for line in save.splitlines())
    for required in ("RawrXD::NativeProfile::directory()", "recent_files.ini"):
        if required not in recent:
            errors.append(f"recent files not profile-scoped: {required}")
    for forbidden in ("C:\\\\RawrXD", "SHGetKnownFolderPath(", "LOCALAPPDATA"):
        if forbidden in recent_code:
            errors.append(f"unsafe fallback for recent files: {forbidden}")
    for required in ("CREATE_NEW", "WriteFile(", "FlushFileBuffers(", "CloseHandle(",
                     "MoveFileExA(", "MOVEFILE_REPLACE_EXISTING",
                     "MOVEFILE_WRITE_THROUGH", "DeleteFileA("):
        if required not in save_code:
            errors.append(f"atomic save contract missing: {required}")
    if '".rawrxd-tmp"' in save:
        errors.append("fixed temporary filename allows concurrent save collision")
    if "bytes.size() - offset" not in save:
        errors.append("partial writes must track written offset")
    return errors


class Win32FileOpsSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")

    def test_real_source(self):
        self.assertEqual(check_contract(self.source), [])

    def test_reject_fixed_temp_name(self):
        broken = self.source.replace('".rawrxd-tmp-"', '".rawrxd-tmp"')
        self.assertTrue(check_contract(broken))

    def test_reject_weakened_unique_create(self):
        broken = self.source.replace("CREATE_NEW, FILE_ATTRIBUTE_NORMAL", "CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL")
        self.assertTrue(check_contract(broken))

    def test_reject_unflushed_save(self):
        broken = self.source.replace("FlushFileBuffers(temp)", "FlushFileBuffersREMOVED(temp)")
        self.assertTrue(check_contract(broken))

    def test_reject_real_legacy_fallback_not_comment(self):
        # Replace a real executable return statement, not a quoted example
        # inside the explanatory C++ comment.
        broken = self.source.replace(
            '(root / "recent_files.ini").string()',
            '"C:\\\\RawrXD\\\\recent_files.ini"',
            1,
        )
        self.assertTrue(check_contract(broken))

    def test_reject_profile_leak(self):
        broken = self.source.replace("RawrXD::NativeProfile::directory()", "std::filesystem::path(\"C:\\\\RawrXD\")")
        self.assertTrue(check_contract(broken))


if __name__ == "__main__":
    unittest.main()
