# SPDX-License-Identifier: AGPL-3.0-only
"""The relay never decrypts (protocol section 3.3, ADR 0005 of the mobile repository): its
code neither imports nor calls a function that opens a ciphertext. It only verifies
signatures (nacl.signing) and hashes."""

from __future__ import annotations

import ast
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "src"

# Names of libsodium and PyNaCl that open a ciphertext, or give the means to.
FORBIDDEN = (
    "crypto_aead",
    "crypto_box_open",
    "crypto_box_seal_open",
    "crypto_secretbox",
    "crypto_secretstream",
    "secretstream",
    "SecretBox",
    "SealedBox",
    "PrivateKey",
    "Aead",
    "decrypt",
    "nacl.secret",
    "nacl.public",
    "nacl.bindings",
    "nacl.pwhash",
    # pyca/cryptography: the whole package (hazmat AEADs, Fernet), and its AEAD classes by
    # name, for an import under another name.
    "cryptography",
    "Fernet",
    "AESGCM",
    "AESCCM",
    "AESOCB3",
    "AESSIV",
    "ChaCha20Poly1305",
    "XChaCha",
)
# The one exception: a UnifiedPush wake-up is a Web Push message, whose body the
# specification requires encrypted for the phone (RFC 8291: an ECDH with the phone's
# public key, then AES-128-GCM). webpush.py may therefore import cryptography and AESGCM,
# and nothing else of the list: it never decrypts, the relay holds no key able to, and the
# test below pins the exact names it imports.
ENCRYPTS_ONLY = {"housecairn_relay/webpush.py": ("cryptography", "AESGCM")}
WEBPUSH_IMPORTS = {
    "cryptography.hazmat.primitives",
    "cryptography.hazmat.primitives.hashes",
    "cryptography.hazmat.primitives.serialization",
    "cryptography.hazmat.primitives.asymmetric",
    "cryptography.hazmat.primitives.asymmetric.ec",
    "cryptography.hazmat.primitives.ciphers.aead",
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
    "cryptography.hazmat.primitives.kdf.hkdf",
    "cryptography.hazmat.primitives.kdf.hkdf.HKDF",
}
# A module whose name is built at run time cannot be checked: refused as such.
DYNAMIC_IMPORT = "<import of a computed name>"
IMPORTERS = ("import_module", "__import__")


def _importers(tree: ast.AST) -> set[str]:
    """``import_module`` and ``__import__``, and the names they are imported as."""
    names = set(IMPORTERS)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "importlib":
            names.update(a.asname or a.name for a in node.names if a.name == "import_module")
    return names


def _is_dynamic_import(node: ast.Call, importers: set[str]) -> bool:
    func = node.func
    name = (
        func.attr
        if isinstance(func, ast.Attribute)
        else func.id
        if isinstance(func, ast.Name)
        else ""
    )
    if name not in importers:
        return False
    first = node.args[0] if node.args else None
    return not (isinstance(first, ast.Constant) and isinstance(first.value, str))


def names_in(path: Path) -> set[str]:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    importers = _importers(tree)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module or "")
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.Call):
            if _is_dynamic_import(node, importers):
                found.add(DYNAMIC_IMPORT)
            # getattr(nacl.bindings, "crypto_...") and importlib.import_module("nacl...."):
            # the strings given to a call (docstrings and messages are not read).
            found.update(
                arg.value
                for arg in node.args
                if isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and " " not in arg.value
            )
    return found


def offending(path: Path, allowed: tuple[str, ...] = ()) -> list[str]:
    return sorted(
        name
        for name in names_in(path)
        if name == DYNAMIC_IMPORT or any(word in name for word in FORBIDDEN if word not in allowed)
    )


def test_the_relay_code_reaches_no_decryption_function() -> None:
    files = sorted(SOURCE.rglob("*.py"))
    assert files, "the source of the relay was not found"
    found = {
        str(p.relative_to(SOURCE)): offending(
            p, ENCRYPTS_ONLY.get(p.relative_to(SOURCE).as_posix(), ())
        )
        for p in files
    }
    assert {k: v for k, v in found.items() if v} == {}


def test_webpush_imports_only_what_encrypts() -> None:
    """The exception of webpush.py is the exact list of WEBPUSH_IMPORTS: no other part of
    cryptography (Fernet, ChaCha20Poly1305, a decryption), and no "decrypt" at all."""
    path = SOURCE / "housecairn_relay" / "webpush.py"
    names = names_in(path)
    imported = {n for n in names if n.startswith("cryptography")}
    assert imported == WEBPUSH_IMPORTS
    assert not [n for n in names if "decrypt" in n.lower()]
    assert offending(path, ENCRYPTS_ONLY["housecairn_relay/webpush.py"]) == []
    # The exception is for that file only: the same names anywhere else are refused.
    assert "AESGCM" in offending(path)


def test_the_check_finds_a_decryption(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import nacl.bindings as sb\n"
        "from nacl.secret import SecretBox\n"
        "sb.crypto_aead_xchacha20poly1305_ietf_decrypt(b'', b'', b'', b'')\n"
        "getattr(sb, 'crypto_secretstream_xchacha20poly1305_pull')\n",
        "utf-8",
    )
    found = offending(sample)
    assert "nacl.bindings" in found
    assert "SecretBox" in found
    assert "crypto_aead_xchacha20poly1305_ietf_decrypt" in found
    assert "crypto_secretstream_xchacha20poly1305_pull" in found


def test_the_check_finds_cryptography_and_its_aeads(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "from cryptography.fernet import Fernet\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM as G\n"
        "import cryptography.hazmat.primitives.ciphers.aead as aead\n"
        "aead.ChaCha20Poly1305(b'k' * 32).decrypt(b'', b'', None)\n",
        "utf-8",
    )
    found = offending(sample)
    assert "cryptography.fernet" in found
    assert "Fernet" in found
    assert "AESGCM" in found
    assert "cryptography.hazmat.primitives.ciphers.aead" in found
    assert "ChaCha20Poly1305" in found


def test_the_check_refuses_an_import_of_a_computed_name(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import importlib\nname = 'na' + 'cl.se' + 'cret'\nimportlib.import_module(name)\n",
        "utf-8",
    )
    assert offending(sample) == [DYNAMIC_IMPORT]
    for line in ("__import__('na' + 'cl')\n", "from importlib import import_module as m\nm(x)\n"):
        sample.write_text(line, "utf-8")
        assert DYNAMIC_IMPORT in offending(sample), line
    sample.write_text("import importlib\nimportlib.import_module('json')\n", "utf-8")
    assert offending(sample) == []
