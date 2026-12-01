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
)


def names_in(path: Path) -> set[str]:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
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


def offending(path: Path) -> list[str]:
    return sorted(name for name in names_in(path) if any(word in name for word in FORBIDDEN))


def test_the_relay_code_reaches_no_decryption_function() -> None:
    files = sorted(SOURCE.rglob("*.py"))
    assert files, "the source of the relay was not found"
    found = {str(p.relative_to(SOURCE)): offending(p) for p in files}
    assert {k: v for k, v in found.items() if v} == {}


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
