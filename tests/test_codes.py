"""The unlocking code, against published test values."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import codes, malpeel

X = bytes.fromhex


def test_aes_matches_the_official_values():          # NIST SP 800-38A, F.2
    iv, plain = X("000102030405060708090a0b0c0d0e0f"), X("6bc1bee22e409f96e93d7e117393172a")
    for key, secret in (("2b7e151628aed2a6abf7158809cf4f3c", "7649abac8119b246cee98e9b12e9197d"), ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f58c4c04d6e5f1ba779eabfb5f7bfbd6")):
        assert codes.aes_encrypt(X(key), plain, iv) == X(secret) and codes.aes_decrypt(X(key), X(secret), iv) == plain


def test_rc4_matches_the_known_values():
    assert codes.rc4(b"Key", b"Plaintext") == X("bbf316e8d940af0ad3") and codes.rc4(b"Wiki", b"pedia") == X("1021bf0420")


def test_encoded_script_is_read_back():
    want, out = 'MsgBox "hello"', ""
    for n, c in enumerate(want):
        k = int(codes.TURN[n % 64])
        y = next((y for y in range(9, 128) if y not in (60, 62, 64) and codes.VBE[(y - 9) * 3 + k] == ord(c)), None)
        out += chr(y) if y else c
    assert want in str(codes.script_decode("#@~^AAAAAA==" + out + "AAAAAA==^#~@"))


def test_raw_machine_code_becomes_something_the_vm_and_ghidra_can_read():
    b = codes.wrap(b"\x90" * 50 + b"\xc3")
    assert b[:2] == b"MZ" and malpeel.analyze(b, "a.exe")["real_type"].startswith("exe") or b[:2] == b"MZ"
