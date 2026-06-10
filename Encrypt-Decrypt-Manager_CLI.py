#!/usr/bin/env python3
"""
EncryptManager Utility
Algorithm: 3DES-CBC, Static IV (all zeros), Key via PBKDF1-MD5

Examples:
  python tool.py decrypt -pk aaaaaaaa -sk bbbbbbbb -s "BASE64DATA"
  python tool.py decrypt -pk aaaaaaaa -sk bbbbbbbb -l encrypted.txt -o result.txt
  python tool.py encrypt -pk aaaaaaaa -sk bbbbbbbb -s "hello"
"""

import argparse
import base64
import hashlib
import sys
import traceback
from Crypto.Cipher import DES3


STATIC_IV = b"\x00" * 8


def _validate_username(username: str) -> bool:
    return bool(username) and 4 <= len(username) <= 13


def _validate_password(password: str) -> bool:
    return 6 <= len(password) <= 9


def _validate_range(username: str, password: str) -> bool:
    return not _validate_username(username) or not _validate_password(password)


def _hash_data(data: str) -> str:
    msg_bytes = data.encode("utf-16-le")
    digest = hashlib.sha1(msg_bytes).digest()
    return "".join(f"{b:X}" for b in digest)


def get_encoding(username: str, password: str) -> str:
    username = username.lower()

    if _validate_range(username, password):
        return ""

    p = list(password)
    p.insert(2, username[0])
    p.insert(5, username[2])
    p.insert(1, username[-1])
    password = "".join(p)

    char_sum = sum(ord(c) & 0xFF for c in password)

    temp = str(char_sum)
    password = password + temp[0]
    password = temp[-1] + password

    if char_sum % 2 == 0:
        key_flag = [("A", "!"), ("e", "#"), ("I", "฿"), ("o", "$"), ("U", "@")]
    else:
        key_flag = [("a", "%"), ("E", "&"), ("i", ":"), ("O", "^"), ("u", "*")]

    p = list(password)
    for i in range(len(p)):
        if i % 2 == 0:
            for src, dst in key_flag:
                if p[i] == src:
                    password_str = "".join(p)
                    password_str = password_str.replace(src, dst)
                    p = list(password_str)
                    break

    password = "".join(p)
    password = "".join(f"{ord(c) & 0xFF:03d}" for c in password)

    new_sum = sum(ord(c) for c in password)
    password += f"{new_sum:04d}"[:4]

    return _hash_data(password)


def _pbkdf1_md5(password: str, key_size_bits: int = 128) -> bytes:
    key_size_bytes = key_size_bits // 8
    pwd_bytes = password.encode("utf-8")
    salt = b""

    d = hashlib.md5(pwd_bytes + salt).digest()

    derived = d
    counter = 1

    while len(derived) < key_size_bytes:
        counter += 1
        block = hashlib.md5(
            (str(counter) + password).encode("utf-8") + salt
        ).digest()
        derived += block

    return derived[:key_size_bytes]


def _get_des_key(public_key: str, private_key: str) -> bytes:
    encoded_password = get_encoding(private_key, public_key)
    return _pbkdf1_md5(encoded_password, key_size_bits=128)


def encrypt(plain_text: str, public_key: str, private_key: str) -> str:
    key = _get_des_key(public_key, private_key)
    cipher = DES3.new(key, DES3.MODE_CBC, iv=STATIC_IV)

    plain_bytes = plain_text.encode("utf-8")
    pad_len = 8 - (len(plain_bytes) % 8)
    plain_bytes += bytes([pad_len] * pad_len)

    encrypted = cipher.encrypt(plain_bytes)
    return base64.b64encode(encrypted).decode("utf-8")


def decrypt(encrypted_b64: str, public_key: str, private_key: str) -> str:
    key = _get_des_key(public_key, private_key)
    cipher = DES3.new(key, DES3.MODE_CBC, iv=STATIC_IV)

    encrypted_bytes = base64.b64decode(encrypted_b64)
    plain_bytes = cipher.decrypt(encrypted_bytes)

    pad_len = plain_bytes[-1]
    plain_bytes = plain_bytes[:-pad_len]

    return plain_bytes.decode("utf-8")


def process_encrypt(args):
    if args.s:
        result = encrypt(args.s, args.pk, args.sk)
        if args.o:
            open(args.o, "w", encoding="utf-8").write(result)
        else:
            print(result)
        return

    results = []
    with open(args.l, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                results.append(encrypt(line, args.pk, args.sk))
            except Exception as e:
                if args.verbose:
                    print(f"[-] {e}")

    output = "\n".join(results)

    if args.o:
        open(args.o, "w", encoding="utf-8").write(output)
    else:
        print(output)


def process_decrypt(args):
    if args.s:
        result = decrypt(args.s, args.pk, args.sk)
        if args.o:
            open(args.o, "w", encoding="utf-8").write(result)
        else:
            print(result)
        return

    results = []
    success = 0
    failed = 0

    with open(args.l, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                results.append(decrypt(line, args.pk, args.sk))
                success += 1

                if args.verbose:
                    print(f"[+] Line {idx}: OK")

            except Exception as e:
                failed += 1

                if args.verbose:
                    print(f"[-] Line {idx}: {e}")

                if args.debug:
                    traceback.print_exc()

    output = "\n".join(results)

    if args.o:
        open(args.o, "w", encoding="utf-8").write(output)
    else:
        print(output)

    print(f"\nSuccess : {success}")
    print(f"Failed  : {failed}")


def main():
    parser = argparse.ArgumentParser(
        description="EncryptManager Utility"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt")
    dec = sub.add_parser("decrypt")

    for p in (enc, dec):
        p.add_argument("-pk", required=True, help="Public Key")
        p.add_argument("-sk", required=True, help="Private Key")

        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("-s", help="Single string")
        src.add_argument("-l", help="Input file")

        p.add_argument("-o", help="Output file")
        p.add_argument("--verbose", action="store_true")
        p.add_argument("--debug", action="store_true")

    args = parser.parse_args()

    try:
        if args.command == "encrypt":
            process_encrypt(args)
        else:
            process_decrypt(args)

    except Exception as e:
        print(f"[ERROR] {e}")
        if getattr(args, "debug", False):
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
