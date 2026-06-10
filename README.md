# EncryptManager CLI

CLI utility for encrypting and decrypting data used by applications based on `Prosoft.Base.EncryptManager`.

## Features

- 3DES-CBC Encryption
- 3DES-CBC Decryption
- Custom Prosoft Key Derivation
- Single String Mode
- File Processing Mode
- Batch Processing
- Output File Support
- Verbose Mode
- Debug Mode

---

## Algorithm

This tool implements the following algorithm:

- Encryption: 3DES-CBC
- IV: Static (`0x0000000000000000`)
- Key Derivation:
  - Custom `GetEncoding()`
  - PBKDF1-MD5
- Encoding:
  - Base64

---

## Requirements

Python 3.8+

Install dependencies:

```bash
pip install pycryptodome
```

---

## Usage

### Encrypt String

```bash
python Encrypt-Decrypt-Manager_CLI.py encrypt \
    -pk PUBLIC_KEY \
    -sk PRIVATE_KEY \
    -s "Hello World"
```

Example:

```bash
python Encrypt-Decrypt-Manager_CLI.py encrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -s "admin"
```

---

### Decrypt String

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk PUBLIC_KEY \
    -sk PRIVATE_KEY \
    -s "BASE64_CIPHER"
```

Example:

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -s "s2aQyowvb8o..."
```

---

### Encrypt File

Input file:

```text
admin
password
guest
```

Run:

```bash
python Encrypt-Decrypt-Manager_CLI.py encrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -l input.txt
```

---

### Decrypt File

Input file:

```text
ciphertext1
ciphertext2
ciphertext3
```

Run:

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -l encrypted.txt
```

---

### Save Output to File

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -l encrypted.txt \
    -o result.txt
```

---

## Arguments

| Argument | Description |
|-----------|------------|
| `-pk` | Public Key |
| `-sk` | Private Key |
| `-s` | Single string input |
| `-l` | Input file |
| `-o` | Output file |
| `--verbose` | Show processing details |
| `--debug` | Show full traceback |

---

## File Mode

When using `-l`, the tool processes input line-by-line.

Example:

Input:

```text
cipher1
cipher2
cipher3
```

Output:

```text
plain1
plain2
plain3
```

---

## Verbose Mode

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -l encrypted.txt \
    --verbose
```

Output:

```text
[+] Line 1: OK
[+] Line 2: OK
[-] Line 3: Invalid ciphertext
```

---

## Debug Mode

```bash
python Encrypt-Decrypt-Manager_CLI.py decrypt \
    -pk aaaaaaaa \
    -sk bbbbbbbb \
    -l encrypted.txt \
    --debug
```

Displays the full Python traceback for troubleshooting.

---

## Notes

The original algorithm contains validation rules:

- Private Key length: 4–13 characters
- Public Key length: 6–9 characters

These restrictions originate from the original implementation and may affect key derivation behavior.

---

## Disclaimer

This tool is intended for:

- Security Assessment
- Reverse Engineering
- Incident Response
- Research and Educational Purposes

Users are responsible for complying with all applicable laws and obtaining proper authorization before testing systems.