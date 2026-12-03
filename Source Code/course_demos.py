"""Standalone classroom demonstrations. Never use these in the live chat protocol."""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import hashlib
import hmac


def caesar_demo(text: str, shift: int = 3) -> str:
    output = []
    for char in text:
        if "A" <= char <= "Z":
            output.append(chr((ord(char) - ord("A") + shift) % 26 + ord("A")))
        elif "a" <= char <= "z":
            output.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
        else:
            output.append(char)
    return "".join(output)


def vigenere_demo(text: str, keyword: str = "CRYPTO") -> str:
    result = []
    key_index = 0
    keyword = keyword.upper()
    for char in text:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(keyword[key_index % len(keyword)]) - ord("A")
            result.append(chr((ord(char) - base + shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)
    return "".join(result)


def columnar_transposition(text: str, key: str = "3142") -> str:
    width = len(key)
    padding = (-len(text)) % width
    padded = text + ("_" * padding)
    order = sorted(range(width), key=lambda index: int(key[index]))
    return "".join(
        "".join(padded[row * width + column] for row in range(len(padded) // width))
        for column in order
    )


def aes_modes_demo() -> None:
    key = bytes(range(32))
    repeated_plain = b"A" * 16 + b"A" * 16
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    ecb_ciphertext = encryptor.update(repeated_plain) + encryptor.finalize()
    print("\n[AES modes]")
    print("ECB repeated-block ciphertext blocks:")
    print("  block 1 =", ecb_ciphertext[:16].hex())
    print("  block 2 =", ecb_ciphertext[16:32].hex())
    print("  ECB blocks equal:", ecb_ciphertext[:16] == ecb_ciphertext[16:32])
    print("  Interpretation: equal plaintext blocks produce equal ciphertext blocks.")

    gcm_nonce = bytes(range(12))
    gcm_ciphertext = AESGCM(key).encrypt(
        gcm_nonce,
        repeated_plain,
        b"CLASSROOM-ONLY-GCM-HEADER",
    )
    print("GCM tag included in ciphertext:", len(gcm_ciphertext) == len(repeated_plain) + 16)
    tampered = bytearray(gcm_ciphertext)
    tampered[-1] ^= 1
    try:
        AESGCM(key).decrypt(
            gcm_nonce,
            bytes(tampered),
            b"CLASSROOM-ONLY-GCM-HEADER",
        )
        print("GCM tampered result: unexpectedly accepted")
    except InvalidTag:
        print("GCM tampered result: rejected (authentication failure)")


def diffie_hellman_demo() -> None:
    p = 23
    g = 5
    alice_private = 6
    bob_private = 15
    alice_public = pow(g, alice_private, p)
    bob_public = pow(g, bob_private, p)
    alice_shared = pow(bob_public, alice_private, p)
    bob_shared = pow(alice_public, bob_private, p)
    print("\n[Small-number Diffie-Hellman - intentionally insecure]")
    print(f"p={p}, g={g}")
    print(f"A private={alice_private}, public={alice_public}")
    print(f"B private={bob_private}, public={bob_public}")
    print(f"A shared={alice_shared}, B shared={bob_shared}")
    print(f"Shared values match: {alice_shared == bob_shared}")
    print("Unauthenticated DH is vulnerable to a man-in-the-middle; it is not live chat.")


def sha_hmac_demo() -> None:
    message = b"Change one character"
    wrong_message = b"Change onE character"
    print("\n[SHA-256 digest vs. HMAC-SHA256]")
    original_digest = hashlib.sha256(message).digest()
    wrong_digest = hashlib.sha256(wrong_message).digest()
    print("Plain SHA-256 detects this changed digest:",
          original_digest != wrong_digest)
    print("Any attacker can recompute a plain SHA-256 digest.")

    key = b"teacher-secret-demo-key" + bytes(32 - len(b"teacher-secret-demo-key"))
    wrong_key = bytes(bytearray(key)[-1::-1])
    original_hmac = hmac.new(key, message, hashlib.sha256).digest()
    forgery_hmac = hmac.new(wrong_key, message, hashlib.sha256).digest()
    print("HMAC with wrong key:",
          hmac.compare_digest(original_hmac, forgery_hmac))
    print("Forged HMAC equal: False (wrong-key check uses constant-time compare)")


def main() -> int:
    print("CLASSROOM TEACHING EXERCISES")
    print("These demonstrations are separate from the live encrypted chat protocol.\n")

    sample = "HELLO"
    caesar = caesar_demo(sample)
    vigenere = vigenere_demo(sample)
    print("[Substitution]")
    print("Plaintext:", sample)
    print("Caesar shift 3:", caesar)
    print("Vigenere CRYPTO:", vigenere)

    print("\n[Columnar transposition]")
    print("Plaintext:", sample)
    print("Key 3142:", columnar_transposition(sample, "3142"))

    aes_modes_demo()
    diffie_hellman_demo()
    sha_hmac_demo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
