import base64
import hashlib
import io
import json
import random
import string

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_file,
    session,
)

app = Flask(__name__)
app.secret_key = "supersecretkey"


# -------------------------------
# Cipher Helpers
# -------------------------------

# Case-preserving monoalphabetic key
def generate_mono_key(shift: int = 3):
    upper = {c: chr((ord(c) - 65 + shift) % 26 + 65) for c in string.ascii_uppercase}
    lower = {c: chr((ord(c) - 97 + shift) % 26 + 97) for c in string.ascii_lowercase}
    return {**upper, **lower}


# Case-preserving monoalphabetic substitution
def apply_mono(text, key_map, decrypt=False):
    if decrypt:
        key_map = {v: k for k, v in key_map.items()}
    return "".join([key_map.get(c, c) for c in text])


def apply_vigenere(text, key, decrypt=False):
    result = []
    key_len = len(key)

    for i, c in enumerate(text):
        if c.isalpha():
            if c.isupper():
                offset = ord("A")
            else:
                offset = ord("a")

            k = ord(key[i % key_len].upper()) - ord("A")
            shift = -k if decrypt else k

            result.append(chr((ord(c) - offset + shift) % 26 + offset))
        else:
            result.append(c)

    return "".join(result)


def apply_vernam(text, key_stream):
    return "".join([chr(ord(c) ^ k) for c, k in zip(text, key_stream)])


def apply_transposition(text, key, decrypt=False):
    n = key
    if decrypt:
        cols = len(text) // n + (len(text) % n > 0)
        decrypted = [""] * cols
        idx = 0
        for i in range(n):
            for j in range(cols):
                if idx < len(text):
                    decrypted[j] += text[idx]
                    idx += 1
        return "".join(decrypted)

    return "".join([text[i::n] for i in range(n)])


def generate_vernam_key(length):
    return [random.randint(0, 255) for _ in range(length)]


def compute_hash(text):
    return hashlib.sha256(text.encode("latin-1")).hexdigest()


def encode_ciphertext(raw_text):
    return base64.b64encode(raw_text.encode("latin-1")).decode("ascii")


def decode_ciphertext(b64_text):
    return base64.b64decode(b64_text.encode("ascii")).decode("latin-1")


# -------------------------------
# Encryption / Decryption
# -------------------------------

def encrypt_message(message):
    mono_key = generate_mono_key()
    vigenere_key = "KEY"
    vernam_key = generate_vernam_key(len(message))
    trans_key = 4

    text = apply_mono(message, mono_key)
    text = apply_vigenere(text, vigenere_key)
    text = apply_vernam(text, vernam_key)
    text = apply_transposition(text, trans_key)

    bundle = {
        "ciphertext": encode_ciphertext(text),
        "mono_key": mono_key,
        "vigenere_key": vigenere_key,
        "vernam_key": vernam_key,
        "trans_key": trans_key,
        "hash": compute_hash(text),  # Hash of ciphertext
    }
    return bundle


def decrypt_message(payload):
    ciphertext_raw = decode_ciphertext(payload["ciphertext"])

    text = apply_transposition(ciphertext_raw, payload["trans_key"], decrypt=True)
    text = apply_vernam(text, payload["vernam_key"])
    text = apply_vigenere(text, payload["vigenere_key"], decrypt=True)
    text = apply_mono(text, payload["mono_key"], decrypt=True)

    # Integrity check
    recomputed_hash = compute_hash(ciphertext_raw)
    tampered = recomputed_hash != payload.get("hash", "")

    plaintext_hash = compute_hash(text)

    return {
        "tampered": tampered,
        "plaintext": text,
        "plaintext_hash": plaintext_hash,
    }


# -------------------------------
# Flask Routes
# -------------------------------

@app.route("/")
def home():
    session.clear()
    return render_template("index.html")


@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(silent=True) or {}
    user_message = data.get("message", "").strip()

    if not user_message:
        return jsonify({"response": "Please type something so I can help."})

    lowered = user_message.lower()

    # Reset
    if lowered in {"reset", "restart", "clear", "start over"}:
        session.clear()
        return jsonify(
            {"response": "🔄 Session reset. Would you like to **Encrypt** or **Decrypt**?"}
        )

    # Mode Selection
    if (
        "mode" not in session
        or "encrypt" in lowered
        or "decrypt" in lowered
        or session.get("mode") not in {"encrypt", "decrypt"}
    ):
        if "encrypt" in lowered:
            session["mode"] = "encrypt"
            return jsonify(
                {"response": "🔐 **Encrypt mode engaged!**\nSend the plaintext to encrypt."}
            )
        if "decrypt" in lowered:
            session["mode"] = "decrypt"
            return jsonify(
                {"response": "🔓 **Decrypt mode engaged!**\nPaste the JSON bundle."}
            )
        return jsonify({"response": "Would you like to **Encrypt** or **Decrypt**?"})

    mode = session["mode"]

    # ---------------- ENCRYPT ----------------
    if mode == "encrypt":
        bundle = encrypt_message(user_message)
        preview = bundle["ciphertext"][:80] + ("..." if len(bundle["ciphertext"]) > 80 else "")
        response_text = (
            "✅ **Encryption complete!**\n\n"
            f"- Ciphertext preview: `{preview}`\n"
            f"- Ciphertext SHA-256: `{bundle['hash']}`\n"
        )
        return jsonify(
            {
                "response": response_text,
                "file_content": json.dumps(bundle, indent=2),
                "filename": "cipher_bundle.json",
            }
        )

    # ---------------- DECRYPT ----------------
    try:
        payload = json.loads(user_message)
    except json.JSONDecodeError:
        return jsonify({"response": "⚠️ Invalid JSON bundle."})

    result = decrypt_message(payload)

    warning = "⚠️ **WARNING: Hash mismatch!**\n" if result["tampered"] else ""

    plaintext = result["plaintext"]
    preview = plaintext[:120] + ("..." if len(plaintext) > 120 else "")

    response_text = (
        "✅ **Decryption successful!**\n\n"
        f"{warning}"
        f"- Plaintext preview: `{preview}`\n"
        f"- Plaintext SHA-256: `{result['plaintext_hash']}`\n"
    )

    return jsonify(
        {
            "response": response_text,
            "file_content": plaintext,
            "filename": "decrypted_message.txt",
        }
    )


@app.route("/download", methods=["POST"])
def download():
    content = request.json.get("content", "")
    filename = request.json.get("filename", "file.txt")
    return send_file(
        io.BytesIO(content.encode("utf-8")),
        as_attachment=True,
        download_name=filename,
        mimetype="text/plain",
    )


if __name__ == "__main__":
    app.run(debug=True)
