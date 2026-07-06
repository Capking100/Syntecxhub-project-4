#!/usr/bin/env python3
"""Small encrypted file transfer demo.

It uses AES-GCM for file chunk encryption, HMAC for integrity, and a tiny
socket-based protocol. It is compact and easy to read, but for production use
add TLS and a proper key-management layer.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

CHUNK_SIZE = 64 * 1024
HEADER = struct.Struct("!I")


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return kdf.derive(password.encode("utf-8"))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name) or "file"


def encrypt_chunk(key: bytes, chunk: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    cipher = AESGCM(key).encrypt(nonce, chunk, None)
    return nonce, cipher, hmac.new(key, nonce + cipher, hashlib.sha256).digest()


def decrypt_chunk(key: bytes, nonce: bytes, cipher: bytes, sig: bytes) -> bytes:
    if not hmac.compare_digest(hmac.new(key, nonce + cipher, hashlib.sha256).digest(), sig):
        raise ValueError("chunk integrity check failed")
    return AESGCM(key).decrypt(nonce, cipher, None)


def send_msg(sock: socket.socket, payload: dict) -> None:
    data = json.dumps(payload).encode("utf-8")
    sock.sendall(HEADER.pack(len(data)) + data)


def recv_msg(sock: socket.socket) -> dict | None:
    header = sock.recv(HEADER.size)
    if not header:
        return None
    length = HEADER.unpack(header)[0]
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise ConnectionError("connection closed")
        body += chunk
    return json.loads(body.decode("utf-8"))


def server(host: str, port: int, password: str, storage_dir: str) -> None:
    key = derive_key(password, b"aes")
    hmac_key = derive_key(password, b"hmac")
    Path(storage_dir).mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(5)
        print(f"server listening on {host}:{port}")
        while True:
            conn, _ = s.accept()
            with conn:
                msg = recv_msg(conn)
                if not msg:
                    continue
                if msg.get("cmd") == "upload":
                    name = safe_name(msg["name"])
                    manifest_path = Path(storage_dir) / f"{name}.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {"name": name, "chunks": {}}
                    start = len(manifest["chunks"])
                    send_msg(conn, {"cmd": "ready", "start": start})
                    while True:
                        chunk_msg = recv_msg(conn)
                        if not chunk_msg:
                            break
                        if chunk_msg.get("cmd") != "chunk":
                            break
                        idx = int(chunk_msg["index"])
                        nonce = unb64(chunk_msg["nonce"])
                        cipher = unb64(chunk_msg["cipher"])
                        sig = unb64(chunk_msg["sig"])
                        try:
                            plain = decrypt_chunk(key, nonce, cipher, sig)
                        except Exception:
                            send_msg(conn, {"cmd": "error", "msg": "bad chunk"})
                            continue
                        manifest["chunks"][str(idx)] = {"nonce": chunk_msg["nonce"], "cipher": chunk_msg["cipher"], "sig": chunk_msg["sig"]}
                        manifest["size"] = int(msg.get("size", 0))
                        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
                        send_msg(conn, {"cmd": "ok", "index": idx})
                        if idx + 1 >= (int(msg.get("size", 0)) + CHUNK_SIZE - 1) // CHUNK_SIZE:
                            break
                    print(f"stored {name}")
                elif msg.get("cmd") == "download":
                    name = safe_name(msg["name"])
                    manifest_path = Path(storage_dir) / f"{name}.json"
                    if not manifest_path.exists():
                        send_msg(conn, {"cmd": "error", "msg": "not found"})
                        continue
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    send_msg(conn, {"cmd": "meta", "chunks": manifest["chunks"]})
                    for idx in sorted(int(i) for i in manifest["chunks"]):
                        chunk = manifest["chunks"][str(idx)]
                        send_msg(conn, {"cmd": "chunk", **chunk})
                    send_msg(conn, {"cmd": "done"})


def upload(host: str, port: int, password: str, local_file: str, remote_name: str) -> None:
    key = derive_key(password, b"aes")
    hmac_key = derive_key(password, b"hmac")
    path = Path(local_file)
    size = path.stat().st_size
    total = (size + CHUNK_SIZE - 1) // CHUNK_SIZE
    with socket.create_connection((host, port), timeout=10) as sock:
        send_msg(sock, {"cmd": "upload", "name": remote_name, "size": size})
        ready = recv_msg(sock)
        if not ready or ready.get("cmd") != "ready":
            raise SystemExit("server rejected upload")
        start = int(ready.get("start", 0))
        with path.open("rb") as fh:
            fh.seek(start * CHUNK_SIZE)
            for idx in range(start, total):
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                nonce, cipher, sig = encrypt_chunk(key, chunk)
                send_msg(sock, {"cmd": "chunk", "index": idx, "nonce": b64(nonce), "cipher": b64(cipher), "sig": b64(sig)})
                ack = recv_msg(sock)
                if not ack or ack.get("cmd") != "ok":
                    raise SystemExit("upload failed")
    print(f"uploaded {local_file} as {remote_name}")


def download(host: str, port: int, password: str, remote_name: str, output_file: str) -> None:
    key = derive_key(password, b"aes")
    with socket.create_connection((host, port), timeout=10) as sock:
        send_msg(sock, {"cmd": "download", "name": remote_name})
        meta = recv_msg(sock)
        if not meta or meta.get("cmd") != "meta":
            raise SystemExit("download failed")
        out = bytearray()
        while True:
            msg = recv_msg(sock)
            if not msg:
                break
            if msg.get("cmd") == "done":
                break
            if msg.get("cmd") != "chunk":
                continue
            plain = decrypt_chunk(key, unb64(msg["nonce"]), unb64(msg["cipher"]), unb64(msg["sig"]))
            out.extend(plain)
        Path(output_file).write_bytes(out)
    print(f"downloaded {remote_name} to {output_file}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Small encrypted file transfer demo")
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    subparsers.add_parser("server")
    up = subparsers.add_parser("upload")
    up.add_argument("--host", default="127.0.0.1")
    up.add_argument("--port", type=int, default=9000)
    up.add_argument("--password", required=True)
    up.add_argument("--file", required=True)
    up.add_argument("--name", required=True)
    down = subparsers.add_parser("download")
    down.add_argument("--host", default="127.0.0.1")
    down.add_argument("--port", type=int, default=9000)
    down.add_argument("--password", required=True)
    down.add_argument("--name", required=True)
    down.add_argument("--output", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--password", default="secret")
    parser.add_argument("--storage-dir", default="./store")
    args = parser.parse_args()

    if args.cmd == "server":
        server(args.host, args.port, args.password, args.storage_dir)
    elif args.cmd == "upload":
        upload(args.host, args.port, args.password, args.file, args.name)
    else:
        download(args.host, args.port, args.password, args.name, args.output)


if __name__ == "__main__":
    main()

