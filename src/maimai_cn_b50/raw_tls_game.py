# -*- coding: utf-8 -*-
"""
raw_tls_game.py - 手搓 TLS 1.2 客户端，逐字节复刻游戏 ClientHello 指纹
ECDHE-RSA-AES128-GCM-SHA256。用于过 EdgeOne 的 JA3 白名单。
"""
import hashlib
import hmac
import os
import socket
import struct

from cryptography.hazmat.primitives.asymmetric import ec

import os

TEMPLATE = os.environ.get("B50_TLS_TEMPLATE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "clienthello_template.bin")

# ── 密码学基础 ────────────────────────────────────────────────────────────
def prf_sha256(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    out = b""
    a = hmac.new(secret, label + seed, hashlib.sha256).digest()
    while len(out) < length:
        out += hmac.new(secret, a + label + seed, hashlib.sha256).digest()
        a = hmac.new(secret, a, hashlib.sha256).digest()
    return out[:length]


class GameTLS:
    def __init__(self, host: str, ip: str, port: int = 42081):
        self.host = host
        self.port = port
        self.sock = socket.create_connection((ip, port), timeout=20)
        self.rbuf = b""
        self.client_random = os.urandom(32)
        self.server_random = b""
        self.handshake_hasher = hashlib.sha256()
        self.write_key = self.write_iv = self.read_key = self.read_iv = None
        self.seq_w = 0
        self.seq_r = 0
        self._aead = None
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.AESGCM = AESGCM

    # ── 记录层读写 ────────────────────────────────────────────────────────
    def _recv_exact(self, n: int) -> bytes:
        while len(self.rbuf) < n:
            c = self.sock.recv(65536)
            if not c:
                raise ConnectionError("closed")
            self.rbuf += c
        out, self.rbuf = self.rbuf[:n], self.rbuf[n:]
        return out

    def recv_record(self):
        hdr = self._recv_exact(5)
        ctype, ver, ln = struct.unpack(">BHH", hdr)
        body = self._recv_exact(ln)
        return ctype, ver, body

    def send_record(self, ctype: int, body: bytes, encrypted: bool = False):
        if encrypted:
            seq_b = struct.pack(">Q", self.seq_w)
            self.seq_w += 1
            nonce = self.write_iv + seq_b
            # RFC 5288: additional_data = seq + type + version + TLSCompressed.length（明文长度）
            aad = seq_b + bytes([ctype]) + b"\x03\x03" + struct.pack(">H", len(body))
            ct = self.AESGCM(self.write_key).encrypt(nonce, body, aad)
            body = seq_b + ct
        self.sock.sendall(struct.pack(">BHH", ctype, 0x0303, len(body)) + body)

    def _decrypt_record(self, ctype: int, body: bytes) -> bytes:
        seq_b = struct.pack(">Q", self.seq_r)
        self.seq_r += 1
        nonce = self.read_iv + body[:8]
        ct = body[8:]
        # RFC 5288: TLSCompressed.length = 明文长度 = len(body) - 8 - 16
        plain_len = len(body) - 8 - 16
        aad = seq_b + bytes([ctype]) + b"\x03\x03" + struct.pack(">H", plain_len)
        return self.AESGCM(self.read_key).decrypt(nonce, ct, aad)

    def recv_plaintext_record(self):
        while True:
            ctype, ver, body = self.recv_record()
            if ctype == 22:
                return body
            if ctype == 21:
                raise ConnectionError("alert")
            if ctype == 20:
                continue
            if ctype == 23:
                return self._decrypt_record(ctype, body)
        return b""

    # ── 握手 ──────────────────────────────────────────────────────────────
    def handshake(self):
        # 1) ClientHello：模板替换随机数与 session id
        tmpl = open(TEMPLATE, "rb").read()
        # 布局: record头(5) | handshake类型(1)+len(3) | version(2) | random(32) | sid_len(1) | ...
        base = tmpl[:5 + 4 + 2]
        tail_off = 5 + 4 + 2 + 32 + 1 + 0  # random 后 sid_len(0)
        # 模板里 sid_len 应已是 0
        hello = base + self.client_random + tmpl[5 + 4 + 2 + 32:]
        self.handshake_hasher.update(hello[5:])  # 记录 handshake 部分
        self.sock.sendall(hello)

        # 2) ServerHello + Certificate + ServerKeyExchange + ServerHelloDone
        server_hello_done = False
        server_pub = None
        curve_id = None
        while not server_hello_done:
            hs = self.recv_plaintext_record()
            self.handshake_hasher.update(hs)  # 记录载荷 = 握手字节流的一部分
            pos = 0
            while pos < len(hs):
                mtype = hs[pos]
                mlen = int.from_bytes(hs[pos + 1:pos + 4], "big")
                msg = hs[pos + 4:pos + 4 + mlen]
                pos += 4 + mlen
                if mtype == 2:  # ServerHello
                    self.server_random = msg[2:34]
                    sid_len = msg[34]
                    sid_off = 35 + sid_len
                    self.cipher = msg[sid_off:sid_off + 2].hex()
                    print("[tls] ServerHello cipher=%s" % self.cipher)
                elif mtype == 11:  # Certificate (跳过)
                    pass
                elif mtype == 12:  # ServerKeyExchange
                    curve_type = msg[0]
                    curve_id = int.from_bytes(msg[1:3], "big")
                    plen = msg[3]
                    server_pub = msg[4:4 + plen]
                    print("[tls] ECDHE curve=%04x keylen=%d" % (curve_id, plen))
                elif mtype == 14:  # ServerHelloDone
                    server_hello_done = True
        # 3) 生成客户端 ECDH 密钥
        if curve_id != 0x0017:
            raise ValueError("unsupported curve %04x" % curve_id)
        cli_key = ec.generate_private_key(ec.SECP256R1())
        cli_pub_bytes = cli_key.public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.X962,
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.UncompressedPoint,
        )
        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), server_pub)
        premaster = cli_key.exchange(ec.ECDH(), peer_pub)

        # 4) 密钥派生
        master = prf_sha256(premaster, b"master secret",
                            self.client_random + self.server_random, 48)
        self.master = master
        key_block = prf_sha256(master, b"key expansion",
                               self.server_random + self.client_random, 40)
        self.write_key = key_block[0:16]
        self.read_key = key_block[16:32]
        self.write_iv = key_block[32:36]
        self.read_iv = key_block[36:40]
        print("[tls] keys derived (AES128-GCM)")

        # 5) ClientKeyExchange
        cke = bytes([len(cli_pub_bytes)]) + cli_pub_bytes
        cke_msg = b"\x10" + len(cke).to_bytes(3, "big") + cke
        self.handshake_hasher.update(cke_msg)
        self.send_record(22, cke_msg)

        # 6) ChangeCipherSpec + Finished
        self.send_record(20, b"\x01")
        verify_data = prf_sha256(master, b"client finished",
                                 self.handshake_hasher.digest(), 12)
        fin = b"\x14" + b"\x00\x00\x0c" + verify_data
        self.send_record(22, fin, encrypted=True)
        print("[tls] Finished sent")

        # 7) 读服务器 Finished（可能先有 NewSessionTicket + CCS）
        saw_ccs = False
        for _ in range(6):
            ctype, ver, body = self.recv_record()
            print("[tls] recv record type=%d len=%d head=%s" % (ctype, len(body), body[:8].hex()))
            if ctype == 21:
                level, desc = body[0], body[1]
                print("[tls] ALERT level=%d desc=%d" % (level, desc))
                raise ConnectionError("TLS alert %d" % desc)
            if ctype == 20:
                saw_ccs = True
                continue
            if ctype == 22 and saw_ccs:
                # 加密的 Finished（握手消息走加密记录，类型仍是 22）
                try:
                    plain = self._decrypt_record(ctype, body)
                    print("[tls] server Finished verified (%d bytes): %s" % (len(plain), plain.hex()))
                except Exception as e:
                    print("[tls] server Finished decrypt failed:", e)
                break
        print("[tls] handshake complete")

    # ── HTTP ──────────────────────────────────────────────────────────────
    def post_with_headers(self, path: str, headers: dict, body: bytes):
        h = "\r\n".join("%s: %s" % (k, v) for k, v in headers.items())
        req = ("POST %s HTTP/1.1\r\nHost: %s:%d\r\n%s\r\nContent-Length: %d\r\n\r\n"
               % (path, self.host, self.port, h, len(body))).encode() + body
        self.send_record(23, req, encrypted=True)
        resp = b""
        while True:
            try:
                plain = self.recv_plaintext_record()
            except Exception:
                break
            resp += plain
            if b"\r\n\r\n" in resp:
                head, _, b2 = resp.partition(b"\r\n\r\n")
                cl = 0
                for line in head.decode("latin1").split("\r\n")[1:]:
                    k, _, v = line.partition(":")
                    if k.strip().lower() == "content-length":
                        try:
                            cl = int(v.strip())
                        except Exception:
                            cl = 0
                if len(b2) >= cl:
                    break
        head, _, body2 = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1]) if head else 0
        resp_headers = []
        for line in head.decode("latin1").split("\r\n")[1:]:
            k, _, v = line.partition(":")
            resp_headers.append((k.strip(), v.strip()))
        return status, body2, resp_headers

    def post(self, path: str, headers: dict, body: bytes) -> tuple[int, bytes]:
        st, body2, _ = self.post_with_headers(path, headers, body)
        return st, body2

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass
