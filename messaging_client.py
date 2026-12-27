import argparse
import base64
import json
import os
import sys
import threading
import requests

import hashlib
import hmac
import re
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

POLL_INTERVAL = 1.0

URL_SCHEME = "https"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def encode_fields(label: str, *fields) -> bytes:
    encoded_fields = bytearray()
    for field_value in (label, *fields):
        if isinstance(field_value, str):
            field_value = field_value.encode("utf-8")
        encoded_fields += len(field_value).to_bytes(4, "big") + field_value
    return bytes(encoded_fields)


class SecurityError(Exception):
    pass


class ServerError(Exception):

    def __init__(self, status: int, message: str):
        super().__init__(f"server returned {status}: {message}")
        self.status = status

CLIENT_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def raw_public(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def id_from_sign_pub(sign_pub: bytes) -> str:
    return hashlib.sha256(encode_fields("client-id-v1", sign_pub)).hexdigest()


def dh_binding(client_id: str, dh_pub: bytes) -> bytes:
    return encode_fields("dh-key-binding-v1", client_id, dh_pub)


def derive_pair_key(shared_secret: bytes, id_a: str, id_b: str) -> bytes:
    lower_id, higher_id = sorted([id_a, id_b])
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=encode_fields("pair-key-v1", lower_id, higher_id)).derive(shared_secret)


def _message_key(pair_key: bytes, salt: bytes, sender: str, recipient: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=encode_fields("msg-key-v1", sender, recipient)).derive(pair_key)


def _message_aad(sender: str, recipient: str, counter: int) -> bytes:
    return encode_fields("msg-v1", sender, recipient, str(counter))


def seal_message(pair_key: bytes, sender: str, recipient: str, counter: int, text: str) -> dict:
    message_salt = os.urandom(16)
    random_nonce = os.urandom(12)
    encryption_key = _message_key(pair_key, message_salt, sender, recipient)
    ciphertext = AESGCM(encryption_key).encrypt(random_nonce, text.encode("utf-8"), _message_aad(sender, recipient, counter))
    return {"counter": counter, "salt": b64e(message_salt), "nonce": b64e(random_nonce), "ct": b64e(ciphertext)}


def open_message(pair_key: bytes, envelope: dict):
    try:
        sender_id, recipient_id = envelope["from"], envelope["to"]
        message_number = envelope["counter"]
        message_salt, random_nonce, ciphertext = b64d(envelope["salt"]), b64d(envelope["nonce"]), b64d(envelope["ct"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise SecurityError("Invalid message format")
    if not isinstance(sender_id, str) or not isinstance(recipient_id, str):
        raise SecurityError("Invalid message format")
    if isinstance(message_number, bool) or not isinstance(message_number, int) or message_number < 1:
        raise SecurityError("Invalid message number")
    if len(message_salt) != 16 or len(random_nonce) != 12 or len(ciphertext) < 16:
        raise SecurityError("Invalid message format")
    encryption_key = _message_key(pair_key, message_salt, sender_id, recipient_id)
    try:
        plaintext = AESGCM(encryption_key).decrypt(random_nonce, ciphertext, _message_aad(sender_id, recipient_id, message_number))
        return message_number, plaintext.decode("utf-8")
    except InvalidTag:
        raise SecurityError("Could not verify the message. The text, sender or recipient may have changed.")
    except UnicodeDecodeError:
        raise SecurityError("Cannot read this message as text")


class MessagingClient:

    def __init__(self, host: str, port: int, state_path: str, name: str = None,
                 insecure: bool = False):
        self.server_url = f"{URL_SCHEME}://{host}:{port}"
        self.state_path = state_path
        self.insecure = insecure
        self.lock = threading.RLock()
        self.http = requests.Session()

        if os.path.exists(state_path):
            with open(state_path) as file_handle:
                self.state = json.load(file_handle)
            self.load_keys()
        else:
            if not name:
                raise ValueError("Use --name the first time you start this client")
            self.state = {"name": name, "contacts": {}}
            self.create_identity(name)
            self.save_state()

    @property
    def client_id(self) -> str:
        return self.state["client_id"]

    def public_info(self) -> dict:
        return self.state["public_info"]

    def save_state(self) -> None:
        with self.lock:
            temporary_path = self.state_path + ".tmp"
            file_descriptor = os.open(temporary_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(file_descriptor, "w") as file_handle:
                json.dump(self.state, file_handle)
            os.replace(temporary_path, self.state_path)

    def _request(self, method: str, path: str, body: dict = None, authenticated: bool = True) -> dict:
        payload_data = json.dumps(body).encode("utf-8") if body is not None else b""
        request_headers = {"Content-Type": "application/json"} if payload_data else {}
        if authenticated:
            request_headers.update(self.auth_headers(method, path, payload_data))
        response = self.http.request(method, self.server_url + path, data=payload_data or None, headers=request_headers,
                                 timeout=10, **self.server_options())
        try:
            payload_data = response.json()
        except ValueError:
            payload_data = {"error": response.text[:200]}
        if response.status_code != 200:
            raise ServerError(response.status_code, payload_data.get("error", "unknown error"))
        return payload_data

    def create_identity(self, name: str) -> None:
        signing_private_key = Ed25519PrivateKey.generate()
        exchange_private_key = X25519PrivateKey.generate()
        signing_public_key = raw_public(signing_private_key.public_key())
        exchange_public_key = raw_public(exchange_private_key.public_key())
        user_id = id_from_sign_pub(signing_public_key)
        exchange_signature = signing_private_key.sign(dh_binding(user_id, exchange_public_key))

        self.state.update({
            "identity_priv": {"sign": b64e(raw_private(signing_private_key)), "dh": b64e(raw_private(exchange_private_key))},
            "public_info": {"sign_pub": b64e(signing_public_key), "dh_pub": b64e(exchange_public_key), "dh_sig": b64e(exchange_signature)},
            "peers": {},
            "keys": {},
            "send_ctr": {},
            "recv_ctr": {},
        })

        self.state["client_id"] = user_id

        self.load_keys()

    def load_keys(self) -> None:
        private_keys = self.state["identity_priv"]
        self.sign_priv = Ed25519PrivateKey.from_private_bytes(b64d(private_keys["sign"]))
        self.dh_priv = X25519PrivateKey.from_private_bytes(b64d(private_keys["dh"]))
        for field_name in ("peers", "keys", "send_ctr", "recv_ctr"):
            self.state.setdefault(field_name, {})
        if id_from_sign_pub(raw_public(self.sign_priv.public_key())) != self.state["client_id"]:
            raise SecurityError("Your saved ID does not match your signing key")

    def server_options(self) -> dict:
        certificate_path = os.path.abspath("server_cert.pem")
        if not os.path.exists(certificate_path):
            raise SecurityError("Missing server_cert.pem. Get a trusted copy of the server certificate.")
        return {"verify": certificate_path}

    def auth_headers(self, method: str, path: str, body: bytes) -> dict:
        request_time = str(int(time.time() * 1000))
        random_nonce = os.urandom(16)
        signed_data = encode_fields("request-v1", self.client_id, method, path,
                                hashlib.sha256(body).digest(), request_time, random_nonce)
        return {
            "X-Client-ID": self.client_id,
            "X-Timestamp": request_time,
            "X-Nonce": b64e(random_nonce),
            "X-Signature": b64e(self.sign_priv.sign(signed_data)),
        }

    def connect(self) -> None:
        self.register()
        self.authenticate()

    def register(self) -> None:

        self._request("POST", "/register", {
            "client_id": self.client_id,
            "name": self.state["name"],
            "public_info": self.public_info(),
        }, authenticated=False)

    def authenticate(self) -> None:
        pass

    def verify_contact_keys(self, peer_id: str, record: dict) -> dict:
        if not isinstance(record, dict) or not isinstance(record.get("public_info"), dict):
            raise SecurityError("The server sent an invalid user record")
        contact_keys = record["public_info"]
        try:
            signing_public_key, exchange_public_key, key_signature = b64d(contact_keys["sign_pub"]), b64d(contact_keys["dh_pub"]), b64d(contact_keys["dh_sig"])
        except (KeyError, TypeError, ValueError, AttributeError):
            raise SecurityError("Invalid public key details")
        if len(signing_public_key) != 32 or len(exchange_public_key) != 32 or len(key_signature) != 64:
            raise SecurityError("Invalid public key details")

        derived_id = id_from_sign_pub(signing_public_key)

        if not self.insecure and derived_id != peer_id:
            raise SecurityError(f"These keys do not match client ID {peer_id[:12]}...")

        try:
            Ed25519PublicKey.from_public_bytes(signing_public_key).verify(key_signature, dh_binding(derived_id, exchange_public_key))
        except InvalidSignature:
            raise SecurityError("Could not verify the signature on the key used for sharing")
        return {"sign_pub": b64e(signing_public_key), "dh_pub": b64e(exchange_public_key), "dh_sig": b64e(key_signature)}

    def agree_key(self, peer_id: str, peer_info: dict) -> bytes:
        try:
            peer_exchange_key = X25519PublicKey.from_public_bytes(b64d(peer_info["dh_pub"]))
            shared_secret = self.dh_priv.exchange(peer_exchange_key)
        except (KeyError, TypeError, ValueError):
            raise SecurityError("Could not create a shared key with this user")
        pairwise_key = derive_pair_key(shared_secret, self.client_id, peer_id)
        with self.lock:
            self.state["peers"][peer_id] = peer_info
            self.state["keys"][peer_id] = b64e(pairwise_key)
            self.save_state()
        return pairwise_key

    def _pair_key(self, peer_id: str) -> bytes:
        with self.lock:
            saved_key = self.state["keys"].get(peer_id)
        if saved_key:
            return b64d(saved_key)
        user_record = self._request("GET", "/lookup/" + peer_id)
        contact_keys = self.verify_contact_keys(peer_id, user_record)
        return self.agree_key(peer_id, contact_keys)

    def send_message(self, peer_id: str, text: str) -> None:
        if not CLIENT_ID_RE.match(peer_id):
            raise ValueError("A client ID must have 64 hexadecimal characters")
        if len(text) > 2000:
            raise ValueError("Message too long")
        with self.lock:
            pairwise_key = self._pair_key(peer_id)

            message_number = self.state["send_ctr"].get(peer_id, 0) + 1
            self.state["send_ctr"][peer_id] = message_number
            self.save_state()
            message_envelope = {"type": "msg", "from": self.client_id, "to": peer_id}
            message_envelope.update(seal_message(pairwise_key, self.client_id, peer_id, message_number, text))
        self._request("POST", "/send", message_envelope)

    def handle_envelope(self, envelope: dict):
        if not isinstance(envelope, dict):
            raise SecurityError("Invalid message format")
        if envelope.get("to") != self.client_id:
            raise SecurityError("This message is for someone else")
        if envelope.get("type") != "msg":
            raise SecurityError("Unsupported message type")
        sender_id = envelope.get("from")
        if not isinstance(sender_id, str) or not CLIENT_ID_RE.match(sender_id) or sender_id == self.client_id:
            raise SecurityError("Invalid sender ID")
        self._pair_key(sender_id)
        return self.unprotect_message(envelope)

    def unprotect_message(self, envelope: dict) -> str:
        sender_id = envelope.get("from")
        saved_key = self.state["keys"].get(sender_id)
        if not saved_key:
            raise SecurityError("You have no shared key with this sender")
        message_number, message_text = open_message(b64d(saved_key), envelope)

        if message_number <= self.state["recv_ctr"].get(sender_id, 0):
            raise SecurityError("This message arrived twice or out of order")
        self.state["recv_ctr"][sender_id] = message_number
        self.save_state()
        return message_text

    def poll_once(self) -> list:
        events = []
        for envelope in self._request("GET", "/receive")["envelopes"]:
            sender = str(envelope.get("from", "?"))
            try:
                with self.lock:
                    text = self.handle_envelope(envelope)
                if text is not None:
                    events.append({"kind": "message", "from": sender, "text": text})
            except (SecurityError, ServerError, KeyError, ValueError, TypeError) as e:
                events.append({"kind": "rejected", "from": sender, "detail": f"{type(e).__name__}: {e}"})
        return events


def ui_identity(client_id: str) -> None:
    print(f"Your client ID: {client_id}", flush=True)


def ui_message(sender_id: str, text: str) -> None:
    print(f"\n[from {sender_id}] {text}", flush=True)


def ui_rejected(sender_id: str, detail: str) -> None:
    print(f"\n[rejected from {sender_id}] {detail}", flush=True)


def ui_info(text: str) -> None:
    print(f"* {text}", flush=True)


def ui_error(text: str) -> None:
    print(f"! {text}", flush=True)

HELP = """Commands:
  /whoami                 show your client ID (share it out of band)
  /add <alias> <ID>       save a contact under a short name
  /contacts               list contacts
  /msg <alias|ID> <text>  send a message
  /help                   show this help
  /quit                   exit"""


def poll_forever(client: MessagingClient, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            for event in client.poll_once():
                if event["kind"] == "message":
                    ui_message(event["from"], event["text"])
                else:
                    ui_rejected(event["from"], event["detail"])
        except Exception as e:
            ui_error(f"polling failed: {e}")
        stop.wait(POLL_INTERVAL)


def resolve(client: MessagingClient, target: str) -> str:
    with client.lock:
        return client.state["contacts"].get(target, target)


def main():

    parser = argparse.ArgumentParser(description="Messaging client")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--state", required=True, help="file holding this user's state")
    parser.add_argument("--name", help="username (required for a new state file)")
    parser.add_argument("--insecure", action="store_true", help="weaken security (Part 2)")
    args = parser.parse_args()

    try:
        client = MessagingClient(args.host, args.port, args.state, args.name, args.insecure)
        client.connect()
    except Exception as e:
        ui_error(f"could not start: {e}")
        sys.exit(1)

    ui_identity(client.client_id)
    print(HELP, flush=True)

    stop = threading.Event()
    threading.Thread(target=poll_forever, args=(client, stop), daemon=True).start()

    try:
        while True:
            line = input("> ").strip()
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            try:
                if cmd == "/quit":
                    break
                elif cmd == "/help":
                    print(HELP)
                elif cmd == "/whoami":
                    ui_identity(client.client_id)
                elif cmd == "/add":
                    alias, _, cid = rest.strip().partition(" ")
                    if not alias or not cid.strip():
                        ui_error("usage: /add <alias> <ID>")
                        continue
                    with client.lock:
                        client.state["contacts"][alias] = cid.strip()
                        client.save_state()
                    ui_info(f"added {alias}")
                elif cmd == "/contacts":
                    with client.lock:
                        for alias, cid in client.state["contacts"].items():
                            print(f"  {alias}: {cid}")
                elif cmd == "/msg":
                    target, _, text = rest.strip().partition(" ")
                    if not text:
                        ui_error("usage: /msg <alias|ID> <text>")
                        continue
                    client.send_message(resolve(client, target), text)
                else:
                    ui_error("unknown command, type /help")
            except Exception as e:
                ui_error(f"{type(e).__name__}: {e}")
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop.set()

if __name__ == "__main__":
    main()
