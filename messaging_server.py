import argparse
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import datetime
import hashlib
import ipaddress
import os
import ssl
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

INSECURE = False
MAX_BODY_BYTES = 64 * 1024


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


class APIError(Exception):

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class Request:

    def __init__(self, method, path, arg, headers, body, raw_body=b""):
        self.method, self.path, self.arg, self.headers = method, path, arg, headers
        self.body, self.raw_body = body, raw_body

LOCK = threading.Lock()
USERS = {}
NAMES = {}
MAILBOXES = {}

CERT_FILE = "server_cert.pem"
KEY_FILE = "server_key.pem"


def _san_entry(name: str):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _cert_covers(cert_path: str, host: str) -> bool:
    try:
        with open(cert_path, "rb") as file_handle:
            certificate = x509.load_pem_x509_certificate(file_handle.read())
        host_name = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return _san_entry(host) in list(host_name)
    except Exception:
        return False


def _create_certificate(host: str) -> None:
    certificate_key = ec.generate_private_key(ec.SECP256R1())
    display_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "messaging-server")])
    hostnames = [host, "localhost", "127.0.0.1", "::1"]
    certificate_names = []
    for hostname in hostnames:
        host_entry = _san_entry(hostname)
        if host_entry not in certificate_names:
            certificate_names.append(host_entry)
    current_time = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(display_name).issuer_name(display_name)
        .public_key(certificate_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(current_time - datetime.timedelta(days=1))
        .not_valid_after(current_time + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(certificate_names), critical=False)

        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False, key_agreement=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(certificate_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(certificate_key.public_key()), critical=False)
        .sign(certificate_key, hashes.SHA256())
    )
    private_key_pem = certificate_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    file_descriptor = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(file_descriptor, "wb") as file_handle:
        file_handle.write(private_key_pem)
    with open(CERT_FILE, "wb") as file_handle:
        file_handle.write(certificate.public_bytes(serialization.Encoding.PEM))


def setup_server_security(httpd: ThreadingHTTPServer, host: str) -> ThreadingHTTPServer:
    if not (os.path.exists(KEY_FILE) and os.path.exists(CERT_FILE) and _cert_covers(CERT_FILE, host)):
        _create_certificate(host)

    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.load_cert_chain(CERT_FILE, KEY_FILE)

    httpd.socket = tls_context.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)

    def quiet_error(request, client_address):

        import sys
        print(f"[server] Connection to {client_address[0]} ended because of {sys.exc_info()[0].__name__}",
              flush=True)
    httpd.handle_error = quiet_error
    return httpd

REQUEST_MAX_AGE = 60
SEEN_NONCES = {}


def get_caller(req: Request) -> str:
    request_headers = req.headers
    user_id = request_headers.get("X-Client-ID")
    if not user_id:
        raise APIError(401, "Client ID missing")
    with LOCK:
        user_record = USERS.get(user_id)
    if user_record is None:
        raise APIError(401, "Client ID not found")

    if INSECURE:

        return user_id

    try:
        request_time_ms = int(request_headers.get("X-Timestamp", ""))
        random_nonce = b64d(request_headers.get("X-Nonce", ""))
        request_signature = b64d(request_headers.get("X-Signature", ""))
        verification_key = Ed25519PublicKey.from_public_bytes(b64d(user_record["public_info"]["sign_pub"]))
    except (ValueError, TypeError, KeyError):
        raise APIError(401, "Missing or invalid sign-in details")
    if len(random_nonce) != 16 or len(request_signature) != 64:
        raise APIError(401, "Missing or invalid sign-in details")
    current_time = time.time()
    if abs(current_time - request_time_ms / 1000.0) > REQUEST_MAX_AGE:
        raise APIError(401, "Request time is too far in the past or future")

    signed_data = encode_fields("request-v1", user_id, req.method, req.path,
                            hashlib.sha256(req.raw_body).digest(), str(request_time_ms), random_nonce)
    try:
        verification_key.verify(request_signature, signed_data)
    except InvalidSignature:
        raise APIError(401, "Invalid signature")

    with LOCK:
        for expired_nonce in [nonce_id for nonce_id, expires_at in SEEN_NONCES.items() if expires_at < current_time]:
            del SEEN_NONCES[expired_nonce]
        if (user_id, random_nonce) in SEEN_NONCES:
            raise APIError(401, "The server already received this request")
        SEEN_NONCES[(user_id, random_nonce)] = current_time + 2 * REQUEST_MAX_AGE
    return user_id


def handle_register(req: Request) -> dict:

    try:
        user_id = str(req.body["client_id"])
        display_name = str(req.body["name"])
        registered_keys = req.body["public_info"]
    except (KeyError, TypeError):
        raise APIError(400, "Invalid registration details")
    if not user_id or any(character.isspace() for character in user_id):
        raise APIError(400, "Enter a client ID without spaces, tabs or line breaks")
    if not (1 <= len(display_name) <= 32) or not display_name.isprintable():
        raise APIError(400, "Invalid username")
    if not isinstance(registered_keys, dict):
        raise APIError(400, "Use a JSON object for public_info")

    user_record = {"name": display_name, "public_info": registered_keys}
    with LOCK:
        if USERS.get(user_id) == user_record:
            return {"client_id": user_id}
    check_registration(user_id, display_name, registered_keys)
    with LOCK:
        if user_id in USERS:
            raise APIError(409, "This client ID is already registered")
        if display_name in NAMES:
            raise APIError(409, "This username is taken")
        USERS[user_id] = user_record
        NAMES[display_name] = user_id
        MAILBOXES[user_id] = []
    return {"client_id": user_id}


def handle_lookup(req: Request) -> dict:

    get_caller(req)
    with LOCK:
        user_record = USERS.get(req.arg)
    if user_record is None:
        raise APIError(404, "Client ID not found")
    return {"client_id": req.arg, **user_record}


def handle_send(req: Request) -> dict:

    caller_id = get_caller(req)
    message_envelope = req.body
    check_envelope(caller_id, message_envelope)
    recipient_id = message_envelope.get("to")
    with LOCK:
        if recipient_id not in MAILBOXES:
            raise APIError(404, "Recipient not found")
        MAILBOXES[recipient_id].append(message_envelope)
    return {"status": "queued"}


def handle_receive(req: Request) -> dict:

    caller_id = get_caller(req)
    with LOCK:
        mailbox_messages = MAILBOXES.get(caller_id, [])
        MAILBOXES[caller_id] = []
    return {"envelopes": mailbox_messages}

ROUTES = {
    ("POST", "/register"): handle_register,
    ("GET", "/lookup/"): handle_lookup,
    ("POST", "/send"): handle_send,
    ("GET", "/receive"): handle_receive,
}


def id_from_sign_pub(sign_pub: bytes) -> str:
    return hashlib.sha256(encode_fields("client-id-v1", sign_pub)).hexdigest()


def check_registration(client_id: str, name: str, public_info: dict) -> None:
    if set(public_info) != {"sign_pub", "dh_pub", "dh_sig"}:
        raise APIError(400, "Include only sign_pub, dh_pub and dh_sig in public_info. All three are required.")
    try:
        signing_public_key, exchange_public_key, key_signature = b64d(public_info["sign_pub"]), b64d(public_info["dh_pub"]), b64d(public_info["dh_sig"])
    except (TypeError, ValueError, AttributeError):
        raise APIError(400, "Use Base64 text for each public_info field")
    if len(signing_public_key) != 32 or len(exchange_public_key) != 32 or len(key_signature) != 64:
        raise APIError(400, "Check the length of each public_info field")
    if id_from_sign_pub(signing_public_key) != client_id:
        raise APIError(400, "The client ID does not match the signing key")
    try:
        Ed25519PublicKey.from_public_bytes(signing_public_key).verify(
            key_signature, encode_fields("dh-key-binding-v1", client_id, exchange_public_key))
    except InvalidSignature:
        raise APIError(400, "Could not verify the signature on the key used for sharing")


def check_envelope(caller: str, envelope: dict) -> None:
    if envelope.get("from") != caller:
        raise APIError(403, "The sender ID does not match the signed request")
    if envelope.get("type") != "msg" or not isinstance(envelope.get("to"), str):
        raise APIError(400, "Invalid message format")


class Handler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"
    timeout = 30

    def _find_route(self, method, path):
        if (method, path) in ROUTES:
            return ROUTES[(method, path)], ""
        for (route_method, route_prefix), route_handler in ROUTES.items():
            if route_method == method and route_prefix.endswith("/") and path.startswith(route_prefix) and len(path) > len(route_prefix):
                return route_handler, path[len(route_prefix):]
        raise APIError(404, "Address not found")

    def _read_body(self):
        body_length = int(self.headers.get("Content-Length", 0))
        if body_length > MAX_BODY_BYTES:
            raise APIError(413, "Request too large")
        if body_length == 0:
            return b"", {}
        raw_body = self.rfile.read(body_length)
        try:
            payload_data = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise APIError(400, "Invalid JSON")
        if not isinstance(payload_data, dict):
            raise APIError(400, "Send a JSON object")
        return raw_body, payload_data

    def _send_json(self, status: int, payload: dict) -> None:
        payload_data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload_data)))
        self.end_headers()
        self.wfile.write(payload_data)

    def _dispatch(self, method: str) -> None:
        try:
            request_path = self.path.split("?")[0]
            route_handler, route_argument = self._find_route(method, request_path)
            raw_body, request_body = self._read_body()
            self._send_json(200, route_handler(Request(method, request_path, route_argument, self.headers, request_body, raw_body)))
        except APIError as e:
            self._send_json(e.status, {"error": e.message})
        except Exception as e:
            print(f"[server] Something went wrong: {e!r}")
            self._send_json(500, {"error": "internal error"})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def log_message(self, fmt, *args):
        print(f"[server] Request from {self.address_string()}: {fmt % args}")


def main():
    global INSECURE
    parser = argparse.ArgumentParser(description="Messaging server")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--insecure", action="store_true", help="weaken security (Part 2)")
    args = parser.parse_args()
    INSECURE = args.insecure

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd = setup_server_security(httpd, args.host)
    print(f"[server] listening on {args.host}:{args.port}" + (" (INSECURE MODE)" if INSECURE else ""),
          flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[server] shutting down")

if __name__ == "__main__":
    main()
