# Secure messaging
A Python coursework prototype for exchanging encrypted messages through a mailbox server. Use it locally with test accounts. The insecure demonstration mode disables protections.

## Local demo
Install dependencies with `python3 -m pip install -r requirements.txt`. Start `python3 messaging_server.py`. In separate terminals in the same folder, run

```sh
python3 messaging_client.py --state alice.json --name alice
python3 messaging_client.py --state bob.json --name bob
```

Keep the generated server key and client state files private. The client expects a trusted copy of server_cert.pem in its working directory.
