# Secure Encrypted Chat System

A Python client-server chat application with a Tkinter interface. The project combines TCP socket programming, authenticated encrypted messaging, user authentication, encrypted file transfer, and basic spam/phishing detection.

## Features

- AES-256-GCM encrypted and authenticated messages with a fresh nonce per frame
- Safe JSON message serialization (received data is never deserialized as executable Python objects)
- Authenticated encrypted file transfer with sanitized file names
- Client-server communication over TCP sockets
- Server-side idle timeouts for stalled client connections
- User authentication and multiple-client support
- Spam and phishing-keyword detection
- Tkinter graphical interface

## Requirements

Install Python 3 and the dependencies listed in `requirements.txt`:

```bash
python -m pip install -r requirements.txt
```

## Run

Configure a fresh 256-bit session key and the allowed users before starting the server. Keep both values secret and provide the same session key to each client through a secure channel:

```bash
export CHAT_SESSION_KEY="$(python -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export CHAT_USERS_JSON='{"analyst":{"password":"choose-a-strong-password","avatar":"🛡️"}}'
```

PowerShell users can set the equivalent values with `$env:CHAT_SESSION_KEY` and `$env:CHAT_USERS_JSON`.

```bash
git clone https://github.com/hassanali-30/secure-encrypted-chat-system.git
cd secure-encrypted-chat-system
python project.py server
```

Start a client in another terminal:

```bash
python project.py client
```

## Test

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
project.py              # Client and server application
tests/                  # Security and protocol regression tests
requirements.txt        # Python dependencies
project report.pdf      # Original project report
README.md               # Project documentation
```

## Security Note

This remains an educational project. AES-GCM now detects altered ciphertext, each encrypted item uses a fresh nonce, and credentials are supplied at runtime instead of being committed. Production deployments should replace the pre-shared session key with authenticated key exchange and store password hashes in a dedicated identity system.
