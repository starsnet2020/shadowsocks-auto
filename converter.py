import base64
import json
import re
import urllib.request
import uuid
from urllib.parse import unquote, urlsplit

SOURCE_URL = "https://radarhub.top/by-protocol/shadowsocks.txt"
OUTPUT_FILE = "servers.json"


def decode_base64(value):
    value = value.strip()
    value += "=" * (-len(value) % 4)

    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(value).decode("utf-8")
        except Exception:
            pass

    return None


def parse_ss_uri(uri):
    uri = uri.strip()

    if not uri.startswith("ss://"):
        return None

    body = uri[5:]
    body, _, tag = body.partition("#")
    body = body.split("?", 1)[0]

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        decoded = decode_base64(userinfo)

        if decoded:
            userinfo = decoded

        userinfo = unquote(userinfo)
    else:
        decoded = decode_base64(body)

        if not decoded or "@" not in decoded:
            return None

        userinfo, hostport = decoded.rsplit("@", 1)

    if ":" not in userinfo:
        return None

    method, password = userinfo.split(":", 1)

    try:
        parsed = urlsplit("//" + hostport)
        server = parsed.hostname
        port = parsed.port

        if not server or not port:
            return None

        if not (1 <= port <= 65535):
            return None

        if not re.fullmatch(r"[a-zA-Z0-9_-]+", method):
            return None

        if not password:
            return None

        return {
            "id": str(uuid.uuid4()),
            "remarks": unquote(tag) if tag else server,
            "server": server,
            "server_port": port,
            "password": password,
            "method": method
        }

    except Exception:
        return None


def main():
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "Mozilla/5.0"}
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read().decode("utf-8", errors="replace")

    if "ss://" not in content:
        decoded = decode_base64(content)

        if decoded:
            content = decoded

    servers = []
    seen = set()

    for line in content.splitlines():
        for uri in re.findall(r"ss://[^\s\"'<>]+", line):
            server = parse_ss_uri(uri)

            if not server:
                continue

            key = (
                server["server"],
                server["server_port"],
                server["method"],
                server["password"]
            )

            if key not in seen:
                seen.add(key)
                servers.append(server)

    result = {
        "version": 1,
        "servers": servers
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(result, file, ensure_ascii=False, indent=2)

    print(f"Successfully processed: {len(servers)} servers")


if __name__ == "__main__":
    main()
