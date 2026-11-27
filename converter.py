import base64
import json
import re
import urllib.request
import uuid

from urllib.parse import urlsplit, parse_qs, unquote

SOURCE_URL = "https://radarhub.top/by-protocol/shadowsocks.txt"
OUTPUT_FILE = "servers.json"

# Методы, которые используем в Shadowsocks for Windows 4.4.1.0
SUPPORTED_METHODS = {
    "chacha20-ietf-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
}


def decode_base64(value):
    value = value.strip()
    value = value.replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)

    try:
        return base64.b64decode(value).decode("utf-8")
    except Exception:
        return None


def parse_ss_uri(uri):
    uri = uri.strip().rstrip("),.;")

    if not uri.lower().startswith("ss://"):
        return None

    try:
        parsed = urlsplit(uri)
        netloc = parsed.netloc

        if "@" in netloc:
            raw_userinfo, _ = netloc.rsplit("@", 1)

            if ":" in raw_userinfo:
                userinfo = unquote(raw_userinfo)
            else:
                userinfo = decode_base64(raw_userinfo)

            if not userinfo:
                return None

            if "@" in userinfo:
                userinfo, hostport = userinfo.rsplit("@", 1)
                host_parsed = urlsplit("//" + hostport)
                server = host_parsed.hostname
                port = host_parsed.port
            else:
                server = parsed.hostname
                port = parsed.port

        else:
            decoded = decode_base64(netloc)

            if not decoded or "@" not in decoded:
                return None

            userinfo, hostport = decoded.rsplit("@", 1)
            host_parsed = urlsplit("//" + hostport)
            server = host_parsed.hostname
            port = host_parsed.port

        if not server or not port:
            return None

        if not (1 <= port <= 65535):
            return None

        if ":" not in userinfo:
            return None

        method, password = userinfo.split(":", 1)
        method = method.lower().strip()

        if method not in SUPPORTED_METHODS:
            return None

        if not password:
            return None

        # Извлечение параметров SIP003-плагина
        query = parse_qs(parsed.query, keep_blank_values=True)

        plugin = ""
        plugin_opts = ""

        plugin_value = query.get("plugin", [""])[0]

        if plugin_value:
            parts = plugin_value.split(";")
            plugin = parts[0].strip()
            plugin_opts = ";".join(parts[1:]).strip(";")

        remarks = unquote(parsed.fragment) if parsed.fragment else server

        # Постоянный ID для корректного обновления подписки
        stable_key = "\0".join((
            server,
            str(port),
            method,
            password,
            plugin,
            plugin_opts
        ))

        server_id = str(
            uuid.uuid5(uuid.NAMESPACE_URL, stable_key)
        )

        result = {
            "id": server_id,
            "remarks": remarks,
            "server": server,
            "server_port": port,
            "password": password,
            "method": method
        }

        if plugin:
            result["plugin"] = plugin
            result["plugin_opts"] = plugin_opts

        return result

    except Exception:
        return None


def main():
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "Mozilla/5.0"}
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read().decode(
            "utf-8",
            errors="replace"
        )

    # Источник может отдавать весь список в Base64
    if "ss://" not in content:
        decoded = decode_base64(content)

        if decoded:
            content = decoded

    servers = []
    seen = set()
    skipped = 0

    for uri in re.findall(r"ss://[^\s\"'<>]+", content):
        server = parse_ss_uri(uri)

        if not server:
            skipped += 1
            continue

        key = (
            server["server"],
            server["server_port"],
            server["method"],
            server["password"],
            server.get("plugin", ""),
            server.get("plugin_opts", "")
        )

        if key not in seen:
            seen.add(key)
            servers.append(server)

    if not servers:
        raise RuntimeError(
            "No compatible Shadowsocks servers found"
        )

    result = {
        "version": 1,
        "servers": servers
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(
            result,
            file,
            ensure_ascii=False,
            indent=2
        )

    print(f"Successfully processed: {len(servers)} servers")
    print(f"Skipped entries: {skipped}")


if __name__ == "__main__":
    main()
