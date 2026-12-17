import os
import time
import urllib.parse
import certifi
import ssl
import requests
import socket
import subprocess
import re

import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI()
API_TOKEN = os.environ["API_TOKEN"]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept-Language": "ru-RU,ru;q=0.9",
}
BLOCK_MARKERS = [
    "Доступ к сайту ограничен",
    "Доступ к странице был заблокирован",
]


class Req(BaseModel):
    url: str


@app.get("/certificate-details")
def certificate_details():
    host = "icetrade.by"

    try:
        result = subprocess.run(
            [
                "openssl", "s_client",
                "-connect", f"{host}:443",
                "-servername", host,
                "-showcerts"
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=20
        )

        output = result.stdout + "\n" + result.stderr

        certificates = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            output,
            re.DOTALL
        )

        if not certificates:
            return {"ok": False, "error": "Certificate not found"}

        details = subprocess.run(
            [
                "openssl", "x509",
                "-noout",
                "-subject",
                "-issuer",
                "-ext", "authorityInfoAccess,subjectAltName"
            ],
            input=certificates[0],
            capture_output=True,
            text=True
        )

        return {
            "ok": details.returncode == 0,
            "certificate_details": details.stdout,
            "error": details.stderr or None
        }

    except Exception as e:
        return {
            "ok": False,
            "error_type": type(e).__name__,
            "error": str(e)
        }



@app.get("/certificate-check")
def certificate_check():
    host = "icetrade.by"

    try:
        result = subprocess.run(
            [
                "openssl", "s_client",
                "-connect", f"{host}:443",
                "-servername", host,
                "-showcerts",
                "-CAfile", certifi.where()
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=20
        )

        output = result.stdout + "\n" + result.stderr

        certificates = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            output,
            re.DOTALL
        )

        chain = []

        for index, pem in enumerate(certificates):
            cert_info = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates"],
                input=pem,
                capture_output=True,
                text=True
            )

            chain.append({
                "certificate_number": index + 1,
                "details": cert_info.stdout.strip(),
                "error": cert_info.stderr.strip() or None
            })

        verify_lines = [
            line.strip()
            for line in output.splitlines()
            if "verify error" in line.lower()
            or "verify return" in line.lower()
            or "verification" in line.lower()
        ]

        return {
            "host": host,
            "certificates_found": len(certificates),
            "chain": chain,
            "verification_messages": verify_lines
        }

    except Exception as e:
        return {
            "error_type": type(e).__name__,
            "error": str(e)
        }


@app.get("/tls-check")
def tls_check():
    host = "icetrade.by"

    results = {}

    ca_sources = {
        "certifi": certifi.where(),
        "system": "/usr/lib/ssl/cert.pem"
    }

    for name, ca_file in ca_sources.items():
        try:
            context = ssl.create_default_context(cafile=ca_file)

            with socket.create_connection((host, 443), timeout=15) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()

                    results[name] = {
                        "ok": True,
                        "tls_version": tls.version(),
                        "issuer": cert.get("issuer"),
                        "subject": cert.get("subject")
                    }

        except Exception as e:
            results[name] = {
                "ok": False,
                "error_type": type(e).__name__,
                "error": str(e),
                "verify_code": getattr(e, "verify_code", None),
                "verify_message": getattr(e, "verify_message", None)
            }

    return results


@app.get("/ssl-diagnostic")
def ssl_diagnostic():
    paths = ssl.get_default_verify_paths()

    return {
        "openssl": ssl.OPENSSL_VERSION,
        "certifi_version": certifi.__version__,
        "certifi_path": certifi.where(),
        "requests_version": requests.__version__,
        "verify_paths": {
            "cafile": paths.cafile,
            "capath": paths.capath,
            "openssl_cafile": paths.openssl_cafile,
            "openssl_capath": paths.openssl_capath,
            "openssl_cafile_env": paths.openssl_cafile_env,
            "openssl_capath_env": paths.openssl_capath_env
        }
    }


def looks_ok(r: requests.Response) -> bool:
    return r.status_code == 200 and not any(m in r.text for m in BLOCK_MARKERS)


# def get_direct(url: str):
#     return requests.get(url, headers=HEADERS, timeout=30)
def get_direct(url: str):
    return requests.get(
        url,
        headers=HEADERS,
        timeout=30,
        verify=certifi.where()
    )


def get_translate(url: str):
    proxy = ("https://translate.google.com/translate?sl=ru&tl=en&u="
             + urllib.parse.quote(url, safe=""))
    return requests.get(proxy, headers=HEADERS, timeout=30)


@app.get("/")
def health():
    return {"ok": True}


@app.post("/fetch")
def fetch(body: Req, x_token: str = Header(default="")):
    if x_token != API_TOKEN:
        raise HTTPException(status_code=401, detail="bad token")

    attempts = []
    for attempt in range(3):
        for via, fn in (("direct", get_direct), ("translate", get_translate)):
            try:
                r = fn(body.url)
                attempts.append(f"{via}:{r.status_code}")
                if looks_ok(r):
                    return {"ok": True, "via": via, "html": r.text,
                            "attempts": attempts}
            except requests.RequestException as e:
                attempts.append(f"{via}:{type(e).__name__}")
        time.sleep(2 * (attempt + 1))

    return {"ok": False, "via": None, "html": "", "attempts": attempts}

# @app.post("/fetch")
# def fetch(body: Req, x_token: str = Header(default="")):
#     if x_token != API_TOKEN:
#         raise HTTPException(status_code=401, detail="bad token")

#     attempts = []

#     try:
#         r = get_direct(body.url)

#         attempts.append({
#             "via": "direct",
#             "status": r.status_code,
#             "ok": looks_ok(r)
#         })

#         if looks_ok(r):
#             return {
#                 "ok": True,
#                 "via": "direct",
#                 "html": r.text,
#                 "attempts": attempts
#             }

#         return {
#             "ok": False,
#             "via": "direct",
#             "html": "",
#             "attempts": attempts
#         }

#     except requests.RequestException as e:
#         attempts.append({
#             "via": "direct",
#             "error_type": type(e).__name__,
#             "error": str(e)
#         })

#         return {
#             "ok": False,
#             "via": "direct",
#             "html": "",
#             "attempts": attempts
#         }
