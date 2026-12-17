import os
import time
import urllib.parse
import certifi
import ssl
import requests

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


# @app.post("/fetch")
# def fetch(body: Req, x_token: str = Header(default="")):
#     if x_token != API_TOKEN:
#         raise HTTPException(status_code=401, detail="bad token")

#     attempts = []
#     for attempt in range(3):
#         for via, fn in (("direct", get_direct), ("translate", get_translate)):
#             try:
#                 r = fn(body.url)
#                 attempts.append(f"{via}:{r.status_code}")
#                 if looks_ok(r):
#                     return {"ok": True, "via": via, "html": r.text,
#                             "attempts": attempts}
#             except requests.RequestException as e:
#                 attempts.append(f"{via}:{type(e).__name__}")
    #     time.sleep(2 * (attempt + 1))

    # return {"ok": False, "via": None, "html": "", "attempts": attempts}

@app.post("/fetch")
def fetch(body: Req, x_token: str = Header(default="")):
    if x_token != API_TOKEN:
        raise HTTPException(status_code=401, detail="bad token")

    attempts = []

    try:
        r = get_direct(body.url)

        attempts.append({
            "via": "direct",
            "status": r.status_code,
            "ok": looks_ok(r)
        })

        if looks_ok(r):
            return {
                "ok": True,
                "via": "direct",
                "html": r.text,
                "attempts": attempts
            }

        return {
            "ok": False,
            "via": "direct",
            "html": "",
            "attempts": attempts
        }

    except requests.RequestException as e:
        attempts.append({
            "via": "direct",
            "error_type": type(e).__name__,
            "error": str(e)
        })

        return {
            "ok": False,
            "via": "direct",
            "html": "",
            "attempts": attempts
        }
