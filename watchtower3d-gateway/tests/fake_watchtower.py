#!/usr/bin/env python3
"""Un faux Watchtower 3D : son API des bobines, écrite d'après une copie de son
document OpenAPI (API publique 1.8.0). Ce n'est pas Watchtower : il montre que la
passerelle respecte ce document, pas comment se comporte le vrai programme.

À lancer seul pour essayer la passerelle sans Watchtower :
    python3 tests/fake_watchtower.py 8080      (clé : wt_test)
"""
import json
import re
import sys
import urllib.parse
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = "wt_test"
FIELDS = ("material_type variant color color_hex manufacturer sku initial_weight remaining_weight diameter density "
          "cost location status quantity qr_token purchase_date expiry_date last_dried notes tare_weight "
          "integration_tag_uid rfid_uid").split()
PATCH_KEYS = set(FIELDS) - {"status", "quantity", "qr_token", "rfid_uid"} | {"gross_weight"}
CREATE_KEYS = set(FIELDS) - {"qr_token", "rfid_uid"} | {"individual"}
CLEARED_BY_NULL = ("tare_weight", "integration_tag_uid")


class Refused(Exception):
    def __init__(self, status, code, text):
        super().__init__(text)
        self.status, self.code, self.text = status, code, text


def make_spool(spool_id, **values):
    spool = dict.fromkeys(FIELDS)
    spool.update(id=spool_id, material_type="PLA", color="Black", color_hex="#1A1A1A", manufacturer="Polymaker",
                 initial_weight=1000, remaining_weight=1000, diameter=1.75, density=1.24, status="available",
                 quantity=1, rfid=False, rfid_chip_uids=[])
    spool.update(values)
    return spool


def demo_spools():
    return [make_spool(1, variant="Matte", tare_weight=140, location="Shelf A", remaining_weight=612.5),
            make_spool(2, color="Red", color_hex="#FF0000", tare_weight=140, location="Dry box"),
            make_spool(3, manufacturer="Bambu Lab", rfid=True, status="in_use",
                       rfid_uid="bambu:0123456789ABCDEF0123456789ABCDEF", rfid_chip_uids=["A1B2C3D400112233"]),
            make_spool(4, color="White", color_hex=None, status="empty", remaining_weight=0),
            make_spool(5, status="sealed", quantity=4)]


class Fake(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port=0, spools=None):
        super().__init__(("127.0.0.1", port), Handler)
        self.spools = {s["id"]: s for s in (demo_spools() if spools is None else spools)}
        self.calls = []
        self.refuse = None      # (statut, code, en-têtes) pour toute requête

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def check_values(self, body, allowed):
        for key, value in body.items():
            if key not in allowed:
                raise Refused(400, "VALIDATION", f"{key} n'est pas accepté")
            if key in ("tare_weight", "initial_weight") and value is not None and not 0 < value <= 100000:
                raise Refused(400, "VALIDATION", f"{key} est hors limites")
            if key in ("remaining_weight", "gross_weight", "initial_weight") and value is None:
                raise Refused(400, "VALIDATION", f"{key} n'est pas un nombre")
            if key == "color_hex" and value and not re.fullmatch("#[0-9A-Fa-f]{6}", value):
                raise Refused(400, "VALIDATION", "color_hex")
            if key == "diameter" and value not in (1.75, 2.85):
                raise Refused(400, "VALIDATION", "diameter")
            if key == "last_dried" and value and date.fromisoformat(value) > date.today():
                raise Refused(400, "VALIDATION", "last_dried est dans le futur")

    def check_tag(self, tag, own_id=None):
        for spool in self.spools.values():
            if tag and spool["integration_tag_uid"] == tag and spool["id"] != own_id:
                raise Refused(409, "TAG_IN_USE", f"La bobine {spool['id']} porte ce tag")

    def patch(self, spool, body):
        if not body:
            raise Refused(400, "VALIDATION", "corps vide")
        self.check_values(body, PATCH_KEYS)
        self.check_tag(body.get("integration_tag_uid"), spool["id"])
        for key, value in body.items():
            if value is not None or key in CLEARED_BY_NULL:
                spool[key] = value or None if isinstance(value, str) else value
        return {"spool": spool, "ignored_fields": []}

    def add(self, body):
        self.check_values(body, CREATE_KEYS)
        if not body.get("material_type") or not body.get("color"):
            raise Refused(400, "VALIDATION", "material_type et color sont obligatoires")
        self.check_tag(body.get("integration_tag_uid"))
        spool = make_spool(max(self.spools, default=0) + 1, manufacturer=None, color_hex=None, density=None)
        spool.update(body)
        spool["remaining_weight"] = body.get("remaining_weight", spool["initial_weight"])
        self.spools[spool["id"]] = spool
        return {"spool_ids": [spool["id"]]}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body, headers=()):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        for name, value in dict(headers).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        path = urllib.parse.urlsplit(self.path).path
        self.server.calls.append((self.command, path, body))
        try:
            if self.server.refuse:
                status, code, headers = self.server.refuse
                self.reply(status, {"success": False, "error": code, "error_code": code}, headers)
                return
            status, data = self.route(path, body)
            self.reply(status, {"success": True, "data": data})
        except Refused as err:
            self.reply(err.status, {"success": False, "error": err.text, "error_code": err.code})

    def route(self, path, body):
        if self.headers.get("X-API-Key") != KEY:
            raise Refused(401, "UNAUTHENTICATED", "clé inconnue")
        spools = self.server.spools
        if path == "/api/public/v1/ping":
            return 200, {"pong": True, "api_version": "v1"}
        if path == "/api/public/v1/spools":
            if self.command == "POST":
                return 201, self.server.add(body)
            return 200, {"spools": list(spools.values()), "total_spools": len(spools), "total_weight_grams": 0}
        match = re.fullmatch(r"/api/public/v1/spools/(\d+)", path)
        if not match or int(match[1]) not in spools:
            raise Refused(404, "NOT_FOUND", "bobine inconnue")
        spool = spools[int(match[1])]
        return 200, self.server.patch(spool, body) if self.command == "PATCH" else spool

    do_GET = do_POST = do_PATCH = handle_any


if __name__ == "__main__":
    server = Fake(int(sys.argv[1]) if len(sys.argv) > 1 else 8080)
    print(f"Faux Watchtower sur {server.url}, clé {KEY}", flush=True)
    server.serve_forever()
